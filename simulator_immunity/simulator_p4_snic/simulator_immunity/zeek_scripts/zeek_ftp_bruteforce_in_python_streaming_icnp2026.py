import os
import csv
from collections import defaultdict
from datetime import datetime, timedelta
from decimal import Decimal
import math


class OnlineIATStats:
    def __init__(self):
        self.count = 0
        self.mean = 0.0
        self.M2 = 0.0
        self.prev_timestamp = None

    def update(self, current_timestamp):
        if self.prev_timestamp is None:
            self.prev_timestamp = current_timestamp
            return
        iat = current_timestamp - self.prev_timestamp
        self.prev_timestamp = current_timestamp
        self.count += 1
        delta = iat - self.mean
        self.mean += delta / self.count
        delta2 = iat - self.mean
        self.M2 += delta * delta2

    def get_std(self):
        if self.count < 2:
            return 0.0
        return math.sqrt(self.M2 / (self.count - 1))


class FlowIATManager:
    def __init__(self):
        self.flow_stats = defaultdict(OnlineIATStats)

    def update(self, flow_id, timestamp):
        self.flow_stats[flow_id].update(timestamp)

    def get_std(self, flow_id):
        return self.flow_stats[flow_id].get_std()


# FTP connection phases (control channel, port 21, plaintext):
#   [TCP]            SYN → SYN-ACK → ACK
#   [BANNER]         server sends "220 <banner>\r\n" (~20-80 bytes)
#   [AUTH_TRACKING]  alternating USER / PASS exchanges:
#                      C→S "USER name\r\n"            (~10-20 bytes)
#                      S→C "331 Please specify the password.\r\n" (~34 bytes)
#                      C→S "PASS secret\r\n"          (~10-30 bytes)
#                      S→C "530 Login incorrect.\r\n" (~22 bytes)  ← failure
#                          or "230 Login successful.\r\n" (~23 bytes) ← success
#   [DATA]           post-auth bulk transfer (LIST/RETR/STOR …); stop tracking.
#
FTP_PHASE_BANNER        = "banner"
FTP_PHASE_AUTH_TRACKING = "auth_tracking"
FTP_PHASE_DATA          = "data"

# A server reply during AUTH_TRACKING larger than this is treated as bulk-data
# transfer (LIST output, file contents, multi-line response after success).
# vsFTPd's 230 login-success message is ~23 bytes — well below this — so a
# real success only trips this once the session moves on to data commands.
DATA_TRANSFER_MIN_SIZE = 200

# Minimum total packet count a flow must have before any failure in that flow
# is counted toward the per-source brute-force tally.
#
# FTP attackers commonly open many short parallel TCP flows (one password per
# flow) rather than reusing a single connection.  Setting this too high would
# miss those attacks, so the threshold is lower than the SSH detector's.
MIN_FLOW_PKTS_FOR_COUNTING = 6

# Maximum payload size considered a control-channel command/reply.  FTP control
# messages are small (<100 bytes); anything well above this is bulk data.
FTP_CONTROL_MAX_SIZE = 200


class FTPBruteForceDetector:
    def __init__(self, password_guesses_limit, guessing_timeout,
                 max_banner_skip_threshold, output_file):
        self.PASSWORD_GUESSES_LIMIT    = password_guesses_limit
        self.GUESSING_TIMEOUT          = timedelta(minutes=guessing_timeout)
        self.MAX_BANNER_SKIP_THRESHOLD = max_banner_skip_threshold
        self.output_file               = output_file

        self.failed_logins   = defaultdict(lambda: {"count": 0, "last_observed": None, "servers": set()})
        self.ignored_hosts   = set()
        self.known_attackers = set()

        self.connection_states = defaultdict(lambda: {
            # TCP handshake flags
            "tcp_state": {},

            # Current FTP phase
            "phase": FTP_PHASE_BANNER,

            # IP that sent the SYN (the attacker / initiating client)
            "syn_src_ip": None,

            # Phase 1: server banner
            "banner_seen": False,

            # Phase 2: USER/PASS round-trip tracking
            # Tracks what the server's next reply will answer:
            #   None       — no command awaiting a reply
            #   "USER"     — client sent USER, expecting 331 response
            #   "PASS"     — client sent PASS, expecting 530/230 response
            "awaiting_reply_to": None,

            # Encrypted-style template tracking: size of the first reply we saw
            # for each command kind.  Subsequent same-size replies are very
            # likely the same status code from the same FTP server.
            "user_resp_size":     None,   # e.g. 34 bytes for "331 Please specify the password."
            "pass_fail_size":     None,   # e.g. 22 bytes for "530 Login incorrect."

            # Misc
            "pktcounter":     0,
            "pktcounter_max": 0,
            "failed_times":   0,
        })

        self.iat_std_manager = FlowIATManager()

    # ──────────────────────────────────────────────────────────────────────────
    def log_event(self, event_type, ip, current_time, additional_info=""):
        result = f"{event_type},{ip},{current_time},{additional_info}\n"
        with open(self.output_file, "a") as f:
            f.write(result)
        print(result.strip())

    # ──────────────────────────────────────────────────────────────────────────
    def observe_failed_login(self, attacker_ip, server_ip, current_time, flow_id):
        """Increment per-source failure counter; alert when limit is reached."""
        if attacker_ip in self.ignored_hosts:
            return

        flow_state = self.connection_states.get(flow_id)
        if flow_state["syn_src_ip"] != attacker_ip:
            return

        entry = self.failed_logins[attacker_ip]
        entry["count"] += 1
        entry["last_observed"] = current_time
        entry["servers"].add(server_ip)
        flow_state["failed_times"] += 1

        if entry["count"] >= self.PASSWORD_GUESSES_LIMIT:
            server_list = ", ".join(entry["servers"])
            msg = (f"{attacker_ip} is guessing FTP passwords "
                   f"({entry['count']} failures). Servers: {server_list}")
            print(msg)
            self.known_attackers.add(attacker_ip)
            self.log_event("FTP_Password_Guessing", attacker_ip, current_time)

    # ──────────────────────────────────────────────────────────────────────────
    def _reset_negotiation_state(self, flow_state, new_syn_src_ip):
        """Full FTP-level reset on a new SYN (new connection attempt)."""
        flow_state["phase"]             = FTP_PHASE_BANNER
        flow_state["syn_src_ip"]        = new_syn_src_ip
        flow_state["banner_seen"]       = False
        flow_state["awaiting_reply_to"] = None
        flow_state["user_resp_size"]    = None
        flow_state["pass_fail_size"]    = None

    # ──────────────────────────────────────────────────────────────────────────
    def process_row(self, row, out_file):
        flow_id        = row["flow_id"]
        src_ip         = row["src_ip"]
        dst_ip         = row["dst_ip"]
        src_port       = int(row["src_port"])
        dst_port       = int(row["dst_port"])
        payload_length = int(row.get("payload_length", 0))
        syn_flag       = int(row["syn"])
        syn_ack_flag   = int(row["syn_ack"])
        ack_flag       = int(row["ack_flag"])

        ns_timestamp = Decimal(row["timestamp"])
        seconds, nanoseconds = divmod(int(ns_timestamp), 1_000_000_000)
        current_time = (datetime.fromtimestamp(seconds)
                        + timedelta(microseconds=nanoseconds / 1000))

        # Skip packets involving already-confirmed attackers
        if src_ip in self.known_attackers or dst_ip in self.known_attackers:
            return

        # FTP control channel only
        if src_port != 21 and dst_port != 21:
            return

        flow_state = self.connection_states[flow_id]
        tcp_state  = flow_state["tcp_state"]

        self.iat_std_manager.update(flow_id, float(row["timestamp"]))

        parts = flow_id.split("-")
        if src_ip == parts[0]:
            flow_state["pktcounter"] += 1
        else:
            flow_state["pktcounter"] = 0
        flow_state["pktcounter_max"] = max(
            flow_state["pktcounter"], flow_state["pktcounter_max"])

        pkt_counter = float(row["tot_packets"])

        # ── TCP Handshake ──────────────────────────────────────────────────────
        if syn_flag and not syn_ack_flag:           # SYN: new connection attempt
            tcp_state["syn"]     = True
            tcp_state["syn_ack"] = False
            tcp_state["ack"]     = False
            # The SYN tells us who the client is — but only if the dst is 21.
            # If a flow_id is reused with the roles flipped, we still want the
            # client (the one connecting *to* port 21) as the attacker.
            client_ip = src_ip if dst_port == 21 else dst_ip
            self._reset_negotiation_state(flow_state, client_ip)
            return

        if syn_ack_flag:
            tcp_state["syn_ack"] = True
            return

        if ack_flag and not syn_ack_flag and not tcp_state.get("ack"):
            tcp_state["ack"] = True
            if payload_length == 0:
                return

        if not (tcp_state.get("syn") and tcp_state.get("syn_ack") and tcp_state.get("ack")):
            return

        # Pure ACKs cannot advance any FTP phase
        if payload_length == 0:
            return

        attacker_ip = flow_state["syn_src_ip"]
        if attacker_ip is None:
            return

        is_from_attacker = (src_ip == attacker_ip)
        server_ip        = dst_ip if is_from_attacker else src_ip
        phase            = flow_state["phase"]

        # ── DATA: session authenticated; nothing left to track ─────────────────
        if phase == FTP_PHASE_DATA:
            return

        # ── Phase 1: Banner (server's 220 greeting) ────────────────────────────
        if phase == FTP_PHASE_BANNER:
            if is_from_attacker:
                # Client may pipeline a USER before the banner reaches it.
                # Stash that the next server reply is the banner, and the
                # one after that is the USER response.
                if not flow_state["banner_seen"]:
                    # Treat early client traffic as the start of auth; the
                    # banner_seen flag flips when the server replies.
                    flow_state["awaiting_reply_to"] = "USER"
                return

            # Server payload — this is the banner.
            if payload_length <= self.MAX_BANNER_SKIP_THRESHOLD:
                flow_state["banner_seen"] = True
                flow_state["phase"]       = FTP_PHASE_AUTH_TRACKING
            return

        # ── Phase 2: Auth Tracking ─────────────────────────────────────────────
        #
        # FTP authentication alternates: USER → 331, PASS → 530/230.
        # We track which command the next server reply is answering.
        #
        # False-positive guards:
        #   • MIN_FLOW_PKTS_FOR_COUNTING: a flow must have enough total packets
        #     before any of its PASS-failures count toward the per-source tally.
        #     Lower than the SSH detector because FTP brute-forcers often use
        #     short one-shot flows (one password per TCP connection).
        #
        #   • DATA_TRANSFER_MIN_SIZE: a server reply larger than this in
        #     AUTH_TRACKING means we missed a success — transition to DATA.
        #
        if phase == FTP_PHASE_AUTH_TRACKING:

            if is_from_attacker:
                # Client command (USER or PASS).  Bulk client transfers don't
                # happen on the control channel; ignore oversized payloads.
                if payload_length > FTP_CONTROL_MAX_SIZE:
                    flow_state["phase"] = FTP_PHASE_DATA
                    return

                # Decide whether this is USER or PASS based on what we are
                # currently expecting a reply to.  At the start of a session
                # (None), it's USER.  After the USER-reply was processed
                # (awaiting_reply_to cleared back to None), the next client
                # command is PASS.
                if flow_state["awaiting_reply_to"] is None:
                    flow_state["awaiting_reply_to"] = "USER"
                elif flow_state["awaiting_reply_to"] == "USER_REPLIED":
                    flow_state["awaiting_reply_to"] = "PASS"
                elif flow_state["awaiting_reply_to"] == "PASS_REPLIED":
                    # Attacker is starting another USER/PASS round in the same
                    # connection (the typical brute-force behaviour seen in
                    # ftp_bruteforce_imc_merged_v1_long_dir.csv).
                    flow_state["awaiting_reply_to"] = "USER"
                # If awaiting_reply_to is already "USER" or "PASS", the client
                # sent another packet for the same command (continuation or
                # retransmit) — leave the state alone.
                return

            # ── Server reply ───────────────────────────────────────────────────

            # Bulk data on what should be a control reply → assume auth done.
            if payload_length > DATA_TRANSFER_MIN_SIZE:
                flow_state["phase"] = FTP_PHASE_DATA
                return

            awaiting = flow_state["awaiting_reply_to"]

            if awaiting == "USER":
                # Server's response to USER — typically "331 Please specify…".
                # Don't count toward failures; just learn the template size.
                if flow_state["user_resp_size"] is None:
                    flow_state["user_resp_size"] = payload_length
                flow_state["awaiting_reply_to"] = "USER_REPLIED"
                return

            if awaiting == "PASS":
                # Server's response to PASS — 530 (failure) or 230 (success).
                # Record the first one as the failure template; classify the
                # rest against it.  A reply that matches the USER template is
                # almost certainly a stray retransmit, not a PASS answer —
                # ignore it.
                if (flow_state["user_resp_size"] is not None
                        and payload_length == flow_state["user_resp_size"]):
                    return

                if flow_state["pass_fail_size"] is None:
                    flow_state["pass_fail_size"] = payload_length
                    if pkt_counter >= MIN_FLOW_PKTS_FOR_COUNTING:
                        self.observe_failed_login(
                            attacker_ip, server_ip, current_time, flow_id)
                    flow_state["awaiting_reply_to"] = "PASS_REPLIED"
                    return

                if payload_length == flow_state["pass_fail_size"]:
                    if pkt_counter >= MIN_FLOW_PKTS_FOR_COUNTING:
                        self.observe_failed_login(
                            attacker_ip, server_ip, current_time, flow_id)
                else:
                    # Different size than the recorded failure template — most
                    # likely "230 Login successful." or a multi-line 530.
                    # Conservatively treat as success and stop tracking.
                    flow_state["phase"] = FTP_PHASE_DATA

                flow_state["awaiting_reply_to"] = "PASS_REPLIED"
                return

            # Server replied but we weren't expecting one (e.g. unsolicited
            # 421 timeout, or banner continuation).  Ignore silently.
            return


# ──────────────────────────────────────────────────────────────────────────────
def _iter_csv_paths(data_path):
    """Yield CSV paths in order.

    Accepts either a single CSV file or a directory of chunked CSVs
    (chunk*.csv, sorted numerically) so the same script handles the
    ftp_bruteforce_imc_merged_v1_long_dir.csv layout and the SSH-style
    chunked layout.
    """
    if os.path.isfile(data_path):
        yield data_path
        return

    files = [f for f in os.listdir(data_path)
             if f.startswith("chunk") and f.endswith(".csv")]
    files.sort(key=lambda x: int("".join(filter(str.isdigit, x))))
    for file_name in files:
        yield os.path.join(data_path, file_name)


def main(data_path, output_file,
         password_guesses_limit=40, guessing_timeout=30,
         max_banner_skip_threshold=256):
    detector = FTPBruteForceDetector(
        password_guesses_limit, guessing_timeout,
        max_banner_skip_threshold, output_file)

    print("data_path:", data_path)

    with open(output_file, "w") as f:
        f.write("type,ip,timestamp,additional_info\n")

    for file_path in _iter_csv_paths(data_path):
        print(f"Processing file: {file_path}")
        with open(file_path, mode="r") as csv_file:
            csv_reader = csv.DictReader(csv_file)
            for row in csv_reader:
                detector.process_row(row, None)
        print(f"Results saved to {output_file}")


if __name__ == "__main__":
    data_path   = "/mnt/woodgrp/cuidi/icnp2026/labeld_traces_with_attackesV2/ftp_bruteforce_imc_merged_v1_long_dir.csv"
    output_file = "/mnt/woodgrp/cuidi/icnp2026/ftp_bruteforce_results.csv"
    main(data_path, output_file)
