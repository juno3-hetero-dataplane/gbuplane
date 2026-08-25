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


# SSH connection phases:
#   [TCP]           SYN → SYN-ACK → ACK
#   [VERSION]       client/server exchange identification strings (plaintext)
#   [KEX]           KEXINIT + key material + New Keys (in-the-clear binary)
#   [AUTH_SERVICE]  client requests "ssh-userauth"; server accepts (encrypted)
#   [AUTH_TRACKING] repeated password attempts; server replies with failures
#   [DATA]          post-auth channel data (SCP/SFTP/shell); stop all tracking
#
SSH_PHASE_VERSION       = "version"
SSH_PHASE_KEX           = "kex"
SSH_PHASE_AUTH_SERVICE  = "auth_service"
SSH_PHASE_AUTH_TRACKING = "auth_tracking"
SSH_PHASE_DATA          = "data"

# KEXINIT is typically 300-1000+ bytes.
KEX_KEXINIT_MIN_SIZE = 200

# New Keys (SSH_MSG_NEWKEYS) is tiny even after encryption:
#   AES-128-CTR + HMAC-SHA2-256  →  ~52 bytes
#   AES-128-GCM                   →  ~36 bytes
#   ChaCha20-Poly1305             →  ~28 bytes
# 80 bytes covers all common cipher suites while staying well below the
# DH/ECDH reply (~400-1000 bytes) that precedes it.
KEX_NEW_KEYS_MAX_SIZE = 80

# If the client sends a payload larger than this during AUTH_TRACKING we
# assume auth succeeded and the session moved to bulk data transfer (SCP/SFTP).
# Real password-auth requests are ~100-200 bytes; SCP frames are 1000+ bytes.
DATA_TRANSFER_MIN_SIZE = 500

# Minimum total packet count a flow must have before any failure in that flow
# is counted toward the global brute-force tally.
#
# This prevents short-lived legitimate connections (e.g. a user SSH-ing to
# several servers) from accumulating false failures.  Flows with genuine
# repeated failures (like 52.107.71.3 → 203.78.155.110) easily exceed this
# threshold because the attacker keeps the connection alive across many
# password attempts.
MIN_FLOW_PKTS_FOR_COUNTING = 50


class SSHBruteForceDetector:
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

            # Current SSH phase
            "phase": SSH_PHASE_VERSION,

            # IP that sent the SYN (the attacker / initiating client)
            "syn_src_ip": None,

            # Phase 1: version exchange
            "client_version_seen": False,
            "server_version_seen": False,

            # Phase 2: key exchange
            # Both sides send a large KEXINIT, then key material,
            # then a small New Keys message. All four events required.
            "client_kexinit_seen": False,
            "server_kexinit_seen": False,
            "client_newkeys_seen": False,
            "server_newkeys_seen": False,

            # Phase 3: auth service request / accept
            "auth_request_seen":  False,
            "service_accept_size": None,

            # Phase 4: auth tracking
            # Encrypted payload size of the server's first userauth-failure.
            # Every subsequent server response of the same size = one more failure.
            "userauth_failure_size": None,

            # Set True when the client sends a large payload (>DATA_TRANSFER_MIN_SIZE)
            # during AUTH_TRACKING → auth already succeeded; session is now
            # SCP/SFTP/shell. Transition immediately to DATA and stop tracking.
            "large_transfer_seen": False,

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
            msg = (f"{attacker_ip} is guessing SSH passwords "
                   f"({entry['count']} failures). Servers: {server_list}")
            print(msg)
            self.known_attackers.add(attacker_ip)
            self.log_event("Password_Guessing", attacker_ip, current_time)

    # ──────────────────────────────────────────────────────────────────────────
    def _reset_negotiation_state(self, flow_state, new_syn_src_ip):
        """Full SSH-level reset on a new SYN (new connection attempt)."""
        flow_state["phase"]                 = SSH_PHASE_VERSION
        flow_state["syn_src_ip"]            = new_syn_src_ip
        flow_state["client_version_seen"]   = False
        flow_state["server_version_seen"]   = False
        flow_state["client_kexinit_seen"]   = False
        flow_state["server_kexinit_seen"]   = False
        flow_state["client_newkeys_seen"]   = False
        flow_state["server_newkeys_seen"]   = False
        flow_state["auth_request_seen"]     = False
        flow_state["service_accept_size"]   = None
        flow_state["userauth_failure_size"] = None
        flow_state["large_transfer_seen"]   = False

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

        if src_port != 22 and dst_port != 22:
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
            self._reset_negotiation_state(flow_state, src_ip)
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

        # Pure ACKs cannot advance any SSH phase
        if payload_length == 0:
            return

        attacker_ip = flow_state["syn_src_ip"]
        if attacker_ip is None:
            return

        is_from_attacker = (src_ip == attacker_ip)
        server_ip        = dst_ip if is_from_attacker else src_ip
        phase            = flow_state["phase"]

        # ── DATA: session authenticated; nothing left to track ─────────────────
        if phase == SSH_PHASE_DATA:
            return

        # ── Phase 1: Version Exchange (plaintext ASCII) ────────────────────────
        if phase == SSH_PHASE_VERSION:
            if is_from_attacker:
                flow_state["client_version_seen"] = True
            else:
                if payload_length <= self.MAX_BANNER_SKIP_THRESHOLD:
                    flow_state["server_version_seen"] = True

            if flow_state["client_version_seen"] and flow_state["server_version_seen"]:
                flow_state["phase"] = SSH_PHASE_KEX
            return

        # ── Phase 2: Key Exchange ──────────────────────────────────────────────
        if phase == SSH_PHASE_KEX:
            if is_from_attacker:
                if not flow_state["client_kexinit_seen"] and payload_length > KEX_KEXINIT_MIN_SIZE:
                    flow_state["client_kexinit_seen"] = True
                elif (flow_state["client_kexinit_seen"]
                      and not flow_state["client_newkeys_seen"]
                      and payload_length <= KEX_NEW_KEYS_MAX_SIZE):
                    flow_state["client_newkeys_seen"] = True
            else:
                if not flow_state["server_kexinit_seen"] and payload_length > KEX_KEXINIT_MIN_SIZE:
                    flow_state["server_kexinit_seen"] = True
                elif (flow_state["server_kexinit_seen"]
                      and not flow_state["server_newkeys_seen"]
                      and payload_length <= KEX_NEW_KEYS_MAX_SIZE):
                    flow_state["server_newkeys_seen"] = True

            if (flow_state["client_kexinit_seen"] and flow_state["server_kexinit_seen"]
                    and flow_state["client_newkeys_seen"] and flow_state["server_newkeys_seen"]):
                flow_state["phase"] = SSH_PHASE_AUTH_SERVICE
            return

        # ── Phase 3: Auth Service Request / Accept ─────────────────────────────
        if phase == SSH_PHASE_AUTH_SERVICE:
            if is_from_attacker and not flow_state["auth_request_seen"]:
                flow_state["auth_request_seen"] = True
            elif not is_from_attacker and flow_state["auth_request_seen"]:
                flow_state["service_accept_size"] = payload_length
                flow_state["phase"] = SSH_PHASE_AUTH_TRACKING
            return

        # ── Phase 4: Auth Tracking ─────────────────────────────────────────────
        #
        # Server-side failure detection:
        #   • The first server response after entering this phase sets the
        #     expected failure-message size.
        #   • Every subsequent server response of the same size increments the
        #     global failure counter for the attacker's IP.
        #
        # False-positive guards:
        #   • MIN_FLOW_PKTS_FOR_COUNTING (50): a flow must have ≥50 total
        #     packets before any of its failures count.  Short-lived benign
        #     connections (a user SSH-ing to check something) never reach this
        #     threshold.  Persistent brute-force sessions (like 52.107.71.3)
        #     easily exceed it because the attacker keeps the connection open
        #     across many password attempts.
        #
        #   • large_transfer_seen: client sends >DATA_TRANSFER_MIN_SIZE bytes
        #     → auth already succeeded; the session is now SCP/SFTP/shell data.
        #     Transition to SSH_PHASE_DATA and stop all tracking.  This prevents
        #     the SCP false-positive case seen with 122.77.131.213.
        #
        if phase == SSH_PHASE_AUTH_TRACKING:

            if is_from_attacker:
                # Large payload from client → bulk data; stop tracking
                if payload_length > DATA_TRANSFER_MIN_SIZE:
                    flow_state["large_transfer_seen"] = True
                    flow_state["phase"] = SSH_PHASE_DATA
                return

            # ── Server reply ───────────────────────────────────────────────────
            if flow_state["userauth_failure_size"] is None:
                # First server reply in this phase → record as the failure template
                flow_state["userauth_failure_size"] = payload_length
                return

            failure_size = flow_state["userauth_failure_size"]

            if payload_length == failure_size and pkt_counter >= MIN_FLOW_PKTS_FOR_COUNTING:
                # Repeated same-sized server reply in a long-running flow →
                # count as another failed authentication attempt.
                self.observe_failed_login(attacker_ip, server_ip, current_time, flow_id)


# ──────────────────────────────────────────────────────────────────────────────
def main(data_folder, output_file,
         password_guesses_limit=40, guessing_timeout=30,
         max_banner_skip_threshold=256):
    detector = SSHBruteForceDetector(
        password_guesses_limit, guessing_timeout,
        max_banner_skip_threshold, output_file)

    print("data_folder:", data_folder)

    with open(output_file, "w") as f:
        f.write("type,ip,timestamp,additional_info\n")

    files = [f for f in os.listdir(data_folder)
             if f.startswith("chunk") and f.endswith(".csv")]
    files.sort(key=lambda x: int("".join(filter(str.isdigit, x))))

    for file_name in files:
        file_path = os.path.join(data_folder, file_name)
        print(f"Processing file: {file_path}")
        with open(file_path, mode="r") as csv_file:
            csv_reader = csv.DictReader(csv_file)
            for row in csv_reader:
                detector.process_row(row, None)
        print(f"Results saved to {output_file}")


if __name__ == "__main__":
    data_folder = "/mnt/sdb/mawi_samplepointB/2024/03/20240317/icnp_eval"
    output_file = "/mnt/sdb/mawi_samplepointB/2024/03/20240317/icnp_eval/ssh_bruteforce_results.csv"
    main(data_folder, output_file)
# if __name__ == "__main__":
#     # data_folder = "/mnt/sdb/mawi_samplepointB/2024/03/20240317/icnp_eval"
#     # output_file = "/mnt/sdb/mawi_samplepointB/2024/03/20240317/icnp_eval/ssh_bruteforce_results.csv"
#     data_folder = "/mnt/sdb/mawi_samplepointB/2024/03/20240317/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/additional_attacks/ssh_bruteforce_imc/"
#     output_file = "/mnt/sdb/mawi_samplepointB/2024/03/20240317/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/additional_attacks/ssh_bruteforce_imc/ssh_bruteforce_results.csv"
#     main(data_folder, output_file)