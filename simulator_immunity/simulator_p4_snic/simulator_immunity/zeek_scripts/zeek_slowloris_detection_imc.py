import os
import csv
from collections import defaultdict
from datetime import datetime, timedelta
from decimal import Decimal
import re


class HTTPStallingDetector:
    def __init__(self, too_much_client_delay, requests_threshold, output_file, sweep_interval_seconds=1):
        self.TOO_MUCH_CLIENT_DELAY = timedelta(seconds=too_much_client_delay)
        self.REQUESTS_THRESHOLD = requests_threshold
        self.output_file = output_file
        self.TRUE_STRINGS = {"1", "true", "t", "yes"}

        # Per-request state keyed by (src_ip, src_port, dst_ip, dst_port)
        self.ongoing_requests = defaultdict(lambda: {
            "has_get": False,
            "start_time": None,
            "next_deadline": None,
            "last_client_data_time": None,
            "counted": False,
            "client_done": False,
        })

        self.attackers = defaultdict(lambda: {"count": 0})
        self.victims   = defaultdict(lambda: {"count": 0})
        self.known_attackers = set()
        self.known_victims   = set()

        # Sweeper throttling
        self.SWEEP_INTERVAL = timedelta(seconds=sweep_interval_seconds)
        self._last_sweep_time = None

    # ---------- Logging & counting ----------

    def log_event(self, event_type, ip, current_time, additional_info=""):
        line = f"{event_type},{ip},{current_time.isoformat()},{additional_info}\n"
        with open(self.output_file, "a") as f:
            f.write(line)
            f.flush()  # ensure it hits disk immediately

    def observe(self, event_type, ip, current_time, additional_info=""):
        target = self.attackers if event_type == "attacker" else self.victims
        target[ip]["count"] += 1
        
        # print(target[ip]["count"])
        if target[ip]["count"] == self.REQUESTS_THRESHOLD:
            # one-time debug to confirm threshold crossing by type
            # print("HELLO")
            print(f"[THRESHOLD] {event_type.upper()} {ip} at {current_time.isoformat()} (count={target[ip]['count']})")

        if target[ip]["count"] >= self.REQUESTS_THRESHOLD:
            if event_type == "attacker" and ip not in self.known_attackers:
                self.known_attackers.add(ip)
                self.log_event("Attacker", ip, current_time, additional_info)
            elif event_type == "victim" and ip not in self.known_victims:
                self.known_victims.add(ip)
                self.log_event("Victim", ip, current_time, additional_info)

    # ---------- Core handlers ----------

    def process_request(self, src_ip, src_port, dst_ip, dst_port, current_time):
        key = (src_ip, src_port, dst_ip, dst_port)
        st = self.ongoing_requests[key]
        st["has_get"] = True
        st["start_time"] = current_time
        st["last_client_data_time"] = current_time
        st["next_deadline"] = current_time + self.TOO_MUCH_CLIENT_DELAY
        st["counted"] = False
        st["client_done"] = False

    def process_possible_client_data(self, row, current_time):
        # Safe noop if columns missing
        try:
            is_orig = str(row.get("is_orig", "")).lower() in self.TRUE_STRINGS
            payload_len = int(row.get("payload_length", 0))
        except Exception:
            return

        if not is_orig or payload_len <= 0:
            return

        try:
            key = (row["src_ip"], int(row["src_port"]), row["dst_ip"], int(row["dst_port"]))
        except Exception:
            return

        st = self.ongoing_requests.get(key)
        if not st or not st["has_get"] or st["client_done"]:
            return

        st["last_client_data_time"] = current_time
        st["next_deadline"] = current_time + self.TOO_MUCH_CLIENT_DELAY

    def process_response(self, src_ip, src_port, dst_ip, dst_port, current_time, http_status_code):
        try:
            code = int(http_status_code)
        except Exception:
            return
        if code < 200:
            return

        key = (dst_ip, dst_port, src_ip, src_port)  # reverse of request
        st = self.ongoing_requests.get(key)
        if not st:
            return

        st["client_done"] = True
        # Remove immediately (Zeek stops counting once done)
        self.ongoing_requests.pop(key, None)

    # ---------- Sweeper ----------

    def sweep_flows(self, now):
        to_delete = []
        for key, st in list(self.ongoing_requests.items()):
            if not st["has_get"] or st["client_done"] or st["counted"]:
                continue
            if st["next_deadline"] and now >= st["next_deadline"]:
                src_ip, _, dst_ip, _ = key
                self.observe("attacker", src_ip, now)
                self.observe("victim", dst_ip, now)
                st["counted"] = True
                to_delete.append(key)
        for key in to_delete:
            self.ongoing_requests.pop(key, None)

    # ---------- Per-row driver ----------

    def detect_http_stalling(self, row):
        # Normalize request flags
        http_method = str(row.get("http_method", "")).upper()
        is_http_request = str(row.get("is_http_request", "")).lower() in self.TRUE_STRINGS
        http_status_code = row.get("http_status_code", None)

        # Parse 4-tuple
        src_ip = row["src_ip"]; dst_ip = row["dst_ip"]
        src_port = int(row["src_port"]); dst_port = int(row["dst_port"])

        # Timestamp (ns -> datetime)
        ns_timestamp = Decimal(row["timestamp"])
        # print("++++++++++ns_timestamp:", ns_timestamp)
        seconds, nanoseconds = divmod(int(ns_timestamp), 1_000_000_000)
        current_time = datetime.fromtimestamp(seconds) + timedelta(microseconds=nanoseconds // 1000)
        self.sweep_flows(current_time)
        # Periodic sweep
        # if self._last_sweep_time is None or (current_time - self._last_sweep_time) >= self.SWEEP_INTERVAL:
        #     
        #     self._last_sweep_time = current_time

        # IMPORTANT: do not skip by dst_ip in known_attackers; consider not skipping at all
        # if src_ip in self.known_attackers or dst_ip in self.known_attackers:
        #     return

        # Start tracking only on GET (as requested)
        if is_http_request and http_method == "GET":
            self.process_request(src_ip, src_port, dst_ip, dst_port, current_time)

        # Optional: push deadline on client body
        self.process_possible_client_data(row, current_time)

        # Mark completion on >=200 replies
        if http_status_code and 100 <= int(http_status_code) < 600:
            self.process_response(src_ip, src_port, dst_ip, dst_port, current_time, http_status_code)


# def main(data_folder, output_file, too_much_client_delay=10, requests_threshold=40):
#     detector = HTTPStallingDetector(too_much_client_delay, requests_threshold, output_file)

#     # NOTE: header now matches log_event() output
#     with open(output_file, "w") as out_file:
#         out_file.write("event_type,ip,timestamp,additional_info\n")

#         files = [f for f in os.listdir(data_folder)
#                  if f.startswith('Friday-WorkingHours_pcap_latest_perfect_labeled') and f.endswith('.csv')]

#         for file_name in files:
#             file_path = os.path.join(data_folder, file_name)
#             print(f"Processing file: {file_path}")

#             with open(file_path, mode="r") as csv_file:
#                 csv_reader = csv.DictReader(csv_file)
#                 for row in csv_reader:
#                     detector.detect_http_stalling(row, out_file)

#     print(f"Detections saved to {output_file}")


# if __name__ == "__main__":
#     data_folder = "/home/stu024/CIC/processed_pcap/CIC/friday_trace_portscan_zeek_log/new"
#     output_file = "/home/stu024/MAWI/1216_trace/relabel/python/scan_detection/detected_stalling_1216.csv"
#     main(data_folder, output_file)

def main(data_folder, output_file, too_much_client_delay=10, requests_threshold=40):
    detector = HTTPStallingDetector(too_much_client_delay, requests_threshold, output_file)

    # Write header and CLOSE
    with open(output_file, "w") as f:
        f.write("event_type,ip,timestamp,additional_info\n")

    # --- processing happens AFTER the header file is closed ---
    # files = [f for f in os.listdir(data_folder)
    #          if f.startswith('Wednesday-workingHours_pcap_perfect') and f.endswith('.csv')]
    
    def chunk_key(name):
        m = re.search(r'chunk_(\d+)\.csv', name)
        return int(m.group(1)) if m else 0
    files = sorted([f for f in os.listdir(data_folder) if f.endswith('.csv')])
    # files = sorted(
    #     [f for f in os.listdir(data_folder)
    #     if f.startswith('chunk') and f.endswith('.csv')],
    #     key=chunk_key,
    # )

    for file_name in files:
        file_path = os.path.join(data_folder, file_name)
        print(f"Processing file: {file_path}")

        last_time = None
        with open(file_path, mode="r") as csv_file:
            csv_reader = csv.DictReader(csv_file)
            for row in csv_reader:
                try:
                    ns = int(row["timestamp"])
                    last_time = datetime.fromtimestamp(ns // 1_000_000_000) + timedelta(
                        microseconds=(ns % 1_000_000_000) // 1000
                    )
                except Exception:
                    pass
                detector.detect_http_stalling(row)

        if last_time is not None:
            detector.sweep_flows(last_time + detector.TOO_MUCH_CLIENT_DELAY)

    # Append summary AFTER all detections
    from datetime import timezone
    UTC = timezone.utc

    with open(output_file, "a") as out_file:
        out_file.write(
            f"summary_attackers_total,{sum(v['count'] for v in detector.attackers.values())},{datetime.now(UTC).isoformat()},\n"
        )
        out_file.write(
            f"summary_victims_total,{sum(v['count'] for v in detector.victims.values())},{datetime.now(UTC).isoformat()},\n"
        )

    print(f"Detections saved to {output_file}")


if __name__ == "__main__":
    # data_folder = "/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/additional_attacks/slowloris_latest_label_detailed_2025"
    # output_file = "/home/stu024/MAWI/1216_trace/relabel/python/scan_detection/detected_stalling_1216.csv"
    # main(data_folder, output_file)
    
    # data_folder = "/home/stu024/CIC/processed_pcap/CIC/wednesday_trace_slowloris_zeek_log"
    # output_file = "/home/stu024/CIC/processed_pcap/CIC/wednesday_trace_slowloris_zeek_log/attacker/detected_stalling_wednesday.csv"
    # main(data_folder, output_file)
    
    data_folder = "/users/weicuidi/merged_attacks"
    output_file = "/users/weicuidi/slowlorisdetected_stalling_1216.csv"
    main(data_folder, output_file)