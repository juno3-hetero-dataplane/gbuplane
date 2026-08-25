import os
import pandas as pd
from collections import defaultdict
from datetime import datetime, timedelta
import csv
from decimal import Decimal

class SynFloodDetector:
    def __init__(self, syn_threshold, check_interval, output_file):
        """
        Initializes the SYN Flood Detector with specified thresholds.
        """
        self.SYN_THRESHOLD = syn_threshold
        self.CHECK_INTERVAL = timedelta(seconds=check_interval)
        self.output_file = output_file
        self.known_victims = set()
        self.known_attackers = set()

        # Structure to track connection attempts per victim
        self.conn_attempts = defaultdict(lambda: {
            "attempts": defaultdict(lambda: {"start_time": None, "packet_count": 0, 
                                             "state": {"syn": False, "syn_ack": False, "ack": False}, 
                                             "flow_id": None}),
            "attackers": defaultdict(int)
        })

    def _check_synflood(self, scanner, victim, current_time, out_file):
        """
        Check if a SYN flood is occurring and log the details.
        """
        if victim in self.known_victims:
            return

        valid_attempts = {}

        # for key, data in self.conn_attempts[victim]["attempts"].items():
        #     if data["start_time"]:
        #         time_diff = (current_time - data["start_time"]).total_seconds()
        #         if time_diff <= self.CHECK_INTERVAL.total_seconds():
        #             valid_attempts[key] = data

        # # Sum all SYN attempts from attackers
        # total_attempts = sum(self.conn_attempts[victim]["attackers"].values())
        # print(f"DEBUG: Total SYN attempts for {victim}: {total_attempts}")
        
        # Ensure `start_time` is correctly assigned before checking intervals
        for key, data in self.conn_attempts[victim]["attempts"].items():
            if data["start_time"]:
                time_diff = (current_time - data["start_time"]).total_seconds()

                if time_diff <= self.CHECK_INTERVAL.total_seconds():
                    valid_attempts[key] = data  # Keep only valid attempts

        # Use the number of unique (attacker, src_port, dst_port) keys as total_attempts
        total_attempts = len(valid_attempts)
        # print(f"DEBUG: Total SYN attempts for {victim}: {total_attempts}")

        if total_attempts >= self.SYN_THRESHOLD:
            print("DEBUG: Found Victim")
            if victim not in self.known_victims:
                self.known_victims.add(victim)

            # Track attackers
            for (attacker, src_port, dst_port), data in valid_attempts.items():
                self.conn_attempts[victim]["attackers"][attacker] += 1
                self.known_attackers.add(attacker)
                # print(self.known_attackers)

            attackers = list(self.conn_attempts[victim]["attackers"].keys())

            # Write each attacker in a separate row with the victim
            with open(self.output_file, "a") as out_file:
                for attacker_ip in attackers:
                    out_file.write(f"SynFlood,{victim},{len(attackers)},{attacker_ip},Victim identified with attacker\n")

    def process_row(self, row):
        """
        Process a single row for SYN flood detection.
        """
        scanner = row["src_ip"]
        victim = row["dst_ip"]
        src_port = int(row["src_port"])
        dst_port = int(row["dst_port"])
        syn_flag = int(row["syn"])
        syn_ack_flag = int(row["syn_ack"])
        ack_flag = int(row["ack_flag"])

        try:
            ns_timestamp = Decimal(row["timestamp"])  # Use Decimal for precise handling
            seconds, nanoseconds = divmod(int(ns_timestamp), 1_000_000_000)
            timestamp = datetime.fromtimestamp(seconds) + timedelta(microseconds=nanoseconds / 1000)
        except Exception as e:
            # print(f"Error parsing timestamp {row['timestamp']}: {e}")
            return

        if victim in self.known_victims:
            return

        attempt_key = (scanner, src_port, dst_port)
        attempt = self.conn_attempts[victim]["attempts"][attempt_key]
        state = attempt["state"]
        # print(state)

        if not state["syn"] and syn_flag == 1 and not syn_ack_flag == 1:
            state["syn"] = True
            attempt["start_time"] = timestamp
            attempt["flow_id"] = row['flow_id']
            self.conn_attempts[victim]["attackers"][scanner] += 1
            # print(f"DEBUG: SYN detected {scanner} -> {victim} on {dst_port} at {timestamp}")
            self._check_synflood(scanner, victim, timestamp, self.output_file)
            # print(f"DEBUG - After update for {scanner} -> {victim} on {dst_port}: {state}")
            return

        # Handle SYN-ACK (flip scanner and victim)
        if syn_ack_flag == 1:
            flipped_key = (victim, dst_port, src_port)  # Reverse roles
            flipped_attempt = self.conn_attempts[scanner]["attempts"][flipped_key]
            flipped_state = flipped_attempt["state"]

            if flipped_state["syn"] and not flipped_state["syn_ack"] and flipped_attempt["flow_id"] == row['flow_id']:
                flipped_state["syn_ack"] = True
                # print(f"DEBUG: SYN-ACK detected {victim} -> {scanner} on {src_port} at {timestamp}")
                # print(f"DEBUG - After update for {scanner} -> {victim} on {dst_port}: {state}")

                self._check_synflood(scanner, victim, timestamp, self.output_file)
            return
        
        # if state["syn"] and not state["syn_ack"] and syn_ack_flag == 1:
        #     print(f"DEBUG: SYN-ACK detected {scanner} -> {victim} on {dst_port} at {timestamp}")
        #     if attempt["flow_id"] == row['flow_id']:
        #         state["syn_ack"] = True
        #         self._check_synflood(scanner, victim, timestamp, self.output_file)
        #     return

        if state["syn"] and state["syn_ack"] and not state["ack"] and ack_flag == 1 and syn_ack_flag == 0:
            # print(f"DEBUG: ACK detected {scanner} -> {victim} on {dst_port} at {timestamp}")
            if attempt["flow_id"] == row['flow_id']:
                state["ack"] = True
                del self.conn_attempts[victim]["attempts"][attempt_key]
            return
        # print(self.conn_attempts[victim]["attackers"][scanner])
        # print("YAY")
        if syn_flag and not ack_flag:
            # self.conn_attempts[victim]["attackers"][scanner] += 1
            # print("SDFSDF")
            self._check_synflood(scanner, victim, timestamp, self.output_file)

def main(data_folder, output_file, syn_threshold=10000, check_interval=60):
    """
    Main function to handle file reading and invoke the SynFloodDetector class.
    """
    detector = SynFloodDetector(syn_threshold, check_interval, output_file)

    with open(output_file, "w") as out_file:
        out_file.write("type,victim_ip,attacker_count,attacker_ip,message\n")

    files = [file for file in os.listdir(data_folder) if file.startswith('chunk') and file.endswith('.csv')]
    files.sort(key=lambda x: int("".join(filter(str.isdigit, x))))
    # files = [file for file in os.listdir(data_folder) if file.startswith('temp_1') and file.endswith('.csv')]

    for file_name in files:
        file_path = os.path.join(data_folder, file_name)
        print(f"Processing file: {file_path}")

        with open(file_path, mode="r") as csv_file:
            csv_reader = csv.DictReader(csv_file) 
            for row in csv_reader:
                detector.process_row(row)

    print(f"SYN flood detection results saved to {output_file}")

# Example Usage
if __name__ == "__main__":
    data_folder = "/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/1115_only_tcp/chunks_latest_tested"
    # data_folder = "/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/1115_only_tcp/zeek_slowloris"
    output_file = "/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/1115_only_tcp/zeek_synflood/detected_synflood_classified.csv"
    main(data_folder, output_file)