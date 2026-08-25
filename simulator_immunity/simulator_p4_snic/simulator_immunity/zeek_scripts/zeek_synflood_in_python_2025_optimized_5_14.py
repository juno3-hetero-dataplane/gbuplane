import os
import csv
import heapq
from collections import defaultdict
from datetime import datetime, timedelta
from decimal import Decimal

class SynFloodDetector:
    def __init__(self, syn_threshold, time_window_sec, output_victims, output_victim_flows):
        self.SYN_THRESHOLD = syn_threshold
        self.TIME_WINDOW = timedelta(seconds=time_window_sec)
        self.output_victims = output_victims
        self.output_victim_flows = output_victim_flows

        self.conn_attempts = defaultdict(lambda: {
            "flows": {},  # flow_id -> timestamp when SYN-ACK seen
            "all_attack_flows": set()
        })

        self.flow_states = {}  # flow_id -> {victim, start_time}
        self.known_victims = set()

    def _prune_old_flows(self, victim, current_time):
        flows = self.conn_attempts[victim]["flows"]
        expired = [fid for fid, start_time in flows.items()
                   if (current_time - start_time) > self.TIME_WINDOW]
        for fid in expired:
            del flows[fid]

    def _check_synflood(self, victim, current_time):
        self._prune_old_flows(victim, current_time)

        active_flows = self.conn_attempts[victim]["flows"]
        current_attack_flows = len(active_flows)
        self.conn_attempts[victim]["all_attack_flows"].update(active_flows.keys())

        if current_attack_flows >= self.SYN_THRESHOLD and victim not in self.known_victims:
            # print(f"Victim {victim} detected with {current_attack_flows} attack flows at {current_time}")
            # print(f"➡️ Contributing flows: {list(active_flows.keys())}")
            self.known_victims.add(victim)

    # def process_row(self, row):
    #     flow_id = row["flow_id"]
    #     dst_ip = row["dst_ip"]

    #     if row.get("broad_flow_label") in ["Not_Classified", "Complete"]:
    #         return

    #     try:
    #         ns_timestamp = Decimal(row["timestamp"])
    #         seconds, nanoseconds = divmod(int(ns_timestamp), 1_000_000_000)
    #         timestamp = datetime.fromtimestamp(seconds) + timedelta(microseconds=nanoseconds / 1000)
    #     except Exception:
    #         return

    #     syn_flag = int(row.get("syn", 0))
    #     syn_ack_flag = int(row.get("syn_ack", 0))
    #     ack_flag = int(row.get("ack_flag", 0))
    #     rst_flag = int(row.get("rst_flag", 0))

    #     # SYN packet → track flow state (but do not count yet)
    #     if syn_flag == 1 and syn_ack_flag == 0 and ack_flag == 0:
    #         if flow_id not in self.flow_states:
    #             self.flow_states[flow_id] = {
    #                 "victim": dst_ip,
    #                 "start_time": timestamp
    #             }
    #         return

    #     # SYN-ACK packet → start counting this flow
    #     if flow_id in self.flow_states and syn_ack_flag == 1:
    #         victim = self.flow_states[flow_id]["victim"]
    #         if flow_id not in self.conn_attempts[victim]["flows"]:
    #             self.conn_attempts[victim]["flows"][flow_id] = timestamp
    #             self._check_synflood(victim, timestamp)
    #         return

    #     # ACK packet → remove flow if handshake completes
    #     if flow_id in self.flow_states and ack_flag == 1 and syn_ack_flag == 0:
    #         victim = self.flow_states[flow_id]["victim"]
    #         if flow_id in self.conn_attempts[victim]["flows"]:
    #             del self.conn_attempts[victim]["flows"][flow_id]
    #         del self.flow_states[flow_id]
    #         return
        
    #     # RST received → count as attack flow immediately
    #     if flow_id in self.flow_states and rst_flag == 1:
    #         state = self.flow_states[flow_id]
    #         if state["state"] == "SYN_SENT":
    #             victim = state["victim"]
    #             self.conn_attempts[victim]["flows"][flow_id] = state["start_time"]
    #             self._check_synflood(victim, timestamp)
    #         del self.flow_states[flow_id]
    #         return

    def process_row(self, row):
        flow_id = row["flow_id"]
        dst_ip = row["dst_ip"]

        if row.get("broad_flow_label") in ["Not_Classified", "Complete"]:
            return

        try:
            ns_timestamp = Decimal(row["timestamp"])
            seconds, nanoseconds = divmod(int(ns_timestamp), 1_000_000_000)
            timestamp = datetime.fromtimestamp(seconds) + timedelta(microseconds=nanoseconds / 1000)
        except Exception:
            return

        syn_flag = int(row.get("syn", 0))
        syn_ack_flag = int(row.get("syn_ack", 0))
        ack_flag = int(row.get("ack_flag", 0))
        rst_flag = int(row.get("rst", 0))

        # Track flow directionality (src/dst ip pair)
        src_ip = row["src_ip"]
        direction = (src_ip, dst_ip)

        # Initialize state if needed
        if flow_id not in self.flow_states:
            self.flow_states[flow_id] = {
                "victim": dst_ip,
                "start_time": timestamp,
                "saw_syn_ack": False,
                "saw_ack": False,
                "saw_rst": False,
                "directions": set()
            }

        state = self.flow_states[flow_id]
        state["directions"].add(direction)

        # Observe SYN-ACK
        if syn_ack_flag == 1:
            state["saw_syn_ack"] = True

        # Observe ACK (ignore if it's part of SYN-ACK)
        elif ack_flag == 1 and syn_ack_flag == 0:
            state["saw_ack"] = True

        # Observe RST
        elif rst_flag == 1:
            state["saw_rst"] = True

        # Analyze after every row
        if state["saw_rst"]:
            # If RST is seen, count flow as attack and remove from tracking
            victim = state["victim"]
            if flow_id not in self.conn_attempts[victim]["flows"]:
                self.conn_attempts[victim]["flows"][flow_id] = state["start_time"]
                self._check_synflood(victim, timestamp)
            del self.flow_states[flow_id]

        elif state["saw_syn_ack"] and state["saw_ack"]:
            # If SYN-ACK is seen and ACK follows → completed handshake → discard
            del self.flow_states[flow_id]

        elif not state["saw_syn_ack"] and len(state["directions"]) >= 2 and state["saw_ack"]:
            # Flow shows ACKs from both directions but no SYN-ACK (benign, discard)
            del self.flow_states[flow_id]

        elif state["saw_syn_ack"] and not state["saw_ack"]:
            # SYN-ACK seen, no ACK → incomplete handshake → count
            victim = state["victim"]
            if flow_id not in self.conn_attempts[victim]["flows"]:
                self.conn_attempts[victim]["flows"][flow_id] = state["start_time"]
                self._check_synflood(victim, timestamp)
            # Don't delete yet → keep tracking in case ACK comes later
    
    def finalize_detection(self):
        with open(self.output_victims, "w") as victim_file:
            victim_file.write("victim_ip,num_attack_flows\n")
            for victim in self.known_victims:
                num_flows = len(self.conn_attempts[victim]["all_attack_flows"])
                victim_file.write(f"{victim},{num_flows}\n")

        with open(self.output_victim_flows, "w") as flow_file:
            flow_file.write("victim_ip,flow_id\n")
            for victim in self.known_victims:
                for flow_id in self.conn_attempts[victim]["all_attack_flows"]:
                    flow_file.write(f"{victim},{flow_id}\n")

        print(f"SYN flood victims saved to {self.output_victims}")
        print(f"SYN flood victim flows saved to {self.output_victim_flows}")

# Main function stays unchanged

def main(data_folder, output_victims, output_victim_flows, syn_threshold=9, time_window_sec=50):
    detector = SynFloodDetector(syn_threshold, time_window_sec, output_victims, output_victim_flows)

    # files = [file for file in os.listdir(data_folder) if file.startswith('chunk') and file.endswith('.csv') and "slowloris" not in file and "ssh_bruteforce" not in file and "sqlinjection" not in file]
    files = [file for file in os.listdir(data_folder) if file.endswith('.csv')]
    files.sort(key=lambda x: int("".join(filter(str.isdigit, x))))

    for file_name in files:
        file_path = os.path.join(data_folder, file_name)
        print(f"Processing file: {file_path}")

        with open(file_path, mode="r") as csv_file:
            csv_reader = csv.DictReader(csv_file)
            for row in csv_reader:
                detector.process_row(row)

    detector.finalize_detection()

if __name__ == "__main__":
    data_folder = "/users/weicuidi/finaltraces_caida/"
    output_victims = "/users/weicuidi/online_victims_origomal_5_14_80_caida.csv"
    output_victim_flows = "/users/weicuidi/online_victim_flows_original_5_14_80_caida.csv"

    main(data_folder, output_victims, output_victim_flows)