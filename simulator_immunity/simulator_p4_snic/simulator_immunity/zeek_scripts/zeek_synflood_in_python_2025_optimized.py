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

        self.flow_states = {}  # flow_id -> {state, victim, timestamp}
        self.flow_expiry_heap = []  # Heap of (expiry_time, flow_id)
        self.conn_attempts = defaultdict(lambda: {
            "flows": {},
            "all_attack_flows": set()
        })

        self.known_victims = set()

    def _expire_flows(self, current_time):
        while self.flow_expiry_heap and self.flow_expiry_heap[0][0] <= current_time:
            expiry_time, flow_id = heapq.heappop(self.flow_expiry_heap)
            state = self.flow_states.pop(flow_id, None)
            if state:
                if state["state"] == "SYN_ACK_RECEIVED":
                    victim = state["victim"]
                    self.conn_attempts[victim]["flows"][flow_id] = state["start_time"]
                    self._check_synflood(victim, expiry_time)

    def _prune_old_flows(self, victim, current_time):
        flows = self.conn_attempts[victim]["flows"]
        expired = [fid for fid, start_time in flows.items()
                   if (current_time - start_time) > self.TIME_WINDOW]
        for fid in expired:
            del flows[fid]

    def _check_synflood(self, victim, current_time):
        self._prune_old_flows(victim, current_time)

        current_attack_flows = len(self.conn_attempts[victim]["flows"])
        self.conn_attempts[victim]["all_attack_flows"].update(self.conn_attempts[victim]["flows"].keys())

        if current_attack_flows >= self.SYN_THRESHOLD:
            if victim not in self.known_victims:
                # print(f"Victim {victim} detected with {current_attack_flows} attack flows")
                # print(f"Flows for {victim}: {list(self.conn_attempts[victim]['flows'].keys())}")
                self.known_victims.add(victim)

    def process_row(self, row):
        flow_id = row["flow_id"]

        if "broad_flow_label" in row and row["broad_flow_label"] == "Not_Classified":
            return
        if "broad_flow_label" in row and row["broad_flow_label"] == "Complete":
            return
        
        try:
            ns_timestamp = Decimal(row["timestamp"])
            seconds, nanoseconds = divmod(int(ns_timestamp), 1_000_000_000)
            timestamp = datetime.fromtimestamp(seconds) + timedelta(microseconds=nanoseconds / 1000)
        except Exception:
            return

        # Expire old flows first (fast heap check)
        self._expire_flows(timestamp)

        syn_flag = int(row["syn"])
        syn_ack_flag = int(row["syn_ack"])
        ack_flag = int(row["ack_flag"])
        rst_flag = int(row["rst"])

        dst_ip = row["dst_ip"]

        # Track new SYN flows
        if flow_id not in self.flow_states and syn_flag == 1 and syn_ack_flag == 0 and ack_flag == 0:
            self.flow_states[flow_id] = {
                "victim": dst_ip,
                "state": "SYN_SENT",
                "start_time": timestamp
            }
            expiry_time = timestamp + timedelta(seconds=35)  # Per-flow expiry
            heapq.heappush(self.flow_expiry_heap, (expiry_time, flow_id))
            return

        # SYN-ACK received → wait for ACK before counting
        if flow_id in self.flow_states and syn_ack_flag == 1:
            state = self.flow_states[flow_id]
            if state["state"] == "SYN_SENT":
                state["state"] = "SYN_ACK_RECEIVED"
            return

        # RST seen after SYN → immediate failure → count as attack
        # if flow_id in self.flow_states and rst_flag == 1:
        #     state = self.flow_states[flow_id]
        #     if state["state"] == "SYN_SENT":
        #         victim = state["victim"]
        #         self.conn_attempts[victim]["flows"][flow_id] = state["start_time"]
        #         self._check_synflood(victim, timestamp)
        #     del self.flow_states[flow_id]
        #     return

        # ACK seen → completed handshake → legit connection → discard
        if flow_id in self.flow_states and ack_flag == 1 and syn_ack_flag == 0:
            del self.flow_states[flow_id]
            return

    def finalize_detection(self):
        # Final expire of all pending flows
        while self.flow_expiry_heap:
            expiry_time, flow_id = heapq.heappop(self.flow_expiry_heap)
            state = self.flow_states.pop(flow_id, None)
            if state and state["state"] == "SYN_ACK_RECEIVED":
                victim = state["victim"]
                self.conn_attempts[victim]["flows"][flow_id] = state["start_time"]
                self._check_synflood(victim, expiry_time)

        # Write results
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

def main(data_folder, output_victims, output_victim_flows, syn_threshold=9, time_window_sec=40):
    detector = SynFloodDetector(syn_threshold, time_window_sec, output_victims, output_victim_flows)

    files = [file for file in os.listdir(data_folder) if file.startswith('chunk') and file.endswith('.csv')]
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
    data_folder = "/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/1216_only_tcp/chunks_latest_label_detailed_synflood_2025_updated_synflood_new"
    output_victims = "/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/1216_only_tcp/zeek_synflood/online_victims.csv"
    output_victim_flows = "/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/1216_only_tcp/zeek_synflood/online_victim_flows.csv"

    main(data_folder, output_victims, output_victim_flows)