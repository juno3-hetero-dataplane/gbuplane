import os
import csv
from collections import defaultdict
from datetime import datetime, timedelta
from decimal import Decimal
import math

import math
from collections import defaultdict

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


class SSHBruteForceDetector:
    def __init__(self, password_guesses_limit, guessing_timeout, max_banner_skip_threshold, output_file):
        self.PASSWORD_GUESSES_LIMIT = password_guesses_limit
        self.GUESSING_TIMEOUT = timedelta(minutes=guessing_timeout)
        self.MAX_BANNER_SKIP_THRESHOLD = max_banner_skip_threshold
        self.output_file = output_file
        self.failed_logins = defaultdict(lambda: {"count": 0, "last_observed": None, "servers": set()})
        self.successful_logins = set()
        self.ignored_hosts = set()
        self.known_attackers = set()  
        self.connection_states = defaultdict(lambda: {
            "state": {}, "service_accept_size": None, "userauth_failure_size": None, "skipped_banner": False, "syn_src_ip": None, "fl_iat_std": 0, "pktcounter": 0, "pktcounter_max": 0, "failed_times": 0
        })
        self.iat_std_manager = FlowIATManager()

    def log_event(self, event_type, ip, current_time, additional_info=""):
        """
        Log detected attack or event.
        """
        print("log event: ip:", ip)
        result = f"{event_type},{ip},{current_time},{additional_info}\n"
        with open(self.output_file, "a") as f:
            print(result)
            f.write(result)
        # print(result.strip())
    #10.0.0.1, 10.0.0.2
    def observe_failed_login(self, src_ip, dst_ip, current_time, flow_id):
        """
        Track failed login attempts and detect brute-force attacks.
        """
        
        flow_state = self.connection_states.get(flow_id)
        if flow_state["syn_src_ip"] != src_ip:
            # print(f"Ignoring failed login for {src_ip}, does not match SYN packet origin.")
            return
        
        if src_ip in self.ignored_hosts:
            return
        
        entry = self.failed_logins[src_ip]
        #+30
        entry["count"] += 1
        
        entry["last_observed"] = current_time
        entry["servers"].add(dst_ip)
        flow_state['failed_times'] += 1
        # print("++++++PASSWORD_GUESSES_LIMIT:", self.PASSWORD_GUESSES_LIMIT)
        if entry["count"] >= self.PASSWORD_GUESSES_LIMIT:
        # if flow_state['failed_times'] >= self.PASSWORD_GUESSES_LIMIT:
        # if( "80.93.30.3" in flow_id):
            print("src_ip:", src_ip)
            print("entry[count]:", entry["count"])
            server_list = ", ".join(entry["servers"])
            msg = f"{src_ip} appears to be guessing SSH passwords (seen in {entry['count']} connections). Sampled servers: {server_list}"
            print(msg)
            self.known_attackers.add(src_ip)
            #self.log_event("Blank", src_ip, current_time)
            self.log_event("Password_Guessing", src_ip, current_time)
            print("len attackers:", len(self.known_attackers))
            # self.log_event("Password_Guessing", src_ip, current_time, msg)

    def observe_successful_login(self, src_ip, dst_ip, current_time, flow_id):
        """
        Handle successful logins from known brute-force hosts.
        """
        flow_state = self.connection_states.get(flow_id)
        if flow_state["syn_src_ip"] != src_ip:
            # print(f"Ignoring successful login for {src_ip}, does not match SYN packet origin.")
            return
        
        if src_ip in self.failed_logins:
            self.log_event("Login_By_Password_Guesser", src_ip, current_time, f"Successful login to {dst_ip}")
        # print("successful login ip: ", src_ip)
        self.successful_logins.add(src_ip)

    def process_row(self, row, out_file):
        """
        Process a single row to track SSH brute-force activity.
        """
        # Convert the row dictionary into a pandas Series for compatibility
        # row = pd.Series(row)
        
        # Parse flow information
        flow_id = row["flow_id"]
        # parts = flow_id.split("-")
        # if len(parts) != 5:
        #     raise ValueError(f"Malformed flow_id: {flow_id}")

        # src_ip = parts[0]
        # dst_ip = parts[1]
        # dst_port = parts[3]
        src_ip = row["src_ip"]
        dst_ip = row["dst_ip"]
        src_port = int(row["src_port"])
        dst_port = int(row["dst_port"])
        payload_length = int(row.get("payload_length", 0))
        syn_flag = int(row["syn"])
        syn_ack_flag = int(row["syn_ack"])
        ack_flag = int(row["ack_flag"])
        
        # Convert timestamp to datetime
        ns_timestamp = Decimal(row["timestamp"])
        seconds, nanoseconds = divmod(int(ns_timestamp), 1_000_000_000)
        current_time = datetime.fromtimestamp(seconds) + timedelta(microseconds=nanoseconds / 1000)
        
        
        # Skip processing if the source IP is already detected as an attacker
        if src_ip in self.known_attackers:
            # print(f"Skipping packet from known attacker: {src_ip}")
            # print(self.known_attackers)
            # self.log_event("Password_Guessing", src_ip, current_time)
            return
        if dst_ip in self.known_attackers:
            # print(f"Skipping packet from known attacker: {dst_ip}")
            # print(self.known_attackers)
            # self.log_event("Password_Guessing", dst_ip, current_time)
            return

        if src_port == 22 or dst_port == 22:  # SSH traffic
            
            flow_state = self.connection_states[flow_id]
            state = flow_state["state"]
            
            self.iat_std_manager.update(flow_id, float(row["timestamp"]))
            # std = self.iat_std_manager.get_std(flow_id)
            # std = row["fl_iat_std"]
            
            parts = flow_id.split("-")
            if(src_ip == parts[0]):
                flow_state["pktcounter"] += 1
            else:
                flow_state["pktcounter"] = 0
            flow_state["pktcounter_max"] = max(flow_state["pktcounter"], flow_state["pktcounter_max"])
            pkt_counter_max = flow_state["pktcounter_max"]
            pkt_counter = float(row["tot_packets"])
            # Update handshake state
            if syn_flag and not syn_ack_flag:  # SYN
                state["syn"] = True
                flow_state["syn_src_ip"] = src_ip
            elif syn_ack_flag:  # SYN-ACK
                state["syn_ack"] = True
            elif ack_flag and not syn_ack_flag:  # ACK
                state["ack"] = True
            # print("std:", std)
            # if(std >= 100000):
            #     self.observe_failed_login(src_ip, dst_ip, current_time, flow_id)
            # else:
            #     self.observe_successful_login(src_ip, dst_ip, current_time, flow_id)
            # return
            # Check for completed handshake
            if state.get("syn") and state.get("syn_ack") and state.get("ack"):
                # print("SDFSD")
                service_accept_size = flow_state["service_accept_size"]
                userauth_failure_size = flow_state["userauth_failure_size"]

                # Process service request size
                if service_accept_size is None:
                    if flow_state["syn_src_ip"] != src_ip:
                        # print(f"Ignoring successful login for {src_ip}, does not match SYN packet origin.")
                        return
                    flow_state["service_accept_size"] = payload_length
                    return

                # Check for failure or success
                if userauth_failure_size is None and (payload_length + 16) == service_accept_size:
                    self.observe_successful_login(src_ip, dst_ip, current_time, flow_id)
                    return
                if userauth_failure_size is None:
                    if not flow_state["skipped_banner"] and (payload_length - service_accept_size) > self.MAX_BANNER_SKIP_THRESHOLD:
                        flow_state["skipped_banner"] = True
                        return
                    flow_state["userauth_failure_size"] = payload_length
                    return
                # print("userauth_failure_size:", userauth_failure_size)
                # Check for repeated failure or success
                # if payload_length == userauth_failure_size and pkt_counter >= 20 and pkt_counter_max <= 2:
                if payload_length == userauth_failure_size and pkt_counter >= 50:
                    self.observe_failed_login(src_ip, dst_ip, current_time, flow_id)
                elif payload_length - service_accept_size == -16:
                    self.observe_successful_login(src_ip, dst_ip, current_time, flow_id)
            

def main(data_folder, output_file, password_guesses_limit=40, guessing_timeout=30, max_banner_skip_threshold=256):
    """
    Main function to handle file reading and invoke the SSHBruteForceDetector class.
    """
    detector = SSHBruteForceDetector(password_guesses_limit, guessing_timeout, max_banner_skip_threshold, output_file)
    print("data_folder:", data_folder)
    with open(output_file, "w") as out_file:
        out_file.write("type,ip,timestamp,additional_info\n")

    # files = [file for file in os.listdir(data_folder) if file.startswith("ssh") and file.endswith(".csv")]
    files = [file for file in os.listdir(data_folder)]
        
    files.sort(key=lambda x: int("".join(filter(str.isdigit, x))))
    # files.append("chunk7_sshonly_identifiedattack.csv")
    # files.append("/mnt/woodgrp/cuidi/traces_vsNetbeacon/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/1115_only_tcp/chunks_latest_label_detailed_synflood_2025/chunk_7.csv")

    # files = [file for file in os.listdir(data_folder) if file.startswith('flow') and file.endswith('.csv')]
    for file_name in files:
        file_path = os.path.join(data_folder, file_name)
        # if(files[-1] != file_name):
        #     file_path = os.path.join(data_folder, file_name)
        # else:
        #     file_path = file_name
        print(f"Processing file: {file_path}")

        ## Version 1
        with open(file_path, mode="r") as csv_file:
            csv_reader = csv.DictReader(csv_file) 
            for row in csv_reader:
                detector.process_row(row, out_file)

        print(f"Results saved to {output_file}")


# Example usage
if __name__ == "__main__":
    # data_folder = "/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/1115_only_tcp/zeek_ssh_bruteforce"
    #data_folder = "/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/1115_only_tcp/chunks_latest_tested"
    data_folder = "/users/weicuidi/finaltraces_mawi1115/"
    output_file = "/users/weicuidi/detected_bruteforce_24byte_cuidi_modified.csv"
    main(data_folder, output_file)