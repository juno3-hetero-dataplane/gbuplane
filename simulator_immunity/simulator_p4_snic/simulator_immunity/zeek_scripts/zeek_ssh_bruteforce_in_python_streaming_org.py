import os
import csv
from collections import defaultdict
from datetime import datetime, timedelta
from decimal import Decimal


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
            "state": {}, "service_accept_size": None, "userauth_failure_size": None, "skipped_banner": False, "syn_src_ip": None
        })

    def log_event(self, event_type, ip, current_time, additional_info=""):
        """
        Log detected attack or event.
        """
        result = f"{event_type},{ip},{current_time},{additional_info}\n"
        with open(self.output_file, "a") as f:
            f.write(result)
        # print(result.strip())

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
        entry["count"] += 1
        entry["last_observed"] = current_time
        entry["servers"].add(dst_ip)

        if entry["count"] >= self.PASSWORD_GUESSES_LIMIT:
            server_list = ", ".join(entry["servers"])
            msg = f"{src_ip} appears to be guessing SSH passwords (seen in {entry['count']} connections). Sampled servers: {server_list}"
            # print(msg)
            self.known_attackers.add(src_ip)
            self.log_event("Blank", src_ip, current_time)
            self.log_event("Password_Guessing", src_ip, current_time)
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

            # Update handshake state
            if syn_flag and not syn_ack_flag:  # SYN
                state["syn"] = True
                flow_state["syn_src_ip"] = src_ip
            elif syn_ack_flag:  # SYN-ACK
                state["syn_ack"] = True
            elif ack_flag and not syn_ack_flag:  # ACK
                state["ack"] = True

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
                    self.observe_successful_login(src_ip, dst_ip, current_time)
                    return
                if userauth_failure_size is None:
                    if not flow_state["skipped_banner"] and (payload_length - service_accept_size) > self.MAX_BANNER_SKIP_THRESHOLD:
                        flow_state["skipped_banner"] = True
                        return
                    flow_state["userauth_failure_size"] = payload_length
                    return

                # Check for repeated failure or success
                if payload_length == userauth_failure_size:
                    self.observe_failed_login(src_ip, dst_ip, current_time, flow_id)
                elif payload_length - service_accept_size == -16:
                    self.observe_successful_login(src_ip, dst_ip, current_time, flow_id)
            

def main(data_folder, output_file, password_guesses_limit=30, guessing_timeout=30, max_banner_skip_threshold=256):
    """
    Main function to handle file reading and invoke the SSHBruteForceDetector class.
    """
    detector = SSHBruteForceDetector(password_guesses_limit, guessing_timeout, max_banner_skip_threshold, output_file)

    with open(output_file, "w") as out_file:
        out_file.write("type,ip,timestamp,additional_info\n")

        files = [file for file in os.listdir(data_folder) if file.startswith("chunk") and file.endswith(".csv")]
        files.sort(key=lambda x: int("".join(filter(str.isdigit, x))))
        # files = [file for file in os.listdir(data_folder) if file.startswith('flow') and file.endswith('.csv')]

        for file_name in files:
            file_path = os.path.join(data_folder, file_name)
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
    data_folder = "/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/1115_only_tcp/chunks_latest_tested"
    output_file = "/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/1115_only_tcp/zeek_ssh_bruteforce/detected_bruteforce_24byte_cuidi.csv"
    main(data_folder, output_file)