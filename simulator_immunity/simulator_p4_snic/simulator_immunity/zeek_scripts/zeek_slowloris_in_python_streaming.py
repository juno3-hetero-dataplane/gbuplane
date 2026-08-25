import os
import csv
from collections import defaultdict
from datetime import datetime, timedelta
from decimal import Decimal


class HTTPStallingDetector:
    def __init__(self, too_much_client_delay, requests_threshold, output_file):
        self.TOO_MUCH_CLIENT_DELAY = timedelta(seconds=too_much_client_delay)
        self.REQUESTS_THRESHOLD = requests_threshold
        self.output_file = output_file
        self.ongoing_requests = defaultdict(lambda: {"start_time": None, "has_get": False, "duration": None})
        self.attackers = defaultdict(lambda: {"count": 0})
        self.victims = defaultdict(lambda: {"count": 0})
        self.known_attackers = set()
        self.known_victims = set()

    def log_event(self, event_type, ip, current_time, additional_info=""):
        """
        Log detected attack or victim event.
        """
        result = f"{event_type},{ip},{current_time},{additional_info}\n"
        with open(self.output_file, "a") as f:
            f.write(result)
        # print(result.strip())

    def observe(self, event_type, ip, current_time, additional_info=""):
        """
        Observe an attacker or victim event.
        """
        target = self.attackers if event_type == "attacker" else self.victims
        target[ip]["count"] += 1
        # print(f"FOUND ONE: {event_type} - {ip}: {target[ip]['count']}")

        if target[ip]["count"] >= self.REQUESTS_THRESHOLD:
            if event_type == "attacker" and ip not in self.known_attackers:
                self.known_attackers.add(ip)
                self.log_event("Attacker", ip, current_time, additional_info)
            elif event_type == "victim" and ip not in self.known_victims:
                self.known_victims.add(ip)
                self.log_event("Victim", ip, current_time, additional_info)

    def process_packet(self, src_ip, src_port, dst_ip, dst_port, current_time):
        """
        Process each packet to detect Slowloris behavior.
        """
        request_key = (src_ip, src_port, dst_ip, dst_port)
        flow = self.ongoing_requests[request_key]

        # print(f"Processing packet for flow: {src_ip}:{src_port} -> {dst_ip}:{dst_port}")

        # If the flow contains a `GET` request, check its duration
        if flow["has_get"] and flow["start_time"]:
            duration = current_time - flow["start_time"]
            flow["duration"] = duration
            # print(f"Flow duration: {duration}")

            if duration >= self.TOO_MUCH_CLIENT_DELAY:
                self.observe("attacker", src_ip, current_time)
                self.observe("victim", dst_ip, current_time)

    def process_request(self, src_ip, src_port, dst_ip, dst_port, current_time):
        """
        Mark the flow as having a GET request.
        """
        request_key = (src_ip, src_port, dst_ip, dst_port)
        flow = self.ongoing_requests[request_key]
        if request_key not in self.ongoing_requests:
            self.ongoing_requests[request_key]["start_time"] = current_time
            # print(f"Started tracking flow: {src_ip}:{src_port} -> {dst_ip}:{dst_port}")

        self.ongoing_requests[request_key]["has_get"] = True
        self.ongoing_requests[request_key]["start_time"] = current_time
        # print(f"GET request detected for flow: {src_ip}:{src_port} -> {dst_ip}:{dst_port}")

    def process_response(self, src_ip, src_port, dst_ip, dst_port, current_time, http_status_code):
        """
        Handle HTTP responses and remove completed flows.
        """
        # request_key = (src_ip, src_port, dst_ip, dst_port)
        request_key = (dst_ip, dst_port, src_ip, src_port)
        if request_key in self.ongoing_requests:
            if http_status_code and 200 <= int(http_status_code) < 300:
                # print(f"Completed flow for {src_ip}:{src_port} -> {dst_ip}:{dst_port} with status {http_status_code}")
                del self.ongoing_requests[request_key]

    def detect_http_stalling(self, row, out_file):
        """
        Main detection function to process packets from CSV files.
        """
        # Convert the row dictionary into a pandas Series for compatibility
        # row = pd.Series(row)
        
        # Parse flow information
        src_ip = row["src_ip"]
        dst_ip = row["dst_ip"]
        src_port = int(row["src_port"])
        dst_port = int(row["dst_port"])
        is_http_request = row.get("is_http_request", False)
        http_method = row.get("http_method", "").upper()
        http_status_code = row.get("http_status_code", None)
        
        # Convert timestamp to datetime
        ns_timestamp = Decimal(row["timestamp"])
        seconds, nanoseconds = divmod(int(ns_timestamp), 1_000_000_000)
        current_time = datetime.fromtimestamp(seconds) + timedelta(microseconds=nanoseconds / 1000)

        # Skip processing if the source IP is already detected as an attacker
        if src_ip in self.known_attackers:
            # print(f"Skipping packet from known attacker: {src_ip}")
            #print(self.known_attackers)
            return
        if dst_ip in self.known_attackers:
            #print(self.known_attackers)
            # print(f"Skipping packet from known attacker: {dst_ip}")
            return
        
        # Process the packet
        self.process_packet(src_ip, src_port, dst_ip, dst_port, current_time)

        # Detect GET requests
        if is_http_request and http_method == "GET":
            self.process_request(src_ip, src_port, dst_ip, dst_port, current_time)

        # Process HTTP responses
        if http_status_code:
            if 100 <= int(http_status_code) < 600:
                self.process_response(src_ip, src_port, dst_ip, dst_port, current_time, http_status_code)
            

def main(data_folder, output_file, too_much_client_delay=10, requests_threshold=40):
    """
    Main function to handle file reading and invoke the ZeekScanDetector class.
    """
    detector = HTTPStallingDetector(too_much_client_delay, requests_threshold, output_file)

    with open(output_file, "w") as out_file:
        out_file.write("type,attacker_ip,scanned_ports,victim_ips\n")

        files = [file for file in os.listdir(data_folder) if file.startswith('chunk') and file.endswith('.csv')]
        files.sort(key=lambda x: int("".join(filter(str.isdigit, x))))
        # files = [file for file in os.listdir(data_folder) if file.startswith('flow') and file.endswith('.csv')]

        for file_name in files:
            file_path = os.path.join(data_folder, file_name)
            print(f"Processing file: {file_path}")

            ## Version 1
            with open(file_path, mode="r") as csv_file:
                csv_reader = csv.DictReader(csv_file) 
                for row in csv_reader:
                    detector.detect_http_stalling(row, out_file)
                    
            # ## Version 2
            # chunk_size = 100000
            # for chunk in pd.read_csv(file_path, chunksize=chunk_size):
            #     # Iterate over rows in the chunk
            #     for _, row in chunk.iterrows():
            #         detector.detect_http_stalling(row, out_file)

    print(f"Scanners saved to {output_file}")
    
# Example Usage
if __name__ == "__main__":
    # data_folder = "/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/1115_only_tcp/zeek_slowloris"
    data_folder = "/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/1115_only_tcp/chunks_latest_tested"
    output_file = "/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/1115_only_tcp/zeek_slowloris/detected_stalling.csv"
    main(data_folder, output_file)