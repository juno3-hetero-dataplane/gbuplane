import os
import pandas as pd
from collections import defaultdict
from datetime import datetime, timedelta
import csv

# Constants for thresholds
SCAN_THRESHOLD = 25 #unique (dest IP, port)
KNOCKKNOCK_THRESHOLD = 20 #address scan. same port, to different dstip
CHECK_DELAY = timedelta(seconds=1)  # 1-second delay before considering attempts for thresholds. one single syn pkt, no response within 1 second.

#column index in csv file
Srcip_index = 1
Dstip_index = 2
Srcport_index = 3
Dstport_index = 4
Protocol_index = 5
Timestamp_index = 6
Syn_flag_index = 14
Rst_flag_index = 18
Ack_flag_index = 16

class Zeek_Scanner:
    
    def __init__(self, scan_thres, knockknock_thres, check_delay, output_file):
        self.scan_thres = scan_thres
        self.knockknock_thres = knockknock_thres
        self.check_delay = check_delay
        self.known_scanners = set()
        # Data structures to track scan attempts across all flows per scanner
        self.scanners = defaultdict(lambda: {
            "attempts": defaultdict(lambda: {"packet_count": 0, "start_time": None}),  # Each attempt has its own timer
            "port_counts": defaultdict(int),
            "victim_ips": set()
        })
        self.output_file = output_file
    

    def check_scan_thresholds(self, scanner, scan_info, current_time):
        """
        Check if the scanner crosses the scan thresholds and log the details if it does.

        :param scanner: IP address of the scanner.
        :param scan_info: Information about the scanner's attempts, ports, and victims.
        :param known_scanners: Set of scanners already marked as known.
        :param out_file: File object to write scan details.
        :param current_time: Current timestamp for comparison with delays.
        """
        # Filter attempts based on CHECK_DELAY
        valid_attempts = {
            key: data
            for key, data in scan_info["attempts"].items()
            if data["start_time"] and (current_time - data["start_time"]) >= self.check_delay
        }

        total_attempts = len(valid_attempts)
        is_knockknock = any(
            scan_info["port_counts"][key[1]] >= self.knockknock_thres for key in valid_attempts.keys()
        )

        if total_attempts >= self.scan_thres or is_knockknock:
            # Determine scan type
            num_victims = len(scan_info["victim_ips"])
            num_ports = len(scan_info["port_counts"])
            if num_ports == 1:
                scan_type = "Address Scan"
                scanned_ports = ", ".join(map(str, scan_info["port_counts"].keys()))
                result = f"{scan_type},{scanner},{scanned_ports},\n"
            elif num_victims == 1:
                scan_type = "Port Scan"
                victim = next(iter(scan_info["victim_ips"]))  # Single victim
                result = f"{scan_type},{scanner},,{victim}\n"
            else:
                scan_type = "Random Scan"
                result = f"{scan_type},{scanner},,\n"

            # Log and save the scanner details
            with open(self.output_file, "a+") as out_file:
                out_file.write(result)
                print(result.strip())  # Real-time output to the console

            # Mark scanner as known and clean up data
            self.known_scanners.add(scanner)
            return True  # Indicates that the scanner was marked as known

        return False  # Indicates no action taken


    def zeek_detect_scans_streaming_with_custom_output(self, pktinfo, output_file):
        """
        Detects scan attempts in a streaming fashion across multiple flows using SYN flag logic and removes flows
        from the connection attempt list if the second packet is not an RST.

        :param data_folder: Path to the folder containing input CSV files.
        :param output_file: Path to save the detected scan results.
        """
        scanner = pktinfo[Srcip_index]
        victim = pktinfo[Dstip_index]
        scanned_port = pktinfo[Dstport_index]
        syn_flag = pktinfo[Syn_flag_index]
        rst_flag = pktinfo[Rst_flag_index]
        ack_flag = pktinfo[Ack_flag_index]

        # Skip known scanners
        if scanner in self.known_scanners:
            return scanner

        # Initialize scanner's record if not already present
        scan_info = self.scanners[scanner]
        # Convert nanosecond timestamp to datetime
        current_time = pktinfo[Timestamp_index]

        # Connection attempt logic
        attempt_key = (victim, scanned_port)
        attempt = scan_info["attempts"][attempt_key]

        if attempt["packet_count"] == 0:
            # First packet must have SYN
            if syn_flag == 1 and rst_flag == 0 and ack_flag == 0:
                attempt["packet_count"] = 1
                attempt["start_time"] = current_time  # Set the start time for this attempt
                scan_info["port_counts"][scanned_port] += 1
                scan_info["victim_ips"].add(victim)

                # Check thresholds immediately after adding the first SYN
                if self.check_scan_thresholds(scanner, scan_info, output_file, current_time):
                    del self.scanners[scanner]
            
        # Update the tracked connection attempt for the victim and port
        attempt["packet_count"] += 1
        
        # If the second packet is RST, the attempt is considered valid
        if attempt["packet_count"] == 2 and rst_flag == 1:
            # scan_info["port_counts"][scanned_port] += 1
            # scan_info["victim_ips"].add(victim)
            # Check thresholds immediately after adding the first SYN
            
            # Count the threshold even if timer not met
            if self.check_scan_thresholds(scanner, scan_info, output_file, current_time):
                del self.scanners[scanner]
            
        # # Check thresholds after adding the packet
        # if check_scan_thresholds(scanner, scan_info, known_scanners, out_file, current_time):
        #     del scanners[scanner]
        #     continue

        # If the second packet is not RST, remove the attempt
        elif attempt["packet_count"] == 2 and rst_flag == 0:
            del self.scanners[scanner]["attempts"][attempt_key]
            

        #print(f"Scanners saved to {output_file}")


# Example Usage
input_file = "/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/1115_only_tcp/chunks_tested"
output_file = "/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/1115_only_tcp/zeek_scan/detected_scanners_25_20_1_per_conn.csv"
zeek_scanner = Zeek_Scanner(SCAN_THRESHOLD, KNOCKKNOCK_THRESHOLD, CHECK_DELAY, output_file)
#read one line and call the function
#zeek_scanner.zeek_detect_scans_streaming_with_custom_output(pktinfo)
with open(input_file, mode='r') as file:
    csv_reader = csv.reader(file)
    
    # Skip the header line
    next(csv_reader, None)
    
    # Read and process each line
    for row in csv_reader:
        #print(row)  # Replace this with your desired processing logic
        zeek_scanner.zeek_detect_scans_streaming_with_custom_output(row)
