import os
import csv
from collections import defaultdict
from datetime import datetime, timedelta
import pandas as pd
from decimal import Decimal


class ZeekScanDetector:
    def __init__(self, scan_threshold, knockknock_threshold, check_delay, output_file):
        self.SCAN_THRESHOLD = scan_threshold
        self.KNOCKKNOCK_THRESHOLD = knockknock_threshold
        self.CHECK_DELAY = timedelta(seconds=check_delay)
        self.output_file = output_file
        self.scanners = defaultdict(lambda: {
            "attempts": defaultdict(lambda: {"packet_count": 0, "start_time": None}),  # Each attempt has its own timer
            "port_counts": defaultdict(int),
            "victim_ips": set()
        })
        self.known_scanners = set()

    def _check_scan_thresholds(self, scanner, scan_info, out_file, current_time):
        """
        Check if the scanner crosses the scan thresholds and log the details if it does.
        """
        valid_attempts = {
            key: data
            for key, data in scan_info["attempts"].items()
            if data["start_time"] and (current_time - data["start_time"]) >= self.CHECK_DELAY
        }
        
        # for key, data in scan_info["attempts"].items():
        #     print(current_time - data["start_time"])
        #     print(self.CHECK_DELAY)

        total_attempts = len(valid_attempts)
        is_knockknock = any(
            scan_info["port_counts"][key[1]] >= self.KNOCKKNOCK_THRESHOLD for key in valid_attempts.keys()
        )

        if total_attempts >= self.SCAN_THRESHOLD or is_knockknock:
            num_victims = len(scan_info["victim_ips"])
            num_ports = len(scan_info["port_counts"])
            if num_ports == 1:
                scan_type = "Address Scan"
                scanned_ports = ", ".join(map(str, scan_info["port_counts"].keys()))
                result = f"{scan_type},{scanner},{scanned_ports},\n"
            elif num_victims == 1:
                scan_type = "Port Scan"
                victim = next(iter(scan_info["victim_ips"]))
                result = f"{scan_type},{scanner},,{victim}\n"
            else:
                scan_type = "Random Scan"
                result = f"{scan_type},{scanner},,\n"

            out_file.write(result)
            # print(result.strip())
            self.known_scanners.add(scanner)
            return True

        return False

    def process_row(self, row, out_file):
        """
        Process a single row for scan detection.
        """
        # Convert the row dictionary into a pandas Series for compatibility
        # row = pd.Series(row)

        scanner = row["src_ip"]
        victim = row["dst_ip"]
        scanned_port = row["dst_port"]
        syn_flag = int(row["syn"])
        rst_flag = int(row["rst"])
        ack_flag = int(row["ack_flag"])
        syn_ack_flag = int(row["syn_ack"])

        if scanner in self.known_scanners:
            return

        scan_info = self.scanners[scanner]
        # print(row["timestamp"])
        # Use Decimal for timestamp conversion
        try:
            ns_timestamp = Decimal(row["timestamp"])  # Use Decimal for precise handling of the timestamp
            seconds, nanoseconds = divmod(int(ns_timestamp), 1_000_000_000)  # Split into seconds and nanoseconds
            current_time = datetime.fromtimestamp(seconds) + timedelta(microseconds=nanoseconds / 1000)
        except Exception as e:
            print(f"Error parsing timestamp {row['timestamp']}: {e}")
            return
        # try:
        #     current_time = pd.to_datetime(row["timestamp"], unit="ns")
        # except Exception as e:
        #     print(f"Error parsing timestamp {row['timestamp']}: {e}")
        #     return

        attempt_key = (victim, scanned_port)
        attempt = scan_info["attempts"][attempt_key]

        if attempt["packet_count"] == 0:
            if syn_flag == 1 and rst_flag == 0 and ack_flag == 0:
                attempt["packet_count"] = 1
                attempt["start_time"] = current_time
                scan_info["port_counts"][scanned_port] += 1
                scan_info["victim_ips"].add(victim)
                if self._check_scan_thresholds(scanner, scan_info, out_file, current_time):
                    del self.scanners[scanner]
            return

        # Second Packet: RST packet from victim to scanner (flipped roles)
        if attempt["packet_count"] == 1:
            if rst_flag == 1:
                # Flip the roles of scanner and victim for the RST packet
                flipped_key = (scanner, row["src_port"])  # Scanner becomes the victim, and victim becomes the scanner
                # flipped_scan_info = self.scanners[victim]  # Retrieve the flipped scanner's info

                # # Check if the flipped key exists in the victim's records
                # if flipped_key in flipped_scan_info["attempts"]:
                #     attempt["packet_count"] += 1
                #     # Clean up the flipped attempt
                #     # del flipped_scan_info["attempts"][flipped_key]
                # Only proceed if victim is already a known scanner (shouldn't create new scanners here)
                if victim in self.scanners:
                    flipped_scan_info = self.scanners[victim]

                    # Check if the flipped key exists in the victim's records
                    if flipped_key in flipped_scan_info["attempts"]:
                        attempt["packet_count"] += 1
            
            # # Original
            # if not (syn_flag == 1 and rst_flag == 0 and ack_flag == 0):
            #     if attempt_key in scan_info["attempts"]:
            #         del scan_info["attempts"][attempt_key]
                    
            # Newest
            elif not (syn_flag == 1 and rst_flag == 0 and ack_flag == 0):
                if attempt_key in scan_info["attempts"]:
                    del scan_info["attempts"][attempt_key]  
            else:
                if attempt_key in scan_info["attempts"]:
                    attempt["packet_count"] += 1
                    
        if attempt["packet_count"] > 1:
            if not(syn_flag == 1 and rst_flag == 0 and ack_flag == 0):
                if attempt_key in scan_info["attempts"]:
                    del scan_info["attempts"][attempt_key]
            else:
                if attempt_key in scan_info["attempts"]:
                    attempt["packet_count"] += 1
            
        # # Check thresholds for the original scanner
        if self._check_scan_thresholds(scanner, scan_info, out_file, current_time):
            del self.scanners[scanner]
        return


def main(data_folder, output_file, scan_threshold=25, knockknock_threshold=20, check_delay=1):
    """
    Main function to handle file reading and invoke the ZeekScanDetector class.
    """
    detector = ZeekScanDetector(scan_threshold, knockknock_threshold, check_delay, output_file)

    with open(output_file, "w") as out_file:
        out_file.write("type,attacker_ip,scanned_ports,victim_ips\n")

        # files = [file for file in os.listdir(data_folder) if file.startswith('chunk') and file.endswith('.csv')]
        files = [file for file in os.listdir(data_folder) if file.endswith('.csv')]
        files.sort(key=lambda x: int("".join(filter(str.isdigit, x))))

        for file_name in files:
            file_path = os.path.join(data_folder, file_name)
            print(f"Processing file: {file_path}")

            ## Version 1
            with open(file_path, mode="r") as csv_file:
                csv_reader = csv.DictReader(csv_file) 
                for row in csv_reader:
                    detector.process_row(row, out_file)
                    
            # ## Version 2
            # chunk_size = 100000
            # for chunk in pd.read_csv(file_path, chunksize=chunk_size):
            #     # Iterate over rows in the chunk
            #     for _, row in chunk.iterrows():
            #         detector.process_row(row, out_file)

    print(f"Scanners saved to {output_file}")


# Example Usage
if __name__ == "__main__":
    # data_folder = "/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/1115_only_tcp/chunks_latest_label_detailed_synflood_2025_updated_synflood_new"
    # output_file = "/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/1115_only_tcp/zeek_scan/detected_scanners_25_20_1_per_conn_cuidi_corrected_nopd_1115_newest_2025_newest.csv"
    data_folder = "/mnt/woodgrp/cuidi/finaltraces_mawi1115/"
    output_file = "detected_synflood_mawi1115_2025.csv"
    main(data_folder, output_file)