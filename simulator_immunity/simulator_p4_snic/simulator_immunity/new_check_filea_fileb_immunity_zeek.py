#!/usr/bin/env python
import argparse
import pandas as pd
import sys

if True:
    column_name = "attacker_ip"
else:
    column_name = "victim_ip"
def load_ips(file_path):
    """
    Loads IP addresses from a file into a set.
    Each line in the file is assumed to contain one IP address.
    """
    with open(file_path, 'r') as file:
        return set(line.strip() for line in file)
    
def load_csv_attackerips(file_path):#groundtruth
    data = pd.read_csv(file_path)
    if True:
        # Extract only the column_name column
        attacker_ips_set = set(data[column_name])        
    else:
        # Filter rows where 'type' is "Port Scan"
        filtered_data = data[data['type'] == "Random Scan"]
        #filtered_data = data[data['type'] == "Port Scan"]

        # Extract unique column_name values as a set
        attacker_ips_set = set(filtered_data[column_name])
    return attacker_ips_set

def load_csv_attackerips_immunity(file_path):#groundtruth
    data = pd.read_csv(file_path)
    if True:
        # Extract only the column_name column
        attacker_ips_set = set(data[column_name])
        cleaned_ips = {ip.split(':')[0] for ip in attacker_ips_set}
    else:
        # Filter rows where 'type' is "Port Scan"
        #filtered_data = data[data['type'] == "Port Scan"]
        filtered_data = data[data['type'] == "Address Scan"]

        # Extract unique column_name values as a set
        attacker_ips_set = set(filtered_data[column_name])
        cleaned_ips = {ip.split(':')[0] for ip in attacker_ips_set}
    return cleaned_ips

def compare_ip_files(fileA, fileB):
    """
    Compares two files with IPs and finds:
    - IPs in fileA but not in fileB
    - IPs in both fileA and fileB
    """
    ips_A = load_csv_attackerips(fileA)
   
    print("GroundTruth:",len(ips_A))
    ips_B = load_csv_attackerips_immunity(fileB)
    
    #ips_B = load_ips(fileB)
    print("Result:",len(ips_B))
    # Save to an output file
    
    
    # Find unique IPs in fileA (not in fileB)
    only_in_A = ips_A - ips_B
    
    # Find IPs in both files
    in_both = ips_A & ips_B
    
    
    # with open("finaloutput_1115_T25_norefinement_unique.csv", 'w') as out_file:
    #     for ip in sorted(in_both):  # Sorting to maintain consistency
    #         out_file.write(ip + '\n')

    only_in_B = ips_B - ips_A
    precision=len(in_both)/len(ips_B)
    recall = len(in_both)/len(ips_A)
    print(f"Precision:{precision}, recall:{recall}, f1 Score:{2*(precision*recall)/(precision+recall)}")
    return only_in_A, in_both, only_in_B

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("-f1", "--groundtruth", type=str)
    parser.add_argument("-f2", "--finalfile", type=str)
    args = parser.parse_args()
    if args.groundtruth is None or args.finalfile is None:
        sys.exit()
    fileA = args.groundtruth  # Replace with your first file name
    fileB = args.finalfile  # Replace with your second file name
    
    only_in_A, in_both, only_in_B = compare_ip_files(fileA, fileB)
    
    print(f"IPs in {fileA} but not in {fileB}: {len(only_in_A)}")
    #print("\n".join(only_in_A))
    
    print(f"\nIPs in both {fileA} and {fileB}: {len(in_both)}")
    #print("\n".join(in_both))

    print(f"\nIPs in  {fileB} but not in {fileA}: {len(only_in_B)}")
    #print("\n".join(only_in_B))
    
#SCAN: 
#./new_check_filea_fileb_immunity_zeek.py -f1 ~/netbeacon_res/attacker_ip_scan.csv -f2  ~/netbeacon_res2/zeekscanner/2025-05-14_15-36-56_mawi1216_newzeekscan_immunity_zeekscan_result.csv
#syn flood
#./new_check_filea_fileb_immunity_zeek.py -f1 ~/netbeacon_res/synflood_victims_1_50_sec_checkevery50_filtered_victims.csv -f2
#./check_filea_fileb.py -f1 ~/vssonata/202411151400_seg_0_groundtruth.csv -f2 ~/simulator_res2/immunity_zeekscanner_result_1115_seg0_vsoonata_withslowloris.csv
#./check_filea_fileb.py -f1 ~/vssonata/202411151400_seg_0_groundtruth.csv -f2 ~/vssonata/finaloutput_1115_T25.csv