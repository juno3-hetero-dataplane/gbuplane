#!/usr/bin/env python
import argparse
import pandas as pd
import sys
from collections import defaultdict
#python check_netbeacon_gt.py -f1 /home/cuidi/netbeacon_res/mawi_1115_attacker_lists_gt.csv -f2
num_duplicate = 4
Attack_type = ""
def load_ips(file_path):
    """
    Loads IP addresses from a file into a set.
    Each line in the file is assumed to contain one IP address.
    """
    with open(file_path, 'r') as file:
        return set(line.strip() for line in file)
    
def load_csv_attackerips_gt(file_path, attack_type, num_duplicate):#groundtruth
    print("********num_duplicate:",num_duplicate)
    data = pd.read_csv(file_path)
    if len(attack_type) == 0:
        # Extract only the 'attacker_ip' column
        attacker_ips_set = set(data['attacker_ip'])
    else:
        # Filter rows where 'type' is "Port Scan"
        filtered_data = data[data['type'] == attack_type]
        #filtered_data = data[data['type'] == "Port Scan"]

        # Extract unique 'attacker_ip' values as a set
        attacker_ips_set = set(filtered_data['attacker_ip'])
    #print("attacker_ips_set:",attacker_ips_set)
    # Duplicate and append number suffix
    duplicated_ips = {
        f"{ip}-{i}" for ip in attacker_ips_set for i in range(num_duplicate)
    }
    #print("duplicated_ips:",duplicated_ips)
    return duplicated_ips

def greedy_vertex_cover(edges):
    #Find the smallest set of nodes such that every edge in the graph has at least one endpoint in that set.
    #print("edges:",edges)
    # Make edge set with sorted tuples
    uncovered_edges = set(tuple(sorted(edge)) for edge in edges)
    cover = set()

    while uncovered_edges:
        # Count degree of each node in uncovered edges
        degree = defaultdict(int)
        for u, v in uncovered_edges:
            degree[u] += 1
            degree[v] += 1

        # Pick the node with the highest degree
        node = max(degree, key=degree.get)
        cover.add(node)

        # Remove all edges covered by this node
        uncovered_edges = {
            (u, v) for (u, v) in uncovered_edges if node not in (u, v)
        }

    return len(cover)

def analyze_lists(list1, list_gt):
    set2 = set(list_gt)
    #print("list_gt:",list_gt)
    # Flatten list1 into a set of all elements
    elements_in_list1 = set()
    not_in_gt_list = set()

    for group in list1:
        group_set = set(group)
        #print("group_set:",group_set)
        elements_in_list1.update(group_set)
        if not group_set & set2:  # no overlap
            not_in_gt_list.add(frozenset(group_set))
    print("len(not_in_gt_list):",not_in_gt_list)
    count1 = greedy_vertex_cover(list(not_in_gt_list))
    # Count elements in list_gt that appear in any group in list1
    count_attacker_gt = sum(1 for item in list_gt if item in elements_in_list1)

    return count1, count_attacker_gt


def load_csv_attackerips_result(file_path, attack_type):#netbeacon result
    data = pd.read_csv(file_path, usecols=["srcip","dstip", "attack_type", "fileid"]) #usecols=["srcip", "dstip", "attack_type", "fileid"]
    if len(attack_type) == 0:
        # Extract only the 'attacker_ip' column
        return data[["srcip", "dstip"]].values.tolist()  # remove header, return as raw rows
    else:
        # Filter rows where 'type' is "Port Scan"
        #filtered_data = data[data['type'] == "Port Scan"]
        filtered_data = data[data['attack_type'] == attack_type]
        return filtered_data[["srcip", "dstip"]].values.tolist()  # remove header, return as raw rows
        # Extract unique 'attacker_ip' values as a set
        #attacker_ips_set = set(filtered_data['srcip']) + set(filtered_data['dstip'])
        

def compare_ip_files(fileA, fileB):
    """
    Compares two files with IPs and finds:
    - IPs in fileA but not in fileB
    - IPs in both fileA and fileB
    """
    attack_type = Attack_type #empty means everything
    
    ips_A = load_csv_attackerips_gt(fileA, attack_type, num_duplicate)
    print(f"Monitor attack: {attack_type}")
    print("GroundTruth:",len(ips_A))
    ips_B = load_csv_attackerips_result(fileB, attack_type)
    #print(ips_B)
    #ips_B = load_ips(fileB)
    wrong_attacker_list1, correct_items_list_gt = analyze_lists(ips_B, ips_A)
    print("Total len(Netbeacon result):", len(ips_B))
    print("# Correct Groups:", len(ips_B) - wrong_attacker_list1)
    print("# Wrong ips:", wrong_attacker_list1)
    print("# Correct attackers:", correct_items_list_gt)
    total_attacker_list1 = wrong_attacker_list1 + correct_items_list_gt
    precision = correct_items_list_gt/total_attacker_list1 if total_attacker_list1 > 0 else 0
    recall = correct_items_list_gt/len(ips_A) if len(ips_A) > 0 else 0
    f1 = 2*(precision*recall)/(precision+recall) if precision+recall > 0 else 0
    print(f"Precision:{precision}, recall:{recall}, f1 Score:{f1}")
    

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("-f1", "--groundtruth", type=str)
    parser.add_argument("-f1n", "--groundtruth_duplicates", type=int)
    parser.add_argument("-f2", "--finalfile", type=str)
    parser.add_argument("-at", "--attack_type", type=str)
    args = parser.parse_args()
    if args.groundtruth is None or args.finalfile is None:
        sys.exit()
    if args.attack_type != None:
        Attack_type = args.attack_type
    fileA = args.groundtruth  # Replace with your first file name
    fileB = args.finalfile  # Replace with your second file name
    if args.groundtruth_duplicates:
        num_duplicate = args.groundtruth_duplicates
    
    compare_ip_files(fileA, fileB)
    

#./check_filea_fileb.py -f1 ~/vssonata/202411151400_seg_0_groundtruth.csv -f2 ~/simulator_res2/immunity_zeekscanner_result_1115_seg0_vsoonata_withslowloris.csv
#./check_filea_fileb.py -f1 ~/vssonata/202411151400_seg_0_groundtruth.csv -f2 ~/vssonata/finaloutput_1115_T25.csv

"""def load_csv_attackerips_result(file_path, attack_type, gt_list):#netbeacon result
    data = pd.read_csv(file_path)
    if len(attack_type) == 0:
        # Extract only the 'attacker_ip' column
        attacker_ips_set = set(data['srcip']) + set(data['dstip'])
    else:
        # Filter rows where 'type' is "Port Scan"
        #filtered_data = data[data['type'] == "Port Scan"]
        filtered_data = data[data['attack_type'] == attack_type]

        # Extract unique 'attacker_ip' values as a set
        attacker_ips_set = set(filtered_data['srcip']) + set(filtered_data['dstip'])
    return attacker_ips_set, len(data)"""
    

"""def analyze_lists(list1, list_gt):
    set2 = set(list_gt)
    #print("list_gt:",list_gt)
    # Flatten list1 into a set of all elements
    elements_in_list1 = set()
    count1 = 0

    for group in list1:
        group_set = set(group)
        #print("group_set:",group_set)
        elements_in_list1.update(group_set)
        if not group_set & set2:  # no overlap
            count1 += 1

    # Count elements in list_gt that appear in any group in list1
    count2 = sum(1 for item in list_gt if item in elements_in_list1)

    return count1, count2"""