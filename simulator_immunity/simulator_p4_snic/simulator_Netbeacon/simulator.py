 #!/usr/bin/env python3
# -*- coding: utf-8 -*-
##Requirements:
#pip install scapy
#pip3 install bitarray
import socket
import sys
import struct
import csv
#from scapy.all import rdpcap, IP, TCP, UDP
from collections import defaultdict
from scapy.all import *
from scapy.all import rdpcap, IP, TCP, UDP, Raw
#from lfu_table import CRCHashTable_LFU
#sys.path.append('../mylib/crc64iso')
#from crc64iso.crc64iso import crc64
import binascii
from queue import PriorityQueue
import time
from scapy.all import PcapReader
import hashlib
import os
import pandas as pd
import numpy as np
import math
from decimal import Decimal
from pathlib import Path
from itertools import cycle, islice
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, classification_report
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
import joblib
import heapq
import glob
#from queries import *  # Import all modules and classes under queries
# Get current directory
current_dir = Path.cwd()
# Go to second parent directory
second_parent = current_dir.parent.parent
result_dir_path = second_parent / "netbeacon_res"
Num_pcaps = math.inf
result_dir_path = "/mnt/woodgrp/cuidi/icnp2026/netbeacon_res"
result_dir = str(result_dir_path) + "/"
# if not result_dir_path.exists():
#     result_dir.mkdir(parents=True, exist_ok=True)

Index_totl_pkts_csv = 24 
#CSV file excluding header, in real csv, the index is Index_totl_pkts+7
#Index_totl_pkts = 17
Index_is_longflows = 99
Index_pkt_tree_label = 99  #neatbeacon
Index_groundtruth_label = 99
Index_flow_tree_label = 99
Index_timestamp = 99

Enable_pkt_model_only = False #False: we will use pkt model and flow model. True: all flows are short flows and we will use pkt model only for all packets
Num_read_csv_duplicates = 1
Time_expiration = 1000000000 # 5seconds
NUMBER_pkts_monitored = 8#not used
traffic_flows = defaultdict(int)
pattern_pcaps = '*.csv'
benign_label_names = ['BENIGN']
benign_label = 'BENIGN'
ground_truth_label_name = 'attack_type'
flow_model_label_name = 'netbeacon_flowmodel_label' #immunity_flowmodel_xgb_label, netbeacon_flowmodel_xgb_label
netbeacon_pkt_model_label_name = 'netbeacon_pktmodel_label'#netbeacon_pktmodel_label
#Readonly a few packets and stop  #for test
num_pkts_readed_stop = math.inf
# num_pkts_readed_stop = 10000

class Hash_Table:
    def __init__(self, FT_Active=0, NUMBER_pkts_monitored=8, ft_size=65535):
        self.active = FT_Active
        self.FT_sizes = ft_size
        self.FT_depth = self.FT_sizes
        self.NUMBER_pkts_monitored = NUMBER_pkts_monitored
        self.Ft_tuples = [""]* self.FT_sizes
        self.Ft_last_timestamp = [-float('inf')]* self.FT_sizes
        self.Ft_pkts_counter = [0]*self.FT_sizes
        self.Flow_result_table = [""]* self.FT_sizes
        self.Flow_result_table_labels = [""]* self.FT_sizes
        print("self.FT_sizes:",self.FT_sizes)
        
        #for analyzing
        self.long_flows = defaultdict(int)
        self.longflows_intable = defaultdict(int)
        self.classified_correctly_flow_tree_dict = set()
        self.pkts_long_flows = 0
        self.pkts_long_classified_short = 0 #number of pkts which should be long flows but classified by using pkt tree model
        self.pkts_short_flows = 0
        self.classified_correctly_pkt_tree = 0  #number of pkts
        self.classified_wrongly_pkt_tree = 0    #number of pkts
        self.classified_correctly_flow_tree = 0 #number of flows, which is also the number of flows inserted to flow result table
        self.classified_wrongly_flow_tree = 0 #number of flows, which is also the number of flows inserted to flow result table
        self.pkts_long_flows_insert_notfrom1stpkt = 0
        self.pkts_hit_in_hashtable = 0
        self.total_flows = 0
        self.total_pkts = 0
        self.pkts_flow_result_table = 0
        self.total_longflows = 0
        self.num_evicted_from_Flow_result_table = 0
        self.attacker_lists = defaultdict(set)
        self.attacker_lists_batch = []

        #correct: Syn flood packet labeled as syn flood.
        #wrong number: other packets labeled as Syn Flood. total correct number: number of total syn flood packets
        # Auto-initializes values to [0, 0]
        self.classify_dict = defaultdict(lambda: [0, 0, 0])
        # self.classify_dict = {list} #{"Syn Flood", [correct number, wrong number, total correct number]} 
        
        #self.victims_dstips = set()
        #self.flows_add2_flowresult_table = 0
        
    def print_tuples_values(self):
        #print("\n")
        for i in range(self.FT_sizes):
            print(f"{i}-th tuples",self.Ft_tuples[i])
            #print(f"{i}-th values",self.Ft_values[i])
        print("\n")

    def is_in_entry_flow_removed(self, key, pkt_str):
        if(pkt_str in self.entry_flow_removed):
            return 1
        else:
            return 0

    def insert_hashtable(self, flow_key_str, flow_info, curpkt_header):
        self.total_pkts += 1
        if(flow_info[Index_totl_pkts_csv] == "1"):
            self.total_flows += 1
            
        value_bytes = flow_key_str.encode()
        sha256_hash = hashlib.sha256(value_bytes).hexdigest()
        crc32 = int(sha256_hash[:8], 16)
        
        index = crc32%self.FT_sizes
        if(flow_key_str == self.Flow_result_table[index]):
            self.pkts_flow_result_table += 1
            # gt_label = 'Scan' if 'Scan' in flow_info[Index_groundtruth_label] else flow_info[Index_groundtruth_label] 
            # cur_label = 'Scan' if 'Scan' in self.Flow_result_table_labels[index] else self.Flow_result_table_labels[index] 
            # if(cur_label == gt_label):
            #     self.classified_correctly_pkt_tree += 1
            #     self.classify_dict[cur_label][0] += 1
            #     self.classify_dict[cur_label][2] += 1
            # else:
            #     self.classified_wrongly_pkt_tree += 1
            #     self.classify_dict[cur_label][1] += 1
            #     self.classify_dict[gt_label][2] += 1
            return

        
        is_shortflow = Enable_pkt_model_only
        longflow_checked = False
        if flow_info[Index_is_longflows] == "short":
            is_shortflow = True
        elif(flow_info[Index_totl_pkts_csv] == "1"):
                self.total_longflows += 1
            #return flow_info[Index_pkt_tree_label]
            
        if not is_shortflow:
            if(self.Ft_tuples[index] != flow_key_str and Decimal(flow_info[Index_timestamp])-Decimal(self.Ft_last_timestamp[index]) < Time_expiration):#cannot overwrite
                self.pkts_long_classified_short += 1
                is_shortflow = True
                """elif(self.Ft_tuples[index] != flow_key_str and flow_info[Index_totl_pkts_csv] != "1"):
                self.pkts_long_flows_insert_notfrom1stpkt += 1
                self.pkts_long_classified_short += 1
                is_shortflow = True"""
            elif(self.Ft_tuples[index] != flow_key_str):#expired, can overwrite
                if(self.Ft_tuples[index] != ""):
                    self.num_evicted_from_Flow_result_table += 1
                self.Ft_tuples[index] = flow_key_str
                self.Ft_last_timestamp[index] = Decimal(flow_info[Index_timestamp])
                #print("Decimal(flow_info[Index_timestamp]):",Decimal(flow_info[Index_timestamp]))
                # self.pkts_hit_in_hashtable += 1
                self.Ft_pkts_counter[index] = 1
                
                
            elif(self.Ft_pkts_counter[index] >= self.NUMBER_pkts_monitored-1):#in flowtable and classify by Flow Tree Model
                #only add the classified flow to the Flow_result_table
                self.Flow_result_table[index] = flow_key_str
                self.Flow_result_table_labels[index] = flow_info[Index_groundtruth_label]
                self.Ft_last_timestamp[index] = -float('inf')
                self.Ft_tuples[index] = ""
                self.pkts_hit_in_hashtable += 1
                # self.classified_correctly_flow_tree += 1
                # self.classified_correctly_flow_tree_dict.add(flow_key_str)
                longflow_checked = True                
                
            else:#Update Flow Tree Model
                self.Ft_last_timestamp[index] = Decimal(flow_info[Index_timestamp])
                self.Ft_pkts_counter[index] += 1
                self.pkts_hit_in_hashtable += 1
                
        
        if(is_shortflow):
            self.pkts_short_flows += 1
            # gt_label = flow_info[Index_groundtruth_label] 
            # cur_label = flow_info[Index_pkt_tree_label]  
            gt_label = 'Scan' if 'Scan' in flow_info[Index_groundtruth_label] else flow_info[Index_groundtruth_label] 
            cur_label = 'Scan' if 'Scan' in flow_info[Index_pkt_tree_label] else flow_info[Index_pkt_tree_label] 
            if(cur_label == gt_label):
                self.classified_correctly_pkt_tree += 1
                self.classify_dict[cur_label][0] += 1
                self.classify_dict[cur_label][2] += 1
            else:
                self.classified_wrongly_pkt_tree += 1
                self.classify_dict[cur_label][1] += 1
                self.classify_dict[gt_label][2] += 1
            
            if flow_info[Index_pkt_tree_label] not in benign_label_names:
                # self.attacker_lists[flow_key_str].add(flow_info[Index_pkt_tree_label])
                self.attacker_lists_batch.append([flow_key_str] + [curpkt_header[1], curpkt_header[2], 0, 0, 6] + [flow_info[Index_pkt_tree_label]])
                # self.attacker_lists_batch.append(flow_key_str.split(',') + [flow_info[Index_pkt_tree_label]])
        else:
            self.pkts_long_flows += 1
            # self.longflows_intable[flow_key_str] += 1
            
        if longflow_checked:
            # gt_label = flow_info[Index_groundtruth_label] 
            # cur_label = flow_info[Index_flow_tree_label] 
            gt_label = 'Scan' if 'Scan' in flow_info[Index_groundtruth_label] else flow_info[Index_groundtruth_label] 
            cur_label = 'Scan' if 'Scan' in flow_info[Index_flow_tree_label] else flow_info[Index_flow_tree_label] 
            if(cur_label == gt_label):
                self.classified_correctly_flow_tree += 1
                self.classify_dict[cur_label][0] += 1
                self.classify_dict[cur_label][2] += 1
            else:
                self.classified_wrongly_flow_tree += 1
                self.classify_dict[cur_label][1] += 1
                self.classify_dict[gt_label][2] += 1
                
            if flow_info[Index_flow_tree_label] not in benign_label_names:
                    # self.attacker_lists[flow_key_str].add(flow_info[Index_flow_tree_label])
                    # self.attacker_lists_batch.append(flow_key_str.split(',') + [flow_info[Index_flow_tree_label]])
                    self.attacker_lists_batch.append([flow_key_str] + [curpkt_header[1], curpkt_header[2], 0, 0, 6] + [flow_info[Index_flow_tree_label]])
            

netbeacon = Hash_Table(1, 8, 65535)
#netbeacon = Hash_Table(1, 8, 6553)
#netbeacon = Hash_Table(1, 8, 13107)
# Loop through each packet in the pcap file
pkt_counter = 0
pkt_actual_counter = 0
flagnum = 1
num_traffic_flows = 0

def get_packet_tuple_fromcsv(pkt_str, dupid):
    #print("get_packet_tuple_from_csv pkt_str:",pkt_str)
    #print("\ntimestamp:",pkt_str[0])
    #src_ip, dst_ip, src_port, dst_port, ip_proto, timestamp, packet_len, 0, 0, tcp_flags
    if(len(pkt_str)< 10):  #Only process TCP packets. UDP packets-> len(pkt_str)=9.
        return None, None
    # Convert integer to packed binary format
    flowid = pkt_str[0].split('-')
    # print("+++++++flowid:", flowid)
    src_ip = flowid[0] + ':' + str(dupid)
    dst_ip = flowid[1] + ':' + str(dupid)
    src_port = flowid[2]
    dst_port = flowid[3]
    protocol = flowid[4]
    if protocol != '6':
        return None, None
    key = (src_ip,dst_ip,src_port,dst_port,protocol)
    pkt_tuples = src_ip + "," + dst_ip + "," + src_port +"," + dst_port+ ","  + protocol
    
    #attach dupid the pkt flow_id and srcip and dstip to make them unique between different csvs
    pkt_str[0] = pkt_tuples
    pkt_str[1] = pkt_str[1] + ':' + str(dupid)
    pkt_str[2] = pkt_str[2] + ':' + str(dupid)
    return pkt_tuples, key, pkt_str

def get_packet_tuple_fromcsv_old(pkt_str):
    if(len(pkt_str)< 10):  #Only process TCP packets. UDP packets-> len(pkt_str)=9.
        return None, None
    flowid = pkt_str[0].split('-')
    src_ip = flowid[0]
    dst_ip = flowid[1]
    src_port = flowid[2]
    dst_port = flowid[3]
    protocol = flowid[4]
    if protocol != '6':
        return None, None
    key = (src_ip,dst_ip,src_port,dst_port,protocol)
    pkt_tuples = src_ip + "," + dst_ip + "," + src_port +"," + dst_port+ ","  + protocol
    curpkt_header_tuples = pkt_str[1] + "," + pkt_str[2] + "," + pkt_str[3] +"," + pkt_str[4]+ ","  + protocol
    return pkt_tuples, key, curpkt_header_tuples

def config_label_index(headers):
    #global Index_timestamp, Sharedconfig
    # Get the index of a specific column name
    column_name = 'timestamp'
    index_timestamp = headers.index(column_name)
    index_tot_packets = headers.index("tot_packets")
    #print(headers)
    index_gt_labels = headers.index(ground_truth_label_name)
    index_is_longflow = headers.index("is_longflow") - len(headers)
    index_netbeacon_pkt_tree_model_labels = headers.index(netbeacon_pkt_model_label_name) - len(headers)
    index_flow_model_labels = headers.index(flow_model_label_name) - len(headers)
    #index_http_method = headers.index("http_method")
    #
    print(f"config_label_index++ Index_groundtruth_label:{index_gt_labels}, index_is_longflow:{index_is_longflow}, index_netbeacon_pkt_tree_model_labels:{index_netbeacon_pkt_tree_model_labels}, \
        index_flow_model_labels:{index_flow_model_labels},Index_tot_packets:{index_tot_packets}, index_timestamp:{index_timestamp}",)
    
    global Index_totl_pkts_csv, Index_is_longflows, Index_pkt_tree_label, Index_groundtruth_label, Index_flow_tree_label, Index_timestamp
    Index_totl_pkts_csv = index_tot_packets 
    #CSV file excluding header, in real csv, the index is Index_totl_pkts+7
    #Index_totl_pkts = 17
    Index_is_longflows = index_is_longflow
    Index_pkt_tree_label = index_netbeacon_pkt_tree_model_labels  #neatbeacon
    Index_groundtruth_label = index_gt_labels
    Index_flow_tree_label = index_flow_model_labels
    Index_timestamp = index_timestamp
    #sys.exit()

def print_dict(readed_flowsnum, readed_actualflowsnum):
    with open(filename_countfreq, "a+") as file:
        file.write(f"readed_flowsnum:{readed_flowsnum},len(traffic_flows):{len(traffic_flows)},total_flows:{netbeacon.total_flows},total_pkts:{netbeacon.total_pkts},total_longflows:{netbeacon.total_longflows},"
                #    f"len(longflows_intable):{len(netbeacon.longflows_intable)},"
                   f"pkts_long_flows:{netbeacon.pkts_long_flows},pkts_long_classified_short:{netbeacon.pkts_long_classified_short},pkts_short_flows:{netbeacon.pkts_short_flows},"
                   f"classified_correctly_pkt_tree:{netbeacon.classified_correctly_pkt_tree},"
                #    f"len(classified_correctly_flow_tree_dict):{len(netbeacon.classified_correctly_flow_tree_dict)},"
                   f"classified_wrongly_pkt_tree:{netbeacon.classified_wrongly_pkt_tree},classified_correctly_flow_tree:{netbeacon.classified_correctly_flow_tree},classified_wrongly_flow_tree:{netbeacon.classified_wrongly_flow_tree},"
                   f"pkts_hit_in_hashtable:{netbeacon.pkts_hit_in_hashtable},pkts_flow_result_table:{netbeacon.pkts_flow_result_table},num_evicted_from_Flow_result_table:{netbeacon.num_evicted_from_Flow_result_table},"
                   f"classify_dict:{netbeacon.classify_dict}"
                   f"\n")
        
def main_process_1packet(packet_str, fileid):
    global pkt_counter
    global pkt_actual_counter
    global flagnum
    global num_traffic_flows
    
    if(pkt_actual_counter/3000000.0 == flagnum):
        #if(pkt_actual_counter>=1000000):
        print_dict(pkt_counter, pkt_actual_counter)
        flagnum += 1
        
    pkt_counter += 1
    #res,key = get_packet_tuple_from_csv(packet_str)
    #pkt_header is the current packet header order (srcip, dstip, srcport, dstport, protocol)
    flow_key_str,_,pkt_header = get_packet_tuple_fromcsv(packet_str, fileid)
    
    #print("flow_key_str:",flow_key_str)
    #print(f"res:{res}, key:{key}")
    #res,key = get_packet_tuple(packet)
    if(flow_key_str==None):
        return
    # flow_key_str = flow_key_str + "," + str(fileid)
    pkt_actual_counter += 1
    #traffic_flows[flow_key_str]+=1
    #count_traffic_flows_ports_flow(res)
    #store all packets to traffic_flows

    #for csv file only
    if packet_str[Index_totl_pkts_csv] == "1":
        num_traffic_flows += 1
    # print("++++++++pkt_header:", pkt_header)
    netbeacon.insert_hashtable(flow_key_str, packet_str, pkt_header)

def read_csv_files_sequentially_in_batches(csv_files, batch_size=10000):
    """Read rows from multiple CSV files sequentially in batches, skipping the header row."""
    csv_files.sort(key=lambda x: int("".join(filter(str.isdigit, x))))  # Numeric sort
    config_flag = True
    for file in csv_files:
        with open(file, 'r', buffering=1024 * 1024) as f:
            reader = csv.reader(f)
            headers = next(reader)  # Skip header
            if config_flag:
                config_label_index(headers)
                config_flag = False
            while True:
                batch = list(itertools.islice(reader, batch_size))
                if not batch:
                    break
                batch_dicts = [dict(zip(headers, row)) for row in batch]
                yield batch, batch_dicts
def round_robin_readers_by_timestamp_faster(csv_files):
    """Efficiently read rows from multiple CSV files by timestamp, using csv.reader and skipping headers."""

    file_objects = []
    readers = []

    try:
        # Open all files and create csv.reader for each
        for file in csv_files:
            f = open(file, 'r', buffering=1024 * 1024, newline='')
            file_objects.append(f)
            reader = csv.reader(f)
            readers.append(reader)

        # Read header from the first file
        header = next(readers[0])
        config_label_index(header)

        # Skip headers from remaining files
        for reader in readers[1:]:
            next(reader)

        # Read first line from each reader
        current_lines = []
        start_times = []

        for reader in readers:
            try:
                line = next(reader)
                current_lines.append(line)
                start_times.append(float(line[Index_timestamp]))
            except StopIteration:
                current_lines.append(None)
                start_times.append(None)

        # Initialize heap with (timestamp_diff, file_index)
        heap = [
            (float(line[Index_timestamp]) - start_times[idx], idx)
            for idx, line in enumerate(current_lines) if line
        ]
        heapq.heapify(heap)

        print(f"+++++++Index_flow_tree_label: {Index_flow_tree_label}")

        # Round-robin merge loop
        while heap:
            _, file_index = heapq.heappop(heap)
            line = current_lines[file_index]
            

            yield line, dict(zip(header, line)), file_index

            try:
                next_line = next(readers[file_index])
                current_lines[file_index] = next_line
                next_time = float(next_line[Index_timestamp])
                heapq.heappush(heap, (next_time - start_times[file_index], file_index))
            except StopIteration:
                current_lines[file_index] = None  # mark exhausted

    finally:
        for f in file_objects:
            f.close()
def round_robin_readers_by_timestamp_faster_issue(csv_files):
    """Efficiently read rows from multiple CSV files by timestamp, using buffered reads and skipping headers."""

    # Open all files with 1MB buffer
    file_objects = [open(file, 'r', buffering=1024 * 1024) for file in csv_files]

    try:
        # Read header from the first file and configure index
        header = file_objects[0].readline().strip().split(',')
        for f in file_objects[1:]:
            f.readline()  # Skip headers from other files
        config_label_index(header)

        # Read the first line from each file and get start times
        current_lines = []
        start_times = []

        for f in file_objects:
            line = f.readline()
            if not line:
                current_lines.append(None)
                start_times.append(None)
                continue
            line_split = line.strip().split(',')
            current_lines.append(line_split)
            start_times.append(float(line_split[Index_timestamp]))

        # Initialize min-heap with (timestamp_diff, file_index)
        heap = [
            (float(line[Index_timestamp]) - start_times[idx], idx)
            for idx, line in enumerate(current_lines) if line
        ]
        heapq.heapify(heap)

        print(f"+++++++Index_flow_tree_label: {Index_flow_tree_label}")

        # Main round-robin loop
        while heap:
            _, file_index = heapq.heappop(heap)
            line = current_lines[file_index]

            yield line, dict(zip(header, line)), file_index

            next_line = file_objects[file_index].readline()
            if not next_line:
                current_lines[file_index] = None
                continue

            next_line_split = next_line.strip().split(',')
            current_lines[file_index] = next_line_split
            next_time = float(next_line_split[Index_timestamp])
            heapq.heappush(heap, (next_time - start_times[file_index], file_index))

    finally:
        for f in file_objects:
            f.close()

def round_robin_readers_by_timestamp(csv_files):
    
    """Read lines from multiple CSV files based on timestamp differences, where the timestamp is stored at a specified index, and skip the header row."""
    # Open files and initialize heap
    file_objects = [open(file, 'r') for file in csv_files]
    headers = [next(f) for f in file_objects]  # Skip the header row
    headerlist = headers[0].strip().split(",")
    current_lines = [next(f, None).strip().split(',') for f in file_objects]
    config_label_index(headerlist)

    # Track the start time for each file
    start_times = [float(line[Index_timestamp]) if line else None for line in current_lines]

    # Initialize heap with the first line from each file
    heap = [
        (float(line[Index_timestamp]) - start_times[idx], idx)#round robin by timestamp
        for idx, line in enumerate(current_lines) if line
    ]
    heapq.heapify(heap)
    print(f"+++++++Index_flow_tree_label:{Index_flow_tree_label}")
    # Yield rows based on time difference order
    while heap:
        _, file_index = heapq.heappop(heap)
        line = current_lines[file_index]
        #print("file_index:",file_index)
        # Split the input data by commas
        #linevalues = line.split(",")
        if(len(line) > len(headerlist)):
            print("len(line) > len(headerlist)")
            sys.exit()
        # Map headers to values
        line_dict = dict(zip(headerlist, line))
        yield line,line_dict, file_index

        # Read the next line from the same file
        next_line = next(file_objects[file_index], None)
        if next_line:
            next_line = next_line.strip().split(',')
            current_lines[file_index] = next_line
            #print("float(next_line[Index_timestamp]):",float(next_line[Index_timestamp]))
            #print("start_times[file_index]:",start_times[file_index])
            next_time_diff = float(next_line[Index_timestamp]) - start_times[file_index]
            heapq.heappush(heap, (next_time_diff, file_index))
        else:
            current_lines[file_index] = None  # Mark the file as exhausted
            #break

    # Close all file objects
    for f in file_objects:
        f.close()            

def parse_argvs(argvs):
    input_files = []
    #print(argvs)    
    if len(argvs) > 2:
        #print("Command-line arguments provided:")
        res_file_suffix = argvs[1]
        #res_file_suffix = file_suffix
        #print("res_file_suffix:",res_file_suffix)
        if os.path.isdir(argvs[2]):
            print(f"{argvs[2]} Is dir")
            in_files=get_pcapfiles_from_arg(argvs[2])
            return res_file_suffix, in_files
        else:
            for i, arg in enumerate(argvs[2:], 1):
                #print(f"i:{i},arg:",arg)
                if os.path.isfile(arg):
                    input_files.append(arg)
                else:
                    print("Input files can include directory OR multiple csv files!")
                    sys.exit()
            print("input_files:",input_files)
            return res_file_suffix, input_files
    else:
        print("Enter example: ./simulator.py [result filename suffix] [csv files or directory]")
        sys.exit()

def extract_chunk_number(filename):
    match = re.search(r'chunk_(\d+)_v\d+\.csv', filename)
    return int(match.group(1)) if match else float('inf')

def get_pcapfiles_from_arg(input_dir):
    pcapfiles=[]
    #get all of csvfiles under ~/pcaps_csv/first_segments
    pcap_csv_dir=os.path.expanduser(input_dir) 
    # Pattern to match files. Example: '*.txt' for all text files
    #pattern = '*_longlabels.csv'    
    # Construct the full pattern with the directory
    full_pattern = f"{pcap_csv_dir}/{pattern_pcaps}"
    # Use glob to find files matching the pattern
    matching_files = glob.glob(full_pattern)
    files_with_times =  [(file, os.path.getmtime(file)) for file in matching_files]
    # Sort files by modification time, oldest first
    files_with_times.sort(key=lambda x: x[1])
    for f in files_with_times:
        #print("f[0]:",f[0])
        pcapfiles.append(str(f[0]))
        #break
    # Select the first 100 files (i.e., the 100 oldest files)
    if Num_pcaps != math.inf:
        pcapfiles = pcapfiles[:Num_pcaps]
    # sorted_files = sorted(pcapfiles, key=extract_chunk_number)
    # print("+++len(sorted_files):",len(sorted_files))
    #sys.exit()
    return pcapfiles

def check_create_output_folder(output_folder):
    # Check if the directory exists
    if not os.path.exists(output_folder):
        # If it doesn't exist, create it
        os.makedirs(output_folder)
def init_empty_file(filename):
    with open(filename, "w") as file:
        file.write("")
def main_readpcap_csv():
    global filename_countfreq
    check_create_output_folder(result_dir)
    file_suffix, pcapfiles=parse_argvs(sys.argv)
    print(pcapfiles)

    filename_countfreq = result_dir + file_suffix + "_" + str(Num_read_csv_duplicates) + "duplicate" + "_netbeacon_res.csv"
    attack_file = result_dir + file_suffix + "_" + str(Num_read_csv_duplicates) + "duplicate" + "_netbeacon_attackers_list.csv"
    print("*********Read Number of Duplicated File(use extract_simulator_res.py):",Num_read_csv_duplicates)
    print("*********OUTPUT File(use extract_simulator_res.py):",filename_countfreq)
    print(f"*********Attack ips will be saved into {attack_file}")
    init_empty_file(filename_countfreq)
    start_time = time.time()

    with open(attack_file, 'w', newline='') as csvfile_attacker:
        print(f"+++++++++++Start saving attack list to {attack_file}")
        writer = csv.writer(csvfile_attacker)
        writer.writerow(['flowid','srcip', 'dstip', 'srcport', 'dstport', 'proto', 'attack_type'])
        
    #for row,row_dict in read_csv_files_sequentially(pcapfiles):
    for row,row_dict,fileid in round_robin_readers_by_timestamp_faster(pcapfiles):
    # for batch_rows, batch_dicts in read_csv_files_sequentially_in_batches(pcapfiles):
        # for row, row_dict in zip(batch_rows, batch_dicts):
        if (len(row) == 0 or not row[3].isdigit()):
            continue     
        for dupid in range(Num_read_csv_duplicates):
            #if http_method is GET, we won't add it to OFF.   
            main_process_1packet(row.copy(), dupid)
            if pkt_actual_counter >= num_pkts_readed_stop:   #break
                break
        if(len(netbeacon.attacker_lists_batch) >= 200000):
            # print("pkt_actual_counter:", pkt_actual_counter)
            with open(attack_file, 'a+', newline='') as csvfile_attacker:
                writer = csv.writer(csvfile_attacker)
                writer.writerows(netbeacon.attacker_lists_batch)  # write all rows at once
                netbeacon.attacker_lists_batch = []
    if(len(netbeacon.attacker_lists_batch) > 0):
        print("end pkt_actual_counter:", pkt_actual_counter)
        with open(attack_file, 'a+', newline='') as csvfile_attacker:
                writer = csv.writer(csvfile_attacker)
                writer.writerows(netbeacon.attacker_lists_batch)  # write all rows at once
                netbeacon.attacker_lists_batch = []
    if(pkt_actual_counter%3000000.0 != 0):
        print_dict(pkt_counter, pkt_actual_counter)
    #Write attacklist to csv
    # Suppose your dictionary is called my_dict
    # with open(attack_file, 'w', newline='') as csvfile_attacker:
    #     print(f"+++++++++++Start saving attack list to {attack_file}")
    #     writer = csv.writer(csvfile_attacker)
    #     # Write header (optional)
    #     writer.writerow(['srcip', 'dstip', 'srcport', 'dstport', 'proto','fileid', 'attack_type'])
        
    #     # Write each key-value pair
    #     for flow_id, value in netbeacon.attacker_lists.items():
    #         srcip, dstip, srcport, dstport, proto, fileid = flow_id.split(",")

    #         for attack_type in value:  # value is a set, so iterate over each attack
    #             writer.writerow([srcip+':'+fileid, dstip+':'+fileid, srcport, dstport, proto, fileid, attack_type])
            
    # Record the end time
    end_time = time.time()

    # Calculate the total time taken
    total_time = end_time - start_time

    print(f"Total time taken: {total_time} seconds")

main_readpcap_csv()

        
        
            