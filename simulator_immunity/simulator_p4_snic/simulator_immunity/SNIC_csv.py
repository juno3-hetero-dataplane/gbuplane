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
from decimal import Decimal

from itertools import cycle, islice
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, classification_report
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
import joblib
from queries.portscan import PortScan  # Import PortScan
from queries.synflood import Synflood
#from queries import *  # Import all modules and classes under queries

#Num_pkts_before_checked = 6  #which is T1. Send flow info to ML when the flow has T1 pkts.
http_ports = [80, 8080, 8000]#443 is https  for traditional way
FT_value_size = 58
T2 = 0.8    
error_log_file = os.path.expanduser("~/netbeacon_res2/log.csv")
#Benign_label = "UNKNOWN"
Benign_label = "BENIGN"

#Choose calling ML inference or not
#if no, configure 
CALL_ML_INF = False     #use ML for real time analyzing label
CALL_ML_GLABEL = False  #use GroundTruth label
#if CALL_ML_INF==False and CALL_ML_GLABEL == False:
    #Use ML labels which labeld in csv   
    
#exclude first 7 features. We will from [7, 35] excluding 35. 
features_num = 28  
#If CALL_ML_GLABEL=True, must configure. Duplicate in simulator_v15
"""Index_groundtruth_label = -1  #-3 in csv with ground truth only
Index_ML_label = -1   #-2 in csv with ground truth only
Index_ML_labelscore = -1  #-1 in csv with ground truth only"""
headerlen = 0

class TrieNode:
    def __init__(self):
        self.children = {}
        self.is_end = False
class Malicious_FT:
    def __init__(self):
        self.root = TrieNode()
        
    #flows_keys example: ("192.168.1.1", "192.168.1.2", "1234", "80", "6") 
    def insert(self, root, flows_keys_str):
        curnode = root
        flows_keys = flows_keys_str.split(',')
        for key in flows_keys:
            if key not in curnode.children:
                curnode.children[key] = TrieNode()
            curnode = curnode.children[key]
        curnode.is_end = True
    def search_flow(self, root, flows_keys_str):
        curnode = root
        flows_keys = flows_keys_str.split(',')
        for key in flows_keys:
            if key not in curnode.children and "*" not in curnode.children:
                return False
            elif "*" in curnode.children:
                curnode = curnode.children['*']
            else:
                curnode = curnode.children[key]
            
        return curnode.is_end
    
    def print_trie(self, node=None, prefix=None):
        if node is None:
            node = self.root
            prefix = []

        if node.is_end:
            print(",".join(prefix))

        for key, child_node in node.children.items():
            self.print_trie(child_node, prefix + [key])
    def count_trie(self, node=None):
        if node is None:
            node = self.root

        count = 0
        if node.is_end:
            count += 1

        for child_node in node.children.values():
            count += self.count_trie(child_node)

        return count

    """# Example Usage
    mal_ft = Malicious_FT()

    # Inserting sample flows into the trie
    flows = [
        ("192.168.1.1", "192.168.1.2", "1234", "80", "6"),
        ("192.168.1.1", "192.168.1.3", "1235", "443", "6"),
    ]

    # Insert each flow into the trie
    for flow in flows:
        mal_ft.insert(mal_ft.root, flow)

    # Print the trie
    mal_ft.print_trie()"""
    
class LRU_Table:
    def __init__(self, LRU_Active=0, NUMBER_pkts_monitored=7, *ft_sizes):
        print("LRU_Table:NUMBER_pkts_monitored:",NUMBER_pkts_monitored)
        self.active = LRU_Active
        self.FT_sizes = ft_sizes[0]
        self.value_size = FT_value_size
        self.FT_depth = len(self.FT_sizes)
        self.NUMBER_pkts_monitored = NUMBER_pkts_monitored
        self.Ft_tuples = []
        self.Ft_values = []
        #Ft_tuples: srcip,dstip,srcport,dstport,protcol
        #Ft_values:pkt counter(0), pkt flags(1), pkt size(2),  prevtimestamp(3), sumtimeoffset(4), mintime(5), maxtime(6), longtimeCounter(7)}
        for i in range(len(self.FT_sizes)):
            tuples = ['' for _ in range(self.FT_sizes[i])]
            values = [[0]*self.value_size for _ in range(self.FT_sizes[i])]
            self.Ft_tuples.append(tuples)
            self.Ft_values.append(values)
        print("self.FT_sizes:",self.FT_sizes)
        #Count for analyzing LRU
        self.entry_added = 0    #New entry is added without removing old entries.
        self.entry_missed = 0  #was in flowtable but removed. And the flow packet comes again
        self.entry_hit = 0      #Packet of Acting flow in table comes again.
        self.entry_2_ml = 0
        self.entry_removed = 0
        self.entry_removed_appear = 0
        self.entry_flow_missed = defaultdict(int)      #list for store items removed from flowtable but appears again
        self.entry_flow_removed = defaultdict(int)     # list for storing items removed from flowtable.
        self.entry_removed_number = 0
        #self.entry_eviction = 0
        self.entry2snic = 0
        
        
        self.lru_monitored_evict_pkts = 0
        self.lru_monitored_thres_pkts = 0
        #Kevin's code: ML/rf_multiclass_classification_2017.py
        # Select the top 10 features (based on your previous mutual information analysis)
        """self.selected_features = [
            'Init_Win_bytes_forward', ' Flow IAT Max', ' Packet Length Mean',
            ' Average Packet Size', ' Bwd Packet Length Mean', ' Avg Bwd Segment Size',
            ' Max Packet Length', ' Flow Duration', ' Flow IAT Mean',
            ' Total Length of Bwd Packets'
        ]

        self.selected_features = [
            ' Total Fwd Packets', ' Total Backward Packets', ' Fwd IAT Max', ' Fwd IAT Mean', ' Bwd IAT Max', 
            ' Bwd IAT Mean', ' Flow Duration', 'Total Length of Fwd Packets', ' Total Length of Bwd Packets', 'Active Mean'
        ]"""
 
    def print_tuples_values(self):
        #print("\n")
        for i in range(len(self.FT_sizes)):
            print(f"--------{i}th layer--------------------")
            print(f"{i}-th tuples",self.Ft_tuples[i])
            #print(f"{i}-th values",self.Ft_values[i])
        print("\n")

    def is_in_entry_flow_removed(self, key, pkt_str):
        if(pkt_str in self.entry_flow_removed):
            return 1
        else:
            return 0

    
    def update_values_table(self, index_no, newpkt_formated, value_records):
        #newpkt_formated: [pkt fwd counter(0), pkt bwd counter(1), pkt fwd flags(2), pkt bwd flags(3),pkt fwd size/length(4), pkt bwd size/length(5),
        #  prevtimestamp_fwd(6), suminterarrival_fwd(7), mininterarrival_fwd(8), maxinterarrival_fwd(9), 
        #  prevtimestamp_bwd(10), suminterarrival_bwd(11), mininterarrival_bwd(12), maxinterarrival_bwd(13)]
        #print("++++++update values_table")
        #print(f"value_records:{value_records}")
        #print(f"newpkt_formated:{newpkt_formated}")
        #self.Ft_values[0][index_no] = [0] * FT_value_size
        if newpkt_formated[0] == 1:  #fwd
            value_records[0] = newpkt_formated[0] + value_records[0]
            value_records[2] = newpkt_formated[2] | value_records[2]
            value_records[4] = newpkt_formated[4] + value_records[4]
            if value_records[6] != 0:
                iat = newpkt_formated[6] - value_records[6]
                value_records[7] += iat
                value_records[8] = min(value_records[8], iat)
                value_records[9] = max(value_records[9], iat)
            value_records[6] = newpkt_formated[6]
            
        else:  #bwd
            value_records[1] = newpkt_formated[1] + value_records[1]
            value_records[3] = newpkt_formated[3] | value_records[3]
            value_records[5] = newpkt_formated[5] + value_records[5]
            if value_records[10] != 0:
                iat = newpkt_formated[10] - value_records[10]
                value_records[11] += iat
                value_records[12] = min(value_records[12], iat)
                value_records[13] = max(value_records[13], iat)
            value_records[10] = newpkt_formated[10]
        #print("after value_records:", value_records)
        self.Ft_values[0][index_no] = value_records
        self.Ft_values[0][index_no][-1] = newpkt_formated[-1]  #flow types such as slowloris
        #self.print_tuples_values()
        if self.Ft_values[0][index_no][0] + self.Ft_values[0][index_no][1] >= self.NUMBER_pkts_monitored: #Num_pkts_before_checked
            return self.Ft_tuples[0][index_no], self.Ft_values[0][index_no]
        else:
            return None, None
        
    """def insert2lru_1layer(self, key, key_str, formated_pkt_str, cur_time):
        #print(f"++++++++++++Insert: {key_str}")
        #pkt_str: [pkt fwd counter(0), pkt bwd counter(1), pkt fwd flags(2), pkt bwd flags(3),pkt fwd size/length(4), pkt bwd size/length(5),
        #  prevtimestamp_fwd(6), suminterarrival_fwd(7), mininterarrival_fwd(8), maxinterarrival_fwd(9), 
        #  prevtimestamp_bwd(10), suminterarrival_bwd(11), mininterarrival_bwd(12), maxinterarrival_bwd(13)]
        value_bytes = key_str.encode()
        sha256_hash = hashlib.sha256(value_bytes).hexdigest()
        crc32 = int(sha256_hash[:8], 16)
        
        if(key_str in self.entry_flow_removed):  #removed due to the memory limitation of SNIC and still need to go through the following check.
            self.entry_flow_missed[key_str] = 1
            self.entry_missed += 1
        #else:
        #    self.entry_hit += 1
        index = crc32%self.FT_sizes[0]
        #print(f"crc32:{crc32}, index:{index}")
        res_tuples = None
        res_values = None
        if self.Ft_tuples[0][index] == key_str: #if pkt matches the entry in the first layer
            self.entry_hit += 1
            #update Ft_values
            res_tuples, res_values = self.update_values_table(index, formated_pkt_str, self.Ft_values[0][index])
            #self.print_tuples_values()
        else:  #loop the entries of all layers
            prev_tuples = self.Ft_tuples[0][index]
            prev_values = self.Ft_values[0][index]
            ismatch = False
            for i in range(1, self.FT_depth):
                index = crc32%self.FT_sizes[i]
                #print("insert2lru_1layer i:",i)
                cur_tuples = self.Ft_tuples[i][index]
                cur_values = self.Ft_values[i][index]
                if self.Ft_tuples[i][index] != key_str:
                    if prev_tuples != "":
                        self.Ft_tuples[i][index] = prev_tuples
                        self.Ft_values[i][index] = prev_values
                    prev_tuples = cur_tuples
                    prev_values = cur_values    
                    
                else:
                    #matches, 
                    #move the current entry to the first layer and update the value.
                    #overwrite the i-th layer
                    #if prev_tuples is empty, we need to empty the current cell by copying empty prev_tuples
                    #if not empty, copy prev_tuples to current cell.
                    self.Ft_tuples[i][index] = prev_tuples 
                    self.Ft_values[i][index] = prev_values
                    prev_tuples = cur_tuples
                    prev_values = cur_values   
                    ismatch = True 
                    break
            
            #if i >= self.FT_depth-1, that means we did not find the entry matched in the i-th layer. 
            # Remove the last layer and the first layer's value is new
            #print(f"i:{i},self.FT_depth:{self.FT_depth}")
            if not ismatch: 
                self.Ft_tuples[0][index] = key_str
                #pkt_formated = [0, 1, 0, flags, 0, pkt_size, 0, 0, 0, 0, current_timestamp, 0, 0, 0]  fwd
                #pkt_formated = [1, 0, flags, 0, pkt_size, 0, current_timestamp, 0, 0, 0, 0, 0, 0, 0]   bwd
                self.Ft_values[0][index] = formated_pkt_str[:]  #update value
                
                #evicted entries at the end of layer
                res_tuples = prev_tuples
                res_values = prev_values

            else:  #We find the matched entry in the i-th layer and store it in prev_values and prev_tuples. Move it to the first layer and update.
                self.Ft_tuples[0][index] = key_str
                res_tuples, res_values = self.update_values_table(index, formated_pkt_str, prev_values)
                #There is No evicted entries.
                
        return res_tuples, res_values
    """

    def insert2lru_1layer_kevincsv(self, key_str, formated_pkt_str, index_total_pkts):
        #print(f"\n++++++++++++Insert111: {key_str}")
        #pkt_str: [pkt fwd counter(0), pkt bwd counter(1), pkt fwd flags(2), pkt bwd flags(3),pkt fwd size/length(4), pkt bwd size/length(5),
        #  prevtimestamp_fwd(6), suminterarrival_fwd(7), mininterarrival_fwd(8), maxinterarrival_fwd(9), 
        #  prevtimestamp_bwd(10), suminterarrival_bwd(11), mininterarrival_bwd(12), maxinterarrival_bwd(13)]
        value_bytes = key_str.encode()
        sha256_hash = hashlib.sha256(value_bytes).hexdigest()
        crc32 = int(sha256_hash[:8], 16)
        
        if(key_str in self.entry_flow_removed):  #removed due to the memory limitation of SNIC and still need to go through the following check.
            self.entry_flow_missed[key_str] = 1
            self.entry_missed += 1
        
        index = crc32%self.FT_sizes[0]
        #print(f"crc32:{crc32}, index:{index}")
        res_tuples = ''
        res_values = None
        if self.Ft_tuples[0][index] == key_str: #if pkt matches the entry in the first layer
            #print("Find in 0th layer, update")
            self.entry_hit += 1
            #update Ft_values
            #res_tuples, res_values = self.update_values_table(index, formated_pkt_str, self.Ft_values[0][index])
            self.Ft_values[0][index] = formated_pkt_str
            #self.print_tuples_values()
            if int(formated_pkt_str[index_total_pkts]) >= self.NUMBER_pkts_monitored:  #for update and when there are enough number of packets, we return them to check in ML
                res_tuples = key_str
                res_values = formated_pkt_str
                self.lru_monitored_thres_pkts += 1
        else:  #loop the entries of all layers
            prev_tuples = self.Ft_tuples[0][index]
            prev_values = self.Ft_values[0][index]
            ismatch = False
            for i in range(1, self.FT_depth):
                index = crc32%self.FT_sizes[i]
                #print("insert2lru_1layer i:",i)
                cur_tuples = self.Ft_tuples[i][index]
                cur_values = self.Ft_values[i][index]
                if self.Ft_tuples[i][index] != key_str:
                    if prev_tuples != "":
                        self.Ft_tuples[i][index] = prev_tuples
                        self.Ft_values[i][index] = prev_values
                    prev_tuples = cur_tuples
                    prev_values = cur_values    
                    
                else:
                    #matches, 
                    #move the current entry to the first layer and update the value.
                    #overwrite the i-th layer
                    #if prev_tuples is empty, we need to empty the current cell by copying empty prev_tuples
                    #if not empty, copy prev_tuples to current cell.
                    self.entry_hit += 1
                    self.Ft_tuples[i][index] = prev_tuples 
                    self.Ft_values[i][index] = prev_values
                    prev_tuples = cur_tuples
                    prev_values = cur_values   
                    ismatch = True 
                    break
            
            #if i >= self.FT_depth-1, that means we did not find the entry matched in the i-th layer. 
            # Remove the last layer and the first layer's value is new
            #print(f"i:{i},self.FT_depth:{self.FT_depth}")
            if not ismatch: 
                #print("Did not find, insert")
                
                self.Ft_tuples[0][index] = key_str
                #pkt_formated = [0, 1, 0, flags, 0, pkt_size, 0, 0, 0, 0, current_timestamp, 0, 0, 0]  fwd
                #pkt_formated = [1, 0, flags, 0, pkt_size, 0, current_timestamp, 0, 0, 0, 0, 0, 0, 0]   bwd
                self.Ft_values[0][index] = formated_pkt_str[:]  #update value
                
                #evicted entries at the end of layer
                res_tuples = prev_tuples
                res_values = prev_values
                
                #we need to add the evicted entries to the entry_flow_removed
                self.entry_flow_removed[prev_tuples] = 1
                if key_str not in self.entry_flow_removed:
                    self.entry_added += 1
                self.lru_monitored_evict_pkts += 1

            else:  #We find the matched entry in the i-th layer and store it in prev_values and prev_tuples. Move it to the first layer and update.
                #print("Find, update")
                self.entry_hit += 1
                self.Ft_tuples[0][index] = key_str
                #res_tuples, res_values = self.update_values_table(index, formated_pkt_str, prev_values)
                self.Ft_values[0][index] = formated_pkt_str
                
                #for update and when there are enough number of packets, we return them to check in ML
                if int(formated_pkt_str[index_total_pkts]) >= self.NUMBER_pkts_monitored: 
                    res_tuples = key_str
                    res_values = formated_pkt_str
                    self.lru_monitored_thres_pkts += 1
                #There is No evicted entries.
        #print("insert2lru_1layer_kevincsv res_tuples was evicted out:",res_tuples)
        #print(f"self.entry_hit:{self.entry_hit}, self.entry_missed:{self.entry_missed}, self.entry_added:{self.entry_added}")
        #self.print_tuples_values()
        return res_tuples, res_values

class sNIC_Monitor:
    def __init__(self, active=1, NUMBER_pkts_monitored=7, perMsgLen=4):
        self.active = active
        self.NUMBER_pkts_monitored = NUMBER_pkts_monitored
        self.perMsgLen = perMsgLen
        
        self.safescore_threshold = T2
        self.MonitorFlowTables = LRU_Table(1, NUMBER_pkts_monitored, [1500,1500,1500])  #[500,500,500]
        self.num_pkts_in_period = 0
        self.out_metrics_log_file = ""
        #self.SafeFlowTables = LRU_Table(1,[3,2])
        
        #CSV file excluding header, in real csv, the index is Index_totl_pkts+7
        self.Index_totl_pkts = 17#, needs to remove flow header
        #exclude first 7 features. We will from [7, 35] excluding 35. 
        #self.features_num = 28  
        #If CALL_ML_GLABEL=True, must configure. Duplicate in simulator_v15
        """Index_groundtruth_label = -1  #-3 in csv with ground truth only
        Index_ML_label = -1   #-2 in csv with ground truth only
        Index_ML_labelscore = -1  #-1 in csv with ground truth only"""
        self.Index_groundtruth_label = -3  #-3 in final csv, needs to remove flow header
        self.Index_ML_label = -2   #-2 in final csv, needs to remove flow header
        self.Index_ML_labelscore = -1  #-1 in final csv, needs to remove flow header
        #self.Index_flow_tree_label = 99
        self.Index_timestamp_csv = 99
        self.Index_flow_dir = 99

        # self.attacker_lists = defaultdict(set)  #,defaultdict(lambda: defaultdict(int))
        self.attacker_lists = []
        self.port_scan_instance = PortScan()
        self.syn_flood_instance = Synflood()
        # Define the defaultdict, just for analyzing.
        self.bad_flows_srcip = defaultdict(lambda: defaultdict(int))
        self.snic_malicious_flow_table = Malicious_FT()  #use in simulator_off_snic_FT_v14.py as malicious flow table
        self.snic_malicious_flow_num = 0
        self.malicious_threshold = 1000  #when attacker IP emits more than malicious_threshold attack pkts, add the IP to malicious_flow_table

        self.traffic_flows = defaultdict(list)
        self.safe_flows = defaultdict(list)
        self.in_safe_flows_time = 30  #Each flow can store in the safe_flows for 30seconds.  
        self.in_traffic_flows_time = 2
        
        self.snic_monitored_benign_gt_pkts = 0
        self.snic_monitored_suspicious_gt_pkts = 0
        #Metrics 
        self.snic_monitored_pkts = 0
        self.snic_reappear_safe_flows_pkts = 0
        self.snic_monitored_thres_pkts = 0
        self.snic_monitored_evict_pkts = 0
        #self.stealthscan_ml_noscore = 0
        #self.synflood_ml_noscore = 0
        #self.otherlabels_ml_noscore = 0
        self.total_benign_ml_withscore = 0
        self.total_benign_ml_noscore = 0  # total benign classified by ML. Precision = benign_correct/total_benign
        self.benign_correct_score = 0  #given a flows with ground truth "UNKNOWN", if the ML outputs "UNKNOWN", we count it
        self.benign_correct_noscore = 0  #given a flows with ground truth "UNKNOWN", if the ML outputs "UNKNOWN", we count it
        self.total_benign_groundtruth = 0  #total benign classified by GroundTruth. recall = benign_correct/total_benign_groundtruth
        self.benign_wrong = 0 #given a flows with ground truth "UNKNOWN", if the ML outputs others instead of "UNKNOWN", we count it
        self.total_malicious_noscore = 0
        self.truly_malicious_noscore = 0
        #traffic_flows: {5 tuples: pkt counter(0), pkt flags(1), pkt size(2),  prevtimestamp(3),
        #           sumtimeoffset(4), mintime(5), maxtime(6), longtimeCounter(7)}
        
        #ML model
        # Load the pre-trained model from the .pkl file
        self.model_path = './flow_level_mawi.pkl'  #To have expected accuracy and performance for the ML model, you need to train and load it here.
        self.selected_features = [
            'packet_len','ip_ttl','ip_id','ip_header_length','layer4_header_length',
            'payload_length','tcp_flags','syn','syn_ack','ack_flag','fin','rst','push',
            'urg','cwr','ece','window_size','tot_fwd','tot_bwd',
            'fwd_pkt_len_min','fwd_pkt_len_max','fwd_pkt_len_avg','fwd_pkt_len_std',
            'bwd_pkt_len_min','bwd_pkt_len_max','bwd_pkt_len_avg','bwd_pkt_len_std'
        ]
        """self.selected_features = [
            ' Flow IAT Max', ' Packet Length Mean'
        ]
        self.model = make_pipeline(
            StandardScaler(),
            RandomForestClassifier(random_state=42, n_estimators=100)
        )
        self.trace_file = trace_file_ml_init"""
        
        #self.train_ML_model(self.trace_file)  #train the ML model first
    def load_ML_model(self, trace_file):
        self.model_path = trace_file
        if not os.path.exists(self.model_path):
            print(f"Error: The model file '{self.model_path}' does not exist.")
            sys.exit()
        #self.model is actually rf
        self.model = joblib.load(self.model_path)  
        print(f"Model loaded from '{self.model_path}'")
    def config_label_index(self, index_timestamp, index_tot_packets, index_gt_labels, index_flow_model_labels, index_flow_model_labelscores, index_flow_dir, headerlen):
        
        #self.Index_totl_pkts_csv = index_tot_packets 
        #CSV file excluding header, in real csv, the index is Index_totl_pkts+7
        self.Index_groundtruth_label_csv = index_gt_labels
        self.Index_timestamp_csv = index_timestamp#not used yet
        self.Index_totl_pkts = index_tot_packets  - 7
        self.Index_groundtruth_label = index_gt_labels - 7
        #self.Index_flow_tree_label = index_flow_model_labels
        self.Index_ML_label = index_flow_model_labels
        self.Index_ML_labelscore = index_flow_model_labelscores
        self.Index_flow_dir = index_flow_dir #index-len(headers)
        print(f"+++++In smartNIC: Index_groundtruth_label_csv:{self.Index_groundtruth_label_csv}, self.Index_timestamp_csv:{self.Index_timestamp_csv}, self.Index_totl_pkts:{self.Index_totl_pkts}\
            self.Index_groundtruth_label :{self.Index_groundtruth_label},self.Index_ML_label:{self.Index_ML_label}, self.Index_ML_labelscore:{self.Index_ML_labelscore}")

    def init_log_file(self, filename):
        self.out_metrics_log_file = filename
        with open(self.out_metrics_log_file, "w") as f:
            f.write("pkts_counter,pkts_actual_counter,benign_correct,benign_wrong\n")
    def init_error_log_file(filename):
        with open(error_log_file, "w") as f:
            f.write("flowid,label-ground,label-ML,score-ML\n")
        
    def print_metrics(self, pkts_counter, pkts_actual_counter):
        with open(self.out_metrics_log_file, "a+") as f:
            f.write(f"{pkts_counter},{pkts_actual_counter},{self.benign_correct},{self.benign_wrong}\n")
        
    def get_flags(self, flags):
        #pkt flags(8bits): We care more about the last 5 bits ACK, PUSH, Reset, SYN, FIN  
        res = 0
        if (flags & 0b11111) == 0b10010:  #synack
            #print("synack")
            res = 0b10
        elif (flags & 0b11111) == 0b10000:#ack
            #print("ack")
            res = 0b100
        elif (flags & 0b11111) == 0b00010:#syn
            #print("syn")
            res = 0b1
        elif(flags & 0b11111) == 0b00100:#rst
            res = 0b1000
        elif (flags & 0b11111) == 0b11000: #ack,push.
            res = 0b10000
        return res
    
    def check_apkt_flow_is_safe_AI(self, pkt_formated):
        input_data = pkt_formated[:features_num]
        confidence_scores = self.model.predict_proba([input_data])
        #print([input_data])
        highest_confidence_index = confidence_scores[0].argmax()
        highest_confidence_score = confidence_scores[0][highest_confidence_index]
        # Get the predicted label  
        predicted_class = self.model.predict(np.array(pkt_formated[:features_num]).reshape(1, -1))[0]

        """if(predicted_class == 'BENIGN' and highest_confidence_index >= self.safescore_threshold):
            return predicted_class
        elif(highest_confidence_index >= self.safescore_threshold):
            return predicted_class"""
        return predicted_class, highest_confidence_score
    
    def check_apkt_flow_is_safe_AI_wrong(self, pkt_formated):
        #tuples: 5 tuples: 
        # pkt_formated: [pkt fwd counter(0), pkt bwd counter(1), pkt fwd flags(2), pkt bwd flags(3),pkt fwd size/length(4), pkt bwd size/length(5),
        #  prevtimestamp_fwd(6), suminterarrival_fwd(7), mininterarrival_fwd(8), maxinterarrival_fwd(9), 
        #  prevtimestamp_bwd(10), suminterarrival_bwd(11), mininterarrival_bwd(12), maxinterarrival_bwd(13)]

        # Example input data (replace with your actual data)
        # Flow IAT Max, Packet Length Mean, Label
        # 4951173,3525,DoS slowloris
        # input_data = [[feature1, feature2, feature3, ..., featureN]]
        #input_data = [[4951173,3525]]

        # Convert input_data to a DataFrame with feature names
        input_data = pd.DataFrame([pkt_formated[:features_num]], columns=self.selected_features)
        # Reshape input_data to (1, n_features) if it's a single sample
        #print(input_data.shape)
        # Get the probability estimates for each class
        confidence_scores = self.model.predict_proba(input_data)

        # For binary classification, confidence_scores will look like: [[0.3, 0.7]]
        # where 0.3 is the probability for class 0 and 0.7 is the probability for class 1

        #print("Confidence scores for each class:", confidence_scores)

        # Predicted class based on the highest confidence score
        predicted_class = self.model.predict(input_data)
        
        # Find the index of the highest confidence score
        highest_confidence_index = confidence_scores[0].argmax()
        highest_confidence_score = confidence_scores[0][highest_confidence_index]
        #print(predicted_class[0])
        #print("Confidence scores for each class:", confidence_scores[0])
        #print("Confidence scores for each class:", ", ".join(map(str, confidence_scores[0])))
        #print(f"Predicted class:{predicted_class[0]}, highest_confidence_index:{highest_confidence_index}, highest confidence class: {highest_confidence_label}, score:{confidence_scores[0][highest_confidence_index]}")
        #print(f"Predicted class:{predicted_class[0]}, score:{highest_confidence_score}")

        """if(predicted_class == 'BENIGN' and highest_confidence_index >= self.safescore_threshold):
            return predicted_class
        elif(highest_confidence_index >= self.safescore_threshold):
            return predicted_class"""
        #if(highest_confidence_score >= self.safescore_threshold):
        #    return predicted_class[0]
        #return None
        return predicted_class[0], highest_confidence_score          
            
            
    #message: src_ip(0), dst_ip(1), src_port(2), dst_port(3), ip_proto(4), timestamp(5), 
    #           packet_len(6), ip_flags(7), ip_id(8), tcp_flags(9)
    # pkt_formated: [pkt fwd counter(0), pkt bwd counter(1), pkt fwd flags(2), pkt bwd flags(3),pkt fwd size/length(4), pkt bwd size/length(5),
    #  prevtimestamp_fwd(6), suminterarrival_fwd(7), mininterarrival_fwd(8), maxinterarrival_fwd(9), 
    #  prevtimestamp_bwd(10), suminterarrival_bwd(11), mininterarrival_bwd(12), maxinterarrival_bwd(13)]
    def process_apkt_from_switch_pktlevel_fromkevincsv(self, apkt):
        #apkt: flow_id,src_ip,dst_ip,src_port,dst_port,ip_proto,timestamp,packet_len, etc
        #current_timestamp = Decimal(apkt[6])
        
        key_tuples = apkt[0].split('-')
        key_str = ','.join(key_tuples)
        pkt_formated = apkt[7:]
        #print("pkt_formated:", pkt_formated)
        if apkt[self.Index_groundtruth_label_csv] == Benign_label:
            self.snic_monitored_benign_gt_pkts += 1
        else:
            self.snic_monitored_suspicious_gt_pkts += 1
        
        res_str, res_values = self.MonitorFlowTables.insert2lru_1layer_kevincsv(key_str, pkt_formated, self.Index_totl_pkts)
        #print("res_values:",res_values)

        if len(res_str) != 0:
            self.MonitorFlowTables.entry_2_ml += 1
            
            if CALL_ML_INF:
                #1. Use ML for realtime analyzing
                flow_type,flowtype_score = self.check_apkt_flow_is_safe_AI(res_values[:-1])    #res_str
            elif CALL_ML_GLABEL:#use GroundTruth label
                #print("CALL_ML_GLABEL")
                flow_type = res_values[self.Index_groundtruth_label]
                flowtype_score = 0.9                
            else:
                #or 2. We've already run the ML and append the label to the csv file. 
                # Given the index where the actual ML label and the index where the groundtruth label
                flow_type = res_values[self.Index_ML_label]
                flowtype_score = float(res_values[self.Index_ML_labelscore])
            #print(f"flow_type:{flow_type} flowtype_score:{flowtype_score}  groundtruth:{res_values[Index_groundtruth_label]}")
            
            #if the flow_type is None, it means we need to monitor it, so we will insert the flow back to the table.
            #if flow_type == None:
            #    self.MonitorFlowTables.insert2lru_1layer_kevincsv(tuple(res_str), res_str, res_values, current_timestamp)
            #print("++++flow_type:", flow_type)
            if res_values[self.Index_groundtruth_label] == Benign_label:  #res_values is groundtruth
                self.total_benign_groundtruth += 1
                if flow_type == Benign_label:
                    """if int(res_values[Index_totl_pkts]) < self.NUMBER_pkts_monitored:
                        flow_type = ''
                        flowtype_score = 0"""
                    #if flowtype_score >= self.safescore_threshold and int(res_values[Index_totl_pkts]) < self.NUMBER_pkts_monitored:
                    if int(res_values[self.Index_totl_pkts]) < self.NUMBER_pkts_monitored:
                        #self.total_benign_ml += 1
                        self.benign_correct_score += 1   #Precision=benign_correct/total_benign_ml_withthreshold, recall=benign_correct/total_benign_groundtruth
                        #return flow_type, res_str
                    self.benign_correct_noscore += 1
                else:
                    self.benign_wrong += 1   
            if flow_type != None:
                if flow_type == Benign_label:
                    #if flowtype_score >= self.safescore_threshold and int(res_values[Index_totl_pkts]) < self.NUMBER_pkts_monitored:
                    if int(res_values[self.Index_totl_pkts]) < self.NUMBER_pkts_monitored:
                        self.total_benign_ml_withscore += 1
                    #if there are not enough pkts, we will think it is not benign. And it won't be counted into total_benign_ml_withscore or total_benign_ml_noscore
                    """if flowtype_score >= self.safescore_threshold:
                        self.total_benign_ml_withscore += 1"""
                    self.total_benign_ml_noscore += 1
                    if int(res_values[self.Index_totl_pkts]) < self.NUMBER_pkts_monitored:
                        flow_type = ''
                        flowtype_score = 0
                    #with open(error_log_file, "a+") as f:
                    #    f.write(f"{res_str},{res_values[-1]},{flow_type},{flowtype_score},{res_values}\n")  
                else:
                    self.total_malicious_noscore += 1
                    if res_values[self.Index_groundtruth_label] != Benign_label:
                        self.truly_malicious_noscore += 1
                        
                return flow_type, res_str, res_values[self.Index_flow_dir]
            
        return '', '', ''

    #def add_type(self, flowid, attack_type):
    #    self.attacker_lists[flowid][attack_type] += 1
        
    def process_apkt_from_switch_pktlevel(self, apkt):
        current_timestamp = Decimal(apkt[5])
        fwd = False
        #print(f"apkt[2]:{apkt[2]}, apkt[3]:{apkt[3]}")
        if(apkt[2] <= apkt[3]):
            key = tuple(apkt[:5])
            fwd = True
        else:
            key = (apkt[1], apkt[0], apkt[3], apkt[2], apkt[4])
            
        key_str = ",".join(map(str, key))
        pkt_formated = [0]*14
        # Get the current timestamp.        eg. 1727382996.0074172
        #current_timestamp = time.time()    
        flags = self.get_flags(int(apkt[9]))  #tcp flags
        pkt_size = int(apkt[6])
        #flags = 0b111 #We just ignore flags now.
        apkt_is_safe = False

        # pkt_formated: [pkt fwd counter(0), pkt bwd counter(1), pkt fwd flags(2), pkt bwd flags(3),pkt fwd size/length(4), pkt bwd size/length(5),
    #  prevtimestamp_fwd(6), suminterarrival_fwd(7), mininterarrival_fwd(8), maxinterarrival_fwd(9), 
    #  prevtimestamp_bwd(10), suminterarrival_bwd(11), mininterarrival_bwd(12), maxinterarrival_bwd(13), flags]
        if fwd:
            pkt_formated = [1, 0, flags, 0, pkt_size, 0, current_timestamp, 0, float('inf'), float('-inf'), 0, 0, float('inf'), float('-inf'), apkt[-1]]
        else:
            pkt_formated = [0, 1, 0, flags, 0, pkt_size, 0, 0, float('inf'), float('-inf'), current_timestamp, 0, float('inf'), float('-inf'), apkt[-1]]

        #print("pkt_formated:", pkt_formated)
        res_str, res_values = self.MonitorFlowTables.insert2lru_1layer(key, key_str, pkt_formated, current_timestamp)

        if res_str != None:
            #TODO: Uncomment later.
            flow_type = self.check_apkt_flow_is_safe_AI(res_values)    #res_str, 
            
            #if the flow_type is None, it means we need to monitor it, so we will insert the flow back to the table.
            if flow_type == None:
                self.self.MonitorFlowTables.insert2lru_1layer(tuple(res_str), res_str, res_values, current_timestamp)
            else:
                return flow_type, res_str
        return "", None

    def recv_pkts_from_switch(self, message):
        
        #numMsg = int(len(message)/self.perMsgLen)
        
        pkts = []
        safe_flows_2_switch = []
        
        for i in range(self.perMsgLen):
            self.snic_monitored_pkts += 1
            #key = tuple(message[i][1:6])  #flow_id,src_ip,dst_ip,src_port,dst_port,ip_proto,timestamp, etc
            #print("recv_pkts_from_switch, message[i]:",message[i])
            key_tuples = message[i][0].split('-')
            key_str = ','.join(key_tuples)
            #print("key_tuples:",key_tuples)
            #key_str = ",".join(map(str,key))
            if key_str in self.safe_flows:
                self.snic_reappear_safe_flows_pkts += 1
                #safe flows which forgotten by switch. Send a msg back to switch
                safe_flows_2_switch.append(key_str)
                #self.safe_flows[key] = Decimal(self.traffic_flows[key][5])  #should use real time. But here, we simulate as the pcap. So we use the pcap's timestamp
                continue
            #Key is not a safe flow. Analyze the packet.
            #is_safe = self.process_apkt_from_switch_flowlevel(message[i])
            #flow_type, ret_tuples = self.process_apkt_from_switch_pktlevel(message[i])
            flow_type, ret_str, flowdir = self.process_apkt_from_switch_pktlevel_fromkevincsv(message[i])
            #flow_type = flow_type_arr[0]
            #print(f"recv_pkts_from_switch after process_apkt_from_switch_pktlevel_fromkevincsv flow_type:{flow_type},ret_str:{ret_str}")
            if(flow_type == Benign_label):
                safe_flows_2_switch.append(ret_str)
                self.safe_flows[ret_str] = 1
            elif(len(flow_type) != 0):
                ret_str = ret_str + "," + flowdir + "," + flow_type
                # self.attacker_lists[ret_str].add(flow_type)
                # print(ret_str)
                self.attacker_lists.append(ret_str.split(','))
            #     #self.add_type(ret_str, flow_type)
            #     res_2_mft = ""
                
            #     #General usage. For all attack flows, using the same rule.
            #     res_2_mft = self.port_scan_instance.portscan.send2scans(ret_str)
                #formal usage. For different attacks, have different rules
                """if flow_type == "PortScan":
                    res_2_mft = self.port_scan_instance.portscan.send2scans(ret_str)
                elif flow_type == "Synflood":
                    res_2_mft = self.synflood_instance.synflood.send2scans(ret_str)"""
                # if res_2_mft != "":  #Which could be modified
                #     self.snic_malicious_flow_table.insert(self.snic_malicious_flow_table.root, res_2_mft)
                    
                """res_2_mft = self.syn_flood_instance.synflood.send2scans(ret_str)
                if res_2_mft != "":  #Which could be modified
                    self.snic_malicious_flow_table.insert(self.snic_malicious_flow_table.root, res_2_mft)"""
                    
                
                
                    
                
                """attackerip = ret_str.split(',')[0]
                self.bad_flows_srcip[attackerip][flow_type] += 1 
                if self.bad_flows_srcip[attackerip][flow_type] >= self.malicious_threshold:
                    self.snic_malicious_flow_table[attackerip] = 1"""
        #print("len safe_flows_2_switch:", len(safe_flows_2_switch))
        return safe_flows_2_switch
    def print_traffic_flows(self):
        sum_pkts = 0
        for item, value in self.traffic_flows.items():
            sum_pkts += value[0]
        print("total packets: ", sum_pkts)
    