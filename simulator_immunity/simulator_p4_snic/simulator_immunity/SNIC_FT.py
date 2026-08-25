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

from itertools import cycle, islice
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, classification_report
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline

Num_pkts_before_checked = 6  #which is T1
http_ports = [80, 8080, 8000]#443 is https  for traditional way
FT_value_size = 15
T2 = 0.8    
trace_file_ml_init = os.path.expanduser("~/CICIDS/MachineLearningCVE/Wednesday-workingHours.pcap_ISCX.csv")

class LRU_Table:
    def __init__(self, LRU_Active=0, *ft_sizes):
        self.active = LRU_Active
        self.FT_sizes = ft_sizes[0]
        self.value_size = FT_value_size
        self.FT_depth = len(self.FT_sizes)
        self.Ft_tuples = []
        self.Ft_values = []
        print("self.FT_sizes:",self.FT_sizes)
        #Ft_tuples: srcip,dstip,srcport,dstport,protcol
        #Ft_values:pkt counter(0), pkt flags(1), pkt size(2),  prevtimestamp(3), sumtimeoffset(4), mintime(5), maxtime(6), longtimeCounter(7)}
        for i in range(len(self.FT_sizes)):
            tuples = [["0"] for _ in range(self.FT_sizes[i])]
            values = [[0]*self.value_size for _ in range(self.FT_sizes[i])]
            self.Ft_tuples.append(tuples)
            self.Ft_values.append(values)

        #Count for analyzing LRU
        self.entry_added = 0    #New entry is added without removing old entries.
        self.entry_missed = 0  #was in flowtable but removed. And the flow packet comes again
        self.entry_hit = 0      #Packet of Acting flow in table comes again.
        self.entry_removed = 0
        self.entry_flow_missed = defaultdict(int)      #list for store items removed from flowtable but appears again
        self.entry_flow_removed = defaultdict(int)     # list for storing items removed from flowtable.
        self.entry_removed_number = 0
        #self.entry_eviction = 0
        self.entry2snic = 0        
 
    def print_tuples_values(self):
        #print("\n")
        for i in range(len(self.FT_sizes)):
            print(f"--------{i}th layer--------------------")
            print(f"{i}-th tuples",self.Ft_tuples[i])
            print(f"{i}-th values",self.Ft_values[i])
        print("\n")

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
        if self.Ft_values[0][index_no][0] + self.Ft_values[0][index_no][1] >= Num_pkts_before_checked:
            return self.Ft_tuples[0][index_no], self.Ft_values[0][index_no]
        else:
            return None, None

    def insert2lru_1layer(self, key, key_str, formated_pkt_str, cur_time):
        #print(f"++++++++++++Insert: {key_str}")
        #pkt_str: [pkt fwd counter(0), pkt bwd counter(1), pkt fwd flags(2), pkt bwd flags(3),pkt fwd size/length(4), pkt bwd size/length(5),
        #  prevtimestamp_fwd(6), suminterarrival_fwd(7), mininterarrival_fwd(8), maxinterarrival_fwd(9), 
        #  prevtimestamp_bwd(10), suminterarrival_bwd(11), mininterarrival_bwd(12), maxinterarrival_bwd(13)]
        value_bytes = key_str.encode()
        sha256_hash = hashlib.sha256(value_bytes).hexdigest()
        crc32 = int(sha256_hash[:8], 16)
        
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
                    if prev_tuples != "0":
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
            print(f"i:{i},self.FT_depth:{self.FT_depth}")
            if not ismatch: 
                self.Ft_tuples[0][index] = key_str
                #pkt_formated = [0, 1, 0, flags, 0, pkt_size, 0, 0, 0, 0, current_timestamp, 0, 0, 0]  fwd
                #pkt_formated = [1, 0, flags, 0, pkt_size, 0, current_timestamp, 0, 0, 0, 0, 0, 0, 0]   bwd
                self.Ft_values[0][index] = formated_pkt_str[:]  #update value
                
                #evicted entries at the end of layer
                res_tuples = prev_tuples
                res_values = prev_values
                if key_str in self.entry_flow_removed:
                    self.entry_missed += 1
                self.entry_flow_removed[prev_tuples] = 1

            else:  #We find the matched entry in the i-th layer and store it in prev_values and prev_tuples. Move it to the first layer and update.
                self.Ft_tuples[0][index] = key_str
                res_tuples, res_values = self.update_values_table(index, formated_pkt_str, prev_values)
                #There is No evicted entries.
                
        return res_tuples, res_values
class sNIC_Monitor:
    def __init__(self, active=1, NUMBER_pkts_monitored=7, perMsgLen=4):
        self.active = active
        self.NUMBER_pkts_monitored = NUMBER_pkts_monitored
        self.perMsgLen = perMsgLen
        
        #test SNIC LRU TABLE
        self.num_pkts_lru_miss = 0
        
        self.safescore_threshold = T2
        self.MonitorFlowTables = LRU_Table(1, [500,500,500])
        self.num_pkts_in_period = 0
        #self.SafeFlowTables = LRU_Table(1,[3,2])

        # Define the defaultdict, just for analyzing.
        self.bad_flows_srcip = defaultdict(lambda: defaultdict(int))

        self.traffic_flows = defaultdict(list)
        self.safe_flows = defaultdict(list)
        self.in_safe_flows_time = 30  #Each flow can store in the safe_flows for 30seconds.  
        self.in_traffic_flows_time = 2
        #traffic_flows: {5 tuples: pkt counter(0), pkt flags(1), pkt size(2),  prevtimestamp(3),
        #           sumtimeoffset(4), mintime(5), maxtime(6), longtimeCounter(7)}
        
        #ML model
        self.selected_features = [
            ' Flow IAT Max', ' Packet Length Mean'
        ]
        self.model = make_pipeline(
            StandardScaler(),
            RandomForestClassifier(random_state=42, n_estimators=100)
        )
        self.trace_file = trace_file_ml_init
        
        #self.train_ML_model(self.trace_file)  #train the ML model first
    
    def train_ML_model(self, trace_file):
        #TODO: Train ML model
        # Load the dataset
        df = pd.read_csv(trace_file)

        # Handle missing values and infinities
        df.replace([np.inf, -np.inf], np.nan, inplace=True)
        df.dropna(inplace=True)

        X = df[self.selected_features]
        y = df[' Label']

        # Split the data
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42, stratify=y)

        # Train the model
        self.model.fit(X_train, y_train)

        # Predict
        y_pred = self.model.predict(X_test)

        # Generate confusion matrix
        cm = confusion_matrix(y_test, y_pred)
        labels = sorted(df[' Label'].unique())

        # Calculate metrics
        accuracy = np.trace(cm) / np.sum(cm)
        precision = np.diag(cm) / np.sum(cm, axis=0)
        recall = np.diag(cm) / np.sum(cm, axis=1)
        f1_scores = 2 * (precision * recall) / (precision + recall)
        print(f"Accuracy: {accuracy:.4f}")
        print(f"Precision: {np.mean(precision):.4f}")
        print(f"Recall: {np.mean(recall):.4f}")
        print(f"F1 Score: {np.mean(f1_scores):.4f}")

        # Print classification report
        print("\nClassification Report:")
        print(classification_report(y_test, y_pred, target_names=labels))

        #usage Example
        """# Example input data (replace with your actual data)
        # Flow IAT Max, Packet Length Mean, Label
        # 4951173,3525,DoS slowloris
        # input_data = [[feature1, feature2, feature3, ..., featureN]]
        input_data = [[4951173,3525]]

        # Get the probability estimates for each class
        confidence_scores = rf.predict_proba(input_data)
        print("Classes in the dataset:", df[' Label'].unique())
        print("Confidence scores for each class:", confidence_scores)

        # Find the index of the highest confidence score
        highest_confidence_index = confidence_scores[0].argmax()
        #print("Confidence scores for each class:", confidence_scores[0])
        print("Confidence scores for each class:", ", ".join(map(str, confidence_scores[0])))"""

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

    def check_apkt_flow_is_safe_AI(self, key, pkt_formated):
        print(pkt_formated)
        #tuples: 5 tuples: 
        # pkt_formated: [pkt fwd counter(0), pkt bwd counter(1), pkt fwd flags(2), pkt bwd flags(3),pkt fwd size/length(4), pkt bwd size/length(5),
        #  prevtimestamp_fwd(6), suminterarrival_fwd(7), mininterarrival_fwd(8), maxinterarrival_fwd(9), 
        #  prevtimestamp_bwd(10), suminterarrival_bwd(11), mininterarrival_bwd(12), maxinterarrival_bwd(13)]

        # Example input data (replace with your actual data)
        # Flow IAT Max, Packet Length Mean, Label
        # 4951173,3525,DoS slowloris
        # input_data = [[feature1, feature2, feature3, ..., featureN]]
        #input_data = [[4951173,3525]]
        input_data = [[float(pkt_formated[7])/pkt_formated[0], float(pkt_formated[4])/pkt_formated[0]]]
        # Get the probability estimates for each class
        confidence_scores = self.model.predict_proba(input_data)

        # For binary classification, confidence_scores will look like: [[0.3, 0.7]]
        # where 0.3 is the probability for class 0 and 0.7 is the probability for class 1

        print("Confidence scores for each class:", confidence_scores)

        # Predicted class based on the highest confidence score
        predicted_class = self.model.predict(input_data)
        print("Predicted class:", predicted_class)
        # Find the index of the highest confidence score
        highest_confidence_index = confidence_scores[0].argmax()
        #print("Confidence scores for each class:", confidence_scores[0])
        print("Confidence scores for each class:", ", ".join(map(str, confidence_scores[0])))

        """if(predicted_class == 'BENIGN' and highest_confidence_index >= self.safescore_threshold):
            return predicted_class
        elif(highest_confidence_index >= self.safescore_threshold):
            return predicted_class"""
        if(highest_confidence_index >= self.safescore_threshold):
            return predicted_class
        return None

    def check_apkt_flow_is_safe_traditional_way(self, key, one_traffic_flow):
        #traffic_flows: {5 tuples: pkt counter(0), pkt flags(1), pkt size(2),  prevtimestamp(3),
        #           sumtimeoffset(4), mintime(5), maxtime(6)}
        print(one_traffic_flow)
        #TODO:
        if((one_traffic_flow[1] & 0b111) != 0x111):
            #if tcp is not build successfully, return directly
            return False
        if(key[2] in http_ports or key[3] in http_ports):
            #if this flow is an http, check if it meets requests:time???
            if(float(one_traffic_flow[4])/one_traffic_flow[0] <= self.http_timethreshold and one_traffic_flow[0]>=5):
                return True
        elif(key[2] in auth_ports or key[3] in auth_ports):
            #if this flow is an authentication connection.check if it is >20 within a short time. 
            #avgtimeoffset > threshold
            if(float(one_traffic_flow[4])/one_traffic_flow[0] <= self.ssh_timethreshold and one_traffic_flow[0]>=20):
                return True
        else:   
            #if this flow is other tcp flow, check if it has finished tcp handshake.
            return True

    #message: src_ip(0), dst_ip(1), src_port(2), dst_port(3), ip_proto(4), timestamp(5), 
    #           packet_len(6), ip_flags(7), ip_id(8), tcp_flags(9)
    # pkt_formated: [pkt fwd counter(0), pkt bwd counter(1), pkt fwd flags(2), pkt bwd flags(3),pkt fwd size/length(4), pkt bwd size/length(5),
    #  prevtimestamp_fwd(6), suminterarrival_fwd(7), mininterarrival_fwd(8), maxinterarrival_fwd(9), 
    #  prevtimestamp_bwd(10), suminterarrival_bwd(11), mininterarrival_bwd(12), maxinterarrival_bwd(13)]
    
    def process_apkt_from_switch_pktlevel_fromkevincsv(self, apkt):
        current_timestamp = Decimal(apkt[6])
        fwd = False
        #print(f"apkt[2]:{apkt[2]}, apkt[3]:{apkt[3]}")
        """if(apkt[2] <= apkt[3]):
            key = tuple(apkt[:5])
            fwd = True
        else:
            key = (apkt[1], apkt[0], apkt[3], apkt[2], apkt[4])"""
        key = (apkt[2], apkt[1], apkt[4], apkt[3], apkt[5])
        key_str = ",".join(map(str, key))
        pkt_formated = apkt[7:]
        #print("pkt_formated:", pkt_formated)
        res_str, res_values = self.MonitorFlowTables.insert2lru_1layer(key, key_str, pkt_formated, current_timestamp)

        if res_str != None:
            #TODO: Uncomment later.
            flow_type = self.check_apkt_flow_is_safe_AI(tuple(res_str), res_values)   
            
            #if the flow_type is None, it means we need to monitor it, so we will insert the flow back to the table.
            if flow_type == None:
                self.self.MonitorFlowTables.insert2lru_1layer_kevincsv(tuple(res_str), res_str, res_values, current_timestamp)
            else:
                return flow_type, tuple(res_str)
        return "", None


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
            flow_type = self.check_apkt_flow_is_safe_AI(tuple(res_str), res_values)   
            
            #if the flow_type is None, it means we need to monitor it, so we will insert the flow back to the table.
            if flow_type == None:
                self.self.MonitorFlowTables.insert2lru_1layer(tuple(res_str), res_str, res_values, current_timestamp)
            else:
                return flow_type, tuple(res_str)
        return "", None

    def process_apkt_from_switch_flowlevel_CICIDS(self, apkt, pkt_counter):
        #tuples: 5 tuples: 
        # pkt_formated: [pkt fwd counter(0), pkt bwd counter(1), pkt fwd flags(2), pkt bwd flags(3),pkt fwd size/length(4), pkt bwd size/length(5),
        #  prevtimestamp_fwd(6), suminterarrival_fwd(7), mininterarrival_fwd(8), maxinterarrival_fwd(9), 
        #  prevtimestamp_bwd(10), suminterarrival_bwd(11), mininterarrival_bwd(12), maxinterarrival_bwd(13)]
        pkt_formated = [0]*14
        key=(apkt[1],apkt[3],apkt[2],apkt[4],apkt[5])  #we just have the destination port. We make each apkt tuples unique because every apkt here is a unique flow.
        key_str = ",".join(map(str, key))
        current_timestamp = time.time()
        pkt_formated[0] = apkt[8]  #pkt counter fwd
        pkt_formated[1] = apkt[9]   #pkt counter bwd
        pkt_formated[4] = apkt[10]  #pkt fwd length
        pkt_formated[5] = apkt[11]   #pkt bwd length
        pkt_formated[7] = apkt[26]  #total fwd IAT
        pkt_formated[8] = apkt[30]  #fwd minIAT
        pkt_formated[9] = apkt[29] #fwd maxIAT
        pkt_formated[11] = apkt[31]  #total bwd iat
        pkt_formated[12] = apkt[35] #bwd min iat
        pkt_formated[13] =  apkt[34]#bwd max iat

        #key, key_str, pkt_str, cur_time
        res_tuples, res_values = self.MonitorFlowTables.insert2lru_1layer(key, key_str, pkt_formated, current_timestamp)
        #if res_tuples != None:
            #TODO: Uncomment later.
        #is_safe = self.check_apkt_flow_is_safe_AI(key, res_values)        
    
    def recv_pkts_from_switch(self, message):
        #numMsg = int(len(message)/self.perMsgLen)
        pkts = []
        safe_flows_2_switch = []
        
        for i in range(self.perMsgLen):
            key = tuple(message[i][:5])
            key_str = ",".join(map(str,key))
            if key in self.safe_flows:
                #safe flows which forgotten by switch. Send a msg back to switch
                safe_flows_2_switch.append(key)
                #self.safe_flows[key] = Decimal(self.traffic_flows[key][5])  #should use real time. But here, we simulate as the pcap. So we use the pcap's timestamp
                continue
            #Key is not a safe flow. Analyze the packet.
            #is_safe = self.process_apkt_from_switch_flowlevel(message[i])
            flow_type, ret_tuples = self.process_apkt_from_switch_pktlevel(message[i])
            if(flow_type == "BENIGN"):
                safe_flows_2_switch.append(ret_tuples)
                self.safe_flows[ret_tuples] = 1
            elif(len(flow_type) != 0):
                self.bad_flows_srcip[ret_tuples[0]][flow_type] += 1 
        return safe_flows_2_switch
        #print(self.traffic_flows)
    def print_traffic_flows(self):
        sum_pkts = 0
        for item, value in self.traffic_flows.items():
            sum_pkts += value[0]
        print("total packets: ", sum_pkts)
    
    """Below functions are For ML trainning"""

    def process_packets_with_relative_time(self, csv_files, output_file):
        """
        Reads packets from multiple CSV files, calculates the relative time difference from
        the first packet in each file, and writes them sequentially based on proximity to an output file.
        Args:
            csv_files (list): List of input CSV file paths.
            output_file (str): Path to the output CSV file.
        """
        # Open all CSV files and initialize readers
        csv_readers = [open(csv_file, "r") for csv_file in csv_files]
        readers = [csv.reader(reader) for reader in csv_readers]

        # Baselines for timestamps from the first packet of each file
        baselines = []
        next_packets = []
        train_pkt_counter = 0

        # Read the first packet from each file and use it as the baseline
        for file_index, reader in enumerate(readers):
            try:
                first_row = next(reader)
                baseline_timestamp = float(first_row[5])  # Column 6 is the timestamp
                baselines.append(baseline_timestamp)
                next_packets.append((first_row, reader))  # Initialize next_packets with the first row
            except StopIteration:
                # If the file is empty, skip it
                baselines.append(None)
                next_packets.append(None)

        # Open the output file for writing
        with open(output_file, "w", newline="") as outfile:
            writer = csv.writer(outfile)

            # Process packets based on relative time difference
            while any(next_packets):
                closest_packet = None
                closest_diff = float("inf")
                closest_file_index = -1

                # Compare the packet's timestamp in each file with the baseline
                for file_index, current_packet_info in enumerate(next_packets):
                    if current_packet_info is None:  # Skip None entries
                        continue

                    current_packet, reader = current_packet_info
                    if current_packet:
                        current_timestamp = float(current_packet[5])  # Column 6 is the timestamp
                        relative_diff = abs(current_timestamp - baselines[file_index])

                        # Find the packet closest to its baseline
                        if relative_diff < closest_diff:
                            closest_diff = relative_diff
                            closest_packet = current_packet
                            closest_file_index = file_index

                # Write the selected packet to the output file
                if closest_packet:
                    #writer.writerow(closest_packet)
                    res_str, res_values = self.process_apkt_from_switch_pktlevel_for_trainML(closest_packet)
                    if res_str != None:
                        writer.writerow(res_values)

                    # Attempt to read the next packet from the same file
                    try:
                        next_packet = next(next_packets[closest_file_index][1])
                        next_packets[closest_file_index] = (next_packet, next_packets[closest_file_index][1])
                    except StopIteration:
                        next_packets[closest_file_index] = None  # Mark file as finished
                    train_pkt_counter += 1
                    if train_pkt_counter >= 5:
                        sys.exit()

        # Close all file readers
        for reader in csv_readers:
            reader.close()

        print(f"Processed packets have been written to {output_file}")

    
    def train_ML(self, csv_files):
        outputfile = os.path.expanduser("~/sigcomm_pcap/merged_slowloris_stealth.csv")
        #read csv files
        self.process_packets_with_relative_time(csv_files, outputfile)
        """res_str, res_values = self.process_apkt_from_switch_pktlevel_for_trainML(line)
        if res_str != None:
            with open() as file:
                file.write()"""
        
    def process_apkt_from_switch_pktlevel_for_trainML(self, apkt):
        print("\nProcess apkt:", apkt)
        current_timestamp = Decimal(apkt[5])
        fwd = False
        #print(f"apkt[2]:{apkt[2]}, apkt[3]:{apkt[3]}")
        if(apkt[2] <= apkt[3]):
            key = tuple(apkt[:5])
            fwd = True
        else:
            key = (apkt[1], apkt[0], apkt[3], apkt[2], apkt[4])
            
        key_str = ",".join(map(str, key))
        pkt_formated = [0]*FT_value_size
        # Get the current timestamp.        eg. 1727382996.0074172
        #current_timestamp = time.time()    
        flags = self.get_flags(int(apkt[9]))  #tcp flags
        pkt_size = int(apkt[6])
        #flags = 0b111 #We just ignore flags now.
        apkt_is_safe = False

        # pkt_formated: [pkt fwd counter(0), pkt bwd counter(1), pkt fwd flags(2), pkt bwd flags(3),pkt fwd size/length(4), pkt bwd size/length(5),
        #  prevtimestamp_fwd(6), suminterarrival_fwd(7), mininterarrival_fwd(8), maxinterarrival_fwd(9), 
        #  prevtimestamp_bwd(10), suminterarrival_bwd(11), mininterarrival_bwd(12), maxinterarrival_bwd(13)]
        if fwd:
            pkt_formated = [1, 0, flags, 0, pkt_size, 0, current_timestamp, 0, float('inf'), float('-inf'), 0, 0, float('inf'), float('-inf'), apkt[-1]]
        else:
            pkt_formated = [0, 1, 0, flags, 0, pkt_size, 0, 0, float('inf'), float('-inf'), current_timestamp, 0, float('inf'), float('-inf'), apkt[-1]]
    
        #print("pkt_formated:", pkt_formated)
        res_str, res_values = self.MonitorFlowTables.insert2lru_1layer(key, key_str, pkt_formated, current_timestamp)
        self.MonitorFlowTables.print_tuples_values()
        return res_str, res_values
    
    
