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
from itertools import cycle, islice

http_ports = [80, 8080, 8000]#443 is https

class LRU_Table:
    def __init__(self, LRU_Active=0, *ft_sizes, ft_depth):
        self.active = LRU_Active
        self.FT_sizes = ft_sizes
        self.value_size = 8
        self.FT_depth = ft_depth
        self.Ft_tuples = []
        self.Ft_values = []
        #Ft_tuples: srcip,dstip,srcport,dstport,protcol
        #Ft_values:pkt counter(0), pkt flags(1), pkt size(2),  prevtimestamp(3), sumtimeoffset(4), mintime(5), maxtime(6), longtimeCounter(7)}
        for i in range(self.FT_sizes):
            tuples = [[0] for _ in range(self.FT_sizes[i])]
            values = [[0]*self.value_size for _ in range(self.FT_sizes[i])]
            self.Ft_tuples.append(tuples)
            self.Ft_tuples.append(values)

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
        for i in range(len(self.FT_sizes)):
            print(self.Ft_tuples[i])
            print(self.Ft_values[i])

    def train_ML_model(self):
        #TODO: Train ML model
        return
    
    def is_in_entry_flow_removed(self, key, pkt_str):
        if(pkt_str in self.entry_flow_removed):
            return 1
        else:
            return 0

    #return [add_flag, key, pkt_str, value]
    def insert2lru_1layer(self, key, pkt_str):

        value_bytes = pkt_str.encode()
        sha256_hash = hashlib.sha256(value_bytes).hexdigest()
        crc32 = int(sha256_hash[:8], 16)
        
        if(pkt_str in self.entry_flow_removed):
            self.entry_flow_missed[pkt_str] = 1
            self.entry_missed += 1
        #else:
        #    self.entry_hit += 1
        index = crc32%self.FT_sizes[0]
        if self.Ft_tuples[0][index] == 0:
            self.Ft_tuples[0][index] = key
            #TODO: update Ft_values
            #self.Ft_values[0][index] = pkt_str
            self.entry_added += 1
        elif self.Ft_tuples[0][index] == key: #if pkt matches the entry in the first layer
            self.entry_hit += 1
            #TODO: update Ft_values
        else:  #loop the entries of all layers
            prev_tuples = self.Ft_tuples[0][index]
            prev_values = self.Ft_values[0][index]
            for i in range(1, self.FT_depth-1):
                index = crc32%self.FT_sizes[i]
                print("i:",i)
                if self.Ft_tuples[i][index] = key


class sNIC_Monitor:
    def __init__(self, active=1, NUMBER_pkts_monitored=7, perMsgLen=4):
        self.active = active
        self.NUMBER_pkts_monitored = NUMBER_pkts_monitored
        self.perMsgLen = perMsgLen
        self.in_safe_flows_time = 30  #Each flow can store in the safe_flows for 30seconds.
        self.in_traffic_flows_time = 2
        self.interarrival_time = 1   #seconds
        self.http_timethreshold = 2 #seconds
        self.ssh_timethreshold = 2   #seconds
        self.safescore_threshold = 0.8

        # Define the defaultdict
        self.traffic_flows = defaultdict(list)
        self.safe_flows = defaultdict(int)
        self.syn_attack = defaultdict(int)
        self.rst_attack = defaultdict(int)
        self.halfopen_attack = defaultdict(int)
        #self.safe_flows_size = 1000000000  #1billion ~1.5Billion.
        #traffic_flows: {5 tuples: pkt counter(0), pkt flags(1), pkt size(2),  prevtimestamp(3),
        #           sumtimeoffset(4), mintime(5), maxtime(6), longtimeCounter(7)}
        
    def add_2_safe_flows(self, pkt_tuple,cur_time):
        self.safe_flows[pkt_tuple] = Decimal(cur_time)

    def clear_expired_flows(self, cur_time):
        #Remove items which are in the dictionary for more than 30seconds..
        threshold_time = cur_time - self.in_safe_flows_time
        keys_to_remove = [key for key, value in safe_flows.items() if value >= threshold_time]
        for key in keys_to_remove:
            del safe_flows[key]

    def check_traffic_flows(self, cur_time):
        threshold_time = cur_time - self.in_traffic_flows_time
        for key,value in self.traffic_flows.items():
            if(key[2]==22 or key[3]==22):
                self.group_auth_connections(key, value)
            if(value[1]!=0b111):
                self.group_halfopen_flows(key, value)
            elif(value[4]/value[0] >= self.interarrival_time):
                self.group_slow_flows(key, value)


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

    def check_apkt_flow_is_safe_AI(self, key, one_traffic_flow):
        print(one_traffic_flow)
        # Example input data (replace with your actual data)
        # Flow IAT Max, Packet Length Mean, Label
        # 4951173,3525,DoS slowloris
        # input_data = [[feature1, feature2, feature3, ..., featureN]]
        #input_data = [[4951173,3525]]
        input_data = [[float(one_traffic_flow[4])/one_traffic_flow[0], float(one_traffic_flow[2])/one_traffic_flow[0]]]
        # Get the probability estimates for each class
        confidence_scores = rf.predict_proba(input_data)

        # For binary classification, confidence_scores will look like: [[0.3, 0.7]]
        # where 0.3 is the probability for class 0 and 0.7 is the probability for class 1

        print("Confidence scores for each class:", confidence_scores)

        # Predicted class based on the highest confidence score
        predicted_class = rf.predict(input_data)
        print("Predicted class:", predicted_class)
        # Find the index of the highest confidence score
        highest_confidence_index = confidence_scores[0].argmax()
        #print("Confidence scores for each class:", confidence_scores[0])
        print("Confidence scores for each class:", ", ".join(map(str, confidence_scores[0])))

        if(predicted_class == 'BENIGN' and highest_confidence_index >= self.safescore_threshold):
            return True
        return False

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
    #traffic_flows: {5 tuples: pkt counter(0), pkt flags(1), pkt size(2),  prevtimestamp(3),
    #           sumtimeoffset(4), mintime(5), maxtime(6)}
    def process_apkt_from_switch(self, apkt):
        key = tuple(apkt[:5])
        # Get the current timestamp.        eg. 1727382996.0074172
        #current_timestamp = time.time()
        current_timestamp = Decimal(apkt[5])
        
        flags = self.get_flags(int(apkt[9]))  #tcp flags
        apkt_is_safe = False
        if key in self.traffic_flows:
            pkt_flow = self.traffic_flows[key]
            #print(f"current_timestamp:{current_timestamp}, pkt_flow[3]:{pkt_flow[3]},pkt_flow[5,6]:{pkt_flow[5]},{float(pkt_flow[6])}")
            interarrival_time = current_timestamp - Decimal(pkt_flow[3])
            pkt_flow[1] |= flags
            pkt_flow[2] += int(apkt[6])  #pkt size
            pkt_flow[4] += interarrival_time #sum timeoffset
            pkt_flow[5] = min(Decimal(pkt_flow[5]), interarrival_time)
            pkt_flow[6] = max(Decimal(pkt_flow[6]), interarrival_time)
            pkt_flow[0] += 1  #pkt counter
            pkt_flow[3] = current_timestamp
            self.traffic_flows[key] = pkt_flow
            #print(f"interarrival_time:{interarrival_time}, pkt_flow[3]:{pkt_flow[3]},pkt_flow[5,6]:{pkt_flow[5]},{float(pkt_flow[6])}")
            apkt_flow_is_safe = self.check_apkt_flow_is_safe_AI(self.traffic_flows[key])
            if(apkt_flow_is_safe):
                self.add_2_safe_flows(key, current_timestamp)
            
        if key not in self.traffic_flows:
            self.traffic_flows[key]=[1, flags, int(apkt[6]), current_timestamp, 0, float('inf'), float('-inf')]
        return apkt_flow_is_safe

    def recv_pkts_from_switch(self, message):
        #numMsg = int(len(message)/self.perMsgLen)
        pkts = []
        safe_flows_2_switch = []
        
        for i in range(self.perMsgLen):
            key = tuple(message[i][:5])
            if key in self.safe_flows:
                #safe flows which forgotten by switch. Send a msg back to switch
                safe_flows_2_switch.append(key)
                self.safe_flows[key] = Decimal(self.traffic_flows[key][5])  #should use real time. But here, we simulate as the pcap. So we use the pcap's timestamp
            #Key is not a safe flow. Analyze the packet.
            is_safe = self.process_apkt_from_switch(message[i])
            if(is_safe):
                safe_flows_2_switch.append(key)
        return safe_flows_2_switch
        #print(self.traffic_flows)
    def print_traffic_flows(self):
        sum_pkts = 0
        for item, value in self.traffic_flows.items():
            sum_pkts += value[0]
        print("total packets: ", sum_pkts)

