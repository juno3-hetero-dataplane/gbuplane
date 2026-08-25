#!/usr/bin/env python3
from collections import defaultdict
import time
import os

class Config:
    def __init__(self, keys, threshold, add2mft_keys):
        fields = ("srcip", "dstip", "sport", "dport", "proto")  
        self.keys = keys
        self.threshold = threshold  
        self.pkt_fields = fields
        self.add2mft_keys = add2mft_keys
        
class AttackScan:
    def __init__(self, conf, outputfile):
        self.keys = conf.keys
        self.add2mft_keys = conf.add2mft_keys
        self.fields = conf.pkt_fields
        self.threshold = conf.threshold
        self.flowtable = defaultdict(int)
        self.attack_flows = []
        self.outputfile = outputfile
        self.save_period = 1  #save attack_flows > 1s
        self.prev_time = 0
        
    def print_flowtable(self):
        print(self.flowtable)
        
    def save_attack_flows(self, log_file="attack_flows.log"):
        """
        Saves the detected attack flows to a log file.
        """
        if self.attack_flows:
            with open(log_file, 'a') as f:
                for flow in self.attack_flows:
                    f.write(f"{flow}\n")
            #print(f"Saved {len(self.attack_flows)} attack flows to {log_file}")
            self.attack_flows.clear()  # Clear the list after saving
            
    
    def send2scans(self, packet_str):
        #flow_key: (srcip, dstip, srcport, dstport, proto)
        # Parse the packet string into a dictionary
        packet_parts = packet_str.split(",")
        packet = dict(zip(self.fields, packet_parts))
        # Extract the flow key as a tuple
        flow_key = tuple(packet[key] for key in self.keys)
        
        """flow_key_mft = ','.join(packet[key] for key in self.add2mft_keys)
        flow_key_mft += ',*' * (5 - len(self.add2mft_keys))
        print("in base_queries.py flow_key_mft:", flow_key_mft)"""
        self.flowtable[flow_key] += 1
        pattern_2mft = ""
        #print(packet[i])
        if self.flowtable[flow_key] >= self.threshold:
            self.attack_flows.append(flow_key)
            #flow_key_mft = tuple(packet[key] for key in self.add2mft_keys)
            #pattern_2mft = [("*" if field not in self.add2mft_keys else packet[self.fields[i]]) for i, field in enumerate(self.fields)]
            pattern_2mft = ",".join(
                ("*" if field not in self.add2mft_keys else packet[self.fields[i]]) 
                for i, field in enumerate(self.fields)
            )
            #save self.attack_flows to log file and empty self.attack_flows
            
        # Check if it's time to save attack flows
        cur_time = time.time()
        if cur_time - self.prev_time > self.save_period:
            self.save_attack_flows(self.outputfile)
            self.prev_time = cur_time
        return pattern_2mft if len(pattern_2mft)>0 else ""
#Example usage:
if __name__ == "__main__":
    keys = ("srcip", "dstip")
    #keys = ("srcip", "sport")
    packet_str = "192.168.1.1,192.168.1.2,1234,80,6"
    fields = ("srcip", "dstip", "sport", "dport", "proto")  # Define the order of fields in the packet
    
    outputfile = os.path.expanduser("~/simulator_res/portscan.log")
    #conf.keys = keys
    #conf.threshold = 100
    conf = Config(keys, fields, 10)        
    portscan = AttackScan(conf,outputfile)
    portscan.send2scans(packet_str)
    portscan.print_flowtable()
    print(portscan.attack_flows)
    