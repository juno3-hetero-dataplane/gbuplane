#!/usr/bin/env python3
import sys
import os
import math
#from queries import *
#from queries import Config, AttackScan  # Explicitly import required classes
from queries.base_queries import Config, AttackScan  # Import Config and AttackScan
sys.path.append('../')

class Synflood:
    def __init__(self):
        # Define the order of fields in the packet
        #fields = ("srcip", "dstip", "sport", "dport", "proto")  
        keys = ["srcip","dstip","sport","dport"]
        #threshold = math.inf  #
        threshold = 25  #
        outputfile = os.path.expanduser("~/simulator_res/portscan.log")
        MFT_keys = ["srcip","dstip","dport"]
        
        self.conf = Config(keys, threshold, MFT_keys)        
        self.synflood = AttackScan(self.conf, outputfile)

"""#Example usage:
if __name__ == "__main__":
    #test, will be called in simulator
    port_scan_instance = PortScan() 
    # Example packet strings
    packets = [
        "192.168.1.1,192.168.1.2,1234,80,6",
        "192.168.1.1,192.168.1.2,1235,80,6",
        "192.168.1.1,192.168.1.3,1234,443,6",
        "192.168.1.1,192.168.1.2,1234,80,6",
    ]
    
    for packet_str in packets:
        port_scan_instance.portscan.send2scans(packet_str)
"""