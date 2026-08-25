#!/usr/bin/env python3
import sys
import os
#from queries import *
#from queries import Config, AttackScan  # Explicitly import required classes
from queries.base_queries import Config, AttackScan  # Import Config and AttackScan
sys.path.append('../')
#flowinfo
#flowid, flowinfo
class Slowloris:
    def __init__(self):
        # Define the order of fields in the packet
        #fields = ("srcip", "dstip", "sport", "dport", "proto")  
        keys = ("srcip", "dstip")
        threshold = 10
        outputfile = os.path.expanduser("~/simulator_res/slowloris.log")
        
        self.conf = Config(keys, threshold)        
        self.slowloris = AttackScan(self.conf, outputfile)

"""#Example usage:
if __name__ == "__main__":
    #test, will be called in simulator
    slowloris_instance = Slowloris()

    # Example packet strings
    packets = [
        "192.168.1.1,192.168.1.2,1234,80,6",
        "192.168.1.1,192.168.1.2,1235,80,6",
        "192.168.1.1,192.168.1.3,1234,443,6",
        "192.168.1.1,192.168.1.2,1234,80,6",
    ]
    
    for packet_str in packets:
        slowloris_instance.slowloris.send2scans(packet_str)
"""