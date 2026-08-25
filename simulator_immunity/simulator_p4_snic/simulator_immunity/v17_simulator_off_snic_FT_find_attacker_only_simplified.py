#!/usr/bin/env python3
'''
#This version simulates the switch and collect the number of packets, 
#group packets with counter, packet flags sent to snIC.
#In sNIC, collect counter, packet flags, timestamp,packet size.
'''
# -*- coding: utf-8 -*-
##Requirements:
#pip3 install scapy
#pip3 install bitarray
import socket
import sys
import struct
import csv
from collections import defaultdict
#from scapy.all import rdpcap, IP, TCP, UDP
from scapy.all import *
from scapy.all import rdpcap, IP, TCP, UDP, Raw
import MyBloomFilter as MyBloomFilter
# import MyBloomFilter_LRU as MyBloomFilter
import MyUnivmonSketch as MyUnivmonSketch
from SNIC_csv_find_attacker_only import *   #SNIC_csv_find_attacker_only

sys.path.append('../')
#from lfu_table import CRCHashTable_LFU

#sys.path.append('../mylib/crc64iso')
#from crc64iso.crc64iso import crc64
import binascii
from queue import PriorityQueue
import time
import cProfile
from scapy.all import PcapReader
import hashlib
import os
import csv
from itertools import cycle, islice
import glob
from queries.portscan import PortScan  # Import PortScan
#from zeek_scripts.zeek_scan_in_python_streaming_delay_per_conn_cuidi_corrected_2025 import ZeekScanDetector
from zeek_scripts.zeek_scan_live_detection_imc_icnp2026 import ScanDetector as ZeekScanDetector #improved for cicids
# from zeek_scripts.zeek_scan_live_detection_icnp2026 import ScanDetector as ZeekScanDetector
# from zeek_scripts.zeek_slowloris_in_python_streaming import HTTPStallingDetector
from zeek_scripts.zeek_slowloris_detection_imc import HTTPStallingDetector
from zeek_scripts.zeek_ssh_bruteforce_in_python_streaming_icnp2026 import SSHBruteForceDetector
from zeek_scripts.zeek_ftp_bruteforce_in_python_streaming_icnp2026 import FTPBruteForceDetector
from zeek_scripts.zeek_synflood_in_python_2025_optimized_5_14 import SynFloodDetector
import heapq
from datetime import datetime
import gc

#--------------You MAY need to change the name of result files and directories
NUMBER_pkts_monitored = 4
Filter_size = 2  #full size: 2 when fingerprint is 16. full size: 1 when fingerprint is 8. #500
#2/500 
file_suffix="log_obfs_snic_7pkts_16Filter_900pcaps"
result_dir = os.path.expanduser("/mnt/woodgrp/cuidi/icnp2026/immunity_res/")
result_dir_scanner = os.path.expanduser("/mnt/woodgrp/cuidi/icnp2026/immunity_res/zeekscanner")
#Basic Settings for SNIC and Switch
Batch_NUM_Pkts = 4
#Benign_label = "UNKNOWN"
Benign_label = "BENIGN"
Num_read_csv_duplicates = 1
pattern_pcaps = '*.csv'
benign_label_names = ['BENIGN', 'Incomplete']
ground_truth_label_name = 'attack_type'#detailed_flow_label
flow_model_label_name = 'immunity_flowmodel_label' #immunity_flowmodel_label, netbeacon_flowmodel_label
flow_model_labelscore_name = 'immunity_flowmodel_labelscore' #immunity_flowmodel_labelscore, netbeacon_flowmodel_labelscore
Use_Caida = False
Use_mawi1115 = False
Use_mawi1216 = False
Use_mawi20240317 = True
Use_mawi20140208 = False
Use_mawi2007 = False
Use_mawi2021 = False
Use_cicids = False
Sketch_Enable = False
Slowloris_ssh_enable = True
# if Sketch_Enable:
Threshold_Univmon = 39800
traffic_heavy_flows = defaultdict(int)

# for zeek_scan_script_imc.py class
ATTEMPT_TIMEOUT_S = 1          # time to wait for SYN-ACK before declaring failure (trace seconds)
WINDOW_EXPIRE_S   = 15 * 60    # not fully windowed for counts, but used to clear stale scanner entries
RECENT_TTL_S      = 60         # de-dup same (victim,dport) per scanner within this TTL (trace seconds)
SUPPRESS_S        = 60 * 60    # suppress re-detection of same scanner for this long
SCAN_THRESHOLD    = 25
KNOCK_THRESHOLD   = 20         # 4, 21:3. 22:2
CLEANUP_EVERY_N   = 100000

print("pattern_pcaps:",pattern_pcaps)
# 获取当前时间并格式化为字符串
timestamp_str = datetime.now().strftime("%Y-%m-%d_%H-%M-%S") #2025-05-13_15-42-01
print(timestamp_str)
#example
# filename = f"output_{timestamp_str}.log"#output_2025-05-13_15-42-01.log
#./check_filea_fileb.py -f1 ~/label_new_pcaps_kevin/Users/kevintu/Documents/Python/CICIDS/zeek_scan_results/zeek_scan_groundtruth_1115.csv -f2 ~/simulator_res3/v42_mawi1115_newzeekscan_immunity_zeekscan_result.csv
#~/label_new_pcaps_kevin/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/1115_only_tcp/chunks_latest_tested/
result_dir_scanner = result_dir_scanner+"_"+sys.argv[1]+timestamp_str
os.makedirs(result_dir_scanner, exist_ok=True)

Zeekscanner_outputfile_log = result_dir_scanner + "/newzeekscan_immunity_zeekscan_result.csv"
Zeek_slowloris_outputfile_log = result_dir_scanner + "/newzeekscan_immunity_zeek_slowloris_result.csv"
Zeek_ssh_bruteforce_outputfile_log = result_dir_scanner + "/newzeekscan_immunity_zeek_ssh_bruteforce_result.csv"
Zeek_ftp_bruteforce_outputfile_log = result_dir_scanner + "/newzeekscan_immunity_zeek_ftp_bruteforce_result.csv"
zeek_synflood_victimoutputfile_log = result_dir_scanner + "/newzeekscan_immunity_zeek_synflood_victim_result.csv"
zeek_synflood_victimflows_file_log = result_dir_scanner + "/newzeekscan_immunity_zeek_synflood_victim_flows_result.csv"

if Use_mawi1115:
    zeek_scan_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/1115_attacker_ip_scan_imc.csv"
    zeek_ssh_bruteforce_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/sshbruteforce_gt_forzeekonly.csv"
    zeek_ftp_bruteforce_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/ftpbruteforce_gt_forzeekonly.csv"
    zeek_slowloris_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/slowloris_gt_forzeekonly.csv"
elif Use_Caida:
    zeek_scan_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/caida_attacker_ip_scan_imc.csv"
    zeek_ssh_bruteforce_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/sshbruteforce_gt_forzeekonly.csv"
    zeek_ftp_bruteforce_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/ftpbruteforce_gt_forzeekonly.csv"
    zeek_slowloris_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/slowloris_gt_forzeekonly.csv"
elif Use_mawi1216:
    zeek_scan_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/1216_attacker_ip_scan_imc.csv"
    zeek_ssh_bruteforce_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/sshbruteforce_gt_forzeekonly.csv"
    zeek_ftp_bruteforce_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/ftpbruteforce_gt_forzeekonly.csv"
    zeek_slowloris_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/slowloris_gt_forzeekonly.csv"
elif Use_cicids:
    zeek_scan_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/attacker_ip_scan.csv"
    zeek_ssh_bruteforce_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/sshbruteforce_gt_forzeekonly.csv"
    zeek_ftp_bruteforce_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/ftpbruteforce_gt_forzeekonly.csv" 
    zeek_slowloris_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/slowloris_gt_forzeekonly.csv"
elif Use_mawi20240317:
    zeek_scan_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/20240317_attacker_ip_scan_icnp2026.csv"
    zeek_ssh_bruteforce_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/sshbruteforce_gt_forzeekonly.csv"
    zeek_ftp_bruteforce_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/ftpbruteforce_gt_forzeekonly.csv" 
    zeek_slowloris_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/slowloris_gt_forzeekonly.csv"
elif Use_mawi20140208:
    zeek_scan_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/2014020847_attacker_ip_scan_icnp2026.csv"
    zeek_ssh_bruteforce_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/sshbruteforce_gt_forzeekonly.csv"
    zeek_ftp_bruteforce_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/ftpbruteforce_gt_forzeekonly.csv" 
    zeek_slowloris_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/slowloris_gt_forzeekonly.csv"
elif Use_mawi2007:
    zeek_scan_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/2007_attacker_ip_scan_icnp2026.csv"
    zeek_ssh_bruteforce_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/sshbruteforce_gt_forzeekonly.csv"
    zeek_ftp_bruteforce_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/ftpbruteforce_gt_forzeekonly.csv" 
    zeek_slowloris_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/slowloris_gt_forzeekonly.csv"
elif Use_mawi2021:
    zeek_scan_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/20210222_attacker_ip_scan_icnp2026.csv"
    zeek_ssh_bruteforce_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/sshbruteforce_gt_forzeekonly.csv"
    zeek_ftp_bruteforce_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/ftpbruteforce_gt_forzeekonly.csv" 
    zeek_slowloris_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/simulator_imc_all/gt_mawi_caida_all/slowloris_gt_forzeekonly.csv"

#./check_filea_fileb.py -f1 /mnt/woodgrp/cuidi/label_new_pcaps_kevin/Users/kevintu/Documents/Python/CICIDS/zeek_scan_results/zeek_scan_groundtruth_1216.csv -f2 ~/simulator_res3/v41_mawi1216_newzeekscan_immunity_zeekscan_result.csv
"""#/mnt/woodgrp/cuidi/label_new_pcaps_kevin/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/1216_only_tcp/chunks_latest_tested/
Zeekscanner_outputfile_log = os.path.expanduser("~/simulator_res3/v41_mawi1216_newzeekscan_immunity_zeekscan_result.csv")
Zeek_slowloris_outputfile_log = os.path.expanduser("~/simulator_res3/v41_mawi1216_newzeekscan_immunity_zeek_slowloris_result.csv")
Zeek_ssh_bruteforce_outputfile_log = os.path.expanduser("~/simulator_res3/v41_mawi1216_newzeekscan_immunity_zeek_ssh_bruteforce_result.csv")


zeek_scan_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/label_new_pcaps_kevin/Users/kevintu/Documents/Python/CICIDS/zeek_scan_results/zeek_scan_groundtruth_1216.csv"
Zeek_benign_groundtru_ips_file = "/mnt/woodgrp/cuidi/label_new_pcaps_kevin/Users/kevintu/Documents/Python/CICIDS/1216_benign_ips.csv"#Those ips include benign pkts only
Zeek_malicious_ips_file = "/mnt/woodgrp/cuidi/label_new_pcaps_kevin/Users/kevintu/Documents/Python/CICIDS/1216_malicious_ips.csv" #Those ips include benign and malicious
"""

#./check_filea_fileb.py -f1 /mnt/woodgrp/cuidi/label_new_pcaps_kevin/caida_chunks/zeek_scan_groundtruth_caida.csv -f2 ~/simulator_res3/v40_immunity_zeekscanner_result_caida_newzeekscan.csv
"""Zeekscanner_outputfile_log = os.path.expanduser("~/simulator_res3/v40_immunity_zeekscanner_result_caida_newzeekscan.csv")
Zeek_slowloris_outputfile_log = os.path.expanduser("~/simulator_res3/v40_immunity_zeek_slowloris_result_caida_newzeekscan.csv")
Zeek_ssh_bruteforce_outputfile_log = os.path.expanduser("~/simulator_res3/v40_immunity_zeek_zeeh_ssh_bruteforce_result_caida_newzeekscan.csv")

zeek_scan_groundtruth_attackers_file = "/mnt/woodgrp/cuidi/label_new_pcaps_kevin/caida_chunks/zeek_scan_groundtruth_caida.csv"
Zeek_benign_groundtru_ips_file = "/mnt/woodgrp/cuidi/label_new_pcaps_kevin/caida_chunks/caida_benign_ips.csv"#Those ips include benign pkts only
Zeek_malicious_ips_file = "/mnt/woodgrp/cuidi/label_new_pcaps_kevin/caida_chunks/caida_malicious_ips.csv" #Those ips include benign and malicious"""


filename_countfreq=result_dir + file_suffix + "_cache_count_freq.csv"
#The following files are not useful now.
#filename_count_port_flow=result_dir + file_suffix + "_count_port_flow.csv"
filename_traffic_flows=result_dir + file_suffix + "_traffic_flows.csv" 
filename_debug=result_dir + file_suffix + "_debug.csv"

#Readonly a few packets and stop  #for test
num_pkts_readed_stop = math.inf
# num_pkts_readed_stop = 100000

traffic_flows = {}  # initialize an empty dictionary to store traffic flows
# ports_flow ={}
num_traffic_flows = 0
#duplicate in SNIC
"""Index_groundtruth_label = -1  #-3 in csv with ground truth only
Index_ML_label = -1   #-2 in csv with ground truth only
Index_ML_labelscore = -1  #-1 in csv with ground truth only"""
#CSV file excluding header, in real csv, the index is Index_tot_packets+7
Index_totl_pkts_csv = 24 
Index_totl_pkts = 17 #Index_totl_pkts_csv-7
Index_groundtruth_label_csv = 76  #-3 in final csv
Index_groundtruth_label = 69  #
Index_flow_dir = -1

#Index_ML_label_csv = 77   #-2 in final csv
Index_ML_label = 70   #-2 in final csv which is Index_flow_tree_label
Index_ML_labelscore_csv = -4  #-1 in final csv
Index_ML_labelscore = -4  #-1 in final csv
#Index_http_method_csv = -3
#Index_http_method = -3
Index_timestamp = 6

 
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
        print("Enter example: ./simulator_bf_snic_v7.py [result filename suffix] [csv files or directory]")
        sys.exit()

def get_pcapfiles_from_arg(input_dir):
    pcapfiles=[]
    #get all of csvfiles under ~/pcaps_csv/first_segments
    pcap_csv_dir=os.path.expanduser(input_dir) 
    # Pattern to match files. Example: '*.txt' for all text files
    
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
    #pcapfiles = pcapfiles[100:]
    #print(pcapfiles)
    print("+++len(pcapfiles):",len(pcapfiles))
    if(len(pcapfiles)==0):
        print("No files found! Check pattern_pcaps or input_dir!")
        sys.exit()
    return pcapfiles

def get_pcapfiles():
    pcapfiles=[]
    #get all of csvfiles under ~/pcaps_csv/first_segments
    pcap_csv_dir=os.path.expanduser("/mnt/woodgrp/cuidi/simulator_imc_all/pcaps_csv/first_segments") 
    # Pattern to match files. Example: '*.txt' for all text files
    pattern = '*_pcap.csv'
    # Construct the full pattern with the directory
    full_pattern = f"{pcap_csv_dir}/{pattern}"
    # Use glob to find files matching the pattern
    matching_files = glob.glob(full_pattern)
    files_with_times =  [(file, os.path.getmtime(file)) for file in matching_files]
    # Sort files by modification time, oldest first
    files_with_times.sort(key=lambda x: x[1])
    for f in files_with_times:
        #print("f[0]:",f[0])
        pcapfiles.append(str(f[0]))
    # Select the first 100 files (i.e., the 100 oldest files)
    pcapfiles = pcapfiles[:350]
    print("+++len(pcapfiles):",len(pcapfiles))
    return pcapfiles
#For a linklist table with ordering priority
#processed_ports = ["22", "443", "80", "8080"]
        
class Cuckoo_BF:
    def __init__(self, active, entry_size, width, depth):
        self.active = active
        self.entry_size = int(entry_size/Filter_size)        #524288
        
        self.width = width
        self.depth = depth
        self.cuckoo = MyBloomFilter.Cuckoo_BF_2width_2depth(self.entry_size, width, depth)
        self.flows_added = {}
        self.entry_added = 0
        self.falsepositive = 0
        self.falsepositive_flows = defaultdict(int)
        self.miss_flows = defaultdict(int)
        self.missed = 0
        self.bf_safe_entry = 0
        self.bf_safe_entry_flows = defaultdict(int)
    def add2cuckoo(self, key, pkt_str):
        self.cuckoo.add(pkt_str)
    def cuckoo_contains(self, key,pkt_str):
        return self.cuckoo.contains(pkt_str)

class Cuckoo_LOG_structure:
    def __init__(self, Cuckoo_LOG_Active=0, width=4, depth=2):
        self.active = Cuckoo_LOG_Active
        if self.active != 1:
            return
        #Each Cuckoo contains 2^19 cells,  and when there is colission, can evict to other 3 cells.
        #Store a key to the cell and the key is 8 bits.
        self.bf = Cuckoo_BF(1,524288,width,depth)  
        self.univmonSketch = MyUnivmonSketch.MyUnivmonSketch(rows=2, rowsize=32768, threshold=Threshold_Univmon)
        self.univmonSketch_heavyflows_counter = defaultdict(lambda: [0, 0])
        self.univmonSketch_only = MyUnivmonSketch.MyUnivmonSketch(rows=2, rowsize=32768, threshold=Threshold_Univmon)
        self.univmonSketch_only_heavyflows_counter = defaultdict(lambda: [0, 0])
        self.log_size = Batch_NUM_Pkts
        self.log_traffic_list = []
        self.bf_entry_hit = 0
        self.bf_entry_swap = 0
        self.log2nic_number = 0  #Store how many times log sent to sNIC.
        self.gt_benign_pkts = 0
        self.gt_suspicious_pkts = 0
        #self.snic_traffic_flows = defaultdict(int)
        self.snic_entry_monitored = 0
        self.snic_entry_monitored_safe = 0
        self.snic_entry_flows_monitored_safe = defaultdict(int)  #packets monitored and marked to BF only in Switch.
        self.snic_entry_incomplete = 0
        self.snic_entry_flows_incomplete = defaultdict(int)
        #for analyzing the ML impacts on the OFF
        self.pkts_bf_hitted_benign = 0
        self.pkts_bf_hitted_suspicious = 0
        #Malicious flow table
        #self.malicious_flow_table = Malicious_FT()  #we define it in SNIC_csv.py so that to avoid copy
        self.pkts_hitted_mft = 0     
        self.pkts_hitted_mft_correct = 0
        self.pkts_hitted_mft_wrong = 0
        self.pkts_hitted_mft_others = 0

        #analysis in OFF
        self.pkts_hitted_off_correct = 0
        self.pkts_hitted_off_wrong = 0

        
        #analysis in MST
        self.flows_completed_from_gt_attackers = defaultdict(int)
        self.pkts_completed_from_gt_attackers = 0
        self.pkts_synflood = 0
        
        self.complete_flows_in_mst_from_maliciousips = defaultdict(int)
        self.pkts_complete_flows_in_mst_from_maliciousips = 0
        self.complete_flows_in_mst_from_benignips = defaultdict(int)
        self.pkts_complete_flows_in_mst_from_benignips = 0
        # self.incomplete_flows_in_mst = defaultdict(int)
        self.incomplete_flows_in_mst_from_maliciousips = defaultdict(int)
        self.pkts_incomplete_flows_in_mst_from_maliciousips = 0
        self.incomplete_flows_in_mst_from_benignips = defaultdict(int)
        self.pkts_incomplete_flows_in_mst_from_benignips = 0
        self.unique_attack_flows = defaultdict(int)
        self.pkts_in_mst_in_snic = 0
        self.pkts_in_mst_in_off = 0

        #analysis in OFF
        self.complete_flows_in_off_from_maliciousips = defaultdict(int)
        self.pkts_complete_flows_in_off_from_maliciousips = 0
        self.complete_flows_in_off_from_benignips = defaultdict(int)
        self.pkts_complete_flows_in_off_from_benignips = 0
        self.incomplete_flows_in_off_from_maliciousips = defaultdict(int)
        self.pkts_incomplete_flows_in_off_from_maliciousips = 0
        self.incomplete_flows_in_off_from_benignips = defaultdict(int)
        self.pkts_incomplete_flows_in_off_from_benignips = 0


        #SmartNIC
        
        #self.snic_monitor = sNIC_Monitor(1, NUMBER_pkts_monitored, self.log_size, Sharedconfig)
        self.snic_monitor = sNIC_Monitor(1, NUMBER_pkts_monitored, self.log_size)
        # self.snic_monitor.load_ML_model('./flow_level_mawi.pkl')
        self.snic_monitor.init_error_log_file()
        #print("MonitorFlowTables print111")
        # self.attacker_lists = defaultdict(set)
        
        #self.malicious_zeek_table = set()        
        self.zeekscanner_outputfile = Zeekscanner_outputfile_log
        # self.zeek_scan_detector = ZeekScanDetector(self.zeekscanner_outputfile)#ZeekScanDetector(25, 20, 1, self.zeekscanner_outputfile)
        # self.zeek_scan_detector = ZeekScanDetector(self.zeekscanner_outputfile, 1, 900, 60, 3600, 25, 20)
        self.zeek_scan_detector = ZeekScanDetector(out_path=self.zeekscanner_outputfile,
            append=False,
            attempt_timeout_s=ATTEMPT_TIMEOUT_S,
            window_expire_s=WINDOW_EXPIRE_S,
            recent_ttl_s=RECENT_TTL_S,
            suppress_s=SUPPRESS_S,
            scan_threshold=SCAN_THRESHOLD,
            knock_threshold=KNOCK_THRESHOLD,
            debug_scanner=None,
            debug_flows_path=None,
        )
        self.zeek_slowloris_outputfile = Zeek_slowloris_outputfile_log
        self.zeek_slowloris = HTTPStallingDetector(10, 40, self.zeek_slowloris_outputfile)
        self.zeek_ssh_bruteforce_outputfile = Zeek_ssh_bruteforce_outputfile_log
        self.zeek_ssh_bruteforce = SSHBruteForceDetector(40, 30, 256, self.zeek_ssh_bruteforce_outputfile)
        self.zeek_ftp_bruteforce_outputfile = Zeek_ftp_bruteforce_outputfile_log
        self.zeek_ftp_bruteforce = FTPBruteForceDetector(40, 30, 256, self.zeek_ftp_bruteforce_outputfile)
        self.zeek_syn_victim_outputfile = zeek_synflood_victimoutputfile_log
        self.zeek_syn_victimflows_outputfile = zeek_synflood_victimflows_file_log
        #1216 SynFloodDetector(9,60), caida:SynFloodDetector(9,50), 1115:SynFloodDetector(9, 40)
        if Use_mawi1115:
            self.zeek_synflood_detector_2025 = SynFloodDetector(9, 40, self.zeek_syn_victim_outputfile, self.zeek_syn_victimflows_outputfile)
        elif Use_Caida:
            self.zeek_synflood_detector_2025 = SynFloodDetector(9, 50, self.zeek_syn_victim_outputfile, self.zeek_syn_victimflows_outputfile)
        else: # Use_mawi1216 or Use_cicids
            self.zeek_synflood_detector_2025 = SynFloodDetector(9, 60, self.zeek_syn_victim_outputfile, self.zeek_syn_victimflows_outputfile)
        self.zeek_groundtruth_ssh_attackers = set()
        self.zeek_groundtruth_ftp_attackers = set()
        self.zeek_groundtruth_scanner_attackers = set()
        self.zeek_groundtruth_slowloris_attackers = set()
        self.zeek_benign_pktsonly_ips = set()
        self.zeek_malicious_benign_ips = set()
        
        #print("len(zeek_groundtruth_attackers):", len(self.zeek_groundtruth_attackers))
        
    def is_in_MST(self, srcip_str, flowdir):
        #if (self.zeek_scan_detector.known_scanners!=None and (key[0] in self.zeek_scan_detector.known_scanners) or key[1] in self.zeek_scan_detector.known_scanners) or\
        """if (self.zeek_scan_detector.known_scanners!=None and (key[0] in self.zeek_scan_detector.known_scanners)) or\
            (self.zeek_slowloris.known_attackers != None and (key[0] in self.zeek_slowloris.known_attackers or key[1] in self.zeek_slowloris.known_attackers)) or\
                (self.zeek_ssh_bruteforce.known_attackers != None and (key[0] in self.zeek_ssh_bruteforce.known_attackers or key[1] in self.zeek_ssh_bruteforce.known_attackers)):
                    return True
        return False"""
        # print(srcip_str)
        srcip,_ = srcip_str.split(':')
        # print("srcip:", srcip)
        if self.zeek_scan_detector.detected_scanners != None and (srcip in self.zeek_scan_detector.detected_scanners):
            return True
        if self.zeek_ssh_bruteforce.known_attackers != None and (srcip in self.zeek_ssh_bruteforce.known_attackers):
            return True
        if self.zeek_ftp_bruteforce.known_attackers != None and (srcip in self.zeek_ftp_bruteforce.known_attackers):
            return True
        if self.zeek_slowloris.known_attackers != None and (srcip in self.zeek_slowloris.known_attackers):
            return True
        # if (self.zeek_scan_detector.known_scanners!=None and (srcip in self.zeek_scan_detector.known_scanners)) or \
        #     (self.zeek_slowloris.known_attackers != None and (srcip in self.zeek_slowloris.known_attackers)):
        #             return True
        return False
    def is_in_groundtruth(self, srcipstr, dstipstr):
        #if key[0] in self.zeek_groundtruth_scanner_attackers or key[1] in self.zeek_groundtruth_scanner_attackers or \
        """if key[0] in self.zeek_groundtruth_scanner_attackers or \
            key[0] in self.zeek_groundtruth_slowloris_attackers or key[1] in self.zeek_groundtruth_slowloris_attackers \
                or key[0] in self.zeek_groundtruth_ssh_attackers or key[1] in self.zeek_groundtruth_ssh_attackers:
                    return True
        return False       """
        # print(f"key[0]:{key[0]}, key[1]:{key[1]}")
        srcip, _ = srcipstr.split(':')
        dstip, _ = dstipstr.split(':')
        # print("self.zeek_groundtruth_scanner_attackers:", self.zeek_groundtruth_scanner_attackers)
        if srcip in self.zeek_groundtruth_scanner_attackers or dstip in self.zeek_groundtruth_scanner_attackers or\
            srcip in self.zeek_groundtruth_slowloris_attackers or dstip in self.zeek_groundtruth_slowloris_attackers or \
                srcip in self.zeek_groundtruth_ssh_attackers or dstip in self.zeek_groundtruth_ssh_attackers or \
                    srcip in self.zeek_groundtruth_ftp_attackers or dstip in self.zeek_groundtruth_ftp_attackers:
                    return True
        return False

    def add_pkt_2_cuckoo_log(self, key, pkt_info):
        pkt_str = ','.join(key)
        in_mst_flag = False
        #if the pkt in malicious_flow_table, drop it.        
        if pkt_info[Index_groundtruth_label_csv] == Benign_label:
            self.gt_benign_pkts += 1
        else:
            self.gt_suspicious_pkts += 1
        if self.is_in_MST(pkt_info[1], pkt_info[-1]):
            in_mst_flag = True
            self.pkts_hitted_mft += 1
            # if self.is_in_groundtruth(pkt_info[1], pkt_info[2]):
            #     self.pkts_hitted_mft_correct += 1
            #     # if(pkt_info[Index_groundtruth_label_csv-1] == 'Complete'):
            #     #     self.complete_flows_in_mst_from_maliciousips[pkt_str] += 1
            #     #     self.pkts_complete_flows_in_mst_from_maliciousips += 1
            #     # else:
            #     #     self.incomplete_flows_in_mst_from_maliciousips[pkt_str] += 1
            #     #     self.pkts_incomplete_flows_in_mst_from_maliciousips += 1
            # else:
            #     # if(pkt_info[Index_groundtruth_label_csv-1] == 'Complete'):
            #     #     self.complete_flows_in_mst_from_benignips[pkt_str] += 1
            #     #     self.pkts_complete_flows_in_mst_from_benignips += 1
            #     # else:
            #     #     self.incomplete_flows_in_mst_from_benignips[pkt_str] += 1
            #     #     self.pkts_incomplete_flows_in_mst_from_benignips += 1
            
            if pkt_info[Index_groundtruth_label_csv] == Benign_label:
                
                if self.is_in_groundtruth(pkt_info[1], pkt_info[2]):
                    self.pkts_hitted_mft_wrong += 1
            elif pkt_info[Index_groundtruth_label_csv] == "Incomplete":
                self.pkts_hitted_mft_others += 1
            else:
                self.pkts_hitted_mft_correct += 1
            return 0
            """elif key[0] in self.zeek_malicious_benign_ips or key[1] in self.zeek_malicious_benign_ips:
                self.pkts_hitted_mft_others += 1
            else:
                self.pkts_hitted_mft_wrong += 1
            return"""
        
        contain_res = self.bf.cuckoo_contains(key, pkt_str)
        # print("key:", key)
        # print("pkt_str:", pkt_str)
        # if(contain_res == 1):
        #     print("contain_res:", contain_res)
        #contain_res = 0: Not appeared in bf.
        #print(f"pkt_str in self.bf.flows_added:{pkt_str in self.bf.flows_added},contain_res:",contain_res)

        #Missed flow which was removed due to collision, add to flowtable for monitoring.
        # if(contain_res == 0 and pkt_str in self.bf.flows_added): 
        if(contain_res == 0):
            if self.bf.flows_added.get(pkt_str, 0) > 0:
                if(contain_res == 0):
                    self.bf.missed += 1            
            if in_mst_flag:
                self.pkts_in_mst_in_snic += 1
            add2bf_list = self.insert2sNIC(key, pkt_info)
            for a_key_str in add2bf_list:
                # if not self.is_in_MST(tuple(a_key_str), pkt_info[-1]):
                self.bf.add2cuckoo(tuple(a_key_str), a_key_str) 
                self.bf.entry_added += 1
                self.bf.flows_added[a_key_str] = 1
                #self.snic_entry_monitored_safe += traffic_flows[a_key]
                #self.snic_entry_flows_monitored_safe[a_pkt] += 1
        else:
            if in_mst_flag:
                self.pkts_in_mst_in_off += 1
            if(contain_res == 2):
                self.bf_entry_swap += 1
            self.bf_entry_hit += 1 

            # if self.is_in_groundtruth(pkt_info[1], pkt_info[2]):
            #     if(pkt_info[Index_groundtruth_label_csv-1] == 'Complete'):
            #         self.complete_flows_in_off_from_maliciousips[pkt_str] += 1
            #         self.pkts_complete_flows_in_off_from_maliciousips += 1
            #     else:
            #         self.incomplete_flows_in_off_from_maliciousips[pkt_str] += 1
            #         self.pkts_incomplete_flows_in_off_from_maliciousips += 1
            # else:
            #     if(pkt_info[Index_groundtruth_label_csv-1] == 'Complete'):
            #         self.complete_flows_in_off_from_benignips[pkt_str] += 1
            #         self.pkts_complete_flows_in_off_from_benignips += 1
            #     else:
            #         self.incomplete_flows_in_off_from_benignips[pkt_str] += 1
            #         self.pkts_incomplete_flows_in_off_from_benignips += 1

            if pkt_info[Index_groundtruth_label_csv] == Benign_label:
                self.pkts_hitted_off_correct += 1
            else:
                self.pkts_hitted_off_wrong += 1
        return contain_res
        # elif(contain_res == 1 and pkt_str in self.bf.flows_added):
        #     #Just forward out; copy it to the active bf.
        #     self.bf.entry_added += 1
        #     self.bf_entry_hit += 1 
        #     self.bf.flows_added[pkt_str] += 1
        #     #print(pkt_info)
        #     if pkt_info[Index_groundtruth_label_csv] == Benign_label:
        #         self.pkts_bf_hitted_benign += 1 #True positive
        #     else:
        #         self.pkts_bf_hitted_suspicious += 1 #True Positive missclassified malicious flows

        # elif(contain_res == 0 and pkt_str not in self.bf.flows_added): #New flow, add to sNIC for monitoring
        #     #self.bf.flows_added[pkt_str] += 1 #Do Add under insert2fts
        #     #add2bf_flag = self.insert2fts(key, pkt_str)
        #     add2bf_list = self.insert2sNIC(key, pkt_info)
        #     #print("222 add2bf_list:",add2bf_list)
        #     #print("2222 add2bf_list:", add2bf_list)
        #     for a_key_str in add2bf_list:
        #         # if not self.is_in_MST(tuple(a_key_str), pkt_info):                
        #         self.bf.flows_added[a_key_str] = 1
        #         self.bf.add2cuckoo(tuple(a_key_str), a_key_str) 
        #         #self.snic_entry_monitored_safe += traffic_flows[a_key]
        #         #self.snic_entry_flows_monitored_safe[a_pkt] += 1
        # elif(contain_res == 1 and pkt_str not in self.bf.flows_added):  #New flow but hit in the bf due to collision
        #     self.bf.falsepositive += 1
        #     self.bf.falsepositive_flows[pkt_str] += 1
            # """if pkt_str[Index_groundtruth_label] == Benign_label:
            #     self.pkts_bf_hitted_benign += 1
            # else:
            #     self.pkts_bf_hitted_suspicious += 1"""
        # return contain_res
    def insert2sNIC(self, key, pkt_info):
        """if self.is_in_MST(key):
            self.pkts_hitted_mft += 1
            #print("len(self.zeek_groundtruth_attackers):",len(self.zeek_groundtruth_attackers))
            if self.is_in_groundtruth(key):
                self.pkts_hitted_mft_correct += 1
            else:                
                #print("hit wrong:",key)
                self.pkts_hitted_mft_wrong += 1
            return []"""
        #print("insert2sNIC:",pkt_info)
        self.snic_entry_monitored += 1
        self.log_traffic_list.append(pkt_info)
        #print("log_traffic_list:",self.log_traffic_list)
        list_update2switch = []
        if(len(self.log_traffic_list)>= self.log_size):
            self.log2nic_number += 1
            #submit to sNIC.
            list_update2switch=self.snic_monitor.recv_pkts_from_switch(self.log_traffic_list)
            self.log_traffic_list = []
        return list_update2switch

#-------------Those for main functions-----------------
def check_create_output_folder(output_folder):
    # Check if the directory exists
    if not os.path.exists(output_folder):
        # If it doesn't exist, create it
        os.makedirs(output_folder)
def count_traffic_flows_ports_flow(packet_str):
    pkt = packet_str.split(",")
    if(len(pkt)<5):
        return

    # construct the 5-tuple key
    # key = (src_ip, dst_ip, src_port, dst_port, protocol)
    key = (pkt[0],pkt[1],pkt[2],pkt[3],pkt[4])
    if key in traffic_flows:
        # if it does, increment the count for this flow
        traffic_flows[key] += 1
    else:
        traffic_flows[key] = 1
    
    """if pkt[2] in ports_flow:
        ports_flow[pkt[2]] += 1
    else:
        ports_flow[pkt[2]] = 1
    if pkt[3] in ports_flow:
        ports_flow[pkt[3]] += 1
    else:
        ports_flow[pkt[3]] = 1"""

def get_packet_tuple_from_csv_old(pkt_str):
    #print("\ntimestamp:",pkt_str[0])
    #src_ip, dst_ip, src_port, dst_port, ip_proto, timestamp, packet_len, 0, 0, tcp_flags
    if(len(pkt_str)< 10):  #Only process TCP packets. UDP packets-> len(pkt_str)=9.
        return None, None
    # Convert integer to packed binary format
    src_ip_hex = int(pkt_str[0]).to_bytes(4, 'big')
    dst_ip_hex = int(pkt_str[1]).to_bytes(4, 'big')

    # Convert binary to dotted-quad format
    src_ip = socket.inet_ntoa(src_ip_hex)
    dst_ip = socket.inet_ntoa(dst_ip_hex)
    src_port = pkt_str[2]
    dst_port = pkt_str[3]
    protocol = pkt_str[4]
    if(pkt_str[4] == '6'):
        if(src_ip_hex < dst_ip_hex):
            pkt_tuples=src_ip + "," + dst_ip + "," + str(src_port) +"," + str(dst_port)+ ","  + protocol
            key = (src_ip,dst_ip,str(src_port),str(dst_port),protocol)
            return pkt_tuples, key
        else:
            pkt_tuples=dst_ip + "," + src_ip + "," + str(dst_port) +"," + str(src_port)+ ","  + protocol
            key = (dst_ip,src_ip,str(dst_port),str(src_port),protocol)
            #return dst_ip1 + "," + src_ip1 + "," + str(dst_port) +"," + str(src_port)+ ","  + protocol
            return pkt_tuples, key
    else:
        return None, None
    
"""def attach_dupid(pkt_str, flowid, dupid):
    pkt_str[0] = flowid
    pkt_str[1] = pkt_str[1] + '-' + dupid
    pkt_str[2] = pkt_str[2] + '-' + dupid
    return pkt_str"""
    
def get_packet_tuple_from_csv(pkt_str, dupid):
    #print("get_packet_tuple_from_csv pkt_str:",pkt_str)
    #print("\ntimestamp:",pkt_str[0])
    #src_ip, dst_ip, src_port, dst_port, ip_proto, timestamp, packet_len, 0, 0, tcp_flags
    if(len(pkt_str)< 10):  #Only process TCP packets. UDP packets-> len(pkt_str)=9.
        return None, None
    # Convert integer to packed binary format
    #src_ip_hex = int(pkt_str[0]).to_bytes(4, 'big')
    #dst_ip_hex = int(pkt_str[1]).to_bytes(4, 'big')

    # Convert binary to dotted-quad format
    #src_ip = socket.inet_ntoa(src_ip_hex)
    #dst_ip = socket.inet_ntoa(dst_ip_hex)
    flowid = pkt_str[0].split('-')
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

def get_packet_tuple(packet):
    if IP in packet:
        src_ip1 = packet[IP].src
        src_ip = socket.inet_aton(src_ip1).hex()
        dst_ip1 = packet[IP].dst
        dst_ip = socket.inet_aton(dst_ip1).hex()
        #print("src_ip:", src_ip)
        #print(src_ip, dst_ip)
        if TCP in packet:
            protocol = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            if(src_ip < dst_ip):
                pkt_tuples=src_ip1 + "," + dst_ip1 + "," + str(src_port) +"," + str(dst_port)+ ","  + protocol
                key = (src_ip1,dst_ip1,str(src_port),str(dst_port),protocol)
                #return src_ip1 + "," + dst_ip1 + "," + str(src_port) +"," + str(dst_port)+ ","  + protocol
            else:
                pkt_tuples=dst_ip1 + "," + src_ip1 + "," + str(dst_port) +"," + str(src_port)+ ","  + protocol
                key = (dst_ip1,src_ip1,str(dst_port),str(src_port),protocol)
                #return dst_ip1 + "," + src_ip1 + "," + str(dst_port) +"," + str(src_port)+ ","  + protocol
            return pkt_tuples, key
        else:
            return None, None

    else:
        return None, None


def read_zeek_groundtruth_attacker(gt_file):
    gt_file = os.path.expanduser(gt_file)
    zeek_scanner_attackers = set()
    
    # Open the CSV file and read its contents
    with open(gt_file, 'r') as csvfile:
        reader = csv.DictReader(csvfile)  # Read the file as a dictionary
        for row in reader:
            attacker_ip = row['attacker_ip']  # Extract the attacker_ip column
            if attacker_ip:  # Ensure it's not empty
                zeek_scanner_attackers.add(attacker_ip)

    # Output the set of attacker IPs
    print("# Attacker IPs:", len(zeek_scanner_attackers))
    return zeek_scanner_attackers

def init_empty_file(filename):
    with open(filename, "w") as file:
        file.write("")
def print_dict(readed_flowsnum, readed_actualflowsnum): 
    #print("print_dict filename_countfreq:",filename_countfreq)
    count_lessfreq = 0
    count_freq = 0
    """for key in traffic_flows:
        if traffic_flows[key] < 2:
            count_lessfreq += 1
        else:
            count_freq += 1"""
    if(cuckoo_log_4w2d.active == 1 and cuckoo_log_8w1d.active == 0):
        #snic_malicious_flow_num = cuckoo_log_4w2d.snic_monitor.snic_malicious_flow_table.count_trie()
        with open(filename_countfreq, "a+") as file:
            file.write(f"readed_flowsnum:{readed_flowsnum},readed_actualflowsnum:{readed_actualflowsnum},num_traffic_flows:{num_traffic_flows},,"
                       f"total_groundtruth_benign_pkts:{cuckoo_log_4w2d.gt_benign_pkts},total_groundtruth_suspicious_pkts:{cuckoo_log_4w2d.gt_suspicious_pkts},"
            f"bf_entry_hit:{cuckoo_log_4w2d.bf_entry_hit},entry_added:{cuckoo_log_4w2d.bf.entry_added},pkts_hitted_mft:{cuckoo_log_4w2d.pkts_hitted_mft},pkts_hitted_mft_correct:{cuckoo_log_4w2d.pkts_hitted_mft_correct},pkts_hitted_mft_wrong:{cuckoo_log_4w2d.pkts_hitted_mft_wrong},pkts_hitted_mft_others:{cuckoo_log_4w2d.pkts_hitted_mft_others},"
            f"pkts_bf_hitted_benign:{cuckoo_log_4w2d.pkts_bf_hitted_benign},pkts_bf_hitted_suspicious:{cuckoo_log_4w2d.pkts_bf_hitted_suspicious},,"
            f"bf_entry_hit:{cuckoo_log_4w2d.bf_entry_hit},bf_entry_swap:{cuckoo_log_4w2d.bf_entry_swap},entry_added:{cuckoo_log_4w2d.bf.entry_added},len_flows_added:{len(cuckoo_log_4w2d.bf.flows_added)},bf_missed:{cuckoo_log_4w2d.bf.missed},len_bf_miss_flows:{len(cuckoo_log_4w2d.bf.miss_flows)},falsepositive:{cuckoo_log_4w2d.bf.falsepositive},falsepositive_flows:{len(cuckoo_log_4w2d.bf.falsepositive_flows)},"
            f"bf_flows_added:{len(cuckoo_log_4w2d.bf.flows_added)},bf_falsepositive:{cuckoo_log_4w2d.bf.falsepositive},len(bf_falsepositive_flows):{len(cuckoo_log_4w2d.bf.falsepositive_flows)},bf_missed:{cuckoo_log_4w2d.bf.missed},len(bf_miss_flows):{len(cuckoo_log_4w2d.bf.miss_flows)},,"
            f"SNIC_LRU_missed_pkts:{cuckoo_log_4w2d.snic_monitor.MonitorFlowTables.entry_missed},SNIC_LRU_hitted_pkts:{cuckoo_log_4w2d.snic_monitor.MonitorFlowTables.entry_hit},,SNIC_LRU_added_pkts:{cuckoo_log_4w2d.snic_monitor.MonitorFlowTables.entry_added},"
            f"SNIC_LRU_2_ML_pkts:{cuckoo_log_4w2d.snic_monitor.MonitorFlowTables.entry_2_ml},lru_monitored_thres_pkts:{cuckoo_log_4w2d.snic_monitor.MonitorFlowTables.lru_monitored_thres_pkts},lru_monitored_evict_pkts:{cuckoo_log_4w2d.snic_monitor.MonitorFlowTables.lru_monitored_evict_pkts},"
            #f"num_malicious_flows:{snic_malicious_flow_num},"
            f"log2nic_number:{cuckoo_log_4w2d.log2nic_number},snic_entry_monitored:{cuckoo_log_4w2d.snic_entry_monitored},snic_entry_monitored_safe:{cuckoo_log_4w2d.snic_entry_monitored_safe},snic_entry_flows_monitored_safe:{len(cuckoo_log_4w2d.snic_entry_flows_monitored_safe)},snic_entry_incomplete:{cuckoo_log_4w2d.snic_entry_incomplete},len(snic_entry_flows_incomplete):{len(cuckoo_log_4w2d.snic_entry_flows_incomplete)},,"
            f"snic_monitored_pkts:{cuckoo_log_4w2d.snic_monitor.snic_monitored_pkts},snic_monitored_benign_gt_pkts:{cuckoo_log_4w2d.snic_monitor.snic_monitored_benign_gt_pkts},snic_monitored_suspicious_gt_pkts:{cuckoo_log_4w2d.snic_monitor.snic_monitored_suspicious_gt_pkts},snic_reappear_safe_flows_pkts:{cuckoo_log_4w2d.snic_monitor.snic_reappear_safe_flows_pkts},snic_benign_correct_score:{cuckoo_log_4w2d.snic_monitor.benign_correct_score},snic_total_benign_ml_withscore:{cuckoo_log_4w2d.snic_monitor.total_benign_ml_withscore},"
            f"snic_benign_correct_noscore:{cuckoo_log_4w2d.snic_monitor.benign_correct_noscore},snic_total_benign_ml_noscore:{cuckoo_log_4w2d.snic_monitor.total_benign_ml_noscore},snic_total_benign_groundtruth:{cuckoo_log_4w2d.snic_monitor.total_benign_groundtruth},"
            f"total_malicious_noscore:{cuckoo_log_4w2d.snic_monitor.total_malicious_noscore},truly_malicious_noscore:{cuckoo_log_4w2d.snic_monitor.truly_malicious_noscore},"
            f"num_flows_completed_from_gt_attackers:{len(cuckoo_log_4w2d.flows_completed_from_gt_attackers)},num_pkts_completed_from_gt_attackers:{cuckoo_log_4w2d.pkts_completed_from_gt_attackers},num_pkts_synflood_mst:{cuckoo_log_4w2d.pkts_synflood},"
            f"complete_flows_in_mst_from_maliciousips:{len(cuckoo_log_4w2d.complete_flows_in_mst_from_maliciousips)}, pkts_complete_flows_in_mst_from_maliciousips:{cuckoo_log_4w2d.pkts_complete_flows_in_mst_from_maliciousips},"
            f"complete_flows_in_mst_from_benignips:{len(cuckoo_log_4w2d.complete_flows_in_mst_from_benignips)},pkts_complete_flows_in_mst_from_benignips:{cuckoo_log_4w2d.pkts_complete_flows_in_mst_from_benignips},"
            f"incomplete_flows_in_mst_from_maliciousips:{len(cuckoo_log_4w2d.incomplete_flows_in_mst_from_maliciousips)},pkts_incomplete_flows_in_mst_from_maliciousips:{cuckoo_log_4w2d.pkts_incomplete_flows_in_mst_from_maliciousips},"
            f"incomplete_flows_in_mst_from_benignips:{len(cuckoo_log_4w2d.incomplete_flows_in_mst_from_benignips)},pkts_incomplete_flows_in_mst_from_benignips:{cuckoo_log_4w2d.pkts_incomplete_flows_in_mst_from_benignips},"
            f"pkts_in_mst_in_off:{cuckoo_log_4w2d.pkts_in_mst_in_off},pkts_in_mst_in_snic:{cuckoo_log_4w2d.pkts_in_mst_in_snic},"
            f"complete_flows_in_off_from_maliciousips:{len(cuckoo_log_4w2d.complete_flows_in_off_from_maliciousips)}, pkts_complete_flows_in_off_from_maliciousips:{cuckoo_log_4w2d.pkts_complete_flows_in_off_from_maliciousips},"
            f"complete_flows_in_off_from_benignips:{len(cuckoo_log_4w2d.complete_flows_in_off_from_benignips)},pkts_complete_flows_in_off_from_benignips:{cuckoo_log_4w2d.pkts_complete_flows_in_off_from_benignips},"
            f"incomplete_flows_in_off_from_maliciousips:{len(cuckoo_log_4w2d.incomplete_flows_in_off_from_maliciousips)},pkts_incomplete_flows_in_off_from_maliciousips:{cuckoo_log_4w2d.pkts_incomplete_flows_in_off_from_maliciousips},"
            f"incomplete_flows_in_off_from_benignips:{len(cuckoo_log_4w2d.incomplete_flows_in_off_from_benignips)},pkts_incomplete_flows_in_off_from_benignips:{cuckoo_log_4w2d.pkts_incomplete_flows_in_off_from_benignips},"
            f"pkts_in_mst_in_off:{cuckoo_log_4w2d.pkts_in_mst_in_off},pkts_in_mst_in_snic:{cuckoo_log_4w2d.pkts_in_mst_in_snic},"
            f"pkts_hitted_off_correct:{cuckoo_log_4w2d.pkts_hitted_off_correct},pkts_hitted_off_wrong:{cuckoo_log_4w2d.pkts_hitted_off_wrong},"
            #f"snic_stealthscan_ml_noscore:{cuckoo_log_4w2d.snic_monitor.stealthscan_ml_noscore},snic_synflood_ml_noscore:{cuckoo_log_4w2d.snic_monitor.synflood_ml_noscore},snic_otherlabels_ml_noscore:{cuckoo_log_4w2d.snic_monitor.otherlabels_ml_noscore}\n")
            f"\n")
            
def write_univmon_counter_to_file(counter_dict, outfile):
    with open(outfile, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["flow_id", "value1", "value2"])  # header

        for flowid, values in counter_dict.items():
            writer.writerow([flowid, values[0], values[1]])
#-----------------------main function-----------------------------

Cuckoo_LOG_Active = 1
Cuckoo_LOG_INActive = 0

cuckoo_log_8w1d = Cuckoo_LOG_structure(Cuckoo_LOG_INActive,8,1)
cuckoo_log_4w2d = Cuckoo_LOG_structure(Cuckoo_LOG_Active,4,2)
cuckoo_log_2w4d = Cuckoo_LOG_structure(Cuckoo_LOG_INActive,2,4)

# univmonSketch = MyUnivmonSketch(rows=5, rowsize=32768, hash_count=5, threashold=Threshold_Univmon)

cuckoo_log_4w2d.zeek_groundtruth_scanner_attackers = read_zeek_groundtruth_attacker(zeek_scan_groundtruth_attackers_file)
cuckoo_log_4w2d.zeek_groundtruth_ssh_attackers = read_zeek_groundtruth_attacker(zeek_ssh_bruteforce_groundtruth_attackers_file)
if os.path.exists(os.path.expanduser(zeek_ftp_bruteforce_groundtruth_attackers_file)):
    cuckoo_log_4w2d.zeek_groundtruth_ftp_attackers = read_zeek_groundtruth_attacker(zeek_ftp_bruteforce_groundtruth_attackers_file)
else:
    print(f"FTP groundtruth file not found, skipping: {zeek_ftp_bruteforce_groundtruth_attackers_file}")
cuckoo_log_4w2d.zeek_groundtruth_slowloris_attackers = read_zeek_groundtruth_attacker(zeek_slowloris_groundtruth_attackers_file)
# cuckoo_log_4w2d.zeek_malicious_benign_ips = read_zeek_groundtruth_attacker(Zeek_malicious_ips_file)
# cuckoo_log_4w2d.zeek_benign_pktsonly_ips = read_zeek_groundtruth_attacker(Zeek_benign_groundtru_ips_file)
#print("cuckoo groundtruth:", cuckoo_log_4w2d.zeek_groundtruth_attackers)
print("cuckoo groundtruth scanner attackers len:", len(cuckoo_log_4w2d.zeek_groundtruth_scanner_attackers))

# Loop through each packet in the pcap file
pkt_counter = 0
pkt_actual_counter = 0
flagnum = 1
def main_process_1packet(packet_str, dupid):
    global pkt_counter
    global pkt_actual_counter
    global flagnum
    global num_traffic_flows
    
    if(pkt_actual_counter/100000.0 == flagnum):
        #if(pkt_actual_counter>=1000000):
        print_dict(pkt_counter, pkt_actual_counter)
        flagnum += 1
        gc.collect()
        
    pkt_counter += 1
    #res,key = get_packet_tuple_from_csv(packet_str)
    
    res,key,packet_str = get_packet_tuple_from_csv(packet_str, dupid)
    
    #print(f"res:{res}, key:{key}")
    #res,key = get_packet_tuple(packet)
    if(res==None):
        return
    pkt_actual_counter += 1
    #count_traffic_flows_ports_flow(res)
    #store all packets to traffic_flows
    """if key in traffic_flows:
        # if it does, increment the count for this flow
        traffic_flows[key] += 1
    else:
        traffic_flows[key] = 1"""
    #for csv file only
    if packet_str[Index_totl_pkts_csv] == "1":
        num_traffic_flows += 1
        # traffic_flows[res] = packet_str[1]  #when the pkt is the first pkt, packet_str[1] is the src ip

    if cuckoo_log_4w2d.active == 1:
        if Sketch_Enable:
            mincounter = cuckoo_log_4w2d.univmonSketch_only.insert2sketch(res)
            if mincounter > 0:
                cuckoo_log_4w2d.univmonSketch_heavyflows_counter[res][0] = mincounter
                cuckoo_log_4w2d.univmonSketch_heavyflows_counter[res][1] = packet_str[Index_totl_pkts_csv]
        isinOFF = cuckoo_log_4w2d.add_pkt_2_cuckoo_log(key, packet_str)
        if isinOFF and Sketch_Enable:
            mincounter2 = cuckoo_log_4w2d.univmonSketch.insert2sketch(res)
            if mincounter2 > 0:
                cuckoo_log_4w2d.univmonSketch_only_heavyflows_counter[res][0] = mincounter2
                cuckoo_log_4w2d.univmonSketch_only_heavyflows_counter[res][1] = packet_str[Index_totl_pkts_csv]
        #cuckoo_log_2w4d.add_pkt_2_cuckoo_log(key, res)
        return isinOFF
def csv_reader(filename):
    #A generator function to read a CSV file line by line.
    with open(filename, newline='') as csvfile:
        reader = csv.reader(csvfile)
        for row in reader:
            #print("row:",row)
            yield row

def round_robin_readers(filenames):
    """Read lines round-robin style from multiple CSV files."""
    # Initialize readers (file iterators)
    readers = [csv_reader(filename) for filename in filenames]
    reader_cycle = cycle(readers)  # Cycle through readers
    total_lines = sum(1 for _ in open(filenames[0])) * len(filenames)
    
    for _ in range(total_lines):
        reader = next(reader_cycle, None)
        if reader is None:  # If there are no more readers, exit
            break
        try:
            yield next(reader)
        except StopIteration:
            # Remove the exhausted reader
            readers.remove(reader)
            # Re-initialize the cycle with remaining readers
            reader_cycle = cycle(readers)
            if not readers:  # If all readers are exhausted, exit
                break
"""def config_label_index(headers):
    #global INDEX_timestamp, Sharedconfig
    # Get the index of a specific column name
    column_name = 'timestamp'
    index_timestamp = headers.index(column_name)
    index_tot_packets = headers.index("tot_packets")
    #print(headers)
    index_gt_labels = headers.index("labels")
    index_ml_labels = headers.index("Predicted_Label")
    index_ml_scores = headers.index("Confidence_Score")
    index_http_method = headers.index("http_method")
    
    print(f"config_label_index++ Index_groundtruth_label:{index_gt_labels}, Index_ML_label:{index_ml_labels}, Index_ML_labelscore:{index_ml_scores}, \
        Index_tot_packets:{index_tot_packets}, index_http_method:{index_http_method}, index_timestamp:{index_timestamp}",)"""
def config_label_index(headers):
    #global Index_timestamp, Sharedconfig
    # Get the index of a specific column name
    column_name = 'timestamp'
    index_timestamp = headers.index(column_name)
    index_tot_packets = headers.index("tot_packets")
    #print(headers)
    
    index_gt_labels = headers.index(ground_truth_label_name)
    
    index_flow_model_labels = headers.index(flow_model_label_name) - len(headers)
    index_flow_model_labelscores = headers.index(flow_model_labelscore_name)  - len(headers)
    index_flow_dir = headers.index("flowid_dir") - len(headers)
    #index_http_method = headers.index("http_method")
    print(f"In v15 config_label_index++ Index_groundtruth_label:{index_gt_labels}, index_flow_model_labels:{index_flow_model_labels},\
       index_flow_model_labelscores:{index_flow_model_labelscores}, Index_tot_packets:{index_tot_packets}, index_timestamp:{index_timestamp}")
    
    global Index_totl_pkts_csv, Index_groundtruth_label, Index_flow_tree_label, Index_timestamp, Index_totl_pkts, Index_groundtruth_label_csv, Index_flow_dir
    Index_groundtruth_label_csv = index_gt_labels
    Index_totl_pkts_csv = index_tot_packets 
    #CSV file excluding header, in real csv, the index is Index_totl_pkts+7
    Index_totl_pkts = Index_totl_pkts_csv - 7
    Index_groundtruth_label = index_gt_labels
    Index_flow_tree_label = index_flow_model_labels
    Index_timestamp = index_timestamp
    Index_flow_dir = index_flow_dir
    cuckoo_log_4w2d.snic_monitor.config_label_index(Index_timestamp, Index_totl_pkts_csv, Index_groundtruth_label, Index_flow_tree_label, index_flow_model_labelscores,index_flow_dir,len(headers))
    #sys.exit()

def read_csv_files_sequentially(csv_files):
    """Read lines from multiple CSV files sequentially, skipping the header row."""
    csv_files.sort(key=lambda x: int("".join(filter(str.isdigit, x))))  # Extract numeric part for sorting
    #print(csv_files)
    for file in csv_files:
        with open(file, 'r') as f:
            reader = csv.reader(f)
            headers = next(reader)  # Skip the header row
            for row in reader:
                line_dict = dict(zip(headers, row))  # Map headers to values
                yield row, line_dict

def merge_extra_columns(line, num_columns, merge_start_index):
    if len(line) <= num_columns:
        return line  # nothing to merge

    # Number of values to merge
    num_to_merge = len(line) - num_columns + 1

    # Merge the target range
    merged_part = ",".join(line[merge_start_index:merge_start_index + num_to_merge])

    # Construct the new list
    return (
        line[:merge_start_index] +
        [merged_part] +
        line[merge_start_index + num_to_merge:]
    )

    # Example usage
    line = ['1', '2', '3', '4', '5']
    num_columns = 3
    merge_start_index = 1
    result = merge_extra_columns(line, num_columns, merge_start_index)
    print(result)  # ['1', '2,3,4', '5']
    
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

        # Align all input files to a single monotonic trace clock. Each row's
        # timestamp is rewritten to common_base + (raw_ts - file_start_time),
        # so downstream time-window logic (ZeekScanDetector, Slowloris, SSH
        # bruteforce, etc.) sees consistent deltas across files even when the
        # original captures live in completely different epochs.
        common_base = min((t for t in start_times if t is not None), default=0.0)

        # Initialize heap with (timestamp_diff, file_index)
        heap = [
            (float(line[Index_timestamp]) - start_times[idx], idx)
            for idx, line in enumerate(current_lines) if line
        ]
        heapq.heapify(heap)

        print(f"+++++++Index_flow_tree_label: {Index_flow_tree_label}")

        # Round-robin merge loop
        while heap:
            rel_ts, file_index = heapq.heappop(heap)
            line = current_lines[file_index]
            line[Index_timestamp] = str(int(common_base + rel_ts))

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
    num_columns = len(headerlist)
    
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
    #print(f"+++++++Index_flow_tree_label:{Index_flow_tree_label}")
    # Yield rows based on time difference order
    while heap:
        _, file_index = heapq.heappop(heap)
        line = current_lines[file_index] #line is already an array
        if(len(line) > num_columns):
            line = merge_extra_columns(line, num_columns, Index_groundtruth_label)
            #print("after merging:", line)
            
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
def open_with_header(path, header_cols):
    exists = os.path.exists(path)
    f = open(path, 'a', encoding='utf-8', newline='')
    if (not exists) or os.stat(path).st_size == 0:
        csv.writer(f).writerow(header_cols)
        f.flush()
    return f

def save_2_files(scanners, attack_type, outfile):
    with open(outfile, "a") as f:
        for ip in scanners:
            f.write(f"{attack_type},{ip}\n")

def main_readpcap_csv():
    global filename_countfreq, Zeekscanner_outputfile_log, Zeek_slowloris_outputfile_log, Zeek_ssh_bruteforce_outputfile_log
    check_create_output_folder(result_dir)
    file_suffix, pcapfiles=parse_argvs(sys.argv)
    file_suffix = file_suffix+"_"+timestamp_str
    print(pcapfiles)

    filename_countfreq = result_dir + file_suffix + "_" + str(Num_read_csv_duplicates) + "duplicates" + "_filtersize" + str(Filter_size) + "_immunity_res.csv"
    attack_file = result_dir + file_suffix + "_" + str(Num_read_csv_duplicates) + "duplicates" + "_filtersize" + str(Filter_size) + "_immunity_attackers_list.csv"
    heavy_flows_file = result_dir + file_suffix + "_" + str(Num_read_csv_duplicates) + "duplicates" + "_filtersize" + str(Filter_size) + "_immunity_heavy_flows.csv"
    heavy_flows_file2 = result_dir + file_suffix + "_" + str(Num_read_csv_duplicates) + "duplicates" + "_filtersize" + str(Filter_size) + "_immunity_heavy_flows_sketchonly.csv"
    heavy_flows_file_counter_file = result_dir + file_suffix + "_" + str(Num_read_csv_duplicates) + "duplicates" + "_filtersize" + str(Filter_size) + "_immunity_heavy_flows_counter.csv"
    heavy_flows_file2_counter_file = result_dir + file_suffix + "_" + str(Num_read_csv_duplicates) + "duplicates" + "_filtersize" + str(Filter_size) + "_immunity_heavy_flows_sketchonly_counter.csv"


    print("*********OUTPUT File(use extract_simulator_res.py):",filename_countfreq)
    print("*********OUTPUT Attacker File:",attack_file)
    init_empty_file(filename_countfreq)
    start_time = time.time()
    global pkt_counter
    global pkt_actual_counter
    
    #Read csv files in round robin style. The csv format in each line: [timestamp, srcip, dstip, srcport, dstport, proto]
    """for row,row_dict,fileid in round_robin_readers_by_timestamp(pcapfiles):
        #print(row)
        if (len(row) == 0 or not row[3].isdigit()):
            continue     
        for dupid in range(Num_read_csv_duplicates):
            #if http_method is GET, we won't add it to OFF.   
            #print("+++++++++++++row:",row)
            main_process_1packet(row.copy(), dupid)
            if pkt_actual_counter >= num_pkts_readed_stop:   #break
                break
    #Write attacklist to csv
    # Suppose your dictionary is called my_dict
    with open(attack_file, 'w', newline='') as csvfile_attacker:
        print(f"+++++++++++Start saving attack list to {attack_file}")
        writer = csv.writer(csvfile_attacker)
        # Write header (optional)
        writer.writerow(['srcip', 'dstip', 'srcport', 'dstport', 'proto','fileid', 'attack_type', 'count'])
        
        # Write each key-value pair
        for flow_id, value in cuckoo_log_4w2d.snic_monitor.attacker_lists.items():
            srcip, dstip, srcport, dstport, proto = flow_id.split(",")
            for attack_type in value:
                writer.writerow([srcip, dstip, srcport, dstport, proto, fileid, attack_type])"""
    with open(attack_file, 'w', newline='') as csvfile_attacker:
            print(f"+++++++++++Start saving attack list to {attack_file}")
            writer = csv.writer(csvfile_attacker)
            # Write header (optional)
            writer.writerow(['srcip', 'dstip', 'srcport', 'dstport', 'proto', 'flowdir', 'attack_type'])
    #use zeek
    # with open(cuckoo_log_4w2d.zeek_slowloris_outputfile, "w") as slowloris_file, \
    #     open(cuckoo_log_4w2d.zeekscanner_outputfile, "w") as zeekscanner_file, \
    #     open(cuckoo_log_4w2d.zeek_ssh_bruteforce_outputfile, "w") as zeek_ssh_file,\
    #     open(cuckoo_log_4w2d.zeek_syn_victim_outputfile, 'w') as syn_victim_file,\
    #     open(cuckoo_log_4w2d.zeek_syn_victimflows_outputfile, 'w') as syn_victimflows_file:
    #     zeekscanner_file.write("type,attacker_ip,timestamp,additional_info\n")
    #     slowloris_file.write("type,attacker_ip,scanned_ports,victim_ips\n")
    #     zeek_ssh_file.write("type,attacker_ip,timestamp,additional_info\n")
    # Open all files manually (stay open until you close them)
    slowloris_file       = open(cuckoo_log_4w2d.zeek_slowloris_outputfile,       'w', encoding='utf-8', newline='')
    zeekscanner_file     = open(cuckoo_log_4w2d.zeekscanner_outputfile,          'w', encoding='utf-8', newline='')
    zeek_ssh_file        = open(cuckoo_log_4w2d.zeek_ssh_bruteforce_outputfile,  'w', encoding='utf-8', newline='')
    zeek_ftp_file        = open(cuckoo_log_4w2d.zeek_ftp_bruteforce_outputfile,  'w', encoding='utf-8', newline='')
    syn_victim_file      = open(cuckoo_log_4w2d.zeek_syn_victim_outputfile,      'w', encoding='utf-8', newline='')
    syn_victimflows_file = open(cuckoo_log_4w2d.zeek_syn_victimflows_outputfile, 'w', encoding='utf-8', newline='')
    last_time = None
    last_ts = None
    try:
        # headers (only if you want them)
        zeekscanner_file.write("type,attacker_ip,timestamp,additional_info\n")
        slowloris_file.write("type,attacker_ip,scanned_ports,victim_ips\n")
        zeek_ssh_file.write("type,attacker_ip,timestamp,additional_info\n")
        zeek_ftp_file.write("type,attacker_ip,timestamp,additional_info\n")
        zeekscanner_file.close()
        slowloris_file.close()

        # syn_victim_file.write("...your header...\n")
        # syn_victimflows_file.write("...your header...\n")
        # slowloris_file.flush(); zeekscanner_file.flush();
        zeek_ssh_file.flush()
        zeek_ftp_file.flush()
        
        # similarly for the others
        for row,row_dict,fileid in round_robin_readers_by_timestamp_faster(pcapfiles):
            if (len(row) == 0 or not row[3].isdigit()):
                continue     
            for dupid in range(Num_read_csv_duplicates):
                #if http_method is GET, we won't add it to OFF.   
                isinOFF = main_process_1packet(row.copy(), dupid)
                if(isinOFF!=0 and row_dict['src_port'] != '21' and row_dict['dst_port'] != '21' and row_dict['src_port'] != '21' and row_dict['dst_port'] != '21'):
                    continue
                
                # if(isinOFF==1 and row_dict['http_method'] == 'None' and row_dict['http_status_msg'] == 'None'):
                #     continue
                # if(isinOFF!=0):
                #     continue
                if dupid == Num_read_csv_duplicates - 1:
                    ns = int(row_dict["timestamp"])
                    last_time = datetime.fromtimestamp(ns // 1_000_000_000) + timedelta(
                        microseconds=(ns % 1_000_000_000) // 1000
                    )
                    raw = float(row_dict["timestamp"])
                    ts = raw / 1e9 if raw > 1e12 else raw
                    last_ts = ts if last_ts is None else max(last_ts, ts)
                    cuckoo_log_4w2d.zeek_scan_detector.handle_row(row_dict, int(pkt_actual_counter/Num_read_csv_duplicates))
                    # add scripts compontents here, zeek scripts
                    if Slowloris_ssh_enable:
                        cuckoo_log_4w2d.zeek_slowloris.detect_http_stalling(row_dict)
                        cuckoo_log_4w2d.zeek_ssh_bruteforce.process_row(row_dict,zeek_ssh_file)
                        cuckoo_log_4w2d.zeek_ftp_bruteforce.process_row(row_dict,zeek_ftp_file)
                        # cuckoo_log_4w2d.zeek_synflood_detector_2025.process_row(row_dict)
            if(len(cuckoo_log_4w2d.snic_monitor.attacker_lists) >= 200000):
                print("pkt_actual_counter:", pkt_actual_counter)
                # with open(attack_file, 'a+', newline='') as csvfile_attacker:
                #     writer = csv.writer(csvfile_attacker)
                #     writer.writerows(cuckoo_log_4w2d.snic_monitor.attacker_lists)  # write all rows at once
                    # print(cuckoo_log_4w2d.snic_monitor.attacker_lists[0])
                cuckoo_log_4w2d.snic_monitor.attacker_lists = []
                cuckoo_log_4w2d.snic_monitor.attacker_lists.clear()
            if pkt_actual_counter >= num_pkts_readed_stop:   #break
                    break
                    
        if(len(cuckoo_log_4w2d.snic_monitor.attacker_lists) > 0):
            print("end pkt_actual_counter:", pkt_actual_counter)
            with open(attack_file, 'a+', newline='') as csvfile_attacker:
                writer = csv.writer(csvfile_attacker)
                writer.writerows(cuckoo_log_4w2d.snic_monitor.attacker_lists)  # write all rows at once
                cuckoo_log_4w2d.snic_monitor.attacker_lists = []
                cuckoo_log_4w2d.snic_monitor.attacker_lists.clear()
        cuckoo_log_4w2d.zeek_synflood_detector_2025.finalize_detection()
        # cuckoo_log_4w2d.zeek_slowloris.sweep_flows(last_time + cuckoo_log_4w2d.zeek_slowloris.TOO_MUCH_CLIENT_DELAY)
        cuckoo_log_4w2d.zeek_scan_detector._cleanup(last_ts + cuckoo_log_4w2d.zeek_scan_detector.attempt_timeout_s + 1)
    finally:
        # save_2_files(cuckoo_log_4w2d.zeek_scan_detector.detected_scanners, "Scan", cuckoo_log_4w2d.zeekscanner_outputfile)
        # Close when YOU decide you’re done
        
        zeekscanner_file.close()
        zeek_ssh_file.close()
        zeek_ftp_file.close()
        syn_victim_file.close()
        syn_victimflows_file.close()
        
        # Save heavy flows into a file
        if Sketch_Enable:
            with open(heavy_flows_file, 'w', newline='') as heavy_flows_f:
                writer = csv.writer(heavy_flows_f)
                writer.writerow(["flowid"])
                # get_heavylist_reset_sketch_table is actually getting the heavy flows from the sketch
                heavy_srcips = cuckoo_log_4w2d.univmonSketch.get_heavylist_reset_sketch_table()
                for ip in heavy_srcips:
                    writer.writerow([ip])
            with open(heavy_flows_file2, 'w', newline='') as heavy_flows_f:
                writer = csv.writer(heavy_flows_f)
                writer.writerow(["flowid"])
                heavy_srcips = cuckoo_log_4w2d.univmonSketch_only.get_heavylist_reset_sketch_table()
                for ip in heavy_srcips:
                    writer.writerow([ip])
            write_univmon_counter_to_file(cuckoo_log_4w2d.univmonSketch_heavyflows_counter, heavy_flows_file_counter_file)
            write_univmon_counter_to_file(cuckoo_log_4w2d.univmonSketch_only_heavyflows_counter, heavy_flows_file2_counter_file)
    #Write attacklist to csv
    # Suppose your dictionary is called my_dict
    # with open(attack_file, 'w', newline='') as csvfile_attacker:
    #     print(f"+++++++++++Start saving attack list to {attack_file}")
    #     writer = csv.writer(csvfile_attacker)
    #     # Write header (optional)
    #     writer.writerow(['srcip', 'dstip', 'srcport', 'dstport', 'proto', 'fileid', 'attack_type'])
        
        # Write each key-value pair
        # for flow_id, value in cuckoo_log_4w2d.snic_monitor.attacker_lists.items():
        #     srcip, dstip, srcport, dstport, proto, flowdir = flow_id.split(",")
        #     if(flowdir == '1'):
        #         for attack_type in value:
        #             writer.writerow([srcip, dstip, srcport, dstport, proto, fileid, attack_type])
        #     else:
        #         for attack_type in value:
        #             writer.writerow([dstip, srcip, dstport, srcport, proto, fileid, attack_type])
    
    if(pkt_actual_counter%100000.0 != 0):
        print_dict(pkt_counter, pkt_actual_counter)
        gc.collect()
    # Record the end time
    end_time = time.time()

    # Calculate the total time taken
    total_time = end_time - start_time

    print(f"Total time taken: {total_time} seconds")

main_readpcap_csv()
"""def main_readpcap():
    start_time = time.time()
    global pkt_counter
    global pkt_actual_counter
    print("bf_table.active:",bf_table.active)
    init_output_file()
    

    # Assuming pcapfiles is a list of filenames
    iterators = [PcapReader(pcapfile) for pcapfile in pcapfiles]

    #for i in range(len(pcapfiles)):
    #    for packet in PcapReader(pcapfiles[i]):
    try:
        while True:
            for pcap_iter in iterators:    
                packet = next(pcap_iter, None)
                if packet is not None:
                    main_process_1packet(packet)
                else:
                    # This handles the case where one file is shorter than the others
                    iterators.remove(pcap_iter)
            #if(pkt_actual_counter >= 3):
            #    break
            if not iterators:
                break
    except StopIteration:
        pass
    if(pkt_counter%10000 != 0):
        print_dict(pkt_counter, pkt_actual_counter) #Write to count_freq.csv
    output_traffic_flows_2_file()
    output_port_flow_distribution()

    # Record the end time
    end_time = time.time()

    # Calculate the total time taken
    total_time = end_time - start_time

    print(f"Total time taken: {total_time} seconds")
main_readpcap()"""
#cProfile.run('main_readpcap()')
     
