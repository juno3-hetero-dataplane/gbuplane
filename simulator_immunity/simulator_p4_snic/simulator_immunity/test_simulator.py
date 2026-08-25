#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import sys
import time
import os
import csv
from itertools import cycle, islice
import socket

from SNIC_csv import *
sys.path.append('../')
log_filename = os.path.expanduser("~/simulator_res/")

#Basic Settings for SNIC and Switch
Batch_NUM_Pkts = 4
# Loop through each packet in the pcap file
pkt_counter = 0
pkt_actual_counter = 0
flagnum = 1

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
        print("Enter example: ./test_simulator.py [result filename suffix] [csv files or directory]")
        print("eg. ./test_simulator.py tmp ~/bidir_pcap_csv/20240418-181500.dirb.anon_pcap_segment_1_pcap.csv")
        sys.exit()

def get_pcapfiles_from_arg(input_dir):
    pcapfiles=[]
    #get all of csvfiles under ~/pcaps_csv/first_segments
    pcap_csv_dir=os.path.expanduser(input_dir) 
    # Pattern to match files. Example: '*.txt' for all text files
    pattern = '*.csv'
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
        #break
    # Select the first 100 files (i.e., the 100 oldest files)
    #pcapfiles = pcapfiles[100:]
    #print(pcapfiles)
    print("+++len(pcapfiles):",len(pcapfiles))
    #sys.exit()
    return pcapfiles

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

def get_packet_tuple_from_csv(pkt_str):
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

#-----------------Main function-----------------------#
def init_log_file(log_file):
    with open(log_file, "w") as f:
        f.write("pkts_counter,pkts_actual_counter,snic_monitored_pkts,snic_reappear_safe_flows_pkts,benign_correct,benign_ml,benign_gt\n")
        
def print_dict(pkts_counter, pkts_actual_counter):
    #print(readed_flowsnum, readed_actualflowsnum)
    with open(log_filename, "a+") as f:
        #f.write(f"{pkts_counter},{pkts_actual_counter},{snic_monitor.snic_monitored_pkts},{snic_monitor.snic_reappear_safe_flows_pkts},{snic_monitor.benign_correct},"
        #        f"{snic_monitor.total_benign_ml},{snic_monitor.total_benign_groundtruth}\n")
        with open(log_filename, "a+") as file:
            file.write(f"{pkts_counter},{pkts_actual_counter},"
            f"{snic_monitor.snic_monitored_pkts},{snic_monitor.snic_reappear_safe_flows_pkts},{snic_monitor.benign_correct_score},{snic_monitor.total_benign_ml_withscore},"
            f"{snic_monitor.benign_correct_noscore},{snic_monitor.total_benign_ml_noscore},{snic_monitor.total_benign_groundtruth},"
            f"{snic_monitor.stealthscan_ml_noscore},{snic_monitor.synflood_ml_noscore},{snic_monitor.otherlabels_ml_noscore}\n")
#trainfiles = []
#trainfiles.append(os.path.expanduser("~/sigcomm_pcap/csvfiles/slowloris_only.csv"))
#trainfiles.append(os.path.expanduser("~/sigcomm_pcap/csvfiles/stealthscan_only.csv"))
#trained_ML_pkl = os.path.expanduser("./flow_level_mawi.pkl")
snic_monitor = sNIC_Monitor(1, 7, Batch_NUM_Pkts)
print("MonitorFlowTables print")
snic_monitor.MonitorFlowTables.print_tuples_values()
snic_monitor.load_ML_model('./flow_level_mawi.pkl')
snic_monitor.init_error_log_file()
switch_safe_flows = {}
#snic_monitor.train_ML(trainfiles)
#sys.exit()
def main_readpcap_csv():
    global log_filename
    suffix, pcapfiles_csv=parse_argvs(sys.argv)
    log_filename += suffix + ".csv"
    init_log_file(log_filename)
    #snic_monitor.init_log_file(log_filename)
    start_time = time.time()
    global pkt_counter
    global pkt_actual_counter
    global flagnum
    switch_loglist_pkts=[]
    #Read csv files in round robin style. The csv format in each line: [timestamp, srcip, dstip, srcport, dstport, proto]
    for row in round_robin_readers(pcapfiles_csv):
        if(pkt_actual_counter/1000.0 == flagnum):
            print_dict(pkt_counter, pkt_actual_counter)
            flagnum += 1
        pkt_counter += 1
        #print(f"pkt_counter:{pkt_counter},pkt_actual_counter:{pkt_actual_counter}")
        packet_str = row
        if (len(row) == 0 or not row[3].isdigit()):
            continue
        #Parse every incoming packet
        #res,key = get_packet_tuple_from_csv(packet_str)
        #print("packet_str:", packet_str)
        #print(f"res:{res}, key:{key}")
        #If it is not TCP packet, res will be None and won't be processed as the following
        #if(res==None):
        #    continue

        pkt_actual_counter += 1
        
        #print("\ntest_simulator len(row):", len(row))
        #print(row)
        #We group {snic_monitor.perMsgLen} packets into one message. {snic_monitor.perMsgLen} is defined by the Batch_NUM_Pkts
        
        switch_loglist_pkts.append(packet_str)
        if(pkt_actual_counter%snic_monitor.perMsgLen == 0):
            #the loglish is full, send the loglist to snic.
            #print("switch_loglist_pkts:",switch_loglist_pkts)
            update_safe_flows_list=snic_monitor.recv_pkts_from_switch(switch_loglist_pkts)
            #Add safe_flows to Switch OFF
            switch_loglist_pkts=[]
            #print("safe_flows:",safe_flows)
            for item in update_safe_flows_list:
                switch_safe_flows[item] = 1
        
        #if pkt_actual_counter >= 5:  
        #    return
        if(pkt_actual_counter%10000 == 0):
            print_dict(pkt_counter, pkt_actual_counter)
    #print(snic_monitor.traffic_flows)
    if(pkt_actual_counter%10000 != 0):
        print_dict(pkt_counter, pkt_actual_counter)
    # Record the end time
    end_time = time.time()

    # Calculate the total time taken
    total_time = end_time - start_time
    print(f"log are saved to : {log_filename}")
    print(f"Total time taken: {total_time} seconds")

main_readpcap_csv()