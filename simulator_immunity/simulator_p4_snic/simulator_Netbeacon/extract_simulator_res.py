#!/usr/bin/env python3
import re
import sys
# Input string
#input_string = "readed_flowsnum:10,readed_actualflowsnum:10,len(traffic_flows):9,0:0,0:0,,bf_entry_hit:0,pkts_hitted_mft:0,pkts_bf_hitted_benign:0,pkts_bf_hitted_suspicious:0,,bf_flows_added:0,bf_falsepositive:0,len(bf_falsepositive_flows):0,bf_missed:0,len(bf_miss_flows):0,,SNIC_LRU_missed_pkts:0,SNIC_LRU_hitted_pkts:1,,SNIC_LRU_added_pkts:7log2nic_number:2,snic_entry_monitored:10,snic_entry_monitored_safe:0,snic_entry_flows_monitored_safe:0,snic_entry_incomplete:0,len(snic_entry_flows_incomplete):0,,snic_monitored_pkts:8,snic_reappear_safe_flows_pkts:0,snic_benign_correct_score:0,snic_total_benign_ml_withscore:0,snic_benign_correct_noscore:0,snic_total_benign_ml_noscore:0,snic_total_benign_groundtruth:0,"
input_string = "readed_flowsnum:100039000,len(traffic_flows):0,total_flows:7000123,total_pkts:100039000,total_longflows:1319065,len(longflows_intable):485760,pkts_long_flows:4414244,pkts_long_classified_short:61797764,pkts_short_flows:78861728,classified_correctly_pkt_tree:69830913,len(classified_correctly_flow_tree_dict):320341,classified_wrongly_pkt_tree:9030815,classified_correctly_flow_tree:442671,pkts_hit_in_hashtable:4414244,pkts_flow_result_table:16763028,num_evicted_from_Flow_result_table:712872,"
def extract_parameter_value(feature_name):
    # Use f-string to dynamically insert the feature name into the regex
    escaped_feature_name = re.escape(feature_name)
    match = re.search(rf"{escaped_feature_name}:(\d+)", input_string)
    # Return the extracted value as an integer, or None if not found
    if match:
        return int(match.group(1))
    else:
        print(f"The file doesn't include {feature_name}")
        sys.exit()
        
    #return int(match.group(1)) if match else None

def read_last_line(file_path):
    with open(file_path, 'r') as file:
        lines = file.readlines()
        
    # Filter out empty lines and strip any trailing whitespace
    lines = [line.strip() for line in lines if line.strip()]
    
    # Get the last non-empty line
    if lines:
        input_string = lines[-1]
        return input_string
    else:
        return None

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: ./test.py <file_path>")
        sys.exit(1)

    file_path = sys.argv[1]
    input_string = read_last_line(file_path)
    #print("input_string:",input_string)
    if input_string:
        print(f"Last line: {input_string}\n")
    else:
        print("The file is empty or contains only empty lines.")
        
    # Regular expressions to match the values
    total_pkts = extract_parameter_value("readed_flowsnum")
    total_flows_processed = extract_parameter_value("total_flows")
    total_long_flows = extract_parameter_value("total_longflows")
    pkts_long_flows = extract_parameter_value("pkts_long_flows")# number of pkts added to Flow result table as long flows
    pkts_long_classified_short = extract_parameter_value("pkts_long_classified_short") #number of packets of long flows are classified as short flows by pkt tree model
    
    #num_malicious_flows = extract_parameter_value("num_malicious_flows")
    pkts_short_flows = extract_parameter_value("pkts_short_flows")  #total number of pkts processed as short flows.
    
    
    pkts_hit_in_hashtable = extract_parameter_value("pkts_hit_in_hashtable")# number of pkts hitted in hash table for storing flow info
    pkts_flow_result_table = extract_parameter_value("pkts_flow_result_table") # number of pkts hitted in flow result table. It must be long flows packets. 
    num_evicted_from_Flow_result_table = extract_parameter_value("num_evicted_from_Flow_result_table") #number of times evicted from Flow result table due to time expiration
    
    pkts_flow_result_table_ratio = pkts_flow_result_table/total_pkts*100
    pkts_hit_in_hashtable_ratio = pkts_hit_in_hashtable/total_pkts*100
    pkts_long_classified_short_ratio = pkts_long_classified_short/total_pkts*100
    spkts_pkt_tree_ratio = (pkts_short_flows-pkts_long_classified_short)/total_pkts*100
    print(f"Long Pkts in FRT(Flow Result Table), Long Pkts in Flow Tree, Long Pkts in Pkt Tree, Short Pkts in Pkt Tree,Total pkts\n")
    print(f"{pkts_flow_result_table},{pkts_hit_in_hashtable},{pkts_long_classified_short},{pkts_short_flows-pkts_long_classified_short},{total_pkts}\n")
    print(f"{pkts_flow_result_table_ratio:.2f}%,{pkts_hit_in_hashtable_ratio:.2f}%,{pkts_long_classified_short_ratio:.2f}%,{spkts_pkt_tree_ratio:.2f}%\n")

    classified_correctly_pkt_tree = extract_parameter_value("classified_correctly_pkt_tree") # num of packets classied correctly by using pkt tree
    classified_wrongly_pkt_tree = extract_parameter_value("classified_wrongly_pkt_tree")# num of packets classied wrongly by using pkt tree
    classified_correctly_flow_tree = extract_parameter_value("classified_correctly_flow_tree") # the number of flows inserted to flow result table which is also the number of flows classified by flow tree
    classified_wrongly_flow_tree = extract_parameter_value("classified_wrongly_flow_tree")

    classified_correctly_flow_tree_ratio = classified_correctly_flow_tree/total_pkts*100
    classified_wrongly_pkt_tree_ratio = classified_wrongly_pkt_tree/total_pkts*100
    classified_correctly_pkt_tree_ratio = classified_correctly_pkt_tree/total_pkts*100
    classified_wrongly_flow_tree_ratio = classified_wrongly_flow_tree/total_pkts*100
    

    # longflows_intable = extract_parameter_value("len(longflows_intable)")
    # len_classified_correctly_flow_tree_dict = extract_parameter_value("len(classified_correctly_flow_tree_dict)")
    
    # flows_classified_correctly_pkt_tree_ratio = (total_long_flows - len_classified_correctly_flow_tree_dict)/total_flows_processed*100
    # flows_short_ratio = (total_flows_processed - total_long_flows)/total_flows_processed*100
    # longflows_intable_ratio = (longflows_intable)/total_flows_processed*100
    # len_classified_correctly_flow_tree_dict_ratio = len_classified_correctly_flow_tree_dict/total_flows_processed*100
    
    # print("len_classified_correctly_flow_tree_dict,flows_classified_pkt_tree,flows_short,longflows_intable,total_flows_processed")
    # # print(f"{len_classified_correctly_flow_tree_dict},{total_long_flows - len_classified_correctly_flow_tree_dict},{total_flows_processed - total_long_flows},{longflows_intable},{total_flows_processed}")
    # # print(f"{len_classified_correctly_flow_tree_dict_ratio:.2f}%,{flows_classified_correctly_pkt_tree_ratio:.2f}%,{flows_short_ratio:.2f}%,{longflows_intable_ratio:.2f}%")
    # print(f"{len_classified_correctly_flow_tree_dict},{total_long_flows - len_classified_correctly_flow_tree_dict},{total_flows_processed - total_long_flows},{total_flows_processed}")
    # print(f"{len_classified_correctly_flow_tree_dict_ratio:.2f}%,{flows_classified_correctly_pkt_tree_ratio:.2f}%,{flows_short_ratio:.2f}%")

    
    print("accuracy\n")
    
    classify_wrongly_ratio = classified_wrongly_pkt_tree/total_pkts * 100
    classify_correctly_ratio = 100 - classify_wrongly_ratio
    print(f"{classify_correctly_ratio:.2f}%,{classify_wrongly_ratio:.2f}%\n")
    



