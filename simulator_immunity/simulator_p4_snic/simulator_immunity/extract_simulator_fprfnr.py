#!/usr/bin/env python3
import re
import sys
# Input string
#input_string = "readed_flowsnum:10,readed_actualflowsnum:10,len(traffic_flows):9,0:0,0:0,,bf_entry_hit:0,pkts_hitted_mft:0,pkts_bf_hitted_benign:0,pkts_bf_hitted_suspicious:0,,bf_flows_added:0,bf_falsepositive:0,len(bf_falsepositive_flows):0,bf_missed:0,len(bf_miss_flows):0,,SNIC_LRU_missed_pkts:0,SNIC_LRU_hitted_pkts:1,,SNIC_LRU_added_pkts:7log2nic_number:2,snic_entry_monitored:10,snic_entry_monitored_safe:0,snic_entry_flows_monitored_safe:0,snic_entry_incomplete:0,len(snic_entry_flows_incomplete):0,,snic_monitored_pkts:8,snic_reappear_safe_flows_pkts:0,snic_benign_correct_score:0,snic_total_benign_ml_withscore:0,snic_benign_correct_noscore:0,snic_total_benign_ml_noscore:0,snic_total_benign_groundtruth:0,"
input_string = ""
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
    total_pkts_processed = extract_parameter_value("readed_actualflowsnum")
    #total_flows_processed = extract_parameter_value("readed_num_flows")
    total_flows_processed = extract_parameter_value("num_traffic_flows")
    bf_entry_hit = extract_parameter_value("bf_entry_hit")
    total_benign_gt_pkts = extract_parameter_value("total_groundtruth_benign_pkts")
    total_suspicious_gt_pkts = extract_parameter_value("total_groundtruth_suspicious_pkts")

    #OFF
    pkts_bf_hitted_benign = extract_parameter_value("pkts_bf_hitted_benign")
    pkts_bf_hitted_suspicious = extract_parameter_value("pkts_bf_hitted_suspicious")
    bf_falsepositive = extract_parameter_value("bf_falsepositive")
    bf_fnr = extract_parameter_value("bf_missed")
    bf_falsepositive_flows =  extract_parameter_value("len(bf_falsepositive_flows)")
    bf_fnr_flows = extract_parameter_value("len(bf_miss_flows)")
    bf_flows_added = extract_parameter_value("bf_flows_added")
    


    # Output the results
    print(f"total pkts: {total_pkts}, total pkts processed: {total_pkts_processed}, total num of flows: {total_flows_processed}")
    total_benign_gt_pkts_ratio = total_benign_gt_pkts/total_pkts*100
    total_suspicious_gt_pkts_ratio = total_suspicious_gt_pkts/total_pkts*100
    print(f"total benign pkts(groundtruth): {total_benign_gt_pkts} ({total_benign_gt_pkts_ratio:.2f}%), total suspicious pkts(groundtruth): {total_suspicious_gt_pkts} ({total_suspicious_gt_pkts_ratio:.2f}%)")
    bf_entry_hit_ratio = bf_entry_hit/total_pkts*100
    

    pkts_bf_hitted_benign_ratio = pkts_bf_hitted_benign/total_pkts*100 #True positive benign pkts
    pkts_bf_hitted_sus_ratio = pkts_bf_hitted_suspicious/total_pkts*100 #true positive missclassified malicious flow
    bf_falsepositive_raio = bf_falsepositive/total_pkts*100 #False possitive collision
    bf_falsepositive_flows_ratio = bf_falsepositive_flows/total_flows_processed*100
    bf_fnr_raio = bf_fnr/total_pkts*100
    bf_fnr_flows_ratio = bf_fnr_flows/total_flows_processed*100
    print("\npkts in OFF:")
    print(f"pkts Benign: {pkts_bf_hitted_benign} ({pkts_bf_hitted_benign_ratio:.2f}%), pkts Suspicious: {pkts_bf_hitted_suspicious} ({pkts_bf_hitted_sus_ratio:.2f}%), bf_flows_added:{bf_flows_added}")
    print(f"FPR: {bf_falsepositive}({bf_falsepositive_raio}%), flows of FPR: {bf_falsepositive_flows}({bf_falsepositive_flows_ratio}%)")
    print(f"FNR: {bf_fnr}({bf_fnr_raio}%), flows of FNR: {bf_fnr_flows}({bf_fnr_flows_ratio}%)")
    print(f"{bf_falsepositive_raio:.4f}%,{bf_falsepositive_flows_ratio:.4f}%,{bf_fnr_raio:.4f}%,{bf_fnr_flows_ratio:.4f}%")
    
    
    bf_log_entry_hit = extract_parameter_value("bf_log_entry_hit")
    bf_log_flows_added = extract_parameter_value("bf_log_flows_added")
    bf_log_bf_fp = extract_parameter_value("bf_log_bf_fp")
    bf_log_bf_fp_fl = extract_parameter_value("bf_log_bf_fp_fl")
    bf_log_bf_fn = extract_parameter_value("bf_log_bf_fn")
    bf_log_bf_fn_fl = extract_parameter_value("bf_log_bf_fn_fl")
    
    bf_log_entry_hit_ratio = bf_log_entry_hit/total_pkts*100
    bf_log_flows_added_ratio = bf_log_flows_added/total_flows_processed*100
    bf_log_bf_fp_raito = bf_log_bf_fp/total_pkts*100
    bf_log_bf_fp_fl_raito = bf_log_bf_fp_fl/total_flows_processed*100
    bf_log_bf_fn_raito = bf_log_bf_fn/total_pkts*100
    bf_log_bf_fn_fl_raito = bf_log_bf_fn_fl/total_flows_processed*100
    print("\npkts in BF LOG 1:")
    print(f"pkts Hitted: {bf_log_entry_hit} ({bf_log_entry_hit_ratio:.4f}%), flows added: {bf_log_flows_added} ({bf_log_flows_added_ratio:.4f}%)")
    print(f"FPR: {bf_log_bf_fp}({bf_log_bf_fp_raito}%), flows of FPR: {bf_log_bf_fp_fl}({bf_log_bf_fp_fl_raito}%)")
    print(f"FNR: {bf_log_bf_fn}({bf_log_bf_fn_raito}%), flows of FNR: {bf_log_bf_fn_fl}({bf_log_bf_fn_fl_raito}%)")
    print(f"{bf_log_bf_fp_raito:.4f}%,{bf_log_bf_fp_fl_raito:.4f}%,{bf_log_bf_fn_raito:.4f}%,{bf_log_bf_fn_fl_raito:.4f}%")
    
    bf_log2_entry_hit = extract_parameter_value("bf_log2_entry_hit")
    bf_log2_flows_added = extract_parameter_value("bf_log2_flows_added")
    bf_log2_bf_fp = extract_parameter_value("bf_log2_bf_fp")
    bf_log2_bf_fp_fl = extract_parameter_value("bf_log2_bf_fp_fl")
    bf_log2_bf_fn = extract_parameter_value("bf_log2_bf_fn")
    bf_log2_bf_fn_fl = extract_parameter_value("bf_log2_bf_fn_fl")
    
    bf_log2_entry_hit_ratio = bf_log2_entry_hit/total_pkts*100
    bf_log2_flows_added_ratio = bf_log2_flows_added/total_flows_processed*100
    bf_log2_bf_fp_raito = bf_log2_bf_fp/total_pkts*100
    bf_log2_bf_fp_fl_raito = bf_log2_bf_fp_fl/total_flows_processed*100
    bf_log2_bf_fn_raito = bf_log2_bf_fn/total_pkts*100
    bf_log2_bf_fn_fl_raito = bf_log2_bf_fn_fl/total_flows_processed*100
    print("\npkts in BF LOG 2:")
    print(f"pkts Hitted: {bf_log2_entry_hit} ({bf_log2_entry_hit_ratio:.4f}%), flows added: {bf_log2_flows_added} ({bf_log2_flows_added_ratio:.4f}%)")
    print(f"FPR: {bf_log2_bf_fp}({bf_log2_bf_fp_raito}%), flows of FPR: {bf_log2_bf_fp_fl}({bf_log2_bf_fp_fl_raito}%)")
    print(f"FNR: {bf_log2_bf_fn}({bf_log2_bf_fn_raito}%), flows of FNR: {bf_log2_bf_fn_fl}({bf_log2_bf_fn_fl_raito}%)")
    print(f"{bf_log2_bf_fp_raito:.4f}%,{bf_log2_bf_fp_fl_raito:.4f}%,{bf_log2_bf_fn_raito:.4f}%,{bf_log2_bf_fn_fl_raito:.4f}%")
    
    bf_log3_entry_hit = extract_parameter_value("bf_log3_entry_hit")
    bf_log3_flows_added = extract_parameter_value("bf_log3_flows_added")
    bf_log3_bf_fp = extract_parameter_value("bf_log3_bf_fp")
    bf_log3_bf_fp_fl = extract_parameter_value("bf_log3_bf_fp_fl")
    bf_log3_bf_fn = extract_parameter_value("bf_log3_bf_fn")
    bf_log3_bf_fn_fl = extract_parameter_value("bf_log3_bf_fn_fl")
    
    bf_log3_entry_hit_ratio = bf_log3_entry_hit/total_pkts*100
    bf_log3_flows_added_ratio = bf_log3_flows_added/total_flows_processed*100
    bf_log3_bf_fp_raito = bf_log3_bf_fp/total_pkts*100
    bf_log3_bf_fp_fl_raito = bf_log3_bf_fp_fl/total_flows_processed*100
    bf_log3_bf_fn_raito = bf_log3_bf_fn/total_pkts*100
    bf_log3_bf_fn_fl_raito = bf_log3_bf_fn_fl/total_flows_processed*100
    print("\npkts in BF LOG 3:")
    print(f"pkts Hitted: {bf_log3_entry_hit} ({bf_log3_entry_hit_ratio:.4f}%), flows added: {bf_log3_flows_added} ({bf_log3_flows_added_ratio:.4f}%)")
    print(f"FPR: {bf_log3_bf_fp}({bf_log3_bf_fp_raito}%), flows of FPR: {bf_log3_bf_fp_fl}({bf_log3_bf_fp_fl_raito}%)")
    print(f"FNR: {bf_log3_bf_fn}({bf_log3_bf_fn_raito}%), flows of FNR: {bf_log3_bf_fn_fl}({bf_log3_bf_fn_fl_raito}%)")
    print(f"{bf_log3_bf_fp_raito:.4f}%,{bf_log3_bf_fp_fl_raito:.4f}%,{bf_log3_bf_fn_raito:.4f}%,{bf_log3_bf_fn_fl_raito:.4f}%")
    
    bf_log4_entry_hit = extract_parameter_value("bf_log4_entry_hit")
    bf_log4_flows_added = extract_parameter_value("bf_log4_flows_added")
    bf_log4_bf_fp = extract_parameter_value("bf_log4_bf_fp")
    bf_log4_bf_fp_fl = extract_parameter_value("bf_log4_bf_fp_fl")
    bf_log4_bf_fn = extract_parameter_value("bf_log4_bf_fn")
    bf_log4_bf_fn_fl = extract_parameter_value("bf_log4_bf_fn_fl")
    
    bf_log4_entry_hit_ratio = bf_log4_entry_hit/total_pkts*100
    bf_log4_flows_added_ratio = bf_log4_flows_added/total_flows_processed*100
    bf_log4_bf_fp_raito = bf_log4_bf_fp/total_pkts*100
    bf_log4_bf_fp_fl_raito = bf_log4_bf_fp_fl/total_flows_processed*100
    bf_log4_bf_fn_raito = bf_log4_bf_fn/total_pkts*100
    bf_log4_bf_fn_fl_raito = bf_log4_bf_fn_fl/total_flows_processed*100
    print("\npkts in BF LOG 4:")
    print(f"pkts Hitted: {bf_log4_entry_hit} ({bf_log4_entry_hit_ratio:.4f}%), flows added: {bf_log4_flows_added} ({bf_log4_flows_added_ratio:.4f}%)")
    print(f"FPR: {bf_log4_bf_fp}({bf_log4_bf_fp_raito}%), flows of FPR: {bf_log4_bf_fp_fl}({bf_log4_bf_fp_fl_raito}%)")
    print(f"FNR: {bf_log4_bf_fn}({bf_log4_bf_fn_raito}%), flows of FNR: {bf_log4_bf_fn_fl}({bf_log4_bf_fn_fl_raito}%)")
    print(f"{bf_log4_bf_fp_raito:.4f}%,{bf_log4_bf_fp_fl_raito:.4f}%,{bf_log4_bf_fn_raito:.4f}%,{bf_log4_bf_fn_fl_raito:.4f}%")

    print("\nOFF, BF LOG, BF LOG2, BF LOG3 FPR")
    print(f"{bf_falsepositive_raio:.4f}%,{bf_log_bf_fp_raito:.4f}%,{bf_log2_bf_fp_raito:.4f}%,{bf_log3_bf_fp_raito:.4f}%,{bf_log4_bf_fp_raito:.4f}%")
    
    print("\nOFF, BF LOG, BF LOG2, BF LOG3 FPR FL")
    print(f"{bf_falsepositive_flows_ratio:.4f}%,{bf_log_bf_fp_fl_raito:.4f}%,{bf_log2_bf_fp_fl_raito:.4f}%,{bf_log3_bf_fp_fl_raito:.4f}%,{bf_log4_bf_fp_fl_raito:.4f}%")
    
    print("\nOFF, BF LOG, BF LOG2, BF LOG3 FNR")
    print(f"{bf_fnr_raio:.4f}%,{bf_log_bf_fn_raito:.4f}%,{bf_log2_bf_fn_raito:.4f}%,{bf_log3_bf_fn_raito:.4f}%,{bf_log4_bf_fn_raito:.4f}%")
    
    print("\nOFF, BF LOG, BF LOG2, BF LOG3 FNR FL")
    print(f"{bf_fnr_flows_ratio:.4f}%,{bf_log_bf_fn_fl_raito:.4f}%,{bf_log2_bf_fn_fl_raito:.4f}%,{bf_log3_bf_fn_fl_raito:.4f}%,{bf_log4_bf_fn_fl_raito:.4f}%\n")

    print(f"{bf_falsepositive_raio:.4f}%,{bf_log_bf_fp_raito:.4f}%,{bf_log2_bf_fp_raito:.4f}%,{bf_log3_bf_fp_raito:.4f}%,{bf_log4_bf_fp_raito:.4f}%,"
          f"{bf_falsepositive_flows_ratio:.4f}%,{bf_log_bf_fp_fl_raito:.4f}%,{bf_log2_bf_fp_fl_raito:.4f}%,{bf_log3_bf_fp_fl_raito:.4f}%,{bf_log4_bf_fp_fl_raito:.4f}%,"
          f"{bf_fnr_raio:.4f}%,{bf_log_bf_fn_raito:.4f}%,{bf_log2_bf_fn_raito:.4f}%,{bf_log3_bf_fn_raito:.4f}%,{bf_log4_bf_fn_raito:.4f}%,"
          f"{bf_fnr_flows_ratio:.4f}%,{bf_log_bf_fn_fl_raito:.4f}%,{bf_log2_bf_fn_fl_raito:.4f}%,{bf_log3_bf_fn_fl_raito:.4f}%,{bf_log4_bf_fn_fl_raito:.4f}%"
          )