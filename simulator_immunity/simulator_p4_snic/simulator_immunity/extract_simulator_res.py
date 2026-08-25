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
    # total_pkts = extract_parameter_value("readed_flowsnum")
    total_pkts_processed = extract_parameter_value("readed_actualflowsnum")
    total_pkts = total_pkts_processed
    #total_flows_processed = extract_parameter_value("readed_num_flows")
    total_flows_processed = extract_parameter_value("num_traffic_flows")
    bf_entry_hit = extract_parameter_value("bf_entry_hit")
    total_benign_gt_pkts = extract_parameter_value("total_groundtruth_benign_pkts")
    total_suspicious_gt_pkts = extract_parameter_value("total_groundtruth_suspicious_pkts")
    
    #MFT
    #num_malicious_flows = extract_parameter_value("num_malicious_flows")
    pkts_hitted_mft = extract_parameter_value("pkts_hitted_mft")
    pkts_hitted_mft_correct = extract_parameter_value("pkts_hitted_mft_correct")
    pkts_hitted_mft_wrong = extract_parameter_value("pkts_hitted_mft_wrong")
    pkts_hitted_mft_others = extract_parameter_value("pkts_hitted_mft_others")
    flows_hitted_mft_correct_complete = extract_parameter_value("num_flows_completed_from_gt_attackers")
    pkts_hitted_mft_correct_complete = extract_parameter_value("num_pkts_completed_from_gt_attackers")

    
    #SNIC LRU
    pkts_snic_monitor = extract_parameter_value("snic_entry_monitored")
    snic_monitored_suspicious_gt_pkts = extract_parameter_value("snic_monitored_suspicious_gt_pkts")
    snic_monitored_benign_gt_pkts = extract_parameter_value("snic_monitored_benign_gt_pkts")
    pkts_snic_lru_miss = extract_parameter_value("SNIC_LRU_missed_pkts")
    pkts_snic_lru_hit = extract_parameter_value("SNIC_LRU_hitted_pkts")
    pkts_snic_lru_add = extract_parameter_value("SNIC_LRU_added_pkts")
    pkts_snic_lru_2_ml = extract_parameter_value("SNIC_LRU_2_ML_pkts") #total pkts analyzed in ML
    lru_monitored_thres_pkts = extract_parameter_value("lru_monitored_thres_pkts")
    lru_monitored_evict_pkts = extract_parameter_value("lru_monitored_evict_pkts")
    
    
    pkts_reappear_snic = extract_parameter_value("snic_reappear_safe_flows_pkts")
    pkts_benign_withscore = extract_parameter_value("snic_benign_correct_score") #True benign with score/thres
    pkts_benign_withscore_total = extract_parameter_value("snic_total_benign_ml_withscore")#
    
    pkts_benign_noscore = extract_parameter_value("snic_benign_correct_noscore")
    pkts_benign_noscore_total = extract_parameter_value("snic_total_benign_ml_noscore")
    pkts_benign_groundtruth = extract_parameter_value("snic_total_benign_groundtruth")
    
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
    pkts_hitted_mft_ratio = pkts_hitted_mft/total_pkts*100
    pkts_snic_monitor_ratio = pkts_snic_monitor/total_pkts*100
    pkts_reappear_snic_ratio = pkts_reappear_snic/total_pkts*100
    
    print(f"pkts hitted malicious flow filter: {pkts_hitted_mft} ({pkts_hitted_mft_ratio:.2f}%), pkts hit in OFF: {bf_entry_hit} ({bf_entry_hit_ratio:.2f}%), pkts to SNIC: {pkts_snic_monitor}({pkts_snic_monitor_ratio:.2f}%), "
        f"pkts reappear in SNIC: {pkts_reappear_snic}({pkts_reappear_snic_ratio:.2f}%)")
    
    pkts_hitted_mft_correct_ratio = pkts_hitted_mft_correct/total_pkts*100
    pkts_hitted_mft_wrong_ratio = pkts_hitted_mft_wrong/total_pkts*100
    pkts_hitted_mft_others_ratio = pkts_hitted_mft_others/total_pkts*100
    pkts_hitted_mft_correct_complete_ratio = pkts_hitted_mft_correct_complete/total_pkts*100
    flows_hitted_mft_correct_complete_ratio = flows_hitted_mft_correct_complete/total_flows_processed*100

    #snic_num_malicious_flows_ratio = num_malicious_flows/total_pkts*100
    complete_flows_in_mst_from_maliciousips = extract_parameter_value("complete_flows_in_mst_from_maliciousips")
    pkts_complete_flows_in_mst_from_maliciousips = extract_parameter_value("pkts_complete_flows_in_mst_from_maliciousips")
    complete_flows_in_mst_from_benignips = extract_parameter_value("complete_flows_in_mst_from_benignips")
    pkts_complete_flows_in_mst_from_benignips = extract_parameter_value("pkts_complete_flows_in_mst_from_benignips")
    incomplete_flows_in_mst_from_maliciousips = extract_parameter_value("incomplete_flows_in_mst_from_maliciousips")
    pkts_incomplete_flows_in_mst_from_maliciousips = extract_parameter_value("pkts_incomplete_flows_in_mst_from_maliciousips")
    incomplete_flows_in_mst_from_benignips = extract_parameter_value("incomplete_flows_in_mst_from_benignips")
    pkts_incomplete_flows_in_mst_from_benignips = extract_parameter_value("pkts_incomplete_flows_in_mst_from_benignips")

    complete_flows_in_mst_from_maliciousips_ratio = complete_flows_in_mst_from_maliciousips/total_flows_processed*100
    pkts_complete_flows_in_mst_from_maliciousips_ratio = pkts_complete_flows_in_mst_from_maliciousips/total_pkts*100
    complete_flows_in_mst_from_benignips_ratio = complete_flows_in_mst_from_benignips/total_flows_processed*100
    pkts_complete_flows_in_mst_from_benignips_ratio = pkts_complete_flows_in_mst_from_benignips/total_pkts*100
    incomplete_flows_in_mst_from_maliciousips_ratio = incomplete_flows_in_mst_from_maliciousips/total_flows_processed*100
    pkts_incomplete_flows_in_mst_from_maliciousips_ratio = pkts_incomplete_flows_in_mst_from_maliciousips/total_pkts*100
    incomplete_flows_in_mst_from_benignips_ratio = incomplete_flows_in_mst_from_benignips/total_flows_processed*100
    pkts_incomplete_flows_in_mst_from_benignips_ratio = pkts_incomplete_flows_in_mst_from_benignips/total_pkts*100

    complete_flows_in_off_from_maliciousips = extract_parameter_value("complete_flows_in_off_from_maliciousips")
    pkts_complete_flows_in_off_from_maliciousips = extract_parameter_value("pkts_complete_flows_in_off_from_maliciousips")
    complete_flows_in_off_from_benignips = extract_parameter_value("complete_flows_in_off_from_benignips")
    pkts_complete_flows_in_off_from_benignips = extract_parameter_value("pkts_complete_flows_in_off_from_benignips")
    incomplete_flows_in_off_from_maliciousips = extract_parameter_value("incomplete_flows_in_off_from_maliciousips")
    pkts_incomplete_flows_in_off_from_maliciousips = extract_parameter_value("pkts_incomplete_flows_in_off_from_maliciousips")
    incomplete_flows_in_off_from_benignips = extract_parameter_value("incomplete_flows_in_off_from_benignips")
    pkts_incomplete_flows_in_off_from_benignips = extract_parameter_value("pkts_incomplete_flows_in_off_from_benignips")

    complete_flows_in_off_from_maliciousips_ratio = complete_flows_in_off_from_maliciousips/total_flows_processed*100
    pkts_complete_flows_in_off_from_maliciousips_ratio = pkts_complete_flows_in_off_from_maliciousips/total_pkts*100
    complete_flows_in_off_from_benignips_ratio = complete_flows_in_off_from_benignips/total_flows_processed*100
    pkts_complete_flows_in_off_from_benignips_ratio = pkts_complete_flows_in_off_from_benignips/total_pkts*100
    incomplete_flows_in_off_from_maliciousips_ratio = incomplete_flows_in_off_from_maliciousips/total_flows_processed*100
    pkts_incomplete_flows_in_off_from_maliciousips_ratio = pkts_incomplete_flows_in_off_from_maliciousips/total_pkts*100
    incomplete_flows_in_off_from_benignips_ratio = incomplete_flows_in_off_from_benignips/total_flows_processed*100
    pkts_incomplete_flows_in_off_from_benignips_ratio = pkts_incomplete_flows_in_off_from_benignips/total_pkts*100

    pkts_in_mst_in_off = extract_parameter_value("pkts_in_mst_in_off")
    pkts_in_mst_in_snic = extract_parameter_value("pkts_in_mst_in_snic")
    # pkts_in_mst_in_off = 0
    # pkts_in_mst_in_snic = 0
    pkts_in_mst_in_off_ratio = pkts_in_mst_in_off/total_pkts*100
    pkts_in_mst_in_snic_ratio = pkts_in_mst_in_snic/total_pkts*100

    pkts_hitted_off_correct = extract_parameter_value("pkts_hitted_off_correct")
    pkts_hitted_off_wrong = extract_parameter_value("pkts_hitted_off_wrong")
    pkts_hitted_off_correct_ratio = pkts_hitted_off_correct/total_pkts*100
    pkts_hitted_off_wrong_ratio = pkts_hitted_off_wrong/total_pkts*100
    
    print("\npkts in MFT:")
    #print(f"num flows of MFT: , pkts hitted MFT: {pkts_hitted_mft}")
    print(f"pkts hitted MFT: {pkts_hitted_mft}")
    print(f"pkts hitted correctly: {pkts_hitted_mft_correct} ({pkts_hitted_mft_correct_ratio:.2f}%), pkts_hitted_mft_others, ({pkts_hitted_mft_others_ratio:.2f}%), pkts hitted wrongly: {pkts_hitted_mft_wrong} ({pkts_hitted_mft_wrong_ratio:.2f}%)")
    print(f"For MFT graphs: {pkts_hitted_mft_correct_ratio:.2f}%,{pkts_hitted_mft_others_ratio:.2f}%,{pkts_hitted_mft_wrong_ratio:.2f}%")
    print(f"pkts from complete flows:,{pkts_hitted_mft_correct_complete} ({pkts_hitted_mft_correct_complete_ratio:.2f}%), flows_hitted_mft_correct_complete:{flows_hitted_mft_correct_complete} ({flows_hitted_mft_correct_complete_ratio:.2f}%)")
    print(f"complete_flows_in_mst_from_maliciousips:{complete_flows_in_mst_from_maliciousips} ({complete_flows_in_mst_from_maliciousips_ratio:.2f}%), pkts_complete_flows_in_mst_from_maliciousips:{pkts_complete_flows_in_mst_from_maliciousips} ({pkts_complete_flows_in_mst_from_maliciousips_ratio:.2f}%),")
    print(f"complete_flows_in_mst_from_benignips:{complete_flows_in_mst_from_benignips} ({complete_flows_in_mst_from_benignips_ratio:.2f}%), pkts_complete_flows_in_mst_from_benignips:{pkts_complete_flows_in_mst_from_benignips} ({pkts_complete_flows_in_mst_from_benignips_ratio:.2f}%),")
    print(f"incomplete_flows_in_mst_from_maliciousips:{incomplete_flows_in_mst_from_maliciousips} ({incomplete_flows_in_mst_from_maliciousips_ratio:.2f}%), pkts_incomplete_flows_in_mst_from_maliciousips:{pkts_incomplete_flows_in_mst_from_maliciousips} ({pkts_incomplete_flows_in_mst_from_maliciousips_ratio:.2f}%),")
    print(f"incomplete_flows_in_mst_from_benignips:{incomplete_flows_in_mst_from_benignips} ({incomplete_flows_in_mst_from_benignips_ratio:.2f}%), pkts_incomplete_flows_in_mst_from_benignips:{pkts_incomplete_flows_in_mst_from_benignips} ({pkts_incomplete_flows_in_mst_from_benignips_ratio:.2f}%),")
    print(f"pkts_in_mst_in_off:{pkts_in_mst_in_off} ({pkts_in_mst_in_off_ratio:.2f}%), pkts_in_mst_in_snic:{pkts_in_mst_in_snic} ({pkts_in_mst_in_snic_ratio:.2f}%)")
    print(f"complete_flows_in_off_from_maliciousips:{complete_flows_in_off_from_maliciousips} ({complete_flows_in_off_from_maliciousips_ratio:.2f}%), pkts_complete_flows_in_off_from_maliciousips:{pkts_complete_flows_in_off_from_maliciousips} ({pkts_complete_flows_in_off_from_maliciousips_ratio:.2f}%),")
    print(f"complete_flows_in_off_from_benignips:{complete_flows_in_off_from_benignips} ({complete_flows_in_off_from_benignips_ratio:.2f}%), pkts_complete_flows_in_off_from_benignips:{pkts_complete_flows_in_off_from_benignips} ({pkts_complete_flows_in_off_from_benignips_ratio:.2f}%),")
    print(f"incomplete_flows_in_off_from_maliciousips:{incomplete_flows_in_off_from_maliciousips} ({incomplete_flows_in_off_from_maliciousips_ratio:.2f}%), pkts_incomplete_flows_in_off_from_maliciousips:{pkts_incomplete_flows_in_off_from_maliciousips} ({pkts_incomplete_flows_in_off_from_maliciousips_ratio:.2f}%),")
    print(f"incomplete_flows_in_off_from_benignips:{incomplete_flows_in_off_from_benignips} ({incomplete_flows_in_off_from_benignips_ratio:.2f}%), pkts_incomplete_flows_in_off_from_benignips:{pkts_incomplete_flows_in_off_from_benignips} ({pkts_incomplete_flows_in_off_from_benignips_ratio:.2f}%),")
    print(f"pkts hitted in OFF correctly: {pkts_hitted_off_correct} ({pkts_hitted_off_correct_ratio:.2f}%), pkts hitted in OFF wrongly: {pkts_hitted_off_wrong} ({pkts_hitted_off_wrong_ratio:.2f}%)")

    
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
    
    pkts_snic_lru_miss_ratio = pkts_snic_lru_miss/total_pkts*100
    pkts_snic_lru_hit_ratio = pkts_snic_lru_hit/total_pkts*100
    pkts_snic_lru_add_ratio = pkts_snic_lru_add/total_pkts*100
    pkts_snic_lru_2_ml_ratio = pkts_snic_lru_2_ml/total_pkts*100
    lru_monitored_thres_pkts_ratio = lru_monitored_thres_pkts/total_pkts*100
    lru_monitored_evict_pkts_ratio = lru_monitored_evict_pkts/total_pkts*100 
    snic_monitored_benign_gt_pkts_ratio = snic_monitored_benign_gt_pkts/total_pkts*100
    snic_monitored_suspicious_gt_pkts_ratio = snic_monitored_suspicious_gt_pkts/total_pkts*100 #true malicious
    print("\nEvaluate SNIC LRU table")
    print(f"pkts miss in LRU table: {pkts_snic_lru_miss} ({pkts_snic_lru_miss_ratio:.2f}%), pkts hit in LRU table:{pkts_snic_lru_hit} ({pkts_snic_lru_hit_ratio:.2f}%), pkts add in LRU table:{pkts_snic_lru_add} ({pkts_snic_lru_add_ratio:.2f}%)")
    print(f"snic_monitored_benign_gt_pkts: {snic_monitored_benign_gt_pkts} ({snic_monitored_benign_gt_pkts_ratio:.2f}%), snic_monitored_suspicious_gt_pkts: {snic_monitored_suspicious_gt_pkts} ({snic_monitored_suspicious_gt_pkts_ratio:.2f}%)")
    print(f"pkts monitored > threshold in LRU: {lru_monitored_thres_pkts} ({lru_monitored_thres_pkts_ratio:.2f}%), pkts monitored evited in LRU: {lru_monitored_evict_pkts} ({lru_monitored_evict_pkts_ratio:.2f}%)")
    print(f"pkts from LRU to ML :{pkts_snic_lru_2_ml} ({pkts_snic_lru_2_ml_ratio:.2f}%)")
    print(f"For SNIC graphs: {snic_monitored_benign_gt_pkts_ratio:.2f}%,{snic_monitored_suspicious_gt_pkts_ratio:.2f}%,{pkts_snic_lru_miss_ratio:.2f}%,{pkts_snic_lru_hit_ratio:.2f}%,{pkts_snic_lru_add_ratio:.2f}%,{pkts_snic_lru_2_ml_ratio:.2f}%,{lru_monitored_thres_pkts_ratio:.2f}%,{lru_monitored_evict_pkts_ratio:.2f}%")
    
    print("\nEvaluate ML accuracy (pkts in SNIC):")
    pkts_benign_withscore_total_ratio = pkts_benign_withscore_total/total_pkts*100
    pkts_benign_withscore_ratio = pkts_benign_withscore/total_pkts*100
    pkts_benign_noscore_total_ratio = pkts_benign_noscore_total/total_pkts*100
    pkts_benign_noscore_ratio = pkts_benign_noscore/total_pkts*100
    pkts_benign_groundtruth_ratio = pkts_benign_groundtruth/total_pkts*100
    print(f"With Confident Score: total benign pkts: {pkts_benign_withscore_total} ({pkts_benign_withscore_total_ratio:.2f}%), pkts of benign: {pkts_benign_withscore} ({pkts_benign_withscore_ratio:.2f}%)")
    print(f"Without Confident Score: total benign pkts: {pkts_benign_noscore_total} ({pkts_benign_noscore_total_ratio:.2f}%), pkts of benign: {pkts_benign_noscore} ({pkts_benign_noscore_ratio:.2f}%)")
    print(f"Total benign pkts of Groundtruth: {pkts_benign_groundtruth} ({pkts_benign_groundtruth_ratio:.2f}%)")
    
    """precision_score_ratio = pkts_benign_withscore/pkts_benign_withscore_total*100 if pkts_benign_withscore_total > 0 else 0
    recall_score_ratio = pkts_benign_withscore/pkts_benign_groundtruth*100 if pkts_benign_groundtruth > 0 else 0
    print(f"\nWith score Precision: {precision_score_ratio:.2f}%, Recall score: {recall_score_ratio:.2f}%")

    precision_noscore_ratio = pkts_benign_noscore/pkts_benign_noscore_total*100 if pkts_benign_noscore_total > 0 else 0
    recall_noscore_ratio = pkts_benign_noscore/pkts_benign_groundtruth*100 if pkts_benign_groundtruth > 0 else 0
    print(f"\nNo score Precision: {precision_noscore_ratio:.2f}%, Recall no score: {recall_noscore_ratio:.2f}%")"""
    precision_score_ratio = (pkts_benign_withscore+pkts_bf_hitted_benign)/(pkts_benign_withscore_total+pkts_bf_hitted_benign)*100 if pkts_benign_withscore_total > 0 else 0
    recall_score_ratio = (pkts_benign_withscore+pkts_bf_hitted_benign)/(pkts_benign_groundtruth+pkts_bf_hitted_benign)*100 if pkts_benign_groundtruth > 0 else 0
    print(f"\nWith score Precision: {precision_score_ratio:.2f}%, Recall score: {recall_score_ratio:.2f}%")

    precision_noscore_ratio = (pkts_benign_noscore+pkts_bf_hitted_benign)/(pkts_benign_noscore_total+pkts_bf_hitted_benign)*100 if pkts_benign_noscore_total > 0 else 0
    recall_noscore_ratio = (pkts_benign_noscore+pkts_bf_hitted_benign)/(pkts_benign_groundtruth+pkts_bf_hitted_benign)*100 if pkts_benign_groundtruth > 0 else 0
    print(f"\nNo score Precision: {precision_noscore_ratio:.2f}%, Recall no score: {recall_noscore_ratio:.2f}%")
    
    pkts_total_malicious_noscore = extract_parameter_value("total_malicious_noscore") #total malicious with/without score
    pkts_truly_malicious_noscore = extract_parameter_value("truly_malicious_noscore")#True malicious with/without score
    #with score
    #pkts_malicious_withscore_total = pkts_total_malicious_noscore   #True malicious with score/thres
    pkts_benign_misclassified_withscore = pkts_benign_withscore_total - pkts_benign_withscore #Missclassified as benign
    pkts_unknown_withscore = pkts_snic_lru_2_ml - pkts_benign_withscore_total - pkts_total_malicious_noscore#unknown
    
    pkts_true_benign_withscore_ratio = pkts_benign_withscore/total_pkts*100#true benign ratio
    pkts_benign_misclassified_withscore_ratio = pkts_benign_misclassified_withscore/total_pkts*100 ##Missclassified as benign ratio
    pkts_misclassified_malicious_noscore_ratio = (pkts_total_malicious_noscore-pkts_truly_malicious_noscore)/total_pkts*100  #misclassified as malicious ratio
    pkts_truly_malicious_noscore_ratio = pkts_truly_malicious_noscore/total_pkts*100#truly malicious noscore ratio
    pkts_unknown_withscore_ratio = pkts_unknown_withscore/total_pkts*100#unknown ratio
    
    
    #no score
    pkts_benign_misclassified_noscore = pkts_benign_noscore_total - pkts_benign_noscore #Missclassified as benign
    pkts_unknown_noscore = pkts_snic_lru_2_ml - pkts_benign_noscore_total - pkts_total_malicious_noscore#unknown
    
    pkts_true_benign_noscore_ratio = pkts_benign_noscore/total_pkts*100#true benign ratio
    pkts_benign_misclassified_noscore_ratio = pkts_benign_misclassified_noscore/total_pkts*100 ##Missclassified as benign ratio
    pkts_misclassified_malicious_noscore_ratio = (pkts_total_malicious_noscore-pkts_truly_malicious_noscore)/total_pkts*100  #misclassified as malicious ratio
    pkts_truly_malicious_noscore_ratio = pkts_truly_malicious_noscore/total_pkts*100#truly malicious noscore ratio
    pkts_unknown_noscore_ratio = pkts_unknown_noscore/total_pkts*100#unknown ratio
    #print("pkts_benign_misclassified_withscore:",pkts_benign_misclassified_withscore)
    """print("For SNIC measurement:\n")
    print("SNIC-benign-gt,SNIC-suspicious-gt,SNIC-miss,SNIC-hit,SNIC-add,SNIC-lru2ml,SNIC-lru-monitored-thres,SNIC-LRU-evict,"
          "pkts_unknown_withscore_ratio,pkts_true_benign_withscore_ratio,pkts_benign_misclassified_withscore_ratio,pkts_misclassified_malicious_withscore_ratio,pkts_truly_malicious_withscore_ratio,"
          "pkts_unknown_noscore_ratio,pkts_true_benign_noscore_ratio,pkts_benign_misclassified_noscore_ratio,pkts_misclassified_malicious_noscore_ratio,pkts_truly_malicious_noscore_ratio,")
    print(f"{snic_monitored_benign_gt_pkts_ratio:.2f}%,{snic_monitored_suspicious_gt_pkts_ratio:.2f}%,{pkts_snic_lru_miss_ratio:.2f}%,{pkts_snic_lru_hit_ratio:.2f}%,{pkts_snic_lru_add_ratio:.2f}%,{pkts_snic_lru_2_ml_ratio:.2f}%,{lru_monitored_thres_pkts_ratio:.2f}%,{lru_monitored_evict_pkts_ratio:.2f}%,"
        f"{pkts_unknown_withscore_ratio:.2f}%,{pkts_true_benign_withscore_ratio:.2f}%,{pkts_benign_misclassified_withscore_ratio:.2f}%,{pkts_misclassified_malicious_noscore_ratio:.2f}%,{pkts_truly_malicious_noscore_ratio:.2f}%,"
        f"{pkts_unknown_noscore_ratio:.2f}%,{pkts_true_benign_noscore_ratio:.2f}%,{pkts_benign_misclassified_noscore_ratio:.2f}%,{pkts_misclassified_malicious_noscore_ratio:.2f}%,{pkts_truly_malicious_noscore_ratio:.2f}%,")
    """

    print("\n\nMFT-identified,MFT-others,MFT-misidentified,"
          "OFF-TP Benign,OFF-TP misidentified,OFF-FPR,OFF-FPR-FL,OFF-FNR,OFF-FNR-FL,"
          "SNIC-benign-gt,SNIC-suspicious-gt,SNIC-miss,SNIC-hit,SNIC-add,SNIC-lru2ml,SNIC-lru-monitored-thres,SNIC-LRU-evict,"
          "pkts_unknown_withscore_ratio,pkts_true_benign_withscore_ratio,pkts_benign_misclassified_withscore_ratio,pkts_misclassified_malicious_withscore_ratio,pkts_truly_malicious_withscore_ratio,"
          "pkts_unknown_noscore_ratio,pkts_true_benign_noscore_ratio,pkts_benign_misclassified_noscore_ratio,pkts_misclassified_malicious_noscore_ratio,pkts_truly_malicious_noscore_ratio,"
          "")
    print(f"{pkts_hitted_mft_correct_ratio:.2f}%,{pkts_hitted_mft_others_ratio:.2f}%,{pkts_hitted_mft_wrong_ratio:.2f}%,"
        f"{pkts_bf_hitted_benign_ratio:.2f}%,{pkts_bf_hitted_sus_ratio:.2f}%,{bf_falsepositive_raio}%,{bf_falsepositive_flows_ratio}%,{bf_fnr_raio}%,{bf_fnr_flows_ratio}%,"
        f"{snic_monitored_benign_gt_pkts_ratio:.2f}%,{snic_monitored_suspicious_gt_pkts_ratio:.2f}%,{pkts_snic_lru_miss_ratio:.2f}%,{pkts_snic_lru_hit_ratio:.2f}%,{pkts_snic_lru_add_ratio:.2f}%,{pkts_snic_lru_2_ml_ratio:.2f}%,{lru_monitored_thres_pkts_ratio:.2f}%,{lru_monitored_evict_pkts_ratio:.2f}%,"
        f"{pkts_unknown_withscore_ratio:.2f}%,{pkts_true_benign_withscore_ratio:.2f}%,{pkts_benign_misclassified_withscore_ratio:.2f}%,{pkts_misclassified_malicious_noscore_ratio:.2f}%,{pkts_truly_malicious_noscore_ratio:.2f}%,"
        f"{pkts_unknown_noscore_ratio:.2f}%,{pkts_true_benign_noscore_ratio:.2f}%,{pkts_benign_misclassified_noscore_ratio:.2f}%,{pkts_misclassified_malicious_noscore_ratio:.2f}%,{pkts_truly_malicious_noscore_ratio:.2f}%,"
        f"")



