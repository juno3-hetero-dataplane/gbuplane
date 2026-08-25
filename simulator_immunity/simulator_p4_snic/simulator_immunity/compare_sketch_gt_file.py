import csv
FILE1 = "/mnt/woodgrp/cuidi/top_1pct_unique_flows_t40k.csv"      # contains "srcip" column or raw "ip:0" list
# FILE2 = "cicids_res4/v21_heavyhitter_t10000_2025-11-12_04-31-28_1duplicates_immunity_heavy_flows.csv"      # contains src_ip,sum_packets,rank
FILE2 = "cicids_res4/v20_heavyhitter_t40000_2025-11-12_04-30-37_1duplicates_immunity_heavy_flows_sketchonly.csv"
# FILE2 = "cicids_res4/v23_heavyhitter_t40k_2025-11-12_21-56-33_1duplicates_immunity_heavy_flows.csv"


def load_file1(file1):
    """Load src_ip from file1 and append :0"""
    ips = set()
    with open(file1, "r") as f:
        next(f)  # skip header
        for line in f:
            parts = line.strip().split(",")
            if parts:
                src_ip = parts[0].strip()
                ips.add(src_ip+":0")
    return ips

def load_file2(file2):
    """Load srcip list from file2 (CSV, only the srcip column)"""
    ips = set()
    with open(file2, newline='') as f:
        reader = csv.DictReader(f)  # uses the header row automatically
        for row in reader:
            ip = row.get("srcip")   # column name must match header exactly
            if ip:
                ips.add(ip.strip())

    # optional: print one sample safely
    if ips:
        print("++++++ips[0]:", next(iter(ips)))
    else:
        print("++++++no ips found")

    return ips

def main():
    set1 = load_file1(FILE1)
    set2 = load_file2(FILE2)

    common = set1 & set2  # intersection
    only_in_file1 = set1 - set2   # difference

    print(f"Total IPs in file1: {len(set1)}")
    print(f"Total IPs in file2: {len(set2)}")
    print(f"Number of matching IPs: {len(common)}\n")
    # print(f"Number of IPs only in file1: {list(only_in_file1)[0]}")

    # if common:
    #     print("Matching IPs:")
    #     for ip in sorted(common):
    #         print(ip)

if __name__ == "__main__":
    main()
