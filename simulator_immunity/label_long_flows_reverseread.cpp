#include <iostream>
#include <fstream>
#include <sstream>
#include <unordered_map>
#include <vector>
#include <unordered_set>
#include <string>
#include <algorithm>
#include <filesystem>  // Required for std::filesystem
namespace fs = std::filesystem;
//g++ -std=c++17 label_long_flows_reverseread.cpp -o label_long_flows_reverseread

using namespace std;
const size_t BATCH_SIZE = 10000;

std::unordered_set<std::string> longflow_ids;
// std::unordered_set<std::string> fwdflow_ids;
std::unordered_map<std::string, int> fwdflow_ids;
std::unordered_map<std::string, int> flow_packet_count;

std::string strip_newlines(const std::string& s) {
    std::string cleaned = s;
    cleaned.erase(std::remove(cleaned.begin(), cleaned.end(), '\n'), cleaned.end());
    cleaned.erase(std::remove(cleaned.begin(), cleaned.end(), '\r'), cleaned.end());
    return cleaned;
}

void process_batch_faster(const std::vector<std::string>& batch) {
    for (const auto& line_raw : batch) {
        std::string line = strip_newlines(line_raw);
        std::vector<std::string> fields;
        fields.reserve(87);  // speed up vector growth

        size_t start = 0, end = 0;
        while ((end = line.find(',', start)) != std::string::npos) {
            fields.push_back(strip_newlines(line.substr(start, end - start)));
            start = end + 1;
        }
        fields.push_back(strip_newlines(line.substr(start))); // last field

        if (fields.size() <= 26) continue;

        const std::string& flow_id = fields[0];
        const std::string& ip1 = fields[1];
        const std::string& pkt_str = fields[24];
        const std::string& fwd_str = fields[25];
        const std::string& bwd_str = fields[26];

        size_t pos = flow_id.find('-');
        std::string flow_id_first = flow_id.substr(0, pos);

        // Fast parse — only if all digits
        if (!std::all_of(pkt_str.begin(), pkt_str.end(), ::isdigit) ||
            !std::all_of(fwd_str.begin(), fwd_str.end(), ::isdigit) ||
            !std::all_of(bwd_str.begin(), bwd_str.end(), ::isdigit)) {
            continue;
        }

        int tot_pkts = std::stoi(pkt_str);
        int tot_fwd = std::stoi(fwd_str);
        int tot_bwd = std::stoi(bwd_str);

        if (tot_pkts >= 8) longflow_ids.insert(flow_id);
        flow_packet_count[flow_id]++;
        // if (tot_pkts == 1 && tot_fwd == 1)
        if (fwdflow_ids.count(flow_id) == 0)
        {
            fwdflow_ids[flow_id] = ip1 == flow_id_first ? 1 : 0;
        }    

        if (flow_packet_count[flow_id] != tot_pkts) {
            // optional: disable this for performance
            // std::cerr << "!!!!!!!!!!flow_packet_count mismatch\n";
        }
    }
}

void process_files_in_order(const std::vector<std::string>& files) {
    int count = 0;
    for (const auto& file_path : files) {
        cout << "process_files_in_order:"<<file_path<<"\n";
        std::ifstream infile(file_path);
        if (!infile.is_open()) {
            std::cerr << "Failed to open file: " << file_path << "\n";
            continue;
        }

        std::string line;
        std::vector<std::string> batch;
        // Skip the header
        if (!std::getline(infile, line)) {
            std::cerr << "Empty file or failed to read: " << file_path << "\n";
            continue;
        }

        while (std::getline(infile, line)) {
            line = strip_newlines(line);
            if (line.empty()) continue;

            batch.push_back(line);
            
            if (batch.size() >= BATCH_SIZE) {
                count += batch.size();
                //cout << "count:" << count << endl;
                process_batch_faster(batch);
                batch.clear();
            }
            /*if(count >= 10000){
                infile.close();
                return;
            }*/
        }

        // Process any remaining lines
        if (!batch.empty()) {
            process_batch_faster(batch);
            batch.clear();
        }

        infile.close();
    }
}

std::string make_output_path(const std::string& input_path) {
    fs::path in_path(input_path);
    fs::path out_path = in_path.parent_path() /
                        (in_path.stem().string() + "_long_dir.csv");
    return out_path.string();
}

// Add tag and write output to a new file
void tag_and_save_files_batch(const std::vector<std::string>& files, const std::string& output_suffix = "_long_dir_v2.csv") {
    const size_t WRITE_BATCH_SIZE = 10000;

    for (const auto& file_path : files) {
        std::ifstream infile(file_path);
        if (!infile.is_open()) {
            std::cerr << "Failed to open file: " << file_path << "\n";
            continue;
        }

        std::string output_path = make_output_path(file_path);
        std::ofstream outfile(output_path);
        if (!outfile.is_open()) {
            std::cerr << "Failed to write to output file: " << output_path << "\n";
            continue;
        }

        std::cout << "input_file: " << file_path << ", output_file: " << output_path << std::endl;

        std::string line;
        bool is_first_line = true;
        std::vector<std::string> write_buffer;

        while (std::getline(infile, line)) {
            line = strip_newlines(line);
            if (line.empty()) continue;

            std::istringstream ss(line);
            std::vector<std::string> fields;
            std::string field;

            while (std::getline(ss, field, ',')) {
                fields.push_back(strip_newlines(field));
            }

            if (is_first_line) {
                is_first_line = false;
                write_buffer.push_back(line + ",is_longflow,flowid_dir");
                continue;
            }

            if (fields.empty()) continue;

            const std::string& flow_id = fields[0];
            std::string tag1 = longflow_ids.count(flow_id) ? "long" : "short";
            // std::string tag2 = fwdflow_ids[flow_id];

            // write_buffer.push_back(line + "," + tag1 + "," + std::to_string(fwdflow_ids[flow_id]));
            write_buffer.push_back(line + "," + tag1 + "," + std::to_string(0)); // We didn't use fwdflow_ids in the end, so just put 0 for now

            if (write_buffer.size() >= WRITE_BATCH_SIZE) {
                for (const auto& buffered_line : write_buffer) {
                    outfile << buffered_line << "\n";
                }
                write_buffer.clear();
            }
        }

        // Write remaining lines in buffer
        for (const auto& buffered_line : write_buffer) {
            outfile << buffered_line << "\n";
        }

        infile.close();
        outfile.close();
    }
}

//g++ -std=c++17 label_long_flows_reverseread.cpp -o label_long_flows_reverseread
int main() {
    // Define your directory and filenames
    std::string dir = "/mnt/woodgrp/cuidi/icnp2026/labeld_traces_with_attackesV2/";
    std::vector<std::string> filenames;
    filenames.push_back("2024_0317_mawilab_benign_combined_trace_labeled_v1.csv");
    filenames.push_back("ftp_bruteforce_imc_merged_v1.csv");
    filenames.push_back("slowloris_imc_merged_v1.csv");
    filenames.push_back("ssh_bruteforce_imc_merged_v1.csv");
    // Files to read, in desired order
    // for (int i = 1; i <= 10; ++i) {
    //     //chunk_$num_v1.csv
    //     filenames.push_back(dir + "slowloris-" + std::to_string(i) + "_pcap_latest_v1.csv");
    // }
    // Join them
    std::vector<std::string> input_files;
    for (const auto& name : filenames) {
        input_files.push_back((fs::path(dir) / name).string());
    }

    process_files_in_order(input_files);
    std::cout << "Done. Long flows: " << longflow_ids.size()
              << ", Fwd flows: " << fwdflow_ids.size() << "\n";

    // Second pass: write modified lines with "long"/"short" tags
    tag_and_save_files_batch(input_files);

    return 0;
}
