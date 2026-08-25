#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <set>
#include <unordered_set>
#include <unordered_map>
#include <algorithm>
using namespace std;
//g++ -std=c++17 -O2 -o check_netbeacon_gt_batch_threshold check_netbeacon_gt_batch_threshold.cpp 
//./check_netbeacon_gt_batch_threshold -f1 ~/netbeacon_res/mawi_1115_attacker_lists_gt.csv -f2 ~/netbeacon_res/tmp_100csvs_attackers_list.csv -f1n 100 -at "Address Scan"
bool Count_Srcip_only = true;
std::vector<std::string> split(const std::string& line, char delimiter = ',') {
    std::vector<std::string> tokens;
    std::string item;
    bool in_quotes = false;
    for (char c : line) {
        if (c == '"') {
            in_quotes = !in_quotes;
            item.push_back(c);
        } else if (c == delimiter && !in_quotes) {
            tokens.push_back(item);
            item.clear();
        } else {
            item.push_back(c);
        }
    }
    tokens.push_back(item);
    return tokens;
}

std::unordered_set<std::string> load_attacker_ips_gt(const std::string& file_path, const std::string& attack_type, int num_duplicate) {
    std::ifstream infile(file_path);
    std::unordered_set<std::string> result; 
    std::string line;
    getline(infile, line); // Skip header

    while (getline(infile, line)) {
        auto tokens = split(line);
        // cout << "line:" << line << endl;
        if (tokens.size() < 2) continue;
        std::string ip = tokens[1];
        std::string type = tokens[0];
        
        // if (attack_type.empty() || type == attack_type) {
        if (attack_type.empty() || (type.find(attack_type) != std::string::npos)){
            for (int i = 0; i < num_duplicate; ++i) {
                string tmp = ip + ":" + std::to_string(i);
                //cout << "tmp:" << tmp << endl;
                result.insert(ip + ":" + std::to_string(i));
            }
        }
    }
    return result;
}

std::vector<string> load_attacker_results_filter(const std::string& file_path, const std::string& attack_type, int threshold) {
    std::ifstream infile(file_path);
    // std::vector<std::string> result;
    std::unordered_set<std::string> result;
    std::unordered_map<std::string, int> ip_count;
    std::string line;
    int counterlines = 0;
    getline(infile, line); // Skip header

    while (getline(infile, line)) {
        auto tokens = split(line);
        if (tokens.size() < 7) continue;

        std::string srcip = tokens[0];
        std::string dstip = tokens[1];
        std::string type = tokens[6];
        // std::cout << "Not Accepted: " << srcip << ", " << dstip << ", " << type << std::endl;
        // Optional: trim any trailing whitespace
        type.erase(remove(type.begin(), type.end(), '\r'), type.end());
        type.erase(remove(type.begin(), type.end(), '\n'), type.end());

        // if (attack_type.empty() || type == attack_type) {
        if (attack_type.empty() || (type.find(attack_type) != std::string::npos)){
            counterlines++;
            // std::cout << "Accepted: " << srcip << ", " << dstip << ", " << type << std::endl;
            // result.emplace_back(srcip, dstip);
            ip_count[srcip]++;
            if(!Count_Srcip_only){
                ip_count[dstip]++;
            }
            if (ip_count[srcip] >= threshold && result.count(srcip) == 0) {
                result.insert(srcip);
            }
            if (ip_count[dstip] >= threshold && result.count(dstip) == 0) {
                result.insert(dstip);
            }
        }
    }
    cout << "# lines of Result file: " << counterlines << ", Threshold to identify as attackers:" << threshold << endl;
    std::vector<std::string> my_vector(result.begin(), result.end());
    return my_vector;
}

//Not use it now
std::vector<string> filter_attacker_results_threshold(std::vector<std::pair<std::string, std::string>> all_ips, int threshold) {
    std::unordered_map<std::string, int> ip_count;
    std::vector<std::string> result;

    // Count each IP (whether src or dst)
    for (const auto& [src, dst] : all_ips) {
        ip_count[src]++;
        ip_count[dst]++;
    }

    // Collect IPs that exceed threshold
    for (const auto& [ip, count] : ip_count) {
        if (count >= threshold) {
            result.push_back(ip);
        }
    }

    return result;
}

int fast_vertex_cover_batch(std::vector<std::pair<std::string, std::string>>& edges, size_t batch_size = 50) {
    std::unordered_map<std::string, std::unordered_set<std::string>> adj;
    for (const auto& [u, v] : edges) {
        if (u == v) continue;
        adj[u].insert(v);
        adj[v].insert(u);
    }

    std::unordered_set<std::string> cover;

    while (!adj.empty()) {
        // Build a vector of (node, degree)
        std::vector<std::pair<std::string, size_t>> degree_list;
        for (const auto& [node, neighbors] : adj) {
            degree_list.emplace_back(node, neighbors.size());
        }

        // Sort descending by degree
        std::sort(degree_list.begin(), degree_list.end(),
                  [](const auto& a, const auto& b) { return a.second > b.second; });

        // Take top-k nodes
        size_t actual_batch = std::min(batch_size, degree_list.size());
        std::vector<std::string> batch;
        for (size_t i = 0; i < actual_batch; ++i) {
            batch.push_back(degree_list[i].first);
            cover.insert(degree_list[i].first);
        }

        // Remove all their incident edges
        for (const auto& node : batch) {
            for (const auto& neighbor : adj[node]) {
                adj[neighbor].erase(node);
            }
            adj.erase(node);
        }

        // Clean up any nodes with no neighbors
        std::vector<std::string> to_remove;
        for (const auto& [node, neighbors] : adj) {
            if (neighbors.empty()) to_remove.push_back(node);
        }
        for (const auto& node : to_remove) {
            adj.erase(node);
        }
        int flagnum = 0;
        if(cover.size()%1000 == flagnum || adj.size() == 0){
            std::cout << "adj.size() after batch: " << adj.size() << ", cover size: " << cover.size() << std::endl;
            flagnum++;
        }
        
    }

    return cover.size();
}


int greedy_vertex_cover(std::set<std::pair<std::string, std::string>> edges) {
    std::unordered_set<std::string> cover;
    while (!edges.empty()) {
        std::unordered_map<std::string, int> degree;
        for (const auto& e : edges) {
            degree[e.first]++;
            degree[e.second]++;
        }

        auto max_node = std::max_element(degree.begin(), degree.end(),
            [](const auto& a, const auto& b) { return a.second < b.second; })->first;

        cover.insert(max_node);
        std::set<std::pair<std::string, std::string>> new_edges;
        for (const auto& e : edges) {
            if (e.first != max_node && e.second != max_node) {
                new_edges.insert(e);
            }
        }
        edges = std::move(new_edges);
    }
    return cover.size();
}

std::pair<int, int> analyze_lists(
    const std::vector<std::pair<std::string, std::string>>& list1,
    const std::unordered_set<std::string>& gt_list) {

    std::unordered_set<std::string> elements;
    std::set<std::pair<std::string, std::string>> not_in_gt;
    int correct_ips_gt = 0;
    cout << "list1.size:" << list1.size() << ",gt_list.size:" << gt_list.size() << endl;
    for (const auto& p : list1) {
        if (gt_list.find(p.first) == gt_list.end() && gt_list.find(p.second) == gt_list.end()) {
        // if (gt_list.find(p.first) == gt_list.end()) {
            not_in_gt.insert(std::minmax(p.first, p.second));
            // not_in_gt.insert({p.first, p.second});
        }else{
            if(gt_list.find(p.first) != gt_list.end()){
                elements.insert(p.first);
            }
            if(gt_list.find(p.second) != gt_list.end()){
                elements.insert(p.second);
            }
        }
    }
    cout << "# lines of Not in Ground Truth result:" << not_in_gt.size() << endl;
    std::vector<std::pair<std::string, std::string>> edge_vec(not_in_gt.begin(), not_in_gt.end());
    int wrong_attacker_list1 = fast_vertex_cover_batch(edge_vec);
    // int wrong_attacker_list1 = not_in_gt.size();
    correct_ips_gt = elements.size();
    return {wrong_attacker_list1, correct_ips_gt};
}

std::pair<int, int> compare_lists(
    const std::vector<string>& list1,
    const std::unordered_set<std::string>& gt_list) {

    int correct_ips_gt = 0;
    int wrong_ips_res = 0;
    cout << "list1.size:" << list1.size() << ",gt_list.size:" << gt_list.size() << endl;
    for (const auto& p : list1) {
        if (gt_list.find(p) == gt_list.end()) {
            wrong_ips_res++;
        }else{
            correct_ips_gt++;
        }
    }
    return {wrong_ips_res, correct_ips_gt};
}

int main(int argc, char* argv[]) {
    std::string fileA, fileB, attack_type = "";
    int num_duplicate = 4;
    int threshold;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if ((arg == "-f1" || arg == "--groundtruth") && i + 1 < argc) fileA = argv[++i];
        else if ((arg == "-f1n" || arg == "--groundtruth_duplicates") && i + 1 < argc) num_duplicate = std::stoi(argv[++i]);
        else if ((arg == "-f2" || arg == "--finalfile") && i + 1 < argc) fileB = argv[++i];
        else if ((arg == "-at" || arg == "--attack_type") && i + 1 < argc) attack_type = argv[++i];
        else if ((arg == "-t" || arg == "--threshold") && i + 1 < argc) threshold = std::stoi(argv[++i]);
    }

    if (fileA.empty() || fileB.empty()) {
        std::cerr << "Missing required files. Usage: -f1 <gt.csv> -f2 <res.csv> [-f1n N] [-at type]\n";
        return 1;
    }

    auto ips_A = load_attacker_ips_gt(fileA, attack_type, num_duplicate);
    auto ips_B = load_attacker_results_filter(fileB, attack_type, threshold);
    auto [wrong_attacker_list1, correct_gt] = compare_lists(ips_B, ips_A);//analyze_lists
    int total_attacker_list1 = wrong_attacker_list1 + correct_gt;
    int total_gt_ips = ips_A.size();
    //int total_pred = ips_B.size();
    //int correct_groups = total_pred - wrong_attacker_list1;

    double precision = total_attacker_list1 > 0 ? (double)correct_gt / total_attacker_list1 : 0.0;
    double recall = total_gt_ips > 0 ? (double)correct_gt / total_gt_ips : 0.0;
    double f1 = (precision + recall) > 0 ? 2 * precision * recall / (precision + recall) : 0.0;
    std::cout << "Monitor attack: " << attack_type << "\n";
    std::cout << "GroundTruth: " << ips_A.size() << "\n";
    //std::cout << "# Correct Groups: " << correct_groups << "\n";
    std::cout << "# Wrong attacker ips: " << wrong_attacker_list1 << "\n";
    std::cout  << " # Correct attackers: " << correct_gt << "\n";
    std::cout << "Precision: " << precision << ", recall: " << recall << ", f1 Score: " << f1 << "\n";
    return 0;
}
