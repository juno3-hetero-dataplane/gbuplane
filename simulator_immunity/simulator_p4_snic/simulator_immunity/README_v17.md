# Immunity Simulator (v17) — Usage

## Setup

```bash
./install_pkgs.sh          # scapy / bitarray / pandas / scikit-learn
```

You **must run from this directory** — the scripts use relative imports for
`queries/`, `zeek_scripts/`, `MyBloomFilter.py`, `SNIC_csv_find_attacker_only.py`.

```bash
cd /mnt/woodgrp/cuidi/simulator_immunity/simulator_p4_snic/simulator_immunity
```

---

## 1. Run the simulation — `v17_simulator_off_snic_FT_find_attacker_only_simplified.py`

```bash
./v17_simulator_off_snic_FT_find_attacker_only_simplified.py <result-file-suffix> <csv-dir | csv-file ...>
```

Example:

```bash
./v17_simulator_off_snic_FT_find_attacker_only_simplified.py mawi20240317 \
    /mnt/woodgrp/cuidi/finaltraces_mawi1216/chunks/
```

- If the second argument is a directory, every file matching `pattern_pcaps`
  (default `*.csv`) in it is used. You can also list multiple csv files instead.
- Multiple input files are merged onto a single timestamp-ordered timeline.

### Settings to check before running (lines 52–90 of the script)

| Variable | Meaning |
|----------|---------|
| `result_dir` / `result_dir_scanner` | Output directories, default `/mnt/woodgrp/cuidi/icnp2026/immunity_res/` |
| `Use_mawi20240317` / `Use_Caida` / `Use_cicids` / `Use_mawi1115` / … | **Exactly one must be True** — selects which ground-truth attacker lists are loaded |
| `NUMBER_pkts_monitored` | Packets per flow monitored on the sNIC (default 4) |
| `Filter_size` | OFF capacity divisor (entries = 524288 / `Filter_size`) |
| `ground_truth_label_name` / `flow_model_label_name` | Label column names — switch between immunity and netbeacon here |
| `Benign_label` | Benign label value (`BENIGN` or `UNKNOWN`) |
| `Num_read_csv_duplicates` | Replicate each packet N times to scale up traffic (default 1) |
| `Sketch_Enable` / `Slowloris_ssh_enable` | Enable Univmon sketch / slowloris+bruteforce detectors |
| `num_pkts_readed_stop` | Cap packets read, for debugging (default `math.inf`) |

### Input CSV requirements

Per-packet CSV with a header row; only TCP (`ip_proto == '6'`) rows are processed.
Required columns:

`flow_id` (formatted `src-dst-sport-dport-proto`), `src_ip`, `dst_ip`, `src_port`,
`dst_port`, `ip_proto`, `timestamp` (nanoseconds), `tot_packets`, `flowid_dir`,
`syn`, `syn_ack`, `ack_flag`, `rst`, `payload_length`, `http_method`,
`http_status_code`, plus the label columns `attack_type` (ground truth),
`immunity_flowmodel_label`, `immunity_flowmodel_labelscore`.

### Output

The script prints the real paths on startup. They look like:

```
<result_dir>/<suffix>_<ts>_<N>duplicates_filtersize<F>_immunity_res.csv            <- main stats log (used in step 2)
<result_dir>/<suffix>_<ts>_<N>duplicates_filtersize<F>_immunity_attackers_list.csv
<result_dir_scanner>_<suffix><ts>/newzeekscan_immunity_zeekscan_result.csv         <- scan detection
                                  ..._zeek_slowloris_result.csv
                                  ..._zeek_ssh_bruteforce_result.csv
                                  ..._zeek_ftp_bruteforce_result.csv
                                  ..._zeek_synflood_victim{,_flows}_result.csv
```

The main stats log appends one cumulative counter line per 100k packets; the last
line holds the final totals.

---

## 2. Read the results — `extract_simulator_res.py`

```bash
./extract_simulator_res.py <path-to-main-stats-log>
```

Example:

```bash
./extract_simulator_res.py \
  /mnt/woodgrp/cuidi/icnp2026/immunity_res/mawi20240317_2026-08-25_01-00-00_1duplicates_filtersize2_immunity_res.csv
```

It parses the last non-empty line and prints percentages grouped as:

1. Overview — total packets, total flows, ground-truth benign/suspicious share
2. **MFT/MST** — hits, correctly hit / others / mis-hit
3. **OFF** — benign and suspicious hits, FPR and FNR (per packet and per flow)
4. **sNIC LRU** — miss / hit / add / forwarded to ML, over-threshold and evicted packets
5. **ML accuracy** — precision and recall, with-score and no-score
6. A final header row + value row in CSV form, ready to paste into a plot

