# README
## Library requirement
It is easy to install the python libraries as the following

`pip3 install glob`

`pip3 install scapy`

## 1. simulator_bf_snic_v7.py
This script is for simulating the code of P4 switch and smartNIC.

BF_4FTS(also names BF_CACHE): This includes Bloom filter in P4, 4 tables in P4 and smartNIC.

BF_ONLY: P4 has only Bloom filter. When there are some packets not hit in BF, send packets to sNIC for monitoring.

BF_LOG: Our paper's final design. P4 has BF and a few flow logs for batching packets not in BF to sNIC. For example, we batch 3 packets into one single packet sent to sNIC.

### Run simulator_bf_snic_v7.py
`./simulator_bf_snic_v7.py [result filename suffix] [csv files or directory]`
### Result 
In the script, it will create a result directory `~/trafficMonitor_res1`. And given the `[result filename suffix]` you input, it will create a result file under the `~/trafficMonitor_res1`. During running, it will output intermediate result in the result file. You don't need to wait until the program stops. The longer the program runs, the more stable result is. To get the intermediate result, just copy the last line of the result file, and paste it into the `input_string` in extract_result_from_simulater.py. And you can get the most important result.

## 2. extract_result_from_simulator.py
The simulator_bf_snic_v7.py generates too many result and it may be confusing. Copy the last line of the result file of simulator_bf_snic_v7.py to the input_string of extract_result_from_simulater.py.
### Run command: 
`./extract_result_from_simulator.py`

## 3. MyBloomFilter.py
This script includes some bloom filter functions used by simulator_bf_snic_v7.py

