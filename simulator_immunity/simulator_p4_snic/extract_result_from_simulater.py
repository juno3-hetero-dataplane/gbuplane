#!/usr/bin/env python3
import os
#v21
#input_string1="40500000,40500000,10802779,8922838,1879941,500000,9975,1,23653938,500496,339056,190133,0,0,16507006,3503472,500496,13003534,10131648,500000,9975,1,23653938,500496,339056,190133,0,0,5502335,16507006,3503472,500496,13003533,10131647,22735631,508823,429,150,994445,241904,5921313,17763940,4556206,508823,13207733,10293820,23304466,508811,1018,370,425311,196254,5731505,17194516,3986988,508811,13207527,10293633,23522444,508771,2898,1165,206520,141662,5658219,16974658,3767917,508771,13206740,10292994,"
#input_string2="80900000,80900000,20323229,16965178,3358051,357899,500000,0,49201494,918933,1428906,703665,95176,92871,30269600,6527707,918933,23741893,18767404,357899,500000,0,49201494,918933,1428906,703665,95176,92871,10089866,30269600,6527707,918933,23741891,18767404,46809889,954330,687,308,2912327,570416,11363141,34089424,9592637,954330,24496786,19368630,48080693,954311,1748,849,1641137,517936,10939186,32817559,8321314,954311,24496244,19368200,48638934,954220,5809,3086,1081652,455965,10751752,32255257,7761192,954220,24494064,19366389,"
#v24
#input_string1="86800000,86800000,21679812,0,0,57328,125000,0,50395537,960719,2458133,1251218,2254974,626485,33946330,8980007,960719,24966323,19734324,57330,125000,0,50395528,960717,2458151,1251224,2254978,626484,11315440,33946321,8979997,960717,24966323,19734324,45977169,1016557,728,367,7598922,778595,13607367,40822103,14714821,1016557,26107280,20662975,48013174,1016521,1863,1251,5562775,759937,12928321,38784963,12678422,1016521,26106541,20662387,48885190,1016382,7595,5170,4689374,744247,12635738,37907215,11804048,1016382,26103166,20659660,"
#input_string2="164000000,164000000,38869701,0,0,107265,125000,0,97081082,1714216,4589586,2423545,5885861,1196432,62329332,17885373,1714216,44443959,35296282,107268,125000,0,97081077,1714214,4589646,2423573,5885836,1196427,20776425,62329277,17885334,1714214,44443941,35296267,87960221,1818187,1124,691,16727855,1437242,25346218,76038655,29455163,1818187,46583491,37050995,91908780,1818098,3463,2481,12778912,1411105,24029252,72087757,25505597,1818098,46582159,37049831,93621023,1817864,13585,9898,11064413,1389335,23455130,70365392,23789461,1817864,46575929,37044741,"
#v27
input_string1="86800000,86800000,21679812,0,0,148758,250000,0,51889794,966283,2136823,1043274,925738,466685,32773383,7689719,966283,25083664,19837280,148758,250000,0,51889794,966283,2136824,1043275,925738,466685,10924460,32773382,7689719,966283,25083661,19837278,48454024,1016553,767,362,5122056,722229,12781736,38345209,12237927,1016553,26107281,20662971,50081132,1016525,1839,1134,3494836,694562,12239009,36717029,10610511,1016525,26106516,20662410,50773445,1016398,8858,4328,2799263,666847,12005899,36017697,9914049,1016398,26103648,20660031,"
input_string2="164000000,164000000,38869701,0,0,250000,182836,1,99987013,1719035,4399943,2131203,3013746,995830,59613044,15046991,1719035,44566053,35411462,250000,182830,1,99986998,1719032,4399994,2131223,3013737,995826,19871002,59613008,15046961,1719032,44566045,35411453,92925346,1818183,1118,629,11762717,1359143,23691178,71073536,24489997,1818183,46583537,37051028,96104940,1818104,3402,2267,8582761,1320688,22630552,67891658,21309489,1818104,46582167,37049883,97472358,1817872,14866,8653,7211094,1283624,22170925,66512776,19936198,1817872,46576577,37045285,"
def input_string_process(input_string1, input_string2):
    array1 = input_string1.split(',')
    array2 = input_string2.split(',')
    print("array1:",len(array1))
    input_string=[0]*len(array1)
    if(len(array1)!=len(array2)):
        print("Please check your input_string! The length of two input_string should be same!")
        sys.exit()
    if(int(array2[0]) - int(array1[0]) < 0):
        print("Input_string2 should have larger values than Input_string1!")
        sys.exit()
    for i in range(len(array1)-1) :
        input_string[i] = (int(array2[i])-int(array1[i]))
    return input_string


class BF_structure:
    def __init__(self, false_positive, false_positive_flows, false_negative, false_negative_flows):
        self.false_positive= float(false_positive)
        self.false_positive_flows = float(false_positive_flows)
        self.false_negative = float(false_negative)
        self.false_negative_flows = float(false_negative_flows)
    def print(self, total_pkt, total_tcp_pkts, total_tcp_flows):
        fp_rate = self.false_positive/total_tcp_pkts
        fp_flow_rate = self.false_positive_flows/total_tcp_flows
        fn_rate = self.false_negative/total_tcp_pkts
        fn_flow_rate = self.false_negative_flows/total_tcp_flows
        print("(3)Bloom Filter analyzing:\nFalse positive, false positive flows, false negative, false negative flows")
        print(f"{self.false_positive:.0f},{self.false_positive_flows:.0f},{self.false_negative:.0f},{self.false_negative_flows:.0f}")
        print(f"{fp_rate*100:.2f}%,{fp_flow_rate*100:.2f}%,{fn_rate*100:.2f}%,{fn_flow_rate*100:.2f}%")
        #bfs_fpr_fnr.append([design_name, fp_rate, fp_flow_rate, fn_rate, fn_flow_rate])
class BF_ONLY_structure:
    def __init__(self, bf_pkts_safe, bf_flows_safe, pkts_insnic, snic_pkts_safe, snic_flows_safe, snic_pkts_incomplete, snic_flows_incomplete):
        #For packets analyzing
        self.bf_pkts_safe = float(bf_pkts_safe)
        self.pkts_insnic = float(pkts_insnic)
        self.snic_pkts_safe = float(snic_pkts_safe)
        self.snic_pkts_incomplete = float(snic_pkts_incomplete)
        self.num_msg_sent2snic = float(pkts_insnic)
        #For flows analyzing
        self.bf_flows_safe = float(bf_flows_safe)
        self.snic_flows_safe = float(snic_flows_safe)
        self.snic_flows_incomplete = float(snic_flows_incomplete)
        
    def print(self, total_pkt, total_tcp_pkts, total_tcp_flows):
        #For packets analyzing
        bf_safe_r = self.bf_pkts_safe/total_tcp_pkts
        pkts_insnic_r = self.pkts_insnic/total_tcp_pkts
        snic_safe_r = self.snic_pkts_safe/total_tcp_pkts
        pkts_incomplete_r = self.snic_pkts_incomplete/total_tcp_pkts
        num_msg_r = self.num_msg_sent2snic/total_tcp_pkts

        #For flows analyzing
        flows_bf_safe_r = self.bf_flows_safe/total_tcp_flows
        flows_snic_only_r = (float(total_tcp_flows) - self.bf_flows_safe)/total_tcp_flows
        flows_safe_r = self.snic_flows_safe/total_tcp_flows

        print("\n+++++++BF-ONLY\n(1)Packets Analyzing:\nbf_safe_ratio,snic_pkts_ratio,snic_safe_ratio,pkts_incomplete_ratio,number of pkts sent to sNIC")
        print(f"{self.bf_pkts_safe:.0f},{self.pkts_insnic:.0f},{self.snic_pkts_safe:.0f},{self.snic_pkts_incomplete:.0f},{self.num_msg_sent2snic:.0f}")
        print(f"{bf_safe_r*100:.2f}%,{pkts_insnic_r*100:.2f}%,{snic_safe_r*100:.2f}%,{pkts_incomplete_r*100:.2f}%,{num_msg_r*100:.2f}%\n")
        print("(2)Flows analyzing:\nflows_bf_safe_ratio,flows_safe_ratio,flows_snic_only_ratio")
        print(f"{self.bf_flows_safe:.0f},{self.snic_flows_safe:.0f},{(float(total_tcp_flows)-self.bf_flows_safe):.0f}")
        print(f"{flows_bf_safe_r*100:.2f}%,{flows_safe_r*100:.2f}%,{flows_snic_only_r*100:.2f}%")


class BF_CACHE_structure:
    def __init__(self, pkts_bf_safe, pkts_snic_safe, pkts_insnic, num_msg_sent2snic, flows_bf_safe):
        #For packets analyzing
        self.pkts_bf_safe = float(pkts_bf_safe)
        self.pkts_snic_safe = float(pkts_snic_safe)
        self.pkts_insnic = float(pkts_insnic)
        self.pkts_snic_incomplete = float(pkts_insnic) - float(pkts_snic_safe)
        self.num_msg_sent2snic = float(num_msg_sent2snic)
        #For flows analyzing
        self.flows_bf_safe = float(flows_bf_safe)

    def print(self, total_pkt, total_tcp_pkts, total_tcp_flows):
        #For packets analyzing
        bf_safe_r = self.pkts_bf_safe/total_tcp_pkts
        snic_safe_r = self.pkts_snic_safe/total_tcp_pkts
        pkts_insnic_r = self.pkts_insnic/total_tcp_pkts
        pkts_incomplete_r = self.pkts_snic_incomplete/total_tcp_pkts
        num_msg_r = self.num_msg_sent2snic/total_tcp_pkts

        #For flows analyzing
        flows_bf_safe_r = self.flows_bf_safe/total_tcp_flows
        flows_snic_only_r = (float(total_tcp_flows) - self.flows_bf_safe)/total_tcp_flows

        print("\n+++++++BF-Cache\n(1)Packets analyzing:\nbf_safe_ratio,snic_safe_ratio,pkts_incomplete_ratio,pkts_insnic_ratio,number of pkts sent to sNIC")
        print(f"{self.pkts_bf_safe:.0f},{self.pkts_snic_safe:.0f},{self.pkts_snic_incomplete:.0f},{self.pkts_insnic:.0f},{self.num_msg_sent2snic:.0f}")
        print(f"{bf_safe_r*100:.2f}%,{snic_safe_r*100:.2f}%,{pkts_incomplete_r*100:.2f}%,{pkts_insnic_r*100:.2f}%,{num_msg_r*100:.2f}%\n")

        print("(2)Flows analyzing:\nflows_bf_safe_ratio, flows_snic_only_ratio")
        print(f"{flows_bf_safe_r*100:.2f}%,{flows_snic_only_r*100:.2f}%")
class BF_LOG_structure:
    def __init__(self, bf_pkts_safe, bf_flows_safe, num_msg_sent2snic, pkts_insnic, snic_pkts_safe, snic_flows_safe, snic_pkts_incomplete, snic_flows_incomplete):
        #For packets analyzing
        self.bf_pkts_safe = float(bf_pkts_safe)
        self.pkts_insnic = float(pkts_insnic)
        self.snic_pkts_safe = float(snic_pkts_safe)
        self.snic_pkts_incomplete = float(snic_pkts_incomplete)
        self.num_msg_sent2snic = float(num_msg_sent2snic)
        #For flows analyzing
        self.bf_flows_safe = float(bf_flows_safe)
        self.snic_flows_safe = float(snic_flows_safe)
        self.snic_flows_incomplete = float(snic_flows_incomplete)
    def print(self, total_pkt, total_tcp_pkts, total_tcp_flows):
        #For packets analyzing
        bf_safe_r = self.bf_pkts_safe/total_tcp_pkts
        pkts_insnic_r = self.pkts_insnic/total_tcp_pkts
        snic_safe_r = self.snic_pkts_safe/total_tcp_pkts
        pkts_incomplete_r = self.snic_pkts_incomplete/total_tcp_pkts
        num_msg_r = self.num_msg_sent2snic/total_tcp_pkts

        #For flows analyzing
        flows_bf_safe_r = self.bf_flows_safe/total_tcp_flows
        flows_snic_only_r = (float(total_tcp_flows) - self.bf_flows_safe)/total_tcp_flows
        flows_safe_r = self.snic_flows_safe/total_tcp_flows

        print("\n+++++++BF-LOG\n(1)Packets Analyzing:\nbf_safe_ratio,snic_pkts_ratio,snic_safe_ratio,pkts_incomplete_ratio,number of pkts sent to sNIC")
        print(f"{self.bf_pkts_safe:.0f},{self.pkts_insnic:.0f},{self.snic_pkts_safe:.0f},{self.snic_pkts_incomplete:.0f},{self.num_msg_sent2snic:.0f}")
        print(f"{bf_safe_r*100:.2f}%,{pkts_insnic_r*100:.2f}%,{snic_safe_r*100:.2f}%,{pkts_incomplete_r*100:.2f}%,{num_msg_r*100:.2f}%\n")
        print("(2)Flows analyzing:\nflows_bf_safe_ratio,flows_safe_ratio,flows_snic_only_ratio")
        print(f"{flows_bf_safe_r*100:.2f}%,{flows_safe_r*100:.2f}%,{flows_snic_only_r*100:.2f}%")
    

class Cuckoo_LOG_structure:
    def __init__(self, bf_pkts_safe, bf_flows_safe, num_msg_sent2snic, pkts_insnic, snic_pkts_safe, snic_flows_safe, snic_pkts_incomplete, snic_flows_incomplete):
        #For packets analyzing
        self.bf_pkts_safe = float(bf_pkts_safe)
        self.pkts_insnic = float(pkts_insnic)
        self.snic_pkts_safe = float(snic_pkts_safe)
        self.snic_pkts_incomplete = float(snic_pkts_incomplete)
        self.num_msg_sent2snic = float(num_msg_sent2snic)
        #For flows analyzing
        self.bf_flows_safe = float(bf_flows_safe)
        self.snic_flows_safe = float(snic_flows_safe)
        self.snic_flows_incomplete = float(snic_flows_incomplete)
    def print(self, total_pkt, total_tcp_pkts, total_tcp_flows):
        #For packets analyzing
        bf_safe_r = self.bf_pkts_safe/total_tcp_pkts
        pkts_insnic_r = self.pkts_insnic/total_tcp_pkts
        snic_safe_r = self.snic_pkts_safe/total_tcp_pkts
        pkts_incomplete_r = self.snic_pkts_incomplete/total_tcp_pkts
        num_msg_r = self.num_msg_sent2snic/total_tcp_pkts

        #For flows analyzing
        flows_bf_safe_r = self.bf_flows_safe/total_tcp_flows
        flows_snic_only_r = (float(total_tcp_flows) - self.bf_flows_safe)/total_tcp_flows
        flows_safe_r = self.snic_flows_safe/total_tcp_flows

        print("(1)Packets Analyzing:\nbf_safe_ratio,snic_pkts_ratio,snic_safe_ratio,pkts_incomplete_ratio,number of pkts sent to sNIC")
        print(f"{self.bf_pkts_safe:.0f},{self.pkts_insnic:.0f},{self.snic_pkts_safe:.0f},{self.snic_pkts_incomplete:.0f},{self.num_msg_sent2snic:.0f}")
        print(f"{bf_safe_r*100:.2f}%,{pkts_insnic_r*100:.2f}%,{snic_safe_r*100:.2f}%,{pkts_incomplete_r*100:.2f}%,{num_msg_r*100:.2f}%\n")
        print("(2)Flows analyzing:\nflows_bf_safe_ratio,flows_safe_ratio,flows_snic_only_ratio")
        print(f"{flows_bf_safe_r*100:.2f}%,{flows_safe_r*100:.2f}%,{flows_snic_only_r*100:.2f}%")

def check_create_output_folder(output_folder):
    # Check if the directory exists
    if not os.path.exists(output_folder):
        # If it doesn't exist, create it
        os.makedirs(output_folder)

def get_res(input_array):
    res_array = []
    print("len(res_array):",len(res_array))
    print("input_array:", len(input_array))
    if(len(input_array) == 1):
        res_array = input_array.split(',')
    else:
        res_array=input_array
    print("len(res_array):",len(res_array))
    if(len(res_array)<=50):
        print("input string is too short")
        return
    total_pkts = float(res_array[0])
    total_tcp_pkts = float(res_array[1])
    total_tcp_flows = float(res_array[2])
    """bfonly = BF_ONLY_structure(res_array[37], res_array[44], res_array[45], res_array[38])
    bfonly_bf = BF_structure(res_array[39], res_array[40], res_array[41], res_array[42])
    #pkts_bf_safe, pkts_snic_safe, pkts_insnic, num_msg_sent2snic
    bfcache = BF_CACHE_structure(res_array[10],res_array[29],res_array[20],res_array[21], res_array[11])
    bfcache_bf = BF_structure(res_array[12], res_array[13], res_array[14], res_array[15])
    #self, pkts_bf_safe, pkts_snic_safe, pkts_insnic, num_msg_sent2snic
    bflog = BF_LOG_structure(res_array[53],res_array[62],res_array[61],res_array[60], res_array[54])
    bflog_bf = BF_structure(res_array[55], res_array[56], res_array[57], res_array[58])
    bfonly.print(total_pkts,total_tcp_pkts,total_tcp_flows)
    #bfonly_bf.print(total_pkts,total_tcp_pkts,total_tcp_flows)"""
    #bf_pkts_safe, bf_flows_safe, pkts_insnic, snic_pkts_safe, snic_flows_safe, snic_pkts_incomplete, snic_flows_incomplete
    bfonly = BF_ONLY_structure(res_array[8], res_array[9], res_array[14], res_array[15], res_array[16], res_array[17], res_array[18])
    bfonly_bf = BF_structure(res_array[10], res_array[11], res_array[12], res_array[13])
    #bf_pkts_safe, bf_flows_safe, num_msg_sent2snic, pkts_insnic, snic_pkts_safe, snic_flows_safe, snic_pkts_incomplete, snic_flows_incomplete
    bflog = BF_LOG_structure(res_array[22],res_array[23],res_array[28],res_array[29], res_array[30], res_array[31], res_array[32],res_array[33],)
    bflog_bf = BF_structure(res_array[24], res_array[25], res_array[26],res_array[27])
    #bf_pkts_safe, bf_flows_safe, num_msg_sent2snic, pkts_insnic, snic_pkts_safe, snic_flows_safe, snic_pkts_incomplete, snic_flows_incomplete
    cuckoo_log_8w1d = Cuckoo_LOG_structure(res_array[34],res_array[35],res_array[40], res_array[41], res_array[42], res_array[43], res_array[44], res_array[45])
    cuckoo_log_bf_8w1d = BF_structure(res_array[36], res_array[37], res_array[38], res_array[39])
    #pkts_bf_safe,num_msg_sent2snic, pkts_insnic, pkts_snic_safe , flows_bf_safe, flows_snic_safe
    cuckoo_log_4w2d = Cuckoo_LOG_structure(res_array[46],res_array[47],res_array[52], res_array[53], res_array[54], res_array[55], res_array[56], res_array[57])
    cuckoo_log_bf_4w2d = BF_structure(res_array[48], res_array[49], res_array[50], res_array[51])
    #pkts_bf_safe,num_msg_sent2snic, pkts_insnic, pkts_snic_safe , flows_bf_safe, flows_snic_safe
    cuckoo_log_2w4d = Cuckoo_LOG_structure(res_array[58],res_array[59],res_array[64], res_array[65], res_array[66], res_array[67], res_array[68], res_array[69])
    cuckoo_log_bf_2w4d = BF_structure(res_array[60], res_array[61], res_array[62], res_array[63])

    bfonly.print(total_pkts,total_tcp_pkts,total_tcp_flows)
    bfonly_bf.print(total_pkts,total_tcp_pkts,total_tcp_flows)

    #bflog.print(total_pkts,total_tcp_pkts,total_tcp_flows)
    #bflog_bf.print(total_pkts,total_tcp_pkts,total_tcp_flows)

    #print("\n+++++++OBF-Log-8w1d")
    #cuckoo_log_8w1d.print(total_pkts,total_tcp_pkts,total_tcp_flows)
    #cuckoo_log_bf_8w1d.print(total_pkts,total_tcp_pkts,total_tcp_flows)

    print("\n+++++++OBF-Log-4w2d")
    cuckoo_log_4w2d.print(total_pkts,total_tcp_pkts,total_tcp_flows)
    cuckoo_log_bf_4w2d.print(total_pkts,total_tcp_pkts,total_tcp_flows)

    print("\n+++++++OBF-Log-2w4d")
    cuckoo_log_2w4d.print(total_pkts,total_tcp_pkts,total_tcp_flows)
    cuckoo_log_bf_2w4d.print(total_pkts,total_tcp_pkts,total_tcp_flows)

input_string = input_string_process(input_string1, input_string2)
print("Input_string:")
print(input_string)
get_res(input_string)
#print(bfs_fpr_fnr)