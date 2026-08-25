#!/usr/bin/env python3
#Independencies:
#sudo pip install bitarray

import binascii
from bitarray import bitarray
import hashlib


class MyBloomFilter_1cell:
    def __init__(self, size, seedvalue):
        self.size = size
        self.seed = seedvalue
        self.filter = bitarray(size)
        self.filter.setall(0)
    
    def add(self, str_tuples, hashval):
        self.filter[hashval] = True

    def contains(self, str_tuples, hashval):
        return self.filter[hashval]
    def flush(self):
        self.filter.setall(0)

class MyBloomFilter_1cell_3:
    def __init__(self, size, seedvalue=123):

        self.seed = seedvalue
        self.bloomfilter_flows1 = MyBloomFilter_1cell(size, seedvalue)
        self.bloomfilter_flows2 = MyBloomFilter_1cell(size, seedvalue+1)
        self.bloomfilter_flows3 = MyBloomFilter_1cell(size, seedvalue+2)
        self.size = size
        self.flows_in_bf = 0
    def sha_hash(self, str_tuples):
        value_bytes = str_tuples.encode()
        sha256_hash = hashlib.sha256(value_bytes).hexdigest()

        # Convert the hexadecimal string to bytes
        #hash_bytes = bytes.fromhex(sha256_hash)

        # Convert the bytes to a binary representation
        #hash_binary = bin(int.from_bytes(hash_bytes, byteorder='big')).lstrip('0b')

        #print("hash_binary", hash_binary)
        hash1 = (int(sha256_hash[:8], 16) & 0xFFFFFFFF)%self.size
        hash2 = (int(sha256_hash[8:16], 16) & 0xFFFFFFFF)%self.size
        hash3 = (int(sha256_hash[16:24], 16) & 0xFFFFFFFF)%self.size
        #print("hash1, hash2, hash3:", hash1, hash2, hash3)
        #print("hash1, hash2, hash3:", bin(hash1), bin(hash2), bin(hash3))
        return hash1, hash2, hash3
    
    def crc_hash(self, str_tuples):
        value_bytes = str_tuples.encode()
        crc = binascii.crc32(value_bytes) & 0xffffffff
        
        hash1 = crc & 0x3FFFFF              #[0:22]
        hash2 = (crc & 0x7FFFFE0) >> 5    #[5:27]
        hash3 = (crc & 0xFFFFFC00) >> 10    #[10:32]
        #print("crc binary value:{}, hash1:{},hash2:{},hash3:{}".format(bin(crc), bin(hash1), bin(hash2), bin(hash3)))
        return hash1, hash2, hash3

    def contains(self, str_tuples):
        hash1, hash2, hash3 = self.sha_hash(str_tuples)
        if self.bloomfilter_flows1.contains(str_tuples, hash1) and self.bloomfilter_flows2.contains(str_tuples, hash2) and self.bloomfilter_flows3.contains(str_tuples, hash3):
            return 1
        else:
            return 0
        
    def add(self, str_tuples):
        hash1, hash2, hash3 = self.sha_hash(str_tuples)
        self.bloomfilter_flows1.add(str_tuples, hash1)
        self.bloomfilter_flows2.add(str_tuples, hash2)
        self.bloomfilter_flows3.add(str_tuples, hash3)
        self.flows_in_bf += 1

    def flush_all(self):
        self.bloomfilter_flows1.flush()
        self.bloomfilter_flows2.flush()
        self.bloomfilter_flows3.flush()
        self.flows_in_bf = 0


class MyBloomFilter_1cell_2:
    def __init__(self, size, seedvalue=123):
        self.seed = seedvalue
        self.bloomfilter_flows1 = MyBloomFilter_1cell(size, seedvalue)
        self.bloomfilter_flows2 = MyBloomFilter_1cell(size, seedvalue+1)
        self.size = size
        self.flows_in_bf = 0
        
    def sha_hash(self, str_tuples):
        value_bytes = str_tuples.encode()
        sha256_hash = hashlib.sha256(value_bytes).hexdigest()

        # Convert the hexadecimal string to bytes
        #hash_bytes = bytes.fromhex(sha256_hash)

        # Convert the bytes to a binary representation
        #hash_binary = bin(int.from_bytes(hash_bytes, byteorder='big')).lstrip('0b')

        #print("hash_binary", hash_binary)
        hash1 = (int(sha256_hash[:8], 16) & 0xFFFFFFFF)%self.size
        hash2 = (int(sha256_hash[8:16], 16) & 0xFFFFFFFF)%self.size
        #print("hash1, hash2, hash3:", hash1, hash2, hash3)
        #print("hash1, hash2, hash3:", bin(hash1), bin(hash2), bin(hash3))
        return hash1, hash2


    def contains(self, str_tuples):
        hash1, hash2 = self.sha_hash(str_tuples)
        if self.bloomfilter_flows1.contains(str_tuples, hash1) and self.bloomfilter_flows2.contains(str_tuples, hash2):
            return 1
        else:
            return 0
        
    def add(self, str_tuples):
        hash1, hash2 = self.sha_hash(str_tuples)
        self.bloomfilter_flows1.add(str_tuples, hash1)
        self.bloomfilter_flows2.add(str_tuples, hash2)
        self.flows_in_bf += 1

    def flush_all(self):
        self.bloomfilter_flows1.flush()
        self.bloomfilter_flows2.flush()
        self.flows_in_bf = 0

class MyBloomFilter:
    def __init__(self, size, seedvalue=234):
        self.size = size
        self.seed = seedvalue
        self.filter = bitarray(size)
        self.filter.setall(0)

    """
    def crc_hash_value(self, value):
        value_bytes = str(value).encode()
        str_1="10.10.10.1,10.10.10.2,80,10,17"
        value_bytes_1 = str_1.encode()
        print("value_bytes_1:", value_bytes_1)
        crc = binascii.crc32(value_bytes) & 0xffffffff
        print("value,crc:",value, crc)
        crc2 = binascii.crc32(value_bytes_1) & 0xffffffff
        print("value,crc:",value, crc2)
        hash1 = crc % self.size
        hash2 = (crc >> 10) % self.size
        hash3 = (crc >> 20) % self.size
        return hash1, hash2, hash3
    def add(self, value):
        hash1, hash2, hash3 = self.crc_hash(value)
        self.filter[hash1] = True
        self.filter[hash2] = True
        self.filter[hash3] = True

    def contains(self, value):
        hash1, hash2, hash3 = self.crc_hash(value)
        return self.filter[hash1] and self.filter[hash2] and self.filter[hash3]
    """
    
    def crc_hash(self, str_tuples):
        value_bytes = str_tuples.encode()
        crc = binascii.crc32(value_bytes) & 0xffffffff
        hash1 = crc & 0x3FFFFF
        hash2 = (crc & 0x7FFFFE0) >> 5    #[5:27]
        hash3 = (crc & 0xFFFFFC00) >> 10    #[10:32]
        return hash1, hash2, hash3
    
    def add(self, str_tuples):
        hash1, hash2, hash3 = self.crc_hash(str_tuples)
        self.filter[hash1] = True
        self.filter[hash2] = True
        self.filter[hash3] = True

    def contains(self, str_tuples):
        hash1, hash2, hash3 = self.crc_hash(str_tuples)
        return self.filter[hash1] and self.filter[hash2] and self.filter[hash3]
    def flush(self):
        self.filter.setall(0)


# Usage example:
#bloom_filter = BloomFilter(1000000)  # Create a Bloom filter with a size of 1million

# Add values to the Bloom filter
#bloom_filter.add("10.10.1.2,10.10.1.1,10,20,1")
#bloom_filter.add("10.10.1.3,10.10.1.1,10,22,1")
#bloom_filter.add("10.10.1.2,10.10.1.1,10,20,1")

# Check if values are present in the Bloom filter
#print(bloom_filter.contains("10.10.1.2,10.10.1.1,10,20,1"))  # Output: True
#print(bloom_filter.contains("10.10.1.3,10.10.1.1,10,22,1"))  # Output: True
#print(bloom_filter.contains("10.10.1.3,10.10.1.1,10,22,1"))  # Output: True
#print(bloom_filter.contains("10.10.1.2,10.10.1.1,10,21,1"))  # Output: False (value not present)



################### Each cell contains a key in BF#################
class Cuckoo_BF_one:
    def __init__(self, size, depth):
        self.size = size
        self.keysize = 2 #2 of 4bits
        self.depth = depth
        self.filter = [[0 for _ in range(size)] for _ in range(depth)]
        self.cur_entries_number = 0
        self.flush()
    
    def sha_hash(self, str_tuples):
        value_bytes = str_tuples.encode()
        sha256_hash = hashlib.sha256(value_bytes).hexdigest()
        offset = 2
        val1 = int(sha256_hash[:8], 16) & 0xFFFFFFFF
        hash1 = val1 % self.size
        key1 = (int(sha256_hash[8:8+offset], 16) & 0xFF)
        #key2 = (int(sha256_hash[8+offset : 8+offset*2], 16) & 0xFF)
        #key3 = (int(sha256_hash[8+offset*2 : 8+offset*3], 16) & 0xFF)
        #print("hash1, hash2, hash3:", hash1, hash2, hash3)
        #print("hash1, hash2, hash3:", bin(hash1), bin(hash2), bin(hash3))
        return hash1,key1
        #return 1,key1
    
    def add(self, str_tuples):
        index,key = self.sha_hash(str_tuples)
        #print(f"index:{index},{key}")
        cur_key = key
        self.cur_entries_number += 1
        for i in range(self.depth):
            #print("cur_key:", cur_key)
            if(self.filter[i][index]==0):
                self.filter[i][index]= cur_key
                return self.cur_entries_number
            elif(self.filter[i][index]!=cur_key):
                tmp = self.filter[i][index]
                self.filter[i][index] = cur_key
                cur_key = tmp
        self.cur_entries_number -= 1
        return self.cur_entries_number
        
    def contains(self, str_tuples):
        index, key = self.sha_hash(str_tuples)
        for i in range(self.depth):
            if(self.filter[i][index]==key):
                #print(f"self.filter[i][index]:{self.filter[i][index]},  key:{key}")
                return 1
                
        return 0

    def add_id_hval(self, index, key):
        cur_key = key
        self.cur_entries_number += 1
        for i in range(self.depth):
            #print("cur_key:", cur_key)
            if(self.filter[i][index]==0):
                self.filter[i][index]= cur_key
                return self.cur_entries_number
            elif(self.filter[i][index]!=cur_key):
                tmp = self.filter[i][index]
                self.filter[i][index] = cur_key
                cur_key = tmp
        self.cur_entries_number -= 1
        return self.cur_entries_number
    def contains_id_hval(self, index, key):
        for i in range(self.depth):
            if(self.filter[i][index]==key):
                #print(f"self.filter[i][index]:{self.filter[i][index]},  key:{key}")
                return 1
                
        return 0
    def print_cuckoo(self):
        print(self.filter)
    def flush(self):
        self.filter = [[0 for _ in range(self.size)] for _ in range(self.depth)]
        #self.filter.setall(0)


################### Each cell contains a key in BF#################
class Cuckoo_BF_two:
    def __init__(self, size, depth):
        self.size = size
        self.depth = depth
        self.cur_entries_number1 = 0
        self.cur_entries_number2 = 0
        self.cuckoobf1 = Cuckoo_BF_one(size, depth)
        self.cuckoobf2 = Cuckoo_BF_one(size, depth)
    def add(self, str_tuples):
        str1 = str_tuples+"1"
        str2 = str_tuples+"2"
        self.cur_entries_number1 = self.cuckoobf1.add(str1)
        self.cur_entries_number2 = self.cuckoobf2.add(str2)

    def contains(self, str_tuples):
        str1 = str_tuples+"1"
        str2 = str_tuples+"2"
        if(self.cuckoobf1.contains(str1)==1 and self.cuckoobf2.contains(str2)==1):
            return 1
        return 0
    
class Cuckoo_BF_2width_2depth:
    #width means how many independent are.
    def __init__(self, size, width, depth):
        self.size = size
        self.depth = depth
        self.width = width
        self.cur_entries_number1 = 0
        self.cur_entries_number2 = 0
        self.obfs = []
        for _ in range(width):
            self.obfs.append(Cuckoo_BF_one(size, depth))
    def get_hvals(self,str_tuples):
        
        value_bytes = str_tuples.encode()
        sha256_hash = hashlib.sha256(value_bytes).hexdigest()

        val1 = int(sha256_hash[62:63], 16) & 0xF
        obf_id = int(val1 % ((self.width)/2))
        val2 = int(sha256_hash[61:62], 16) & 0xF
        obf_id2 = int(val2 % ((self.width)/2) + (self.width)/2)
        #print("obf_id, obf_id2:",obf_id, obf_id2)
        return obf_id, obf_id2


    def add(self, str_tuples):
        str1 = str_tuples+"1"
        str2 = str_tuples+"2"
        res1,res2=self.get_hvals(str_tuples)
        #print(f"res:{res1},res2:{res2}")
        self.obfs[res1].add(str1)
        self.obfs[res2].add(str2)

    def contains(self, str_tuples):
        str1 = str_tuples+"1"
        str2 = str_tuples+"2"
        res1,res2=self.get_hvals(str_tuples)

        if(self.obfs[res1].contains(str1)==1 and self.obfs[res2].contains(str2) == 1):
            return 1
        return 0
    def print_obfs(self):
        for i in range(self.width):
            self.obfs[i].print_cuckoo()

class Cuckoo_BF_2width_2depth_old:
    #width means how many independent are.
    def __init__(self, size, width, depth):
        self.size = size
        self.depth = depth
        self.width = width
        self.cur_entries_number1 = 0
        self.cur_entries_number2 = 0
        self.obfs = []
        for _ in range(width):
            self.obfs.append(Cuckoo_BF_one(size, depth))
    def get_hvals(self,str_tuples):
        
        value_bytes = str_tuples.encode()
        sha256_hash = hashlib.sha256(value_bytes).hexdigest()

        val1 = int(sha256_hash[62:63], 16) & 0xF
        obf_id = val1 % self.width
        val2 = int(sha256_hash[61:62], 16) & 0xF
        obf_id2 = val2 % self.width

        if(obf_id==obf_id2):
            obf_id2 = obf_id2 + 1
        if(obf_id2>=self.width):
            obf_id2= 0
        return obf_id, obf_id2


    def add(self, str_tuples):
        str1 = str_tuples+"1"
        str2 = str_tuples+"2"
        res1,res2=self.get_hvals(str_tuples)
        #print(f"res:{res1},res2:{res2}")
        self.obfs[res1].add(str1)
        self.obfs[res2].add(str2)

    def contains(self, str_tuples):
        str1 = str_tuples+"1"
        str2 = str_tuples+"2"
        res1,res2=self.get_hvals(str_tuples)

        if(self.obfs[res1].contains(str1)==1 and self.obfs[res2].contains(str2) == 1):
            return 1
        return 0
    def print_obfs(self):
        for i in range(self.width):
            self.obfs[i].print_cuckoo()

"""obfs= Cuckoo_BF_2width_2depth(3,4,2)
obfs.print_obfs()
obfs.add("1")
obfs.print_obfs()
obfs.add("1")
obfs.print_obfs()
res = obfs.contains("1")
res2 = obfs.contains("2")
print("res,res2:",res,res2)"""
#Test example
"""cuckoo = Cuckoo_BF(5,3)
cuckoo.add("123")
print(cuckoo.filter)
cuckoo.add("345")
print(cuckoo.filter)
cuckoo.add("567")
print(cuckoo.filter)
cuckoo.add("789")
print(cuckoo.filter)"""