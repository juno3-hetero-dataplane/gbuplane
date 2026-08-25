#!/usr/bin/env python3
#Independencies:
#sudo pip install bitarray

import binascii
from bitarray import bitarray
import hashlib
import zlib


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
        #self.keysize = 2 #2 of 4bits
        self.depth = depth
        self.filter = [[0 for _ in range(size)] for _ in range(depth)]
        self.cur_entries_number = 0
        #self.flush()
        
    def crc32_hash(self, str_tuples):
        crc_value = zlib.crc32(str_tuples.encode())
        # Get hash1 from the last 24 bits
        hash1 = crc_value & 0xFFFFFF  # Mask the last 24 bits
        # Get key1 from the remaining 8 bits
        fingerprint = (crc_value >> 24) & 0xFF  # Shift right by 24 bits to get the first 8 bit
        return hash1, fingerprint
        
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
        #index,key = self.sha_hash(str_tuples)
        index, key = self.crc32_hash(str_tuples)
        #print(f"index:{index},{key}")
        cur_key = key
        self.cur_entries_number += 1
        for i in range(self.depth):
            #print("cur_key:", cur_key)
            tmp = self.filter[i][index]
            self.filter[i][index] = cur_key
            cur_key = tmp
            """if(self.filter[i][index]==''):
                self.filter[i][index]= cur_key
                return self.cur_entries_number
            elif(self.filter[i][index]!=cur_key):
                tmp = self.filter[i][index]
                self.filter[i][index] = cur_key
                cur_key = tmp"""
        self.cur_entries_number -= 1
        return self.cur_entries_number
        
    def contains(self, str_tuples):
        #index,key = self.sha_hash(str_tuples)
        index, key = self.crc32_hash(str_tuples)
        for i in range(self.depth):
            if(self.filter[i][index]==key):
                #print(f"self.filter[i][index]:{self.filter[i][index]},  key:{key}")
                return 1
                
        return 0

    def add_id_hval_xor(self, index, cur_key):#only have two layers, have to make sure the two fingerprints are different.
        self.filter[0][index] = cur_key ^ self.filter[1][index]
        self.filter[1][index] = cur_key
    
    def contains_id_hval_xor(self, index, cur_key):
        key0 = self.filter[0][index]
        key1 = self.filter[1][index]
        if(self.filter[1][index]==cur_key):
            return 1
        elif(key0 ^ key1 == cur_key):
            self.filter[1][index] = cur_key
            return 1
             
        return 0

    def add_id_hval_lru(self, index, key):#only have two layers, have to make sure the two fingerprints are different.
        self.filter[1][index] = self.filter[0][index]
        self.filter[0][index] = key        
        # if(self.filter[0][index]==0 and self.filter[1][index]==0):
        #     self.filter[0][index] = cur_key
        # elif(self.filter[0][index]==cur_key):
        #     return
        # elif(key1 == cur_key):#swap
        #     self.filter[0][index] = key1
        #     self.filter[1][index] = key0
        #     # self.cur_entries_number += 1
        # else:
        #     self.filter[0][index] = cur_key
        #     self.filter[1][index] = key0
        # # return self.cur_entries_number
        
    def contains_id_hval_lru(self, index, key):
        cur_key = key
        if(self.filter[0][index]==cur_key):
            return 1
        elif(self.filter[1][index]==cur_key):#swap
            key0 = self.filter[0][index]
            self.filter[0][index] = self.filter[1][index]
            self.filter[1][index] = key0
            return 2
        return 0

    def print_cuckoo(self):
        print(self.filter)
        #self.filter.setall(0)


################### Each cell contains a key in BF#################
    
class Cuckoo_BF_2width_2depth:
    #width means how many independent are.
    def __init__(self, size, width, depth):
        self.size = size
        self.depth = depth
        self.width = width
        self.cur_entries_number1 = 0
        self.cur_entries_number2 = 0
        self.obfs = []
        self.seen = set()
        for _ in range(width):
            self.obfs.append(Cuckoo_BF_one(size, depth))
        print("call the Cuckoo_BF_2width_2depth")
    def get_hvals_sha256(self,str_tuples):
        
        value_bytes = str_tuples.encode()
        sha256_hash = hashlib.sha256(value_bytes).hexdigest()

        val1 = int(sha256_hash[62:63], 16) & 0xF
        obf_id = int(val1 % ((self.width)/2))
        val2 = int(sha256_hash[61:62], 16) & 0xF
        obf_id2 = int(val2 % ((self.width)/2) + (self.width)/2)
        #print("obf_id, obf_id2:",obf_id, obf_id2)
        return obf_id, obf_id2
    
    def combined_crc32_hash_with_seeds_16bits(self, data):
        hash1 = zlib.crc32(data.encode(),0)
        hash2 = zlib.crc32(data[::-1].encode(),1)
        hashval_64bits = (hash1 << 32) | hash2

        index1 = hashval_64bits % self.size
        fingerprint1 = (hashval_64bits >> 30) & 0xFFFF
        tb_id1 = (hashval_64bits >> 50) % (self.width)
        return (index1, fingerprint1, tb_id1)
    
    # Modified function to use two different initial CRC seeds
    def combined_crc32_hash_with_seeds_two8bits(self, data):
        # First CRC32 hash with default seed
        hash1 = zlib.crc32(data.encode(),0)
        # Second CRC32 hash with a different seed
        #data = data[4:8]+data[0:4]
        #hash2 = zlib.crc32(data.encode())
        hash2 = zlib.crc32(data[::-1].encode(),1)
        hashval_64bits = (hash1 << 32) | hash2
        index1 = hashval_64bits% self.size
        fingerprint1 = (hashval_64bits >> 20) & 0xFF
        tb_id1 = (hashval_64bits >> 28) % (self.width//2)
        
        index2 = (hashval_64bits >> 32)%self.size
        fingerprint2 = (hashval_64bits >> 52) & 0xFF
        tb_id2 = (hashval_64bits >> 60) % (self.width//2)
        tb_id2 += (self.width//2)
        return index1, fingerprint1, tb_id1, index2, fingerprint2, tb_id2
    
    #16 bits fingerprint
    def add(self, str_tuples):
        #res1,res2=self.get_hvals(str_tuples)        
        #print("index1, fingerprint1, tb_id1, index2, fingerprint2, tb_id2:", index1, fingerprint1, tb_id1, index2, fingerprint2, tb_id2)
        #print("tb_id1, tb_id2:", tb_id1, tb_id2)
        index1, fingerprint1, tb_id1  = self.combined_crc32_hash_with_seeds_16bits(str_tuples)
        self.obfs[tb_id1].add_id_hval_lru(index1, fingerprint1)
        
    #16 bits fingerprint
    def contains(self, str_tuples):
    #def contains_16bits(self, str_tuples):
        index1, fingerprint1, tb_id1  = self.combined_crc32_hash_with_seeds_16bits(str_tuples)
        return self.obfs[tb_id1].contains_id_hval_lru(index1, fingerprint1)
        # if(self.obfs[tb_id1].contains_id_hval_lru(index1, fingerprint1)==1):
        #     return 1
        # return 0
    def print_obfs(self):
        # print("\n")
        for i in range(self.width):
            self.obfs[i].print_cuckoo()

#Test example
"""
obfs= Cuckoo_BF_2width_2depth(3,4,2) #size, width, depth
obfs.print_obfs()
obfs.add("1")
print("\n after add 1")
obfs.print_obfs()
obfs.add("2")
print("\n after add 2")
obfs.print_obfs()
obfs.add("3")
print("\n after add 3")
obfs.print_obfs()
obfs.add("4")
print("\n after add 4")
obfs.print_obfs()
res = obfs.contains("1")
res2 = obfs.contains("5")
print("res,res2:",res,res2)
res = obfs.contains("2")
print("\n after search 2")
obfs.print_obfs()
"""
