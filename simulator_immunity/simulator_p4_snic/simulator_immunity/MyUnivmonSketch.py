# p4_sim.py
import binascii
from bitarray import bitarray
import hashlib
import zlib
from typing import Optional, Tuple
from typing import Optional, List, Dict

DEFAULT_HASH_SEEDS = [
    0x9E3779B1,
    0x85EBCA77,
    0xC2B2AE3D,
    0x27D4EB2F,
    0x165667B1,
]

class MyUnivmonSketch:
    def __init__(
        self,
        rows: int,
        rowsize: int,
        hash_seeds: Optional[List[int]] = None,
        threshold: int = 10_000,
        enable_index_cache: bool = True,
    ):
        if hash_seeds is None:
            hash_seeds = DEFAULT_HASH_SEEDS[:rows]
        if len(hash_seeds) < rows:
            raise ValueError(f"Not enough hash seeds (need {rows}, got {len(hash_seeds)})")

        self.rows = rows
        self.rowsize = rowsize
        self.hash_seeds = hash_seeds[:rows]

        # the sketch: rows x rowsize counters
        self.sketch: List[List[int]] = [[0] * self.rowsize for _ in range(self.rows)]

        # heavy hitter config
        self.threshold = threshold
        self.heavy_hitters_list: List[str] = []
        self.heavy_flows_gt = set()

        # cache: data(bytes) -> List[int] of length `rows` (one index per row)
        self._index_cache: Dict[bytes, List[int]] = {}
        self._enable_index_cache = enable_index_cache

    @staticmethod
    def _to_bytes(data) -> bytes:
        return data if isinstance(data, (bytes, bytearray)) else str(data).encode()

    def _get_indices(self, data) -> List[int]:
        """
        Return the 5 (or `rows`) indices for this key—one per row—caching the result.
        Each index is in [0, rowsize), so you still use your full 32768 buckets,
        but you compute them only once per distinct `data`.
        """
        b = self._to_bytes(data)
        if self._enable_index_cache:
            hit = self._index_cache.get(b)
            if hit is not None:
                return hit

        # Compute once: one crc32 per row with a different seed, modulo rowsize
        idxs = []
        for i in range(self.rows):
            h = zlib.crc32(b, self.hash_seeds[i])  # returns unsigned 32-bit
            idxs.append(h % self.rowsize)

        if self._enable_index_cache:
            self._index_cache[b] = idxs
        return idxs

    def load_gt_heavy_flows(self, infile):
        # five_tuples = set()

        with open(csv_file, "r") as f:
            reader = csv.DictReader(f)
            for row in reader:
                tpl = (
                    row["src_ip"],
                    int(row["src_port"]),
                    row["dst_ip"],
                    int(row["dst_port"]),
                    row["protocol"],
                )
                self.heavy_flows_gt.add(tpl)
        
        # return five_tuples

    def insert2sketch(self, data):
        idxs = self._get_indices(data)
        # increment counters using the precomputed indices
        
        for row, col in enumerate(idxs):
            self.sketch[row][col] += 1

        minCounter =  self.is_heavy_hitter(data)
        if minCounter > 0:
            self.heavy_hitters_list.append(str(data))
        return minCounter

    def query2sketch(self, data) -> int:
        """
        Count estimate = min across rows; uses cached indices to avoid re-hashing.
        """
        idxs = self._get_indices(data)
        # read counts quickly using the indices
        min_count = float('inf')
        for row, col in enumerate(idxs):
            c = self.sketch[row][col]
            if c < min_count:
                min_count = c
                if min_count == 0:
                    break
        return int(min_count)

    def is_heavy_hitter(self, data) -> bool:
        counter = self.query2sketch(data)
        if counter >= self.threshold:
            return counter
        else:
            return 0

    

    def get_heavylist_reset_sketch_table(self) -> List[str]:
        self.sketch = [[0] * self.rowsize for _ in range(self.rows)]
        hitters = list(set(self.heavy_hitters_list))
        self.heavy_hitters_list.clear()
        # Optional: also clear the index cache if you’re starting a new epoch
        # self._index_cache.clear()
        return hitters

    def print_sketch(self):
        for i in range(self.rows):
            print(f"Row {i}: {self.sketch[i]}")

# class MyUnivmonSketch:
#     def __init__(self, rows: int, rowsize: int, hash_seeds: Optional[list] = None, threashold: int = 10000):
#         if rows > len(DEFAULT_HASH_SEEDS):
#             raise ValueError(
#                 f"rows should be <= {len(DEFAULT_HASH_SEEDS)} or add more default seeds"
#             )
#         # If user didn't supply seeds, slice the default seeds to the needed number:
#         if hash_seeds is None:
#             self.hash_seeds = DEFAULT_HASH_SEEDS[:rows]
#         elif len(hash_seeds) < rows:
#             raise ValueError("Not enough hash seeds supplied for the number of rows")
#         else:
#             self.hash_seeds = hash_seeds[:rows]
#         self.rows = rows
#         self.rowsize = rowsize
#         self.sketch = [[0] * self.rowsize for _ in range(rows)]
#         self.threashold = threashold
#         self.heavy_hitters_list = []
#         self.hash_indexes = [[0] * self.rowsize]
#         self.mem_hashindexes = {}
#         self.mem_hashindexes_enable = True
    
#     def insert2sketch(self, data):
#         for i in range(self.rows):
#             hash = zlib.crc32(data.encode(), self.hash_seeds[i])
#             index = hash % self.rowsize
#             self.sketch[i][index] += 1
#         if self.is_heavy_hitter(data):
#             self.heavy_hitters_list.append(data)
            
#     def query2sketch(self, data) -> int:
#         min_count = float('inf')
#         for i in range(self.rows):
#             hash = zlib.crc32(data.encode(), self.hash_seeds[i])
#             index = hash % self.rowsize
#             min_count = min(min_count, self.sketch[i][index])
#         return min_count
#     def is_heavy_hitter(self, data) -> bool:
#         count = self.query2sketch(data)
#         return count >= self.threashold
#     def get_heavylist_reset_sketch_table(self):
#         self.sketch = [[0] * self.rowsize for _ in range(self.rows)]
#         hitters = list(set(self.heavy_hitters_list))
#         self.heavy_hitters_list = []
#         return hitters
#     def print_sketch(self):
#         for i in range(self.rows):
#             print(f"Row {i}: {self.sketch[i]}")
    # def get_reset_heavy_hitters(self) -> list:
    #     hitters = list(set(self.heavy_hitters_list))
    #     self.heavy_hitters_list = []
    #     return hitters