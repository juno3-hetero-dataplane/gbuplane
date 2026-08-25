import zlib
import heapq

class MyCMS:
    def __init__(self, rows: int, row_size: int, k_heavy_hitters: int):
        self.cms_table = [[0] * row_size for _ in range(rows)]
        self.rows = rows
        self.row_size = row_size
        self.k_heavy_hitters = k_heavy_hitters

    # ---------- Hashing ----------
    def combined_crc32_hash_with_seeds_16bits(self, data: str):
        """
        Produce 3 CRC32 hashes using different seeds and data directions.
        """
        hash0 = zlib.crc32(data.encode(), 0)
        hash1 = zlib.crc32(data[::-1].encode(), 1)
        hash2 = zlib.crc32(data.encode(), 2)

        index0 = hash0 % self.row_size
        index1 = hash1 % self.row_size
        index2 = hash2 % self.row_size

        return (index0, index1, index2)

    # ---------- Update ----------
    def update(self, key: str):
        id1, id2, id3 = self.combined_crc32_hash_with_seeds_16bits(key)
        self.cms_table[0][id1] += 1
        self.cms_table[1][id2] += 1
        self.cms_table[2][id3] += 1

    # ---------- Query ----------
    def get(self, key: str) -> int:
        """
        Return the CMS-estimated count of the key (minimum across rows).
        """
        id1, id2, id3 = self.combined_crc32_hash_with_seeds_16bits(key)
        return min(
            self.cms_table[0][id1],
            self.cms_table[1][id2],
            self.cms_table[2][id3]
        )

    # ---------- Threshold ----------
    def kth_largest_threshold(self, k: int) -> int:
        """
        Return the k-th largest counter value across the entire CMS table.
        This can serve as a heavy-hitter threshold.
        """
        if k <= 0:
            raise ValueError("k must be >= 1")

        heap = []
        for r in range(self.rows):
            for v in self.cms_table[r]:
                if len(heap) < k:
                    heapq.heappush(heap, v)
                elif v > heap[0]:
                    heapq.heapreplace(heap, v)

        return heap[0] if heap else 0

    # ---------- Optional: per-row thresholds ----------
    def kth_largest_threshold_per_row(self, k: int):
        """
        Return the k-th largest value per row (as a list).
        """
        thrs = []
        for row in self.cms_table:
            heap = []
            for v in row:
                if len(heap) < k:
                    heapq.heappush(heap, v)
                elif v > heap[0]:
                    heapq.heapreplace(heap, v)
            thrs.append(heap[0] if heap else 0)
        return thrs


# ---------------- Example ----------------
if __name__ == "__main__":
    cms = MyCMS(rows=3, row_size=100, k_heavy_hitters=10)

    # Simulate updates
    for key in ["apple", "banana", "apple", "cherry", "banana", "apple", "banana", "banana"]:
        cms.update(key)

    print("apple:", cms.get("apple"))
    print("banana:", cms.get("banana"))
    print("cherry:", cms.get("cherry"))

    # Find the 5th largest counter threshold
    print("5th largest threshold:", cms.kth_largest_threshold(5))
    print("Per-row thresholds:", cms.kth_largest_threshold_per_row(5))
