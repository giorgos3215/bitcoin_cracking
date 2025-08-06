import math
import hashlib

class BloomFilter:
    def __init__(self, items_count, fp_prob):
        self.fp_prob = fp_prob
        self.size = self.get_size(items_count, fp_prob)
        self.hash_count = self.get_hash_count(self.size, items_count)
        self.bit_array = [0] * self.size

    def add(self, item):
        for i in range(self.hash_count):
            digest = int(hashlib.sha256((str(item) + str(i)).encode()).hexdigest(), 16)
            self.bit_array[digest % self.size] = 1

    def check(self, item):
        for i in range(self.hash_count):
            digest = int(hashlib.sha256((str(item) + str(i)).encode()).hexdigest(), 16)
            if self.bit_array[digest % self.size] == 0:
                return False
        return True

    @staticmethod
    def get_size(n, p):
        m = -((n * math.log(p)) / (math.log(2) ** 2))
        return int(m)

    @staticmethod
    def get_hash_count(m, n):
        k = (m / n) * math.log(2)
        return int(k)
