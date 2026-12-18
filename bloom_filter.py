"""
A small bloom filter used to skip candidate passwords we've already
tried, without storing every tried string explicitly. False positives
are possible (bounded by `false_positive_rate`); false negatives are
not — if it says "never seen", that's always correct.

Changes vs the first version:

- One sha256 digest supplies both base hashes (two 64-bit slices) for
  the Kirsch-Mitzenmacher double hashing, instead of one md5 plus one
  sha1 call. One hashlib call and machine-word arithmetic instead of
  two big-int digests.
- The degenerate case h2 % size == 0 (every probe would land on the
  same bit) is guarded.
- `check_and_add` computes the probe positions once and reuses them
  for the check and the set; the old version hashed the item twice.
"""

from __future__ import annotations
import hashlib
import math


class BloomFilter:
    def __init__(self, expected_items: int, false_positive_rate: float = 0.01):
        self.size = self._optimal_size(expected_items, false_positive_rate)
        self.hash_count = self._optimal_hash_count(self.size, expected_items)
        self.bit_array = bytearray((self.size + 7) // 8)
        self.items_added = 0  # counts add() calls, not distinct items

    @staticmethod
    def _optimal_size(n: int, p: float) -> int:
        n = max(n, 1)
        return max(8, int(-(n * math.log(p)) / (math.log(2) ** 2)))

    @staticmethod
    def _optimal_hash_count(m: int, n: int) -> int:
        n = max(n, 1)
        return max(1, round((m / n) * math.log(2)))

    def _positions(self, item: str):
        data = item.encode("utf-8")
        # Double hashing: h1 + i*h2 for i in 0..k-1 gives k probe
        # positions from a single digest. 64-bit slices keep the
        # arithmetic in machine words instead of arbitrary-precision ints.
        digest = hashlib.sha256(data).digest()
        h1 = int.from_bytes(digest[:8], "big") | 1  # odd h1 avoids parity collapse
        h2 = int.from_bytes(digest[8:16], "big")
        if h2 % self.size == 0:  # all probes would collide on one bit
            h2 = 1
        for i in range(self.hash_count):
            yield (h1 + i * h2) % self.size

    def add(self, item: str) -> None:
        for pos in self._positions(item):
            self.bit_array[pos >> 3] |= 1 << (pos & 7)
        self.items_added += 1

    def __contains__(self, item: str) -> bool:
        return all(
            self.bit_array[pos >> 3] & (1 << (pos & 7))
            for pos in self._positions(item)
        )

    def check_and_add(self, item: str) -> bool:
        """
        Return True if `item` was already (probably) present, and add
        it regardless. Probe positions are computed once and reused for
        both the check and the set — hashing the item twice was the old
        implementation's hidden 2x cost per candidate.
        """
        positions = list(self._positions(item))
        seen = all(self.bit_array[p >> 3] & (1 << (p & 7)) for p in positions)
        for p in positions:
            self.bit_array[p >> 3] |= 1 << (p & 7)
        return seen
