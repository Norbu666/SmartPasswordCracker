"""
Trie (prefix tree) for prefix-indexed password-dictionary storage.

Each node holds children keyed by character. A word's frequency
rank (its position in a breach-ordered wordlist, e.g. RockYou) is
stored at the terminal node so callers can look up "how common is
this base word" in O(len(word)) time.

Note on the old "compact" claim: in CPython a dict-per-node trie
typically uses MORE memory than a plain list of the same strings.
Its advantage here is the O(len) rank lookup and prefix structure,
not raw footprint; a radix/DAWG compression step is what would
actually earn the "compact" label (see README).
"""

from __future__ import annotations
from typing import Iterator, Optional


class TrieNode:
    __slots__ = ("children", "is_end", "rank")

    def __init__(self):
        self.children: dict[str, "TrieNode"] = {}
        self.is_end: bool = False
        self.rank: Optional[int] = None  # lower rank = more common


class Trie:
    def __init__(self):
        self.root = TrieNode()
        self._size = 0

    def insert(self, word: str, rank: int) -> None:
        """Insert a word with its frequency rank (0 = most common)."""
        node = self.root
        for ch in word:
            node = node.children.setdefault(ch, TrieNode())
        if not node.is_end:
            self._size += 1
        node.is_end = True
        # Keep the best (lowest) rank if the word appears more than once.
        if node.rank is None or rank < node.rank:
            node.rank = rank

    def rank_of(self, word: str) -> Optional[int]:
        """Return the stored frequency rank of `word`, or None if absent."""
        node = self.root
        for ch in word:
            node = node.children.get(ch)
            if node is None:
                return None
        return node.rank if node.is_end else None

    def __contains__(self, word: str) -> bool:
        return self.rank_of(word) is not None

    def __len__(self) -> int:
        return self._size

    def words(self) -> Iterator[str]:
        """Yield every stored word (useful for debugging/small tries)."""
        stack: list[tuple[str, TrieNode]] = [("", self.root)]
        while stack:
            prefix, node = stack.pop()
            if node.is_end:
                yield prefix
            for ch, child in node.children.items():
                stack.append((prefix + ch, child))

    @classmethod
    def from_wordlist(cls, path: str, limit: Optional[int] = None) -> "Trie":
        """
        Build a trie from a wordlist file, one password per line,
        already ordered most-common-first (e.g. RockYou).
        `rank` = line number, so earlier lines score higher later.
        """
        trie = cls()
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for i, line in enumerate(f):
                if limit is not None and i >= limit:
                    break
                word = line.rstrip("\n\r")
                if word:
                    trie.insert(word, rank=i)
        return trie
