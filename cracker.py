"""
Smart offline password-cracking engine.

Pipeline: Trie (dictionary) -> lazy per-word mutation streams
(likelihood-ordered) -> k-way merge over those streams (max-heap)
-> bloom-filter dedup -> hash matching.

Memory model: the first version pushed EVERY mutation of EVERY base
word onto one heap before searching — O(total candidates) memory
(~253 MB for a 2,000-word dictionary, OOM at 10k words, ~1.8 TB
extrapolated to RockYou's 14.3M). Instead, each base word contributes
one lazy, score-ordered stream (rules emitted by descending rule
weight), and a max-heap over the stream heads pops the globally best
candidate next. When a word's head is popped, only that word's stream
advances. The heap holds one entry per active word — O(batch words) —
never the full candidate space, and the dictionary itself can be
streamed from disk in batches.

Ordering is exact within a batch and approximate across batch
boundaries (bounded memory trade-off — see README).

This is for OFFLINE testing only, against hashes you generated yourself.
It never touches a live login or system.
"""

from __future__ import annotations

import hashlib
import heapq
import itertools
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import Optional

from trie import Trie
from mutations import Candidate, generate_mutations, generate_mutations_ordered
from scoring import frequency_weight
from bloom_filter import BloomFilter

HASHERS: dict[str, Callable[[bytes], str]] = {
    "md5": lambda b: hashlib.md5(b).hexdigest(),
    "sha1": lambda b: hashlib.sha1(b).hexdigest(),
    "sha256": lambda b: hashlib.sha256(b).hexdigest(),
}

# Used only if the first base word can't be sampled to estimate the
# per-word candidate count for bloom sizing.
FALLBACK_MUTATIONS_PER_WORD = 500


@dataclass
class CrackResult:
    found: bool
    password: Optional[str]
    attempts: int
    elapsed_seconds: float
    peak_heap: int = 0           # max heap entries live at once (streams, not candidates)
    skipped_duplicates: int = 0  # candidates skipped by the bloom filter


def hash_password(password: str, algo: str) -> str:
    """Public hashing helper (the old private `_hash`, renamed for import)."""
    return HASHERS[algo](password.encode("utf-8"))


def _estimate_mutations_per_word(sample_word: Optional[str]) -> int:
    if sample_word:
        return max(len(list(generate_mutations(sample_word))), 1)
    return FALLBACK_MUTATIONS_PER_WORD


def crack(
    target_hash: str,
    trie: Trie,
    base_words: Iterable[str],
    algo: str = "md5",
    batch_size: int = 4096,
    max_attempts: Optional[int] = None,
    false_positive_rate: float = 0.01,
) -> CrackResult:
    """
    Try to recover the plaintext behind `target_hash` by generating
    mutations of `base_words`, ordered by descending likelihood score,
    hashing each, and comparing to the target.

    Candidates are never materialized up front: each base word
    contributes one lazy, score-ordered stream, and a max-heap over the
    stream heads pops the globally best candidate next. `base_words`
    may be any iterable (e.g. a file handle), consumed in chunks of
    `batch_size`. The bloom filter is sized from len(trie) and a
    per-word mutation estimate, so no `expected_candidates` guess is
    needed anymore.
    """
    total_words = len(trie) or 1
    words_iter = iter(base_words)
    first_word = next(words_iter, None)
    if first_word is None:
        return CrackResult(False, None, 0, 0.0)
    words_iter = itertools.chain([first_word], words_iter)

    est_per_word = _estimate_mutations_per_word(first_word)
    bloom = BloomFilter(
        expected_items=max(len(trie) * est_per_word, 1),
        false_positive_rate=false_positive_rate,
    )

    attempts = 0
    skipped = 0
    peak_heap = 0
    counter = itertools.count()
    start = time.perf_counter()

    while True:
        batch = list(itertools.islice(words_iter, batch_size))
        if not batch:
            break

        # One heap entry per word: the word's score-ordered stream plus
        # its current head candidate. The counter tie-break keeps heapq
        # from ever comparing Candidate objects or iterators directly.
        heap: list[tuple[float, int, Iterator[Candidate], Candidate, float]] = []
        for word in batch:
            rank = trie.rank_of(word)
            if rank is None:
                continue
            # Frequency weight is constant within a word, so within the
            # stream the score order == rule-weight order.
            fw = frequency_weight(rank, total_words)
            stream = generate_mutations_ordered(word)
            head = next(stream, None)
            if head is None:
                continue
            score = fw * head.rule_weight
            heapq.heappush(heap, (-score, next(counter), stream, head, fw))

        # Lazy k-way merge: pop the best stream head, hash it, advance
        # that stream, push its next head. Peak heap size is bounded by
        # the number of active words in the batch.
        while heap:
            peak_heap = max(peak_heap, len(heap))
            if max_attempts is not None and attempts >= max_attempts:
                return CrackResult(False, None, attempts,
                                   time.perf_counter() - start, peak_heap, skipped)
            _, _, stream, cand, fw = heapq.heappop(heap)

            if bloom.check_and_add(cand.password):
                skipped += 1  # same string already tried via another rule/word
            else:
                attempts += 1
                if hash_password(cand.password, algo) == target_hash:
                    return CrackResult(True, cand.password, attempts,
                                       time.perf_counter() - start,
                                       peak_heap, skipped)

            nxt = next(stream, None)
            if nxt is not None:
                heapq.heappush(heap, (-(fw * nxt.rule_weight),
                                      next(counter), stream, nxt, fw))

    return CrackResult(False, None, attempts, time.perf_counter() - start,
                       peak_heap, skipped)


if __name__ == "__main__":
    # Minimal self-test: crack a password we just hashed ourselves.
    demo_words = ["summer", "password", "dragon", "welcome", "monkey"]
    trie = Trie()
    for i, w in enumerate(demo_words):
        trie.insert(w, rank=i)

    secret = "Summer2024!"
    target = hash_password(secret, "md5")
    print(f"Target password (for demo only): {secret}")
    print(f"Target hash (md5): {target}")

    result = crack(target, trie, demo_words, algo="md5")
    print(result)
