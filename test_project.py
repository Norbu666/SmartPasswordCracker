"""
Unit tests for the password-cracker project.

Runs under pytest (`pytest test_project.py`) or standalone:
    python3 test_project.py
"""

from __future__ import annotations

import sys

from trie import Trie
from bloom_filter import BloomFilter
from mutations import (Candidate, generate_mutations, generate_mutations_ordered,
                       RULE_GENERATORS, RULE_WEIGHTS)
from scoring import frequency_weight, score_candidate
from cracker import crack, hash_password


# ---------- trie ----------

def test_trie_rank_and_membership():
    t = Trie()
    t.insert("summer", rank=3)
    t.insert("password", rank=0)
    assert len(t) == 2
    assert t.rank_of("summer") == 3
    assert t.rank_of("pass") is None      # prefix must not match
    assert t.rank_of("summers") is None   # extension must not match
    assert "summer" in t and "pass" not in t


def test_trie_keeps_best_rank_on_duplicate():
    t = Trie()
    t.insert("abc", rank=10)
    t.insert("abc", rank=2)
    assert len(t) == 1
    assert t.rank_of("abc") == 2


# ---------- bloom filter ----------

def test_bloom_no_false_negatives():
    bf = BloomFilter(expected_items=5_000, false_positive_rate=0.01)
    items = [f"pw{i}" for i in range(5_000)]
    for it in items:
        bf.add(it)
    # "probably seen" may lie, "never seen" never lies
    assert all(it in bf for it in items)


def test_bloom_false_positives_within_bound():
    n, p = 5_000, 0.01
    bf = BloomFilter(expected_items=n, false_positive_rate=p)
    for i in range(n):
        bf.add(f"pw{i}")
    absent = [f"zz{i}" for i in range(n)]
    fp = sum(1 for it in absent if it in bf) / n
    # binomial slack: allow 3x the nominal rate
    assert fp <= 3 * p, f"false positive rate {fp:.4f} exceeds bound"


def test_bloom_check_and_add():
    bf = BloomFilter(expected_items=100)
    assert bf.check_and_add("hello") is False
    assert bf.check_and_add("hello") is True   # now (probably) present
    assert "hello" in bf


# ---------- mutations ----------

def test_mutations_identity_and_known_rules():
    cands = list(generate_mutations("summer"))
    assert cands[0].password == "summer" and cands[0].rule == "identity"
    assert {c.rule for c in cands} <= set(RULE_GENERATORS)
    assert {c.password for c in cands} >= {"Summer2024!", "summer1", "$umm3r"}


def test_ordered_and_unordered_yield_same_set():
    a = {c.password for c in generate_mutations("dragon")}
    b = {c.password for c in generate_mutations_ordered("dragon")}
    assert a == b


def test_ordered_stream_is_score_monotone():
    fw = frequency_weight(2, 100)
    scores = [fw * c.rule_weight for c in generate_mutations_ordered("dragon")]
    assert scores == sorted(scores, reverse=True)


# ---------- scoring ----------

def test_frequency_weight_monotone_and_bounded():
    total = 1_000
    assert frequency_weight(0, total) == 1.0
    weights = [frequency_weight(r, total) for r in range(total)]
    assert all(a >= b for a, b in zip(weights, weights[1:]))
    assert all(0 < w <= 1.0 for w in weights)
    assert frequency_weight(total - 1, total) >= 1.0 / total  # floor


def test_score_is_product():
    c = Candidate("password1", "password", "append_digit")
    expected = frequency_weight(0, 10) * RULE_WEIGHTS["append_digit"]
    assert score_candidate(c, 0, 10) == expected


# ---------- cracker ----------

def _demo_trie(words):
    t = Trie()
    for i, w in enumerate(words):
        t.insert(w, rank=i)
    return t


def test_crack_finds_target():
    words = ["password", "summer", "dragon", "welcome", "monkey"]
    t = _demo_trie(words)
    secret = "Summer2024!"
    res = crack(hash_password(secret, "md5"), t, words, algo="md5")
    assert res.found and res.password == secret
    # streaming: the heap holds one entry per active word, never all candidates
    assert res.peak_heap <= len(words) and res.peak_heap > 0


def test_crack_respects_max_attempts():
    words = ["password", "summer", "dragon", "welcome", "monkey"]
    t = _demo_trie(words)
    res = crack(hash_password("Dragon99", "md5"), t, words, algo="md5",
                max_attempts=5)
    assert not res.found and res.attempts <= 5


def test_crack_dedups_across_words():
    # "summer1" (identity of word 1) is also produced by "summer" +
    # append_digit, so the bloom filter must skip the second copy.
    words = ["summer", "summer1"]
    t = _demo_trie(words)
    res = crack(hash_password("summer1", "md5"), t, words, algo="md5")
    assert res.found and res.password == "summer1"
    total = len(list(generate_mutations("summer"))) + 1
    assert res.attempts < total


def test_crack_empty_base_words():
    res = crack(hash_password("x", "md5"), Trie(), [], algo="md5")
    assert not res.found and res.attempts == 0


def test_crack_ignores_words_missing_from_trie():
    words = ["password", "notindict"]
    t = _demo_trie(["password"])
    res = crack(hash_password("password2024!", "md5"), t, words, algo="md5")
    assert res.found and res.password == "password2024!"


# ---------- standalone runner ----------

if __name__ == "__main__":
    fns = [(n, f) for n, f in sorted(globals().items())
           if n.startswith("test_") and callable(f)]
    failed = 0
    for name, fn in fns:
        try:
            fn()
            print(f"PASS {name}")
        except AssertionError as e:
            failed += 1
            print(f"FAIL {name}: {e}")
    print(f"\n{len(fns) - failed}/{len(fns)} tests passed")
    sys.exit(1 if failed else 0)
