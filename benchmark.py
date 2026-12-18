"""
Compares the likelihood-ordered engine against the same candidate set
tested in plain generation order (i.e. what a naive dictionary+rules
attack looks like with no scoring/heap). Same hashes, same pool of
candidates — the only variable is ordering.

Design notes:

- base_words are ordered MOST-COMMON-FIRST, matching the precondition
  trie.from_wordlist itself documents (e.g. a RockYou-ordered list).
  The first version ranked words by arbitrary list position, which
  violated that precondition and could make the table show the ordered
  engine losing (it measured the list order, not the engine).
- Attempts is the meaningful metric: same pool, same hashes, so it
  isolates ordering from machine speed. Wall-clock is printed for
  context only.
- Speedup tracks base-word rank x rule weight. Rows near ~1.0x have a
  rare base word and/or a low-weight rule — that is the honest null
  result of likelihood ordering, not a failure (see the footer).
"""

from __future__ import annotations

import time

from trie import Trie
from mutations import generate_mutations
from cracker import crack, hash_password


def unordered_crack(target_hash: str, base_words, algo: str = "md5"):
    """Generation-order baseline: no scoring, no heap, first match wins."""
    attempts = 0
    start = time.perf_counter()
    for word in base_words:
        for cand in generate_mutations(word):
            attempts += 1
            if hash_password(cand.password, algo) == target_hash:
                return True, cand.password, attempts, time.perf_counter() - start
    return False, None, attempts, time.perf_counter() - start


def _find_rule(base_words: list[str], password: str) -> tuple[str, str] | None:
    """Return (base_word, rule) for the first base word whose rules
    generate `password`, or None if unreachable with the current rules."""
    for w in base_words:
        for cand in generate_mutations(w):
            if cand.password == password:
                return w, cand.rule
    return None


def run_comparison(test_passwords: list[str], base_words: list[str]) -> None:
    trie = Trie()
    for i, w in enumerate(base_words):  # index == frequency rank
        trie.insert(w, rank=i)

    header = (f"{'Password':<14} {'Base (rank)':<15} {'Rule':<30}"
              f"{'Ordered':>9} {'Unordered':>11} {'Speedup':>8} {'Heap':>6}")
    print(header)
    print("-" * len(header))
    for pw in test_passwords:
        hit = _find_rule(base_words, pw)
        if hit is None:
            print(f"{pw:<14} not reachable with the current rules — skipped")
            continue
        base, rule = hit
        rank = base_words.index(base)
        target = hash_password(pw, "md5")

        ordered = crack(target, trie, base_words, algo="md5")
        unordered = unordered_crack(target, base_words, algo="md5")

        o_attempts = ordered.attempts if ordered.found else None
        u_attempts = unordered[2] if unordered[0] else None

        if o_attempts and u_attempts:
            speedup = f"{u_attempts / o_attempts:.1f}x"
        else:
            speedup = "n/a"

        print(f"{pw:<14} {f'{base} ({rank})':<15} {rule:<30}"
              f"{str(o_attempts) if o_attempts else 'not found':>9} "
              f"{str(u_attempts) if u_attempts else 'not found':>11} "
              f"{speedup:>8} {ordered.peak_heap:>6}")

    print()
    print("Reading the table: speedup tracks base-word rank x rule weight.")
    print("Rows near ~1.0x have a rare base word and/or a low-weight rule;")
    print("that is the expected null result of likelihood ordering, not a")
    print("bug. With a 10-word demo dictionary the ceiling is small — the")
    print("ordering advantage grows with dictionary size, because the")
    print("ordered engine never even enumerates low-frequency words first.")


if __name__ == "__main__":
    # Plausible most-common-first order for this set (approximate real
    # breach frequencies; the point is the ORDER, not exact ranks).
    base_words = ["password", "iloveyou", "letmein", "monkey", "dragon",
                  "shadow", "football", "welcome", "princess", "summer"]

    # Deliberately spans the rule families: identity, digit append,
    # leet, symbol append, and the year+symbol combinations.
    test_passwords = [
        "password1",     # append_digit on the most common word
        "p@$sword",      # leet_partial on the most common word
        "iloveyou",      # identity — pure dictionary hit
        "letmein123",    # append_digit, slightly rarer base
        "Dragon99",      # capitalize_append_digit
        "football!",     # append_symbol
        "Shadow2020#",   # capitalize_append_year_symbol
        "Summer2024!",   # capitalize_append_year_symbol, rarest base word
    ]

    run_comparison(test_passwords, base_words)
