"""
Mutation generator: turns a base dictionary word into realistic
human-style password variants, each tagged with a rule name and a
hand-assigned weight reflecting how common that modification is in
real password behavior (informed by common breach-analysis / Hashcat
rule-set patterns, not learned from data).

Two iteration orders are provided:

- `generate_mutations(word)` — naive generation order, the baseline
  a rules-based attacker without scoring would use.
- `generate_mutations_ordered(word)` — rules emitted in descending
  RULE_WEIGHTS order. Every candidate of one rule shares a weight, so
  within a single base word the stream is already sorted by likelihood
  score. The cracker relies on this for its lazy k-way merge: each
  word's stream is consumed incrementally with O(1) memory.

Rule families are emitted as contiguous blocks; the first version
interleaved a few families per-variant (e.g. word+d then cap+d per
digit). The candidate SET is identical either way — only the order
within equal-score candidates differs, which cannot affect likelihood
ordering.
"""

from __future__ import annotations

import datetime
from collections.abc import Callable, Iterator
from dataclasses import dataclass

LEET_MAP = {"a": "@", "o": "0", "e": "3", "i": "1", "s": "$"}

COMMON_SUFFIX_DIGITS = ["1", "12", "123", "1234", "007", "99", "00"]
# Roll forward automatically instead of hardcoding a year that goes stale.
_CURRENT_YEAR = datetime.date.today().year
COMMON_YEARS = [str(y) for y in range(1990, _CURRENT_YEAR + 2)]
COMMON_SYMBOLS = ["!", "@", "#", "$", "*"]

# Rule weight: higher = more commonly observed in real breach data.
RULE_WEIGHTS = {
    "identity": 1.0,            # the base word itself, unmodified
    "capitalize_first": 0.85,
    "append_digit": 0.9,
    "append_year": 0.8,
    "append_symbol": 0.7,
    "capitalize_append_digit": 0.75,
    "leet_partial": 0.5,        # substitute 1-2 letters
    "leet_full": 0.2,           # substitute every mappable letter
    "append_symbol_digit": 0.4,  # e.g. word!1
    "capitalize_append_year": 0.65,       # Word2024
    "capitalize_append_year_symbol": 0.55,  # Word2024!
    "append_year_symbol": 0.45,           # word2024!
}


@dataclass(frozen=True)
class Candidate:
    password: str
    base_word: str
    rule: str

    @property
    def rule_weight(self) -> float:
        return RULE_WEIGHTS.get(self.rule, 0.1)


def _leet(word: str, full: bool) -> str:
    out = []
    substituted = 0
    max_subs = len(word) if full else 2
    for ch in word:
        lower = ch.lower()
        if lower in LEET_MAP and substituted < max_subs:
            out.append(LEET_MAP[lower])
            substituted += 1
        else:
            out.append(ch)
    return "".join(out)


# --- one lazy generator per rule: rule name -> passwords for one word ---

def _p_identity(w: str) -> Iterator[str]:
    return iter((w,))


def _p_capitalize_first(w: str) -> Iterator[str]:
    cap = w.capitalize()
    return iter((cap,)) if cap != w else iter(())


def _p_append_digit(w: str) -> Iterator[str]:
    return (w + d for d in COMMON_SUFFIX_DIGITS)


def _p_capitalize_append_digit(w: str) -> Iterator[str]:
    cap = w.capitalize()
    return (cap + d for d in COMMON_SUFFIX_DIGITS) if cap != w else iter(())


def _p_append_year(w: str) -> Iterator[str]:
    return (w + y for y in COMMON_YEARS)


def _p_capitalize_append_year(w: str) -> Iterator[str]:
    cap = w.capitalize()
    return (cap + y for y in COMMON_YEARS) if cap != w else iter(())


def _p_append_year_symbol(w: str) -> Iterator[str]:
    return (w + y + s for y in COMMON_YEARS for s in COMMON_SYMBOLS)


def _p_capitalize_append_year_symbol(w: str) -> Iterator[str]:
    cap = w.capitalize()
    return (cap + y + s for y in COMMON_YEARS for s in COMMON_SYMBOLS) if cap != w else iter(())


def _p_append_symbol(w: str) -> Iterator[str]:
    return (w + s for s in COMMON_SYMBOLS)


def _p_append_symbol_digit(w: str) -> Iterator[str]:
    return (w + s + d for s in COMMON_SYMBOLS for d in ("1", "123"))


def _p_leet_partial(w: str) -> Iterator[str]:
    p = _leet(w, full=False)
    return iter((p,)) if p != w else iter(())


def _p_leet_full(w: str) -> Iterator[str]:
    p = _leet(w, full=True)
    partial = _leet(w, full=False)
    return iter((p,)) if p != w and p != partial else iter(())


RULE_GENERATORS: dict[str, Callable[[str], Iterator[str]]] = {
    "identity": _p_identity,
    "capitalize_first": _p_capitalize_first,
    "append_digit": _p_append_digit,
    "capitalize_append_digit": _p_capitalize_append_digit,
    "append_year": _p_append_year,
    "capitalize_append_year": _p_capitalize_append_year,
    "append_year_symbol": _p_append_year_symbol,
    "capitalize_append_year_symbol": _p_capitalize_append_year_symbol,
    "append_symbol": _p_append_symbol,
    "append_symbol_digit": _p_append_symbol_digit,
    "leet_partial": _p_leet_partial,
    "leet_full": _p_leet_full,
}

# Naive order: roughly how a rules file is usually written out.
GENERATION_ORDER: tuple[str, ...] = (
    "identity", "capitalize_first", "append_digit", "capitalize_append_digit",
    "append_year", "capitalize_append_year", "append_year_symbol",
    "capitalize_append_year_symbol", "append_symbol", "append_symbol_digit",
    "leet_partial", "leet_full",
)

# Likelihood order: rules from most to least commonly observed.
RULES_BY_WEIGHT: tuple[str, ...] = tuple(
    sorted(RULE_WEIGHTS, key=RULE_WEIGHTS.__getitem__, reverse=True)
)

assert set(GENERATION_ORDER) == set(RULE_GENERATORS) == set(RULE_WEIGHTS), \
    "rule tables out of sync"


def _iter_rules(word: str, rule_order) -> Iterator[Candidate]:
    for rule in rule_order:
        for password in RULE_GENERATORS[rule](word):
            yield Candidate(password, word, rule)


def generate_mutations(word: str) -> Iterator[Candidate]:
    """Yield Candidate(password, base_word, rule) in naive generation order."""
    return _iter_rules(word, GENERATION_ORDER)


def generate_mutations_ordered(word: str) -> Iterator[Candidate]:
    """
    Yield candidates grouped by rule, most common rule first.

    Within one base word every candidate shares the base word's
    frequency weight, so this stream is non-increasing in likelihood
    score — the precondition for the cracker's lazy k-way merge.
    """
    return _iter_rules(word, RULES_BY_WEIGHT)
