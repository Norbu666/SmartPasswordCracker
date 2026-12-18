"""
Deterministic likelihood scoring: score = base_word_frequency_weight * mutation_rule_weight.
No model, no training — a hand-defined formula over known data.

The frequency term follows a power law (Zipf-style decay) instead of the
old linear decay: empirical password-rank distributions drop off much
faster than linearly with rank, so a word at rank 100 is far less
likely than "100/total" would suggest. The exponent is a modeling
assumption, not fitted from data (see README).
"""

from __future__ import annotations
from mutations import Candidate

# alpha < 1 flattens the decay relative to classic Zipf (alpha = 1.0);
# ~0.9 keeps mid-rank words competitive while still modeling the steep
# head of the observed rank curve. Stated assumption, not fitted.
ZIPF_ALPHA = 0.9


def frequency_weight(rank: int, total_words: int) -> float:
    """
    Convert a trie rank (0 = most common line in the wordlist) into a
    weight in (0, 1], higher = more common. Power-law decay by position;
    floored at 1/total_words so the very last entry still gets nonzero
    weight.
    """
    if total_words <= 1:
        return 1.0
    return max(1.0 / (1.0 + rank) ** ZIPF_ALPHA, 1.0 / total_words)


def score_candidate(candidate: Candidate, base_rank: int, total_words: int) -> float:
    return frequency_weight(base_rank, total_words) * candidate.rule_weight
