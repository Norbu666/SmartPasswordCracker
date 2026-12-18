# PassCrack

**PassCrack** is an educational, Python-based offline password-cracking engine that demonstrates how likelihood-based candidate ordering can improve the search order of dictionary-based password recovery.

Instead of generating every possible password candidate up front, PassCrack generates password mutations lazily and prioritizes candidates using a score based on dictionary-word frequency and mutation-rule weights.

> **Responsible use:** PassCrack is intended for offline experimentation, learning, and testing against hashes you generated yourself or are explicitly authorized to audit. It does not interact with live login pages or authentication systems. Never use it to access accounts or systems without permission.

## Features

- **Multiple hash algorithms:** MD5, SHA-1, and SHA-256.
- **Trie-based dictionary ranking:** Stores words with their frequency rank. Earlier entries in the wordlist receive higher priority.
- **Password mutation rules:** Generates variants using capitalization, appended digits, years and symbols, and partial or full leetspeak substitutions.
- **Likelihood scoring:** Combines a base-word frequency weight with a hand-assigned mutation-rule weight.
- **Lazy candidate generation:** Avoids materializing the complete candidate space in memory.
- **Heap-based ordering:** Uses a max-priority strategy (implemented with Python's `heapq`) to process higher-scoring candidates first.
- **Bloom-filter deduplication:** Reduces repeated work when different rules or base words produce the same candidate.
- **Attempt limits:** Supports a maximum number of hash attempts.
- **Benchmarks and tests:** Includes an ordering comparison, an optional John the Ripper comparison, and unit tests.

## How it works

1. **Load and rank dictionary words.** Words are expected to be ordered from most common to least common. Their positions become frequency ranks.
2. **Generate mutations.** Each base word produces candidates such as capitalization changes, digit/year/symbol suffixes, and leetspeak substitutions.
3. **Score candidates.** A candidate's score is calculated as:

   ```text
   candidate_score = frequency_weight × mutation_rule_weight
   ```

   The frequency weight uses a Zipf-style power-law decay with `ZIPF_ALPHA = 0.9`. Mutation-rule weights are manually defined in `mutations.py`; they are modeling assumptions, not weights learned from a training dataset.
4. **Prioritize candidates.** A heap performs a lazy merge of the per-word, score-ordered mutation streams.
5. **Avoid repeated candidates.** A Bloom filter tracks candidates already processed.
6. **Compare hashes.** Each candidate is hashed with the selected algorithm and compared with the supplied target hash.

### Memory approach

The engine does not put every generated candidate into one large heap. It keeps one active candidate per word stream in the heap, so the heap is bounded by the number of active words in the current batch.

Ordering is exact within a batch, but approximate across batch boundaries. This is a deliberate memory-versus-global-ordering trade-off.

## Project structure

```text
PassCrack/
├── cracker.py                  # Main cracking engine and hash helpers
├── trie.py                     # Trie and wordlist ranking
├── bloom_filter.py             # Bloom filter for candidate deduplication
├── mutations.py                # Password mutation rules and generators
├── scoring.py                  # Candidate likelihood scoring
├── benchmark.py                # Ordered vs. unordered comparison
├── external_benchmark.py        # Optional John the Ripper comparison
├── external_benchmark_results.txt
└── test_project.py              # Unit tests
```

## Requirements

- Python 3.10 or newer (the code uses modern Python type-annotation syntax).
- No third-party Python packages are required for the core engine and unit tests; they use the Python standard library.
- [John the Ripper (Jumbo)](https://www.openwall.com/john/) is optional and required only for `external_benchmark.py`.

## Getting started

Clone the repository:

```bash
git clone https://github.com/<your-username>/PassCrack.git
cd PassCrack
```

You do not need to install Python packages for the core project.

### Run the built-in demo

```bash
python cracker.py
```

This runs a small self-test using a password and hash generated locally by the script.

### Run the unit tests

Using pytest, if you have it installed:

```bash
pytest -v test_project.py
```

Or use the standalone test runner (no pytest installation required):

```bash
python test_project.py
```

### Run the ordering benchmark

```bash
python benchmark.py
```

This compares the likelihood-ordered engine against a plain generation-order baseline using the same candidate pool and target hashes. Candidate attempts are the meaningful ordering metric; elapsed time is also printed for context.

### Run the optional John the Ripper benchmark

Install John the Ripper Jumbo and make sure the `john` executable is available on your system's `PATH`. Then run:

```bash
python external_benchmark.py
```

This benchmark compares PassCrack with John the Ripper's Best64 rules and also feeds ordered and baseline candidate streams to John for a same-hasher comparison. It uses locally generated test hashes. The script exits with an installation message if `john` is unavailable.

## Using the engine in Python

The main function is `crack()` in `cracker.py`. It accepts a target hash, a populated `Trie`, and an iterable of base words.

A minimal example:

```python
from trie import Trie
from cracker import crack, hash_password

# Keep the wordlist ordered from most common to least common.
base_words = ["password", "summer", "dragon", "welcome", "monkey"]

trie = Trie()
for rank, word in enumerate(base_words):
    trie.insert(word, rank=rank)

# Example only: generate a target hash locally.
target_hash = hash_password("Summer2024!", "md5")

result = crack(
    target_hash,
    trie,
    base_words,
    algo="md5",
    max_attempts=100_000,
)

print(result)
```

Supported `algo` values are:

- `"md5"`
- `"sha1"`
- `"sha256"`

The result is a `CrackResult` containing whether a match was found, the recovered candidate (if found), the number of hash attempts, elapsed time, peak heap size, and the number of candidates skipped as duplicates.

## Important implementation notes and limitations

- **Wordlist ordering matters.** The engine assumes that earlier dictionary entries are more common. An arbitrary or incorrectly ordered wordlist weakens the frequency-based prioritization.
- **Weights are heuristic.** Mutation weights and the Zipf exponent are manually chosen assumptions, not a model trained on password datasets.
- **Batching affects global order.** Candidates are prioritized within each batch; a candidate in a later batch may have a higher score than one processed in an earlier batch.
- **Bloom filters are probabilistic.** They can produce false positives. Because a positive result is treated as a duplicate and skipped, a false positive can cause a valid candidate not to be tested. The configured false-positive rate therefore represents a trade-off, not a guarantee of complete search.
- **Candidate coverage is limited to implemented rules.** A password that cannot be generated from the supplied base words and mutation rules will not be found.
- **Hash matching is not password-strength analysis.** This project demonstrates offline candidate generation and hash comparison; it is not a substitute for modern password-storage practices such as salted, deliberately slow password hashing.

## Future improvements

Possible directions for further development:

- Add configurable wordlists and mutation rules.
- Evaluate scoring weights against a clearly documented dataset.
- Explore compressed trie structures to reduce dictionary memory use.
- Add benchmark datasets and reproducible performance reports.
- Make the Bloom-filter trade-off configurable or provide an exact deduplication mode.

## License

No license file was included with this project. Add a `LICENSE` file before describing the repository as open source. Choose a license that matches how you want others to use, modify, and distribute the code.
