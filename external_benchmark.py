"""
Cross-tool benchmark: likelihood-ordered engine vs John the Ripper.

Fairness rules (all tools get the SAME inputs):
  - one synthetic, most-common-first wordlist (rank = line number, the
    precondition trie.from_wordlist documents)
  - raw-MD5 hashes of self-generated target passwords, each built from a
    known base word + rule; ONE hash per JtR invocation so every run
    stops at its hit
  - CPU only, single format, fresh --pot per run (no carryover)

What is compared, per target:
  ours_att   : candidates our engine hashes before the hit
  ours_att(naive): position of the target in plain generation order
               (same pool, no scoring) — the ordering-only control
  JtR att    : position of the target in JtR's own Best64 crack order
               (measured from `john --stdout`, which emits candidates in
               exactly the order a real crack would try them)
  wall-clock : our engine (Python hasher) vs JtR --stdin fed by our
               ordered stream vs naive stream — same pool, same C hasher,
               only ordering differs. This also validates that the
               generator's output is accepted by a professional tool.

Reachability under Best64 is checked EMPIRICALLY from --stdout output —
no assumptions about which rules ship with JtR.

"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from trie import Trie
from mutations import generate_mutations, generate_mutations_ordered
from cracker import crack, hash_password

JOHN = shutil.which("john")

# ---------------------------------------------------------------- wordlist
BASE_WORDS = [
    "password", "iloveyou", "letmein", "monkey", "dragon", "summer",
    "princess", "football", "shadow", "welcome", "qwerty", "master",
    "sunshine", "flower", "cookie", "lovely", "amber", "hello", "angel",
    "chocolate", "purple", "silver", "golden", "rocket", "thunder",
    "coffee", "guitar", "orange", "banana", "cherry", "houston", "dallas",
    "boston", "london", "paris", "madrid", "berlin", "tokyo", "matrix",
    "gandalf", "frodo", "aragorn", "legolas", "spider", "batman", "robin",
    "joker", "wonder", "flash", "green", "yellow", "black", "white",
    "blue", "cloud", "storm", "winter", "spring", "ocean", "river",
    "mountain", "forest", "desert", "island", "garden", "house", "castle",
    "knight", "queen", "king", "prince", "warrior", "hunter", "fisher",
    "singer", "dancer", "writer", "reader", "player", "winner", "gamer",
    "coder", "pixel", "vector", "neon", "laser", "polar", "solar",
    "lunar", "astro", "comet", "nebula", "galaxy", "planet", "cosmos",
    "orbit", "photon", "quasar", "cosmic", "dream", "magic", "mystic",
    "secret", "hidden", "silent", "quiet",
]


def build_wordlist(total: int = 1000) -> list[str]:
    """Deterministic most-common-first wordlist: the curated head words,
    then compound-word extensions until `total` lines. Compounds are
    purely alphabetic so none collide with our mutation rules (digit,
    year, symbol appends, capitalize, leet) — a target like "password1"
    is reachable ONLY by applying a rule, in any tool, which is exactly
    what this benchmark measures."""
    words: list[str] = []
    seen: set[str] = set()
    for w in BASE_WORDS:
        if w not in seen:
            words.append(w)
            seen.add(w)
    i = j = 0
    pairs = 0
    total_pairs = len(BASE_WORDS) ** 2
    while len(words) < total and pairs < total_pairs:
        a = BASE_WORDS[i % len(BASE_WORDS)]
        b = BASE_WORDS[j % len(BASE_WORDS)]
        cand = a + b
        pairs += 1
        j += 1
        if j % len(BASE_WORDS) == 0:
            i += 1
        if cand not in seen:
            words.append(cand)
            seen.add(cand)
    return words[:total]


# ---------------------------------------------------------------- targets
# (wordlist_rank, rule_name); rules must exist in mutations.py.
TARGETS = [
    (0, "identity"),
    (1, "identity"),
    (0, "append_digit"),          # word + "1" (first digit candidate)
    (2, "append_digit"),
    (5, "capitalize_first"),
    (25, "append_digit"),
    (100, "append_digit"),
]


@dataclass
class Row:
    target: str
    base_rank: int
    rule: str
    ours_attempts: int | None = None
    ours_seconds: float = 0.0
    naive_attempts: int | None = None
    jtr_attempts: int | None = None   # position in john --stdout (Best64 order)
    jtr_seconds: float = 0.0
    jtr_stdin_seconds: float = 0.0    # our ordered stream through john
    jtr_naive_seconds: float = 0.0    # naive generation order through john
    reachable_by_best64: bool = False


def stream_position(password: str, words: list[str], ordered: bool) -> int:
    """1-based position of `password` in the candidate stream over the
    whole wordlist (ordered = likelihood order, else generation order)."""
    gen_func = generate_mutations_ordered if ordered else generate_mutations
    n = 0
    for w in words:
        for cand in gen_func(w):
            n += 1
            if cand.password == password:
                return n
    return -1


def feed_john(pw_stream, hashfile: Path, pot: Path) -> None:
    """Write candidates to `john --stdin` line by line, stopping as soon
    as john exits (it does after cracking the single hash in the file)."""
    p = subprocess.Popen(
        [JOHN, "--stdin", "--format=Raw-MD5", f"--pot={pot}", str(hashfile)],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, text=True)
    try:
        for pw in pw_stream:
            if p.poll() is not None:
                break
            p.stdin.write(pw + "\n")
        p.stdin.close()
    except BrokenPipeError:
        pass
    p.wait()


def main() -> None:
    words = build_wordlist()
    trie = Trie()
    for i, w in enumerate(words):
        trie.insert(w, rank=i)

    rows: list[Row] = []
    with tempfile.TemporaryDirectory() as td_str:
        td = Path(td_str)
        wl = td / "wordlist.txt"
        wl.write_text("\n".join(words) + "\n")

        # --- targets and their hashes ---
        for rank, rule in TARGETS:
            base = words[rank]
            cand = next((c for c in generate_mutations(base)
                         if c.rule == rule), None)
            if cand is None:
                continue
            rows.append(Row(target=cand.password, base_rank=rank, rule=rule))

        # --- JtR native order: --stdout IS the exact crack order ---
        if JOHN:
            # NB: john rejects --format together with --stdout; stdout mode
            # just prints candidates, so the format is irrelevant here.
            out = subprocess.run(
                [JOHN, f"--wordlist={wl}", "--rules=Best64", "--stdout"],
                capture_output=True, text=True, errors="replace", timeout=600)
            best64_lines = out.stdout.splitlines()
            for r in rows:
                try:
                    r.jtr_attempts = best64_lines.index(r.target) + 1
                    r.reachable_by_best64 = True
                except ValueError:
                    r.reachable_by_best64 = False

        print(f"{'target':<16} {'rank':>4} {'rule':<18} | {'ours':>7} "
              f"{'naive':>8} {'JtR64':>8} | {'ours s':>7} {'@JtR ord':>9} "
              f"{'@JtR nai':>9}")
        print("-" * 100)

        for r in rows:
            h = hash_password(r.target, "md5")
            hf = td / f"target_{r.base_rank}_{r.rule}.hash"
            hf.write_text(h + "\n")
            pot = td / "pot"

            # 1) our engine
            t0 = time.perf_counter()
            res = crack(h, trie, words, algo="md5")
            r.ours_seconds = time.perf_counter() - t0
            r.ours_attempts = res.attempts if res.found else None

            # 2) naive position (ordering-only control, same pool)
            r.naive_attempts = stream_position(r.target, words, ordered=False)

            if not JOHN:
                continue

            # 3) JtR native pipeline (its own ordering + rules, wall clock)
            t0 = time.perf_counter()
            subprocess.run(
                [JOHN, "--format=Raw-MD5", f"--pot={pot}",
                 f"--wordlist={wl}", "--rules=Best64", str(hf)],
                capture_output=True, text=True, errors="replace", timeout=600)
            r.jtr_seconds = time.perf_counter() - t0
            pot.unlink(missing_ok=True)

            # 4) our ordered stream through john --stdin (C hasher)
            t0 = time.perf_counter()
            feed_john((c.password for w in words
                       for c in generate_mutations_ordered(w)), hf, pot)
            r.jtr_stdin_seconds = time.perf_counter() - t0
            pot.unlink(missing_ok=True)

            # 5) naive generation order through john --stdin (C hasher)
            t0 = time.perf_counter()
            feed_john((c.password for w in words
                       for c in generate_mutations(w)), hf, pot)
            r.jtr_naive_seconds = time.perf_counter() - t0
            pot.unlink(missing_ok=True)

            flag = "" if r.reachable_by_best64 else " (not in Best64 output)"
            print(f"{r.target:<16} {r.base_rank:>4} {r.rule:<18} | "
                  f"{str(r.ours_attempts) if r.ours_attempts else 'nf':>7} "
                  f"{str(r.naive_attempts) if r.naive_attempts > 0 else 'nf':>8} "
                  f"{str(r.jtr_attempts) if r.reachable_by_best64 else 'nf':>8} | "
                  f"{r.ours_seconds:>7.3f} "
                  f"{r.jtr_stdin_seconds:>9.2f} "
                  f"{r.jtr_naive_seconds:>9.2f}{flag}")

        print()



if __name__ == "__main__":
    if not JOHN:
        print("john was not found on PATH. Install John the Ripper (jumbo)")
        print("(e.g. apt install john) and re-run; hashes are generated")
        print("locally, so this stays a fully offline, self-contained test.")
        sys.exit(1)
    main()
