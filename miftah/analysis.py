"""Offline cryptanalysis helpers that need no internet or data files:
a monoalphabetic-substitution solver (hill climbing on an English bigram model)
and small sequence decoders (DTMF digits, Morse from on/off durations).

Pure Python; safe to unit-test without a GUI.
"""
import gzip
import math
import os
import random
import re
from collections import Counter

from .core import FLAG_RE, atbash, caesar, english_score

# A few KB of ordinary English, only used to build a 26x26 bigram log-probability
# table at import time. No network, no external corpus file.
_CORPUS = (
    "the quick brown fox jumps over the lazy dog while a gentle breeze moves through the tall green "
    "trees near the river. she sells sea shells by the sea shore and the shells she sells are surely "
    "sea shells. in the beginning people learned to read and write so that knowledge could be shared "
    "across great distances and passed from one generation to the next without being lost to time. "
    "security researchers study how systems can fail and how attackers think so that defenders can "
    "protect networks computers and the people who depend on them every single day of the year. "
    "a good student asks questions listens carefully takes notes and practices often until the new "
    "ideas become second nature and the hard problems start to feel easy and almost obvious at last. "
    "when you solve a puzzle you look for patterns test small guesses and build slowly toward the "
    "final answer checking each step against what you already know to be true about the world around. "
    "many hands make light work and a journey of a thousand miles begins with a single careful step "
    "taken in the right direction with patience courage and a quiet steady confidence in the outcome. "
    "the sun rose over the mountains and the valley filled with golden light as birds began to sing "
    "their morning songs and farmers walked out to tend their fields of wheat barley corn and beans. "
    "please remember that honesty kindness and hard work will carry you further than clever tricks or "
    "shortcuts because trust once broken is very hard to rebuild and reputation takes years to earn. "
    "computers store information as numbers and every letter picture and sound can be written as a "
    "long string of ones and zeros that machines can read copy move compare and transform with ease. "
    "we hold these truths to be self evident that all people are created equal and deserve to live "
    "with dignity freedom and the chance to learn grow and build a better future for their children."
)


def _load_quadgrams():
    """Load the shipped quadgram log-probability table; fall back to corpus bigrams."""
    import sys
    here = os.path.dirname(os.path.abspath(__file__))
    cands = [os.path.join(here, "data", "quadgrams.txt.gz"),
             os.path.join(getattr(sys, "_MEIPASS", here), "data", "quadgrams.txt.gz"),
             os.path.join(getattr(sys, "_MEIPASS", here), "miftah", "data", "quadgrams.txt.gz")]
    path = next((p for p in cands if os.path.exists(p)), cands[0])
    if os.path.exists(path):
        tab = {}
        with gzip.open(path, "rt", encoding="utf-8") as f:
            for line in f:
                k, _, v = line.partition(" ")
                if len(k) == 4:
                    tab[k] = float(v)
        if tab:
            return tab, 4, min(tab.values()) - 1.0
    # fallback: bigrams from the small embedded corpus
    text = re.sub(r"[^a-z]", "", _CORPUS.lower())
    counts = Counter(a + b for a, b in zip(text, text[1:]))
    total = sum(counts.values())
    floor = math.log10(0.01 / total)
    tab = {a + b: math.log10(c / total) for (a, b), c in
           [((k[0], k[1]), v) for k, v in counts.items()]}
    return tab, 2, floor


_NG, _N, _FLOOR = _load_quadgrams()


def _fitness(s):
    s = re.sub(r"[^a-z]", "", s.lower())
    if len(s) < _N:
        return -9e9
    n = _N
    return sum(_NG.get(s[i:i + n], _FLOOR) for i in range(len(s) - n + 1)) / (len(s) - n + 1)


def _apply(text, key):
    """key: 26-char string, key[i] is the plaintext letter for cipher letter chr(65+i)."""
    out = []
    for ch in text:
        if ch.isupper():
            out.append(key[ord(ch) - 65])
        elif ch.islower():
            out.append(key[ord(ch) - 97].lower())
        else:
            out.append(ch)
    return "".join(out)


def solve_substitution(text, restarts=20, seed=None):
    """Monoalphabetic substitution via hill climbing with random restarts.

    Returns (plaintext, key, score). The key maps each cipher letter
    (position 0 == 'A') to a plaintext letter. Exploration is seeded from the
    text so it is deterministic yet differs per input.
    """
    letters = [c for c in text.lower() if c.isalpha()]
    if len(letters) < 24:
        return None
    rng = random.Random(seed if seed is not None else "".join(letters))
    order_eng = "etaoinshrdlcumwfgypbvkjxqz"
    freq = [lt for lt, _ in Counter(letters).most_common()]
    freq += [c for c in "abcdefghijklmnopqrstuvwxyz" if c not in freq]
    seed_key = ["a"] * 26
    for cipher_letter, plain_letter in zip(freq, order_eng):
        seed_key[ord(cipher_letter) - 97] = plain_letter
    for c in "abcdefghijklmnopqrstuvwxyz":  # make it a true permutation
        if c not in seed_key:
            seed_key[seed_key.index(_dup(seed_key))] = c
    # work on cipher-letter indices only, for speed; fitness is the summed quadgram log-prob
    idx = [ord(c) - 97 for c in text.lower() if c.isalpha()]
    nq = len(idx) - _N + 1

    def score_of(key):
        s = [key[c] for c in idx]
        tot = 0.0
        for p in range(nq):
            tot += _NG.get(s[p] + s[p + 1] + s[p + 2] + s[p + 3], _FLOOR)
        return tot

    pairs = [(i, j) for i in range(26) for j in range(i + 1, 26)]

    def climb(key, score):  # greedy full-sweep local optimisation
        improved = True
        while improved:
            improved = False
            for i, j in pairs:
                key[i], key[j] = key[j], key[i]
                cs = score_of(key)
                if cs > score:
                    score, improved = cs, True
                else:
                    key[i], key[j] = key[j], key[i]
        return score

    best_key = list(seed_key)
    best_score = climb(best_key, score_of(best_key))
    for _ in range(restarts):
        key = _shuffle(list("abcdefghijklmnopqrstuvwxyz"), rng)
        score = climb(key, score_of(key))
        if score > best_score:
            best_score, best_key = score, list(key)
    return _apply(text, "".join(best_key)), "".join(best_key), best_score


def _dup(lst):
    seen = set()
    for i, x in enumerate(lst):
        if x in seen:
            return i
        seen.add(x)
    return 0


def _shuffle(key, rng):
    rng.shuffle(key)
    return key


# ------------------------------------------------------------------ DTMF
DTMF_LOW = [697, 770, 852, 941]
DTMF_HIGH = [1209, 1336, 1477, 1633]
DTMF_KEYS = [["1", "2", "3", "A"], ["4", "5", "6", "B"], ["7", "8", "9", "C"], ["*", "0", "#", "D"]]


def dtmf_from_pair(lo, hi, tol=0.04):
    def nearest(f, table):
        best = min(range(len(table)), key=lambda i: abs(table[i] - f))
        return best if abs(table[best] - f) <= table[best] * tol else None

    r, c = nearest(lo, DTMF_LOW), nearest(hi, DTMF_HIGH)
    if r is None or c is None:
        # the two tones may be in either order
        r, c = nearest(hi, DTMF_LOW), nearest(lo, DTMF_HIGH)
    return DTMF_KEYS[r][c] if r is not None and c is not None else None


# ------------------------------------------------------------------ Morse from durations
def morse_from_durations(on_off):
    """on_off: list of (is_tone, length) runs. Groups by relative length and decodes."""
    tones = [ln for on, ln in on_off if on]
    if not tones:
        return ""
    unit = sorted(tones)[len(tones) // 2]  # median tone length
    sym = []
    for on, ln in on_off:
        if on:
            sym.append("." if ln < unit * 2 else "-")
        else:
            if ln > unit * 5:
                sym.append(" / ")
            elif ln > unit * 2:
                sym.append(" ")
    return "".join(sym).strip()
