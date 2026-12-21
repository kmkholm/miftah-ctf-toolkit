"""Text decoding, cipher identification, classical ciphers, XOR, hashes and RSA math.

Everything here is pure Python with no GUI, so it can be tested on its own.
"""
import base64
import binascii
import hashlib
import math
import re
import urllib.parse
import zlib
from html import unescape as html_unescape

FLAG_RE = re.compile(r"[A-Za-z0-9_\-]{2,25}\{[^{}\s]{2,120}\}")
FLAG_B = re.compile(rb"[A-Za-z0-9_\-]{2,25}\{[^{}\s]{2,120}\}")


def compile_flag_format(example: str):
    """Build a regex from the user's flag example, e.g. 'ANU{...}' or a bare prefix 'ANU'.

    Returns a compiled regex, or None if the example is empty/too vague.
    """
    s = (example or "").strip()
    if len(s) < 2:
        return None
    if "{" in s:  # prefix{...} style
        prefix = s.split("{", 1)[0]
        if not prefix:
            return None
        return re.compile(re.escape(prefix) + r"\{[^{}\s]{1,120}\}")
    if re.fullmatch(r"[A-Za-z0-9_\-]{2,30}", s):  # a bare token/prefix
        return re.compile(re.escape(s) + r"[A-Za-z0-9_\-]*")
    try:  # otherwise treat it as a raw regex
        return re.compile(s)
    except re.error:
        return None

ENG_FREQ = dict(zip("abcdefghijklmnopqrstuvwxyz",
                    [8.2, 1.5, 2.8, 4.3, 12.7, 2.2, 2.0, 6.1, 7.0, 0.15, 0.77, 4.0, 2.4, 6.7, 7.5, 1.9,
                     0.095, 6.0, 6.3, 9.1, 2.8, 0.98, 2.4, 0.15, 2.0, 0.074]))
ENG_ARR = [ENG_FREQ[c] for c in "abcdefghijklmnopqrstuvwxyz"]
COMMON = ["the", "and", "flag", "ctf", "you", "that", "this", "with", "for", "is", "are", "secret", "key",
          "password", "hello", "welcome", "of", "to", "in", "it"]


# ---------------------------------------------------------------- helpers
def b2s(b: bytes) -> str:
    """bytes -> str: utf-8 if valid, else latin-1."""
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return b.decode("latin-1")


def s2b(s: str) -> bytes:
    """str -> bytes: latin-1 when possible (keeps raw bytes), else utf-8."""
    try:
        return s.encode("latin-1")
    except UnicodeEncodeError:
        return s.encode("utf-8")


def printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    ok = sum(1 for ch in s if 32 <= ord(ch) < 127 or ch in "\r\n\t" or 0x600 <= ord(ch) <= 0x6FF)
    return ok / len(s)


def safe_text(b: bytes) -> str:
    return "".join(chr(c) if 32 <= c < 127 or c == 10 else "·" for c in b)


def english_score(s: str) -> float:
    pr = printable_ratio(s)
    if pr < 0.75:
        return pr * 10
    low = s.lower()
    letters = sum(1 for ch in low if ch in ENG_FREQ)
    freq = sum(ENG_FREQ[ch] for ch in low if ch in ENG_FREQ)
    spaces = low.count(" ")
    sc = pr * 40 + (freq / letters if letters else 0) * 3 + min(spaces / max(len(s), 1), 0.2) * 60
    for w in COMMON:
        if w in low:
            sc += 8 if len(w) >= 4 else 3
    if FLAG_RE.search(s):
        sc += 200
    return sc


def letter_counts(t: str):
    c = [0] * 26
    for ch in t.lower():
        o = ord(ch) - 97
        if 0 <= o < 26:
            c[o] += 1
    return c


def chi_squared(t: str) -> float:
    c = letter_counts(t)
    n = sum(c)
    if not n:
        return 1e9
    return sum((c[i] - ENG_ARR[i] / 100 * n) ** 2 / (ENG_ARR[i] / 100 * n) for i in range(26))


def index_of_coincidence(t: str) -> float:
    c = letter_counts(t)
    n = sum(c)
    return sum(x * (x - 1) for x in c) / (n * (n - 1)) if n > 1 else 0.0


# ---------------------------------------------------------------- classical ciphers
def caesar(s: str, k: int) -> str:
    out = []
    for ch in s:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + k) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + k) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def rot47(s: str) -> str:
    return "".join(chr(33 + (ord(c) - 33 + 47) % 94) if 33 <= ord(c) <= 126 else c for c in s)


def atbash(s: str) -> str:
    out = []
    for ch in s:
        if "a" <= ch <= "z":
            out.append(chr(122 - (ord(ch) - 97)))
        elif "A" <= ch <= "Z":
            out.append(chr(90 - (ord(ch) - 65)))
        else:
            out.append(ch)
    return "".join(out)


def vigenere(s: str, key: str, decrypt=True) -> str:
    key = re.sub(r"[^a-z]", "", key.lower())
    if not key:
        return s
    out, j = [], 0
    for ch in s:
        if ch.isascii() and ch.isalpha():
            base = 65 if ch.isupper() else 97
            k = ord(key[j % len(key)]) - 97
            j += 1
            out.append(chr((ord(ch) - base + (-k if decrypt else k)) % 26 + base))
        else:
            out.append(ch)
    return "".join(out)


def beaufort(s: str, key: str) -> str:
    """Beaufort cipher (the admiral's cipher). C = K - P, which makes it its own
    inverse: encrypt and decrypt are the same operation. Not Vigenère (P + K)."""
    key = re.sub(r"[^a-z]", "", key.lower())
    if not key:
        return s
    out, j = [], 0
    for ch in s:
        if ch.isascii() and ch.isalpha():
            base = 65 if ch.isupper() else 97
            k = ord(key[j % len(key)]) - 97
            j += 1
            out.append(chr((k - (ord(ch) - base)) % 26 + base))
        else:
            out.append(ch)
    return "".join(out)


def affine_decrypt(s: str, a: int, b: int) -> str:
    ai = pow(a, -1, 26)
    out = []
    for ch in s:
        if ch.isascii() and ch.isalpha():
            base = 65 if ch.isupper() else 97
            out.append(chr((ai * (ord(ch) - base - b)) % 26 + base))
        else:
            out.append(ch)
    return "".join(out)


def affine_brute(s: str, top=6):
    res = []
    for a in (1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25):
        for b in range(26):
            o = affine_decrypt(s, a, b)
            res.append((english_score(o) - chi_squared(o) / 20, a, b, o))
    res.sort(reverse=True)
    return [(a, b, o) for _, a, b, o in res[:top]]


def rail_fence_decrypt(s: str, rails: int) -> str:
    if rails < 2 or rails >= len(s):
        return s
    pattern, r, d = [], 0, 1
    for _ in s:
        pattern.append(r)
        if r == 0:
            d = 1
        elif r == rails - 1:
            d = -1
        r += d
    order = sorted(range(len(s)), key=lambda i: (pattern[i], i))
    out = [""] * len(s)
    for k, i in enumerate(order):
        out[i] = s[k]
    return "".join(out)


BACON = {format(i if i < 9 else i, "05b").replace("0", "a").replace("1", "b"): ch for i, ch in
         enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZ")}


def bacon_decode(s: str):
    t = re.sub(r"[^ab]", "", s.lower())
    if len(t) < 5:
        return None
    return "".join(BACON.get(t[i:i + 5], "?") for i in range(0, len(t) - 4, 5))


MORSE = {".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F", "--.": "G", "....": "H",
         "..": "I", ".---": "J", "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O", ".--.": "P",
         "--.-": "Q", ".-.": "R", "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
         "-.--": "Y", "--..": "Z", "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4",
         ".....": "5", "-....": "6", "--...": "7", "---..": "8", "----.": "9", ".-.-.-": ".", "--..--": ",",
         "..--..": "?", "-.-.--": "!", "-..-.": "/", "-.--.": "(", "-.--.-": ")", "---...": ":", "-...-": "=",
         ".-.-.": "+", "-....-": "-", "..--.-": "_", ".--.-.": "@", ".----.": "'", ".-..-.": '"'}
MORSE_REV = {v: k for k, v in MORSE.items()}


def from_morse(s: str):
    t = s.strip().replace("_", "-").replace("·", ".").replace("•", ".").replace("—", "-").replace("–", "-")
    if not re.fullmatch(r"[.\-\s/|]+", t) or not re.search(r"[.-]", t):
        return None
    words = re.split(r"\s*[/|]\s*|\s{3,}", t)
    out = " ".join("".join(MORSE.get(c, "?") for c in w.split()) for w in words)
    return None if out.count("?") > len(out) / 3 else out


def to_morse(s: str) -> str:
    return " / ".join(" ".join(MORSE_REV.get(c, "") for c in w) for w in s.upper().split(" "))


def run_brainfuck(code: str, inp: str = "", max_steps=5_000_000):
    code = re.sub(r"[^+\-<>\[\].,]", "", code)
    jump, st = {}, []
    for i, c in enumerate(code):
        if c == "[":
            st.append(i)
        elif c == "]":
            if not st:
                return None
            j = st.pop()
            jump[i], jump[j] = j, i
    tape, ptr, ip, steps, out, k = bytearray(30000), 0, 0, 0, [], 0
    while ip < len(code) and steps < max_steps:
        c = code[ip]
        if c == "+":
            tape[ptr] = (tape[ptr] + 1) & 255
        elif c == "-":
            tape[ptr] = (tape[ptr] - 1) & 255
        elif c == ">":
            ptr = (ptr + 1) % 30000
        elif c == "<":
            ptr = (ptr - 1) % 30000
        elif c == ".":
            out.append(chr(tape[ptr]))
        elif c == ",":
            tape[ptr] = ord(inp[k]) & 255 if k < len(inp) else 0
            k += 1
        elif c == "[" and not tape[ptr]:
            ip = jump[ip]
        elif c == "]" and tape[ptr]:
            ip = jump[ip]
        ip += 1
        steps += 1
    return "".join(out)


def ook_to_bf(s: str):
    t = re.findall(r"Ook[.!?]", s)
    if not t:
        return None
    m = {"Ook. Ook?": ">", "Ook? Ook.": "<", "Ook. Ook.": "+", "Ook! Ook!": "-", "Ook! Ook.": ".",
         "Ook. Ook!": ",", "Ook! Ook?": "[", "Ook? Ook!": "]"}
    return "".join(m.get(t[i] + " " + t[i + 1], "") for i in range(0, len(t) - 1, 2))


BRAILLE = " A1B'K2L@CIF/MSP\"E3H9O6R^DJG>NTQ,*5<-U8V.%[$+X!&;:4\\0Z7(_?W]#Y)="


def from_braille(s: str) -> str:
    return "".join(BRAILLE[ord(c) - 0x2800] if 0x2800 <= ord(c) <= 0x283F else c for c in s)


# ---------------------------------------------------------------- encodings
def from_base64(s: str):
    if re.search(r"\S[ \t]+\S", s.strip()) and not re.fullmatch(r"[A-Za-z0-9+/=\s]{60,}", s):
        return None
    t = re.sub(r"\s", "", s)
    if len(t) < 4 or not re.fullmatch(r"[A-Za-z0-9+/_\-]+={0,2}", t):
        return None
    t = t.replace("-", "+").replace("_", "/")
    t += "=" * (-len(t) % 4)
    try:
        return base64.b64decode(t, validate=True)
    except (binascii.Error, ValueError):
        return None


STD_B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def from_base64_custom(s: str, alphabet: str, pad: str = "="):
    """Decode Base64 that was built with a *custom* 64-symbol alphabet (a common
    CTF twist, e.g. the order 0-9 a-z A-Z + /). Give the 64 symbols in value
    order; padding is optional."""
    alphabet = (alphabet or STD_B64_ALPHABET).strip()
    if len(alphabet) != 64 or len(set(alphabet)) != 64:
        return None
    t = re.sub(r"\s", "", s)
    if pad:
        t = t.rstrip(pad)
    lut = {c: i for i, c in enumerate(alphabet)}
    bits = []
    for c in t:
        if c not in lut:
            return None
        bits.append(format(lut[c], "06b"))
    stream = "".join(bits)
    n = len(stream) // 8
    if n == 0:
        return b""
    return bytes(int(stream[i * 8:i * 8 + 8], 2) for i in range(n))


def expand_alphabet(spec: str) -> str:
    """Turn a short spec like '0-9a-zA-Z+/' into the full 64-character alphabet."""
    spec = (spec or "").strip()
    out, i = [], 0
    while i < len(spec):
        if i + 2 < len(spec) and spec[i + 1] == "-":
            for cc in range(ord(spec[i]), ord(spec[i + 2]) + 1):
                out.append(chr(cc))
            i += 3
        else:
            out.append(spec[i])
            i += 1
    return "".join(out)


def from_base32(s: str):
    t = re.sub(r"\s", "", s)
    if len(t) < 8 or t != t.upper() or not re.fullmatch(r"[A-Z2-7]+=*", t):
        return None
    try:
        return base64.b32decode(t + "=" * (-len(t) % 8))
    except (binascii.Error, ValueError):
        return None


B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def from_base58(s: str):
    t = s.strip()
    if len(t) < 5 or any(c not in B58 for c in t):
        return None
    n = 0
    for c in t:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\0" * (len(t) - len(t.lstrip("1"))) + raw


def from_base85(s: str):
    t = s.strip()
    wrapped = t.startswith("<~") and t.endswith("~>")
    if wrapped:
        t = t[2:-2]
    t = re.sub(r"\s", "", t)
    if len(t) < 5 or not re.fullmatch(r"[!-uz]+", t):
        return None
    if not wrapped and not re.search(r"[!\"#$%&'()*,.;<>?@\[\\\]^`]", t):
        return None
    try:
        return base64.a85decode(t)
    except (ValueError, binascii.Error):
        return None


def hex_to_bytes(s: str):
    h = re.sub(r"0x|\\x|[\s:,\-]", "", s, flags=re.I)
    if not h or len(h) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", h):
        return None
    return bytes.fromhex(h)


def from_hex(s: str):
    t = s.strip()
    if len(re.sub(r"0x|\\x|[\s:,]", "", t, flags=re.I)) < 4:
        return None
    if not (re.fullmatch(r"((0x|\\x)?[0-9a-fA-F]{2}[\s:,]*)+", t) or re.fullmatch(r"(0x)?[0-9a-fA-F\s]+", t)):
        return None
    return hex_to_bytes(t)


def from_binary(s: str):
    t = re.sub(r"[\s,]", "", s)
    if len(t) >= 8 and re.fullmatch(r"[01]+", t) and len(t) % 8 == 0:
        return bytes(int(t[i:i + 8], 2) for i in range(0, len(t), 8))
    g = s.split()
    if len(g) > 1 and all(re.fullmatch(r"[01]{7}", x) for x in g):
        return bytes(int(x, 2) for x in g)
    return None


def from_octal(s: str):
    g = re.split(r"[\s,]+", s.strip())
    if len(g) < 3 or not all(re.fullmatch(r"\\?[0-7]{2,3}", x) for x in g):
        return None
    v = [int(x.replace("\\", ""), 8) for x in g]
    return bytes(v) if max(v) < 256 else None


def from_decimal(s: str):
    g = re.split(r"[\s,;]+", s.strip())
    if len(g) < 3 or not all(re.fullmatch(r"\d{1,3}", x) for x in g):
        return None
    v = [int(x) for x in g]
    return bytes(v) if max(v) < 256 else None


def from_url(s: str):
    return urllib.parse.unquote_plus(s) if re.search(r"%[0-9a-fA-F]{2}", s) else None


def from_html(s: str):
    return html_unescape(s) if re.search(r"&(#\d+|#x[0-9a-f]+|[a-z]+);", s, re.I) else None


def from_escapes(s: str):
    if not re.search(r"\\(x[0-9a-f]{2}|u[0-9a-f]{4}|[0-7]{3})", s, re.I):
        return None
    s = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), s)
    s = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), s)
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


def _t(b):
    return None if b is None else (b if isinstance(b, str) else b2s(b))


DECODERS = [
    ("Base64", lambda s: _t(from_base64(s))),
    ("Base32", lambda s: _t(from_base32(s))),
    ("Hex", lambda s: _t(from_hex(s))),
    ("Binary", lambda s: _t(from_binary(s))),
    ("Octal", lambda s: _t(from_octal(s))),
    ("Decimal", lambda s: _t(from_decimal(s))),
    ("Base58", lambda s: _t(from_base58(s))),
    ("Base85", lambda s: _t(from_base85(s))),
    ("Morse", from_morse),
    ("URL", from_url),
    ("HTML entities", from_html),
    ("Escapes \\x \\u", from_escapes),
    ("Bacon", lambda s: bacon_decode(s) if re.fullmatch(r"[ABab\s]+", s.strip()) and len(re.sub(r"\s", "", s)) >= 10 else None),
    ("Reverse", lambda s: s[::-1] if FLAG_RE.search(s[::-1]) or re.match(r"^\}.*\{", s.strip()) else None),
]


def best_caesar(s: str):
    best = None
    for k in range(1, 26):
        o = caesar(s, k)
        sc = english_score(o) - chi_squared(o) / 20
        if best is None or sc > best[2]:
            best = (k, o, sc)
    return best


def auto_decode(text: str, max_depth=6):
    """Breadth-first search over decoders; returns list of (score, path, text) best first."""
    seen = {text}
    results = []
    queue = [(text, [])]
    nodes = 0
    for _ in range(max_depth):
        nxt = []
        for node, path in queue:
            if path and FLAG_RE.search(node):
                continue  # solved: do not scramble it further
            for name, fn in DECODERS:
                try:
                    out = fn(node)
                except Exception:
                    out = None
                if not out or out == node or out in seen or printable_ratio(out) < 0.8:
                    continue
                seen.add(out)
                nodes += 1
                p = path + [name]
                results.append((english_score(out) - len(p) * 0.5, p, out))
                nxt.append((out, p))
                if nodes > 400:
                    break
            if re.search(r"[a-zA-Z]{3,}", node):
                k, o, _ = best_caesar(node)
                if o not in seen:
                    seen.add(o)
                    p = path + ["ROT13" if k == 13 else f"Caesar +{k}"]
                    sc = english_score(o) - len(p) * 0.5 - 2
                    results.append((sc, p, o))
                    if FLAG_RE.search(o) or sc > english_score(node) + 15:
                        nxt.append((o, p))
                a = atbash(node)
                if a not in seen:
                    seen.add(a)
                    p = path + ["Atbash"]
                    results.append((english_score(a) - len(p) * 0.5 - 3, p, a))
                    if FLAG_RE.search(a):
                        nxt.append((a, p))
            if re.search(r"[!-~]{4,}", node) and re.search(r"[^A-Za-z0-9\s]", node):
                r = rot47(node)
                if r not in seen:
                    seen.add(r)
                    p = path + ["ROT47"]
                    sc = english_score(r) - len(p) * 0.5 - 3
                    results.append((sc, p, r))
                    if FLAG_RE.search(r) or sc > english_score(node) + 15:
                        nxt.append((r, p))
        queue = nxt
        if not queue:
            break
    results.sort(key=lambda x: -x[0])
    return results


# ---------------------------------------------------------------- identification
HASHES = [
    (r"[a-f0-9]{32}", "MD5 / NTLM / MD4", "hashcat -m 0 (MD5) · -m 1000 (NTLM)"),
    (r"[a-f0-9]{40}", "SHA-1 (or RIPEMD-160)", "hashcat -m 100"),
    (r"[a-f0-9]{56}", "SHA-224 / SHA3-224", "hashcat -m 1300"),
    (r"[a-f0-9]{64}", "SHA-256 / SHA3-256 / Keccak-256", "hashcat -m 1400"),
    (r"[a-f0-9]{96}", "SHA-384", "hashcat -m 10800"),
    (r"[a-f0-9]{128}", "SHA-512 / SHA3-512 / Whirlpool", "hashcat -m 1700"),
    (r"[a-f0-9]{8}", "CRC32 / Adler-32", "hashcat -m 11500"),
    (r"[a-f0-9]{16}", "MySQL323 / half-MD5 / LM", "hashcat -m 200 (MySQL323) · -m 3000 (LM)"),
    (r"\*[a-f0-9]{40}", "MySQL 4.1+", "hashcat -m 300"),
    (r"\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}", "bcrypt", "hashcat -m 3200 (slow!)"),
    (r"\$1\$[^$]{1,8}\$[./A-Za-z0-9]{22}", "MD5-crypt (Linux $1$)", "hashcat -m 500"),
    (r"\$apr1\$.*", "Apache MD5 ($apr1$)", "hashcat -m 1600"),
    (r"\$5\$.*", "SHA256-crypt (Linux $5$)", "hashcat -m 7400"),
    (r"\$6\$.*", "SHA512-crypt (/etc/shadow $6$)", "hashcat -m 1800"),
    (r"\$y\$.*", "yescrypt (modern /etc/shadow)", "john --format=crypt"),
    (r"\$argon2(id|i|d)\$.*", "Argon2", "john / hashcat -m 34000"),
    (r"\$[PH]\$.*", "phpass (WordPress / phpBB)", "hashcat -m 400"),
    (r"[^:]+::[^:]*:[a-f0-9]{16}:[a-f0-9]{32}:[a-f0-9]+", "NetNTLMv2", "hashcat -m 5600"),
    (r"\$krb5tgs\$.*", "Kerberos TGS", "hashcat -m 13100"),
    (r"\$(zip2|pkzip2?)\$.*", "ZIP password hash (zip2john)", "john / hashcat -m 13600 or 17200"),
]


# structured hashes carry a telltale prefix/shape -> high confidence
HASHES_PREFIX = [
    (r"\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}", "bcrypt", "hashcat -m 3200 (slow)"),
    (r"\$1\$[^$]{1,8}\$[./A-Za-z0-9]{22}", "MD5-crypt (Linux $1$)", "hashcat -m 500"),
    (r"\$apr1\$[^$]{1,8}\$[./A-Za-z0-9]{22}", "Apache apr1 MD5", "hashcat -m 1600"),
    (r"\$5\$(rounds=\d+\$)?[^$]{1,16}\$[./A-Za-z0-9]{43}", "SHA256-crypt (Linux $5$)", "hashcat -m 7400"),
    (r"\$6\$(rounds=\d+\$)?[^$]{1,16}\$[./A-Za-z0-9]{86}", "SHA512-crypt (/etc/shadow $6$)", "hashcat -m 1800"),
    (r"\$y\$[^$]+\$[^$]+\$[./A-Za-z0-9]+", "yescrypt (modern /etc/shadow)", "john --format=crypt"),
    (r"\$7\$[^$]+", "scrypt", "hashcat -m 8900"),
    (r"\$argon2(id|i|d)\$.+\$[A-Za-z0-9+/]{8,}", "Argon2", "john / hashcat -m 34000"),
    (r"\$[PH]\$[./A-Za-z0-9]{31}", "phpass (WordPress / phpBB)", "hashcat -m 400"),
    (r"pbkdf2_sha256\$\d+\$[^$]+\$[A-Za-z0-9+/=]+", "Django PBKDF2-SHA256", "hashcat -m 10000"),
    (r"sha1\$[^$]+\$[a-f0-9]{40}", "Django SHA-1", "hashcat -m 124"),
    (r"\*[A-F0-9]{40}", "MySQL 4.1+ (SHA1(SHA1))", "hashcat -m 300"),
    (r"0x0100[A-F0-9]{48}", "MSSQL 2012/2014", "hashcat -m 1731"),
    (r"\{SSHA\}[A-Za-z0-9+/=]{20,}", "LDAP SSHA (salted SHA-1)", "hashcat -m 111"),
    (r"\{SHA\}[A-Za-z0-9+/=]{28}", "LDAP SHA-1 (base64)", "hashcat -m 101"),
    (r"[^:\s]+:[^:\s]+:[a-f0-9]{32}:[a-f0-9]{32}:::", "NetNTLM / SAM dump", "hashcat -m 1000 (NT part)"),
    (r"[^:\s]*::[^:\s]*:[a-f0-9]{16}:[a-f0-9]{32}:[a-f0-9]+", "NetNTLMv2", "hashcat -m 5600"),
    (r"\$krb5tgs\$.*", "Kerberos 5 TGS-REP", "hashcat -m 13100"),
    (r"\$krb5asrep\$.*", "Kerberos 5 AS-REP", "hashcat -m 18200"),
    (r"\$(zip2|pkzip2?)\$.*", "ZIP password (zip2john)", "hashcat -m 13600 / 17200"),
    (r"\$office\$.*", "MS Office document", "hashcat -m 9400-9700"),
    (r"\$RAR3\$.*|\$rar5\$.*", "RAR archive", "hashcat -m 12500 / 13000"),
]
# bare hex/base64: length is only a hint, so give the likeliest names ordered
HASH_HEX = {
    8: [("CRC32 / Adler-32", "-m 11500")],
    13: [("DES crypt (classic Unix)", "john --format=descrypt")],
    16: [("MySQL323", "-m 200"), ("LM half / DES", "-m 3000")],
    32: [("MD5", "-m 0"), ("NTLM", "-m 1000"), ("MD4", "-m 900")],
    40: [("SHA-1", "-m 100"), ("RIPEMD-160", "-m 6000")],
    56: [("SHA-224", "-m 1300"), ("SHA3-224", "-m 17300")],
    64: [("SHA-256", "-m 1400"), ("SHA3-256 / Keccak", "-m 17400 / 17800"), ("BLAKE2s", "-m 600")],
    96: [("SHA-384", "-m 10800"), ("SHA3-384", "-m 17500")],
    128: [("SHA-512", "-m 1700"), ("SHA3-512 / Whirlpool", "-m 17600 / 6100"), ("BLAKE2b", "-m 600")],
}
HASH_B64 = {28: "SHA-1 (base64)", 44: "SHA-256 (base64)", 88: "SHA-512 (base64)", 24: "MD5 (base64)"}


def identify_hash(s: str):
    """Return [(name, confidence%, hashcat/john hint)], most likely first. [] if not hash-like."""
    t = s.strip()
    out = []
    for pat, name, how in HASHES_PREFIX:
        if re.fullmatch(pat, t, re.I):
            out.append((name, 97, how))
    if out:
        return out
    hexlen = len(t) if re.fullmatch(r"[a-f0-9]+", t, re.I) else 0
    if hexlen in HASH_HEX:
        n = len(HASH_HEX[hexlen])
        for i, (name, mode) in enumerate(HASH_HEX[hexlen]):
            conf = 70 if n == 1 else (62 if i == 0 else 40 - i * 6)
            out.append((name, conf, f"hashcat {mode}"))
        return out
    if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", t) and len(t) in HASH_B64 and (t.endswith("=") or len(t) in (28, 44, 88)):
        out.append((HASH_B64[len(t)], 45, "decode base64 first, then crack the raw digest"))
    return out


def identify(s: str):
    """Return list of (name, why, confidence) best first."""
    t = s.strip()
    out = []
    if not t:
        return out
    ns = re.sub(r"\s", "", t)
    one_word = not re.search(r"[ \t]", t)

    def add(n, w, c):
        out.append((n, w, c))

    m = FLAG_RE.search(t)
    if m:
        pre = m.group(0).split("{")[0]
        if re.fullmatch(r"(flag|ctf|[a-z]*ctf|key|picoctf|htb|thm)", pre, re.I):
            add("FLAG", "flag format found", 99)
        elif re.fullmatch(r"[a-z]+", pre, re.I):
            want = "ctf" if len(pre) == 3 else "flag"
            if len(pre) == len(want):
                sh = [(ord(c) - ord(want[i])) % 26 for i, c in enumerate(pre.lower())]
                if atbash(pre).lower() == want:
                    add("Atbash-encrypted flag", f'"{pre}" is "{want}" in Atbash → use Atbash', 96)
                elif len(set(sh)) == 1:
                    add(f"Caesar-shifted flag (shift {sh[0]})",
                        f'"{pre}" = "{want}" shifted by {sh[0]} → Caesar with key {sh[0]}', 95)
                else:
                    key = "".join(chr(97 + x) for x in sh)
                    add("Vigenère-encrypted flag", f'"{pre}" is not a fixed shift of "{want}"; key starts with "{key}"', 85)
            else:
                add("Encrypted flag shape", f'"{pre}{{...}}" looks like an encrypted flag → Caesar, Atbash, Vigenère', 80)
        else:
            add("FLAG?", "flag-like format", 70)
    for n, conf, h in identify_hash(t):
        add("Hash: " + n, h, min(90, conf + 5))
    if re.fullmatch(r"ey[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*", t):
        add("JWT", "three dot-separated parts starting with eyJ → Converters tab", 95)
    if re.fullmatch(r"[01\s]+", t) and len(ns) >= 8:
        add("Binary", "only 0 and 1", 90 if len(ns) % 8 == 0 else 60)
    if re.fullmatch(r"[.\-\s/|_]+", t) and re.search(r"[.-]", t):
        add("Morse", "dots and dashes", 90)
    if re.fullmatch(r"((0x|\\x)?[0-9a-fA-F]{2}[\s:,]*)+", t) and len(ns) % 2 == 0 and not identify_hash(t):
        add("Hex", "only 0-9 and a-f", 85)
    if one_word and re.fullmatch(r"[A-Z2-7]+=*", ns) and len(ns) >= 8:
        add("Base32", "A-Z and 2-7, often ends with =", 90 if ns.endswith("=") else 60)
    if one_word and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", ns) and len(ns) % 4 == 0 and len(ns) >= 8 \
            and not re.fullmatch(r"[0-9a-fA-F]+", ns):
        add("Base64", "A-Z a-z 0-9 + / and length is a multiple of 4", 92 if ns.endswith("=") else 75)
    elif one_word and re.fullmatch(r"[A-Za-z0-9_-]+", ns) and len(ns) >= 12 and re.search(r"[-_]", ns):
        add("Base64-URL", "base64 with - and _", 55)
    if one_word and re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]+", ns) and len(ns) >= 12 and not re.fullmatch(r"[0-9a-fA-F]+", ns):
        add("Base58", "no 0, O, I, l (Bitcoin alphabet)", 40)
    if t.startswith("<~") and t.endswith("~>"):
        add("Base85 / Ascii85", "wrapped in <~ ~>", 95)
    if re.search(r"%[0-9a-fA-F]{2}", t):
        add("URL encoding", "%XX sequences", 85)
    if re.search(r"&(#\d+|#x[0-9a-f]+|[a-z]+);", t, re.I):
        add("HTML entities", "&#..; sequences", 85)
    if re.fullmatch(r"(\d{1,3}[\s,]+){2,}\d{1,3}", t):
        add("Decimal bytes (ASCII codes)", "numbers 0-255", 80)
    if re.fullmatch(r"([0-7]{3}\s+){2,}[0-7]{3}", t):
        add("Octal bytes", "groups of three digits 0-7", 75)
    if re.fullmatch(r"[ABab\s]+", t) and len(ns) >= 10:
        add("Bacon cipher", "only A and B", 80)
    if re.fullmatch(r"[+\-<>\[\].,\s]+", t) and re.search(r"[\[\]]", t):
        add("Brainfuck", "only + - < > [ ] . ,", 95)
    if re.fullmatch(r"(Ook[.!?]\s*)+", t):
        add("Ook!", "Ook. Ook? Ook!", 95)
    if re.fullmatch(r"[⠀-⣿\s]+", t):
        add("Braille", "braille characters", 95)
    if re.fullmatch(r"-?\d{9,13}", t):
        add("Unix timestamp?", "long number → Converters tab", 50)
    if re.fullmatch(r"\d{40,}", t):
        add("Big number (RSA value / bytes_to_long)", "→ RSA tab", 70)
    letters = re.sub(r"[^a-zA-Z]", "", t)
    if len(letters) >= 20 and len(letters) / max(len(ns), 1) > 0.7 and not any(c >= 55 for _, _, c in out):
        ioc, chi = index_of_coincidence(letters), chi_squared(letters)
        if chi < 120:
            add("Plain English or transposition", f"letters already have English frequencies (IoC {ioc:.3f}) → Rail fence / reverse", 60)
        elif ioc > 0.058:
            add("Mono-alphabetic substitution (Caesar / Atbash / Affine / keyword)", f"IoC {ioc:.3f} ≈ English (0.066) but letters moved", 70)
        else:
            add("Poly-alphabetic (Vigenère)", f"IoC {ioc:.3f} is low (random ≈ 0.038) → Vigenère solver", 70)
    if not out:
        pr = printable_ratio(t)
        if pr < 0.9:
            add("Binary data / modern encryption (AES, XOR…)", "not readable → XOR brute force, or it needs a key", 20)
        else:
            add("Unknown", "try Auto-decode and the classical tools", 20)
    out.sort(key=lambda x: -x[2])
    return out


# ---------------------------------------------------------------- Vigenère / XOR
def solve_vigenere(text: str, k: int):
    L = re.sub(r"[^a-z]", "", text.lower())
    key = ""
    for c in range(k):
        cnt = [0] * 26
        for ch in L[c::k]:
            cnt[ord(ch) - 97] += 1
        best = max(range(26), key=lambda s: sum(cnt[(j + s) % 26] * ENG_ARR[j] for j in range(26)))
        key += chr(97 + best)
    for p in range(1, len(key)):
        if len(key) % p == 0 and key[:p] * (len(key) // p) == key:
            key = key[:p]
            break
    return key, vigenere(text, key, True)


def auto_vigenere(text: str, top=5):
    n = len(re.sub(r"[^a-zA-Z]", "", text))
    seen, res = set(), []
    for k in range(1, min(20, n // 4) + 1):
        key, plain = solve_vigenere(text, k)
        if key in seen:
            continue
        seen.add(key)
        chi = chi_squared(plain)
        res.append((chi + len(key) * 6 - english_score(plain) * 0.3, key, plain))
    res.sort()
    return [(key, plain) for _, key, plain in res[:top]]


def xor_bytes(b: bytes, key: bytes) -> bytes:
    if not key:
        return b
    return bytes(x ^ key[i % len(key)] for i, x in enumerate(b))


def xor_brute(b: bytes, top=8):
    res = []
    for k in range(256):
        o = bytes(x ^ k for x in b).decode("latin-1")
        res.append((english_score(o), k, o))
    res.sort(key=lambda x: -x[0])
    return [(k, o) for _, k, o in res[:top]]


def xor_known_prefix(b: bytes, prefix: str) -> bytes:
    p = prefix.encode()
    return bytes(b[i] ^ p[i] for i in range(min(len(p), len(b))))


def _hamming(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def _ioc(data: bytes) -> float:
    if len(data) < 2:
        return 0.0
    counts = [0] * 256
    for x in data:
        counts[x] += 1
    n = len(data)
    return sum(c * (c - 1) for c in counts) / (n * (n - 1))


def xor_guess_keylen(b: bytes, max_keylen=40, top=8):
    """Estimate the length of a repeating XOR key. Combines two signals: the
    normalised Hamming distance between key-sized blocks (good for text) and the
    average per-column index of coincidence (good for binary plaintext, e.g. an
    XORed PNG). Returns the most likely lengths, best first; xor_repeating_analyze
    confirms each by actually decoding it."""
    limit = min(max_keylen, len(b) // 4)
    ham, ioc = [], []
    for kl in range(2, limit + 1):
        blocks = [b[i * kl:(i + 1) * kl] for i in range(len(b) // kl)]
        pairs = [(blocks[i], blocks[i + 1]) for i in range(min(12, len(blocks) - 1))]
        if pairs:
            ham.append((sum(_hamming(x, y) for x, y in pairs) / len(pairs) / kl, kl))
        cols = [b[i::kl] for i in range(kl)]
        ioc.append((-sum(_ioc(c) for c in cols) / kl, kl))  # higher IoC = better
    ham.sort()
    ioc.sort()
    # interleave the two rankings, de-duplicated, keeping the best of each first
    ordered, seen = [], set()
    for a, c in zip(ham, ioc):
        for _, kl in (a, c):
            if kl not in seen:
                seen.add(kl)
                ordered.append(kl)
    return ordered[:top]


_ETAOIN = b"ETAOIN SHRDLUetaoin shrdlu"


def _col_score(o: bytes) -> float:
    """Score a single-byte-XOR column: reward letters and spaces, lightly reward
    other printables, punish non-printable bytes. Robust even on short columns."""
    s = 0.0
    for x in o:
        if x in _ETAOIN:
            s += 3.0
        elif 65 <= x <= 90 or 97 <= x <= 122 or x == 32:
            s += 1.5
        elif 32 <= x < 127:
            s += 0.2
        else:
            s -= 2.0
    return s


def xor_repeating_solve(b: bytes, keylen: int):
    """Recover a repeating XOR key of the given length column-by-column, picking
    the byte that makes each column most English-like. Returns (key, plaintext)."""
    key = bytearray()
    for col in range(keylen):
        chunk = b[col::keylen]
        best_k, best_s = 0, -1e18
        for k in range(256):
            s = _col_score(bytes(x ^ k for x in chunk))
            if s > best_s:
                best_s, best_k = s, k
        key.append(best_k)
    return bytes(key), xor_bytes(b, bytes(key))


def printable_flag(b: bytes):
    """A FLAG_B match that is wholly printable ASCII (so stray '{'..'}' bytes in
    binary do not count as a flag). Returns the match bytes or None."""
    for m in FLAG_B.finditer(b):
        if all(32 <= x < 127 for x in m.group()):
            return m.group()
    return None


_MAGIC = [
    (b"\x89PNG\r\n\x1a\n", "PNG image"), (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF87a", "GIF image"), (b"GIF89a", "GIF image"), (b"BM", "BMP image"),
    (b"PK\x03\x04", "ZIP archive"), (b"PK\x05\x06", "ZIP archive"),
    (b"%PDF", "PDF document"), (b"\x1f\x8b", "GZIP data"), (b"Rar!", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7z archive"), (b"OggS", "OGG audio"),
    (b"ID3", "MP3 audio"), (b"RIFF", "RIFF/WAV"), (b"\x7fELF", "ELF binary"),
]


def file_magic(b: bytes):
    """Return a human label if the bytes begin with a known file signature."""
    for sig, name in _MAGIC:
        if b.startswith(sig):
            return name
    return None


def xor_recover_key_padding(b: bytes, keylen: int, pad=0x00):
    """Recover a repeating XOR key assuming the most common byte in each column is
    `pad` in the plaintext. Ideal when the plaintext is a binary file full of 0x00
    (PNG, ZIP, …) rather than English text. Returns (key, plaintext)."""
    key = bytearray()
    for col in range(keylen):
        chunk = b[col::keylen]
        counts = [0] * 256
        for x in chunk:
            counts[x] += 1
        key.append(counts.index(max(counts)) ^ pad)
    return bytes(key), xor_bytes(b, bytes(key))


def xor_repeating_analyze(b: bytes, max_keylen=40):
    """Full automatic repeating-key XOR break. For each likely key length it tries
    three key-recovery strategies — English-text scoring and most-common-byte =
    0x00 / 0x20 (for binary plaintext) — then ranks the results. A candidate that
    decodes to a known file type (PNG, ZIP, …) or contains a real flag wins.
    Returns a list of (keylen, key, plaintext, label) candidates, best first."""
    cand_lens = xor_guess_keylen(b, max_keylen)
    extra = {d for kl in cand_lens[:3] for d in range(2, kl) if kl % d == 0}
    out, seen = [], set()
    for kl in list(cand_lens) + sorted(extra):
        for strat in ("text", "pad00", "pad20"):
            if strat == "text":
                key, pt = xor_repeating_solve(b, kl)
            else:
                key, pt = xor_recover_key_padding(b, kl, 0x00 if strat == "pad00" else 0x20)
            if (kl, key) in seen:
                continue
            seen.add((kl, key))
            out.append((kl, key, pt, file_magic(pt) or ""))

    def rank(c):
        pr = round(printable_ratio(c[2].decode("latin-1")), 3)
        magic = 1 if c[3] else 0
        flag = 1 if (c[3] or (pr > 0.85 and printable_flag(c[2]))) else 0
        return (-magic, -flag, -pr, c[0])
    out.sort(key=rank)
    return out


# ---------------------------------------------------------------- hashes
def hashes_of(b: bytes):
    return [("MD5", hashlib.md5(b).hexdigest()), ("SHA-1", hashlib.sha1(b).hexdigest()),
            ("SHA-256", hashlib.sha256(b).hexdigest()), ("SHA-512", hashlib.sha512(b).hexdigest()),
            ("CRC32", f"{zlib.crc32(b) & 0xffffffff:08x}")]


# ---------------------------------------------------------------- big-number math
def parse_big(s: str):
    s = re.sub(r"[\s_,]", "", s or "")
    if not s:
        return None
    if re.fullmatch(r"0x[0-9a-fA-F]+", s):
        return int(s, 16)
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    if re.fullmatch(r"[0-9a-fA-F]+", s):
        return int(s, 16)
    raise ValueError("bad number: " + s[:20])


def iroot(n: int, k: int) -> int:
    if n < 2:
        return n
    x = 1 << (n.bit_length() // k + 1)
    while True:
        y = ((k - 1) * x + n // x ** (k - 1)) // k
        if y >= x:
            break
        x = y
    while x ** k > n:
        x -= 1
    while (x + 1) ** k <= n:
        x += 1
    return x


def long_to_bytes(n: int) -> bytes:
    n = abs(n)
    return n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b"\0"


def bytes_to_long(b: bytes) -> int:
    return int.from_bytes(b, "big")


def is_probable_prime(n: int) -> bool:
    if n < 2:
        return False
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for p in small:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in small:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def crt(rs, ms):
    M = 1
    for m in ms:
        M *= m
    x = sum(r * (M // m) * pow(M // m, -1, m) for r, m in zip(rs, ms))
    return x % M, M


def fermat_factor(n: int, max_iter=300_000):
    if n % 2 == 0:
        return 2, n // 2
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_iter):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return a - b, a + b
        a += 1
    return None


def trial_division(n: int, limit=200_000):
    if n % 2 == 0:
        return 2
    for p in range(3, limit, 2):
        if n % p == 0:
            return p
    return None


def pollard_rho(n: int, max_iter=200_000):
    if n % 2 == 0:
        return 2
    for c in range(1, 6):
        x = y = 2
        d = 1
        i = 0
        while d == 1 and i < max_iter:
            x = (x * x + c) % n
            y = (y * y + c) % n
            y = (y * y + c) % n
            d = math.gcd(abs(x - y), n)
            i += 1
        if d not in (1, n):
            return d
    return None


def wiener(e: int, n: int):
    cf, a, b = [], e, n
    while b:
        cf.append(a // b)
        a, b = b, a % b
    h1, h2, k1, k2 = 1, 0, 0, 1
    for q in cf:
        h1, h2 = q * h1 + h2, h1
        k1, k2 = q * k1 + k2, k1
        k, d = h1, k1
        if k == 0 or (e * d - 1) % k:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc < 0:
            continue
        r = math.isqrt(disc)
        if r * r == disc and (s + r) % 2 == 0:
            return d, (s + r) // 2, (s - r) // 2
    return None


def rsa_solve(n=None, e=65537, c=None, d=None, p=None, q=None):
    """Try the usual CTF RSA weaknesses. Returns (log, result dict or None).
    log items are (status, en, ar) with status True / False / None / 'kali'."""
    log = []

    def say(ok, en, ar):
        log.append((ok, en, ar))

    e = e or 65537
    if n and d and c:
        say(True, "You have d: m = c^d mod n", "لديك d: m = c^d mod n")
        return log, {"m": pow(c, d, n), "d": d}
    if p and q and not n:
        n = p * q
    if n and p and not q and n % p == 0:
        q = n // p
        say(True, "q = n / p", "q = n / p")
    if n and q and not p and n % q == 0:
        p = n // q
        say(True, "p = n / q", "p = n / q")
    if not n:
        return [(None, "Enter n at least (or p and q).", "أدخل n على الأقل (أو p و q).")], None
    if not c:
        say(None, "No c given; only factoring n.", "لا يوجد c، سأحاول تحليل n فقط.")
    if not p and c and e <= 17:
        r = iroot(c, e)
        if r ** e == c:
            say(True, f"Small e ({e}) and short message: m = e-th root of c", f"e صغير ({e}) والرسالة قصيرة: m = الجذر {e} لـ c")
            return log, {"m": r}
        for k in range(1, 3000):
            v = c + k * n
            r = iroot(v, e)
            if r ** e == v:
                say(True, f"Small e: m^e = c + {k}·n", f"e صغير: m^e = c + {k}·n")
                return log, {"m": r}
        say(False, "small-e attack did not work", "هجوم e الصغير لم ينجح")
    if not p and is_probable_prime(n):
        say(True, "n is prime! so φ = n − 1", "n عدد أولي! إذن φ = n − 1")
        if not c:
            return log, {"p": n, "q": 1}
        d = pow(e, -1, n - 1)
        return log, {"m": pow(c, d, n), "d": d}
    if not p:
        r = math.isqrt(n)
        if r * r == n:
            p = q = r
            say(True, "n is a perfect square: p = q = √n", "n مربع كامل: p = q = √n")
    if not p:
        f = trial_division(n)
        if f:
            p, q = f, n // f
            say(True, f"n has a small factor: {f}", f"n له عامل صغير: {f}")
        else:
            say(False, "no small factors (up to 200000)", "لا توجد عوامل صغيرة (حتى 200000)")
    if not p:
        f = fermat_factor(n)
        if f:
            p, q = f
            say(True, "Fermat: p and q are close", "Fermat: p و q قريبان من بعض")
        else:
            say(False, "Fermat failed (p, q not close)", "Fermat لم ينجح (p و q ليسا متقاربين)")
    if not p and e > 65537:
        w = wiener(e, n)
        if w:
            d, p, q = w
            say(True, "Wiener: huge e means small d", "Wiener: e كبير جداً فـ d صغير")
        else:
            say(False, "Wiener failed", "Wiener لم ينجح")
    if not p and n.bit_length() <= 90:
        f = pollard_rho(n)
        if f:
            p, q = f, n // f
            say(True, "Pollard rho", "Pollard rho")
        else:
            say(False, "Pollard rho failed", "Pollard rho لم ينجح")
    if not p:
        say("kali", "No weakness found. Look n up on factordb.com, then on Kali: RsaCtfTool -n N -e E --uncipher C",
            "لم أجد ثغرة. ابحث عن n في factordb.com، ثم على Kali: RsaCtfTool -n N -e E --uncipher C")
        return log, None
    if not c:
        return log, {"p": p, "q": q}
    phi = p * (p - 1) if p == q else (p - 1) * (q - 1)
    try:
        d = d or pow(e, -1, phi)
    except ValueError:
        say(False, "e and φ are not coprime (gcd ≠ 1)", "e و φ ليسا أوليين فيما بينهما")
        return log, None
    say(True, "φ = (p−1)(q−1), d = e⁻¹ mod φ, m = c^d mod n", "φ = (p−1)(q−1) ثم d = e⁻¹ mod φ ثم m = c^d mod n")
    return log, {"m": pow(c, d, n), "d": d, "p": p, "q": q}
