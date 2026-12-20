import base64, pathlib
import numpy as np
from PIL import Image
from miftah import core as C, forensics as F

S = pathlib.Path(__file__).resolve().parent.parent / "sample_challenges"


def best_flag(t):
    r = [x for x in C.auto_decode(t) if C.FLAG_RE.search(x[2])]
    return r[0][2] if r else None


def test_auto_decode_layers():
    flag = "flag{welcome_to_the_ctf}"
    hexb64 = base64.b64encode(flag.encode()).hex()
    assert best_flag(hexb64) == flag
    assert best_flag(C.caesar(flag, 13)) == flag
    bins = " ".join(f"{c:08b}" for c in flag.encode())
    assert best_flag(base64.b64encode(bins.encode()).decode()) == flag
    assert best_flag(base64.b32encode(flag.encode()).decode()) == flag
    assert best_flag("".join(f"&#{ord(c)};" for c in "flag{html}")) == "flag{html}"
    assert best_flag("}desrever_si_siht{galf") == "flag{this_is_reversed}"
    assert C.from_morse(C.to_morse("SOS HELP 123")) == "SOS HELP 123"
    assert C.from_base58("StV1DL6CwTryKyV") == b"hello world"


def test_identify():
    assert C.identify("5d41402abc4b2a76b9719d911017c592")[0][0].startswith("Hash: MD5")
    assert C.identify("iodj{fdhvdu}")[0][0] == "Caesar-shifted flag (shift 3)"
    assert C.identify("uozt{zgyzhs}")[0][0] == "Atbash-encrypted flag"
    assert C.identify(base64.b64encode(b"flag{abc}").decode())[0][0] == "Base64"
    assert C.identify("eyJhbGciOiJIUzI1NiJ9.eyJhIjoxfQ.sig")[0][0] == "JWT"


def test_vigenere_xor_bf():
    pt = ("welcome to the capture the flag competition this year we have prepared many interesting "
          "challenges in cryptography forensics and web security good luck to every team and remember to "
          "share your notes the flag is hidden here")
    for key in ("secret", "ctf", "ajloun", "key"):
        assert C.auto_vigenere(C.vigenere(pt, key, False))[0][0] == key
    ct = C.xor_bytes(b"this is the secret flag text", b"\x42")
    assert C.xor_brute(ct)[0][0] == 0x42
    assert C.run_brainfuck("++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>.>---.+++++++..+++.") == "Hello"
    assert C.rail_fence_decrypt("WECRLTEERDSOEEFEAOCAIVDEN", 3) == "WEAREDISCOVEREDFLEEATONCE"


def test_rsa():
    p, q = 1000000000000000000000000000057, 1000000000000000000000000000099
    n, e = p * q, 65537
    m = C.bytes_to_long(b"flag{fermat}")
    log, r = C.rsa_solve(n=n, e=e, c=pow(m, e, n))
    assert C.long_to_bytes(r["m"]) == b"flag{fermat}"
    m2 = C.bytes_to_long(b"flag{cube}")
    log, r = C.rsa_solve(n=n * 1000003, e=3, c=m2 ** 3)
    assert C.long_to_bytes(r["m"]) == b"flag{cube}"
    p, q = 340282366920938463463374607431768211507, 340282366920938463463374607431768223907
    phi = (p - 1) * (q - 1)
    d = 1000003
    while C.math.gcd(d, phi) != 1:
        d += 2
    assert C.wiener(pow(d, -1, phi), p * q)[0] == d
    assert C.crt([2, 3, 2], [3, 5, 7]) == (23, 105)


def test_image_and_file():
    b = (S / "challenge1.png").read_bytes()
    rep = F.image_report(b, "challenge1.png")
    notes = " ".join(n[1] for n in rep["notes"])
    assert "flag{text_chunk}" in notes and rep["trail"] is not None
    ents, _ = F.zip_list(rep["trail"])
    assert F.zip_extract(rep["trail"], ents[0]) == b"flag{zip_after_iend}"
    rgba = np.array(Image.open(S / "challenge1.png").convert("RGBA"))
    assert F.lsb_scan(rgba, False)[0]["flag"] == "flag{lsb_hidden_in_rgb}"
    rep2 = F.image_report((S / "challenge2_cut.png").read_bytes(), "x.png")
    assert rep2["png_fix"]["h"] == 120
    rep4 = F.image_report((S / "challenge4.jpg").read_bytes(), "x.jpg")
    d = dict(rep4["items"])
    assert d["EXIF GPS"].startswith("31.33") and "flag{exif_description}" in d["EXIF ImageDescription"]
    broken = (S / "challenge3_broken.dat").read_bytes()
    assert F.detect_type(broken)[1] == "?" and F.guess_broken_header(broken) == "PNG"
    assert any(e[2] == "zip" for e in F.embedded(b))
