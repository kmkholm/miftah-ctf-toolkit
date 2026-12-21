"""File and image forensics: signatures, embedded files, ZIP, strings, PNG/JPEG structure, EXIF, LSB."""
import math
import re
import struct
import zlib

import numpy as np

from .core import FLAG_B, FLAG_RE, auto_decode, english_score, from_base64, hex_to_bytes, printable_ratio

# (magic hex, offset, name, ext, strong = scanned inside other files)
SIGS = [
    ("89504e470d0a1a0a", 0, "PNG image", "png", 1), ("ffd8ff", 0, "JPEG image", "jpg", 1),
    ("474946383961", 0, "GIF image", "gif", 1), ("474946383761", 0, "GIF image", "gif", 1),
    ("424d", 0, "BMP image", "bmp", 0), ("25504446", 0, "PDF document", "pdf", 1),
    ("504b0304", 0, "ZIP archive (also docx/xlsx/apk/jar)", "zip", 1), ("504b0506", 0, "ZIP (empty)", "zip", 0),
    ("526172211a07", 0, "RAR archive", "rar", 1), ("377abcaf271c", 0, "7-Zip archive", "7z", 1),
    ("1f8b08", 0, "GZIP", "gz", 1), ("425a6839", 0, "BZIP2", "bz2", 1), ("fd377a585a00", 0, "XZ", "xz", 1),
    ("28b52ffd", 0, "Zstandard", "zst", 1), ("7f454c46", 0, "ELF executable (Linux)", "elf", 1),
    ("4d5a", 0, "Windows EXE/DLL (MZ)", "exe", 0), ("cafebabe", 0, "Java class / Mach-O fat", "class", 1),
    ("d4c3b2a1", 0, "PCAP capture", "pcap", 1), ("a1b2c3d4", 0, "PCAP capture", "pcap", 1),
    ("0a0d0d0a", 0, "PCAPNG capture", "pcapng", 1), ("52494646", 0, "RIFF (WAV/AVI/WEBP)", "riff", 0),
    ("494433", 0, "MP3 (ID3)", "mp3", 1), ("4f676753", 0, "OGG", "ogg", 1), ("664c6143", 0, "FLAC audio", "flac", 1),
    ("66747970", 4, "MP4 / MOV / HEIC", "mp4", 0), ("1a45dfa3", 0, "MKV / WebM", "mkv", 1),
    ("53514c69746520666f726d617420", 0, "SQLite database", "sqlite", 1),
    ("d0cf11e0a1b11ae1", 0, "Old MS Office (doc/xls/msi)", "doc", 1), ("7b5c72746631", 0, "RTF document", "rtf", 1),
    ("49492a00", 0, "TIFF image", "tif", 0), ("4d4d002a", 0, "TIFF image", "tif", 0),
    ("7573746172", 257, "TAR archive", "tar", 0), ("213c617263683e", 0, "Debian package / ar", "deb", 1),
    ("0061736d", 0, "WebAssembly", "wasm", 1), ("4d444d50", 0, "Windows minidump", "dmp", 1),
    ("72656766", 0, "Windows registry hive", "hive", 1), ("456c6646696c6500", 0, "Windows event log (EVTX)", "evtx", 1),
    ("4c00000001140200", 0, "Windows shortcut (LNK)", "lnk", 1), ("03d9a29a67fb4bb5", 0, "KeePass database", "kdbx", 1),
    ("4c554b53babe", 0, "LUKS encrypted disk", "luks", 1), ("2d2d2d2d2d424547494e", 0, "PEM key / certificate", "pem", 1),
    ("00000100", 0, "ICO icon", "ico", 0), ("2321", 0, "Script (#!)", "sh", 0), ("3c3f786d6c", 0, "XML", "xml", 0),
    ("3c21444f43545950", 0, "HTML", "html", 0), ("3c68746d6c", 0, "HTML", "html", 0),
]
SIGS_B = [(bytes.fromhex(h), o, n, e, s) for h, o, n, e, s in SIGS]

HEADER_FIXES = [("PNG", "89504e470d0a1a0a0000000d49484452", "png"), ("JPEG (JFIF)", "ffd8ffe000104a46494600", "jpg"),
                ("GIF89a", "474946383961", "gif"), ("ZIP", "504b0304", "zip"), ("PDF", "255044462d312e", "pdf"),
                ("BMP", "424d", "bmp"), ("ELF", "7f454c46", "elf"), ("WAV (RIFF)", "52494646", "wav"),
                ("RAR", "526172211a0700", "rar"), ("7z", "377abcaf271c", "7z")]
IMAGE_EXT = {"png", "jpg", "gif", "bmp", "webp", "tif"}


def detect_type(b: bytes):
    """Return (name, ext). ext '?' = unknown, 'txt' = text."""
    for magic, off, name, ext, _ in SIGS_B:
        if b[off:off + len(magic)] == magic:
            if ext == "riff":
                t = b[8:12]
                return {b"WAVE": ("WAV audio", "wav"), b"AVI ": ("AVI video", "avi"),
                        b"WEBP": ("WEBP image", "webp")}.get(t, (name, "riff"))
            return name, ext
    if b and printable_ratio(b[:512].decode("latin-1")) > 0.95:
        return "Text", "txt"
    return "Unknown (encrypted, compressed or corrupt header?)", "?"


def guess_broken_header(b: bytes):
    head = b[:64]
    if b"IHDR" in head:
        return "PNG"
    if b"JFIF" in head or b"Exif" in head:
        return "JPEG (JFIF)"
    if b"GIF" in head:
        return "GIF89a"
    return None


def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    counts = np.bincount(np.frombuffer(b, np.uint8), minlength=256)
    p = counts[counts > 0] / len(b)
    return float(-(p * np.log2(p)).sum())


def entropy_profile(b: bytes, blocks=64):
    step = max(1, len(b) // blocks)
    return [entropy(b[i:i + step]) for i in range(0, len(b), step)][:blocks]


def strings(b: bytes, min_len=6, utf16=False, limit=20000):
    out = []
    if utf16:
        pat = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
        for m in pat.finditer(b):
            out.append((m.start(), m.group().decode("utf-16le")))
            if len(out) >= limit:
                break
    else:
        pat = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
        for m in pat.finditer(b):
            out.append((m.start(), m.group().decode("ascii")))
            if len(out) >= limit:
                break
    return out


def flag_search(b: bytes):
    """Find flags as text, UTF-16, base64, hex and reversed. Returns [(how, found)]."""
    hits = []
    raw = b.decode("latin-1")
    for m in FLAG_RE.findall(raw):
        hits.append(("text", m))
    u16 = "\n".join(s for _, s in strings(b, 6, True))
    for m in FLAG_RE.findall(u16):
        hits.append(("UTF-16", m))
    for m in re.findall(r"(?:ZmxhZ3|RkxBR3|Q1RGe|Y3Rme)[A-Za-z0-9+/]{4,200}={0,2}", raw):
        d = from_base64(m)
        hits.append(("base64 → " + (d.decode("latin-1") if d else "?"), m))
    for m in re.findall(r"(?:666c6167|464c4147)[0-9a-fA-F]{4,200}", raw):
        d = hex_to_bytes(m[: len(m) // 2 * 2])
        hits.append(("hex → " + (d.decode("latin-1") if d else "?"), m))
    for m in re.findall(r"\}[^{}\s]{2,120}\{[A-Za-z0-9_]{2,10}", raw):
        hits.append(("reversed → " + m[::-1], m))
    seen, out = set(), []
    for h in hits:
        if h not in seen:
            seen.add(h)
            out.append(h)
    return out[:30]


def find_all(b: bytes, pat: bytes, limit=50):
    res, i = [], b.find(pat)
    while i != -1 and len(res) < limit:
        res.append(i)
        i = b.find(pat, i + 1)
    return res


def embedded(b: bytes):
    """Signatures found after offset 0: [(offset, name, ext)]."""
    found = []
    for magic, off, name, ext, strong in SIGS_B:
        if not strong or off:
            continue
        for o in find_all(b, magic, 40):
            if o > 0:
                found.append((o, name, ext))
    for o in find_all(b, b"MZ", 200):
        if o and o + 0x40 <= len(b):
            pe = struct.unpack_from("<I", b, o + 0x3C)[0]
            if b[o + pe:o + pe + 4] == b"PE\0\0":
                found.append((o, "Windows EXE/DLL (PE)", "exe"))
    found.sort()
    return found


def carve_end(b: bytes, off: int, ext: str) -> int:
    if ext == "png":
        i = b.find(b"IEND", off)
        if i != -1:
            return i + 8
    if ext == "jpg":
        sos = b.find(b"\xff\xda", off)
        i = b.find(b"\xff\xd9", sos if sos != -1 else off + 2)
        if i != -1:
            return i + 2
    if ext == "zip":
        i = b.find(b"PK\x05\x06", off)
        if i != -1 and i + 22 <= len(b):
            return i + 22 + struct.unpack_from("<H", b, i + 20)[0]
    if ext == "gif":
        i = b.rfind(b";")
        if i > off:
            return i + 1
    if ext == "pdf":
        i = b.rfind(b"%%EOF")
        if i > off:
            return i + 5
    return len(b)


# ---------------------------------------------------------------- ZIP
def zip_list(b: bytes):
    """Return (entries, comment) or None. entry = dict(name, flags, method, csize, usize, lho, comment)."""
    eocd = b.rfind(b"PK\x05\x06", max(0, len(b) - 70000))
    if eocd < 0 or eocd + 22 > len(b):
        return None
    n = struct.unpack_from("<H", b, eocd + 10)[0]
    p = struct.unpack_from("<I", b, eocd + 16)[0]
    cl = struct.unpack_from("<H", b, eocd + 20)[0]
    comment = b[eocd + 22:eocd + 22 + cl].decode("utf-8", "replace")
    # if the zip was appended to another file, the offsets are relative to the zip start
    shift = 0
    if b[p:p + 4] != b"PK\x01\x02":
        cd_size = struct.unpack_from("<I", b, eocd + 12)[0]
        real = eocd - cd_size
        shift = real - p
        p = real
    ents = []
    for _ in range(n):
        if b[p:p + 4] != b"PK\x01\x02" or p + 46 > len(b):
            break
        flags, method = struct.unpack_from("<HH", b, p + 8)
        csize, usize = struct.unpack_from("<II", b, p + 20)
        nl, xl, kl = struct.unpack_from("<HHH", b, p + 28)
        lho = struct.unpack_from("<I", b, p + 42)[0] + shift
        name = b[p + 46:p + 46 + nl].decode("utf-8", "replace")
        com = b[p + 46 + nl + xl:p + 46 + nl + xl + kl].decode("utf-8", "replace")
        ents.append(dict(name=name, flags=flags, method=method, csize=csize, usize=usize, lho=lho, comment=com))
        p += 46 + nl + xl + kl
    return ents, comment


def zip_extract(b: bytes, e: dict):
    o = e["lho"]
    if b[o:o + 4] != b"PK\x03\x04" or e["flags"] & 1:
        return None
    nl, xl = struct.unpack_from("<HH", b, o + 26)
    data = b[o + 30 + nl + xl:o + 30 + nl + xl + e["csize"]]
    if e["method"] == 0:
        return data
    if e["method"] == 8:
        try:
            return zlib.decompress(data, -15)
        except zlib.error:
            return None
    return None


# ---------------------------------------------------------------- PNG / JPEG / EXIF
EXIF_TAGS = {0x010E: "ImageDescription", 0x010F: "Make", 0x0110: "Model", 0x0131: "Software", 0x0132: "DateTime",
             0x013B: "Artist", 0x8298: "Copyright", 0x9003: "DateTimeOriginal", 0x9286: "UserComment",
             0xA430: "CameraOwnerName", 0x9C9B: "XPTitle", 0x9C9C: "XPComment", 0x9C9D: "XPAuthor",
             0x9C9E: "XPKeywords", 0x9C9F: "XPSubject", 0xA420: "ImageUniqueID"}
GPS_TAGS = {1: "GPSLatitudeRef", 2: "GPSLatitude", 3: "GPSLongitudeRef", 4: "GPSLongitude", 6: "GPSAltitude"}
TYPE_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}


def parse_exif(b: bytes, start: int = 0):
    res = {}
    if len(b) < start + 8:
        return res
    end = "<" if b[start:start + 2] == b"II" else ">"
    u16 = lambda o: struct.unpack_from(end + "H", b, start + o)[0]
    u32 = lambda o: struct.unpack_from(end + "I", b, start + o)[0]
    if u16(2) != 42:
        return res

    def ifd(off, names, depth):
        if depth > 3 or off <= 0 or start + off + 2 > len(b):
            return
        n = u16(off)
        if n > 500:
            return
        for i in range(n):
            e = off + 2 + i * 12
            if start + e + 12 > len(b):
                return
            tag, typ, cnt = u16(e), u16(e + 2), u32(e + 4)
            size = TYPE_SIZE.get(typ, 1) * cnt
            vo = e + 8 if size <= 4 else u32(e + 8)
            if start + vo + size > len(b):
                continue
            if tag == 0x8769:
                ifd(u32(e + 8), EXIF_TAGS, depth + 1)
                continue
            if tag == 0x8825:
                ifd(u32(e + 8), GPS_TAGS, depth + 1)
                continue
            name = names.get(tag)
            if not name:
                continue
            raw = b[start + vo:start + vo + size]
            if typ == 2:
                v = raw.rstrip(b"\0").decode("latin-1")
            elif typ in (5, 10):
                v = []
                for k in range(cnt):
                    nu, de = struct.unpack_from(end + "II", b, start + vo + k * 8)
                    v.append(nu / de if de else 0)
            elif typ == 3:
                v = u16(vo)
            elif typ == 4:
                v = u32(vo)
            elif name.startswith("XP"):
                v = raw.decode("utf-16le", "replace").rstrip("\0")
            else:
                v = re.sub(rb"^(ASCII|UNICODE)\0*", b"", raw[:2000]).rstrip(b"\0").decode("latin-1")
            res[name] = v

    ifd(u32(4), EXIF_TAGS, 0)
    if isinstance(res.get("GPSLatitude"), list) and isinstance(res.get("GPSLongitude"), list):
        dm = lambda a: a[0] + a[1] / 60 + a[2] / 3600
        lat, lon = dm(res.pop("GPSLatitude")), dm(res.pop("GPSLongitude"))
        if res.pop("GPSLatitudeRef", "N") == "S":
            lat = -lat
        if res.pop("GPSLongitudeRef", "E") == "W":
            lon = -lon
        res["GPS"] = f"{lat:.6f}, {lon:.6f}"
    return res


def image_report(b: bytes, filename: str = ""):
    """Structure analysis of an image file.
    Returns dict(items=[(key, value)], notes=[(level, en, ar)], trail=bytes|None, png_fix=dict|None)."""
    items, notes = [], []
    trail_start, png_fix = -1, None
    name, ext = detect_type(b)
    items += [("Real type", name), ("Size", f"{len(b)} bytes")]
    fext = filename.rsplit(".", 1)[-1].lower().replace("jpeg", "jpg") if "." in filename else ""
    if ext not in ("?", "txt") and fext and fext != ext:
        notes.append(("y", f"Extension .{fext} but the file is really {name}", f"الامتداد .{fext} لكن الملف فعلياً {name}"))
    if ext == "png":
        off, chunks = 8, []
        while off + 12 <= len(b):
            ln = struct.unpack_from(">I", b, off)[0]
            tp = b[off + 4:off + 8].decode("latin-1")
            if off + 12 + ln > len(b):
                notes.append(("r", f"chunk {tp} is truncated", f"chunk {tp} مقطوع"))
                break
            crc = struct.unpack_from(">I", b, off + 8 + ln)[0]
            ok = (zlib.crc32(b[off + 4:off + 8 + ln]) & 0xFFFFFFFF) == crc
            chunks.append(f"{tp}({ln}){'' if ok else ' ✘CRC'}")
            data = b[off + 8:off + 8 + ln]
            if tp == "tEXt":
                k, _, v = data.partition(b"\0")
                items.append((f"tEXt: {k.decode('latin-1')}", v.decode("latin-1")))
            elif tp == "zTXt":
                k, _, v = data.partition(b"\0")
                try:
                    items.append((f"zTXt: {k.decode('latin-1')}", zlib.decompress(v[1:]).decode("utf-8", "replace")))
                except zlib.error:
                    items.append((f"zTXt: {k.decode('latin-1')}", "(compressed, damaged)"))
            elif tp == "iTXt":
                k, _, rest = data.partition(b"\0")
                comp = rest[0] if rest else 0
                parts = rest[2:].split(b"\0", 2)
                txt = parts[2] if len(parts) == 3 else b""
                try:
                    txt = zlib.decompress(txt) if comp else txt
                except zlib.error:
                    pass
                items.append((f"iTXt: {k.decode('latin-1')}", txt.decode("utf-8", "replace")))
            elif tp == "eXIf":
                for k, v in parse_exif(data, 0).items():
                    items.append(("EXIF " + k, str(v)))
            elif tp == "IHDR" and not ok:
                ih = bytearray(b[off + 4:off + 8 + ln])
                W, H = struct.unpack_from(">II", ih, 4)
                found = None
                for h in range(1, 5001):
                    struct.pack_into(">I", ih, 8, h)
                    if zlib.crc32(ih) & 0xFFFFFFFF == crc:
                        found = (W, h)
                        break
                struct.pack_into(">I", ih, 8, H)
                if not found:
                    for w in range(1, 5001):
                        struct.pack_into(">I", ih, 4, w)
                        if zlib.crc32(ih) & 0xFFFFFFFF == crc:
                            found = (w, H)
                            break
                if found:
                    notes.append(("r", f"PNG size was tampered! Real size {found[0]} × {found[1]} (file says {W} × {H})",
                                  f"أبعاد PNG مُعدَّلة! الأبعاد الحقيقية {found[0]} × {found[1]} (الملف يقول {W} × {H})"))
                    png_fix = dict(off=off, w=found[0], h=found[1])
                else:
                    notes.append(("r", "IHDR CRC is wrong and no matching size up to 5000",
                                  "CRC لـ IHDR خطأ ولم أجد أبعاداً مطابقة حتى 5000"))
            off += 12 + ln
            if tp == "IEND":
                trail_start = off
                break
        items.append(("Chunks", "  ".join(chunks)))
        normal = {"IHDR", "PLTE", "IDAT", "IEND", "tEXt", "zTXt", "iTXt", "tRNS", "gAMA", "cHRM", "sRGB", "iCCP",
                  "bKGD", "pHYs", "tIME", "sBIT", "eXIf", "sPLT", "hIST", "acTL", "fcTL", "fdAT"}
        if any(c.split("(")[0] not in normal for c in chunks):
            notes.append(("y", "Unusual chunks present — check them in hex", "توجد chunks غير معتادة — افحصها في hex"))
        if any("✘" in c and not c.startswith("IHDR") for c in chunks):
            notes.append(("y", "Some chunks have wrong CRCs (edited by hand)", "بعض الـ chunks فيها CRC خطأ (عُدّلت يدوياً)"))
    elif ext == "jpg":
        off, segs = 2, []
        while off + 4 <= len(b) and b[off] == 0xFF:
            m = b[off + 1]
            if m == 0xD8 or 0xD0 <= m <= 0xD7:
                off += 2
                continue
            ln = struct.unpack_from(">H", b, off + 2)[0]
            segs.append(f"FF{m:02X}")
            data = b[off + 4:off + 2 + ln]
            if m == 0xE1 and data[:4] == b"Exif":
                for k, v in parse_exif(data, 6).items():
                    items.append(("EXIF " + k, ", ".join(f"{x:g}" for x in v) if isinstance(v, list) else str(v)))
            elif m == 0xE1 and data.startswith(b"http://ns.adobe.com"):
                x = data.decode("utf-8", "replace")
                tags = re.findall(r"<(dc:\w+|xmp:\w+|photoshop:\w+)[^>]*>([\s\S]*?)</\1>", x)
                items.append(("XMP", " | ".join(re.sub(r"<[^>]+>", " ", v).strip() for _, v in tags)[:600] or "(present)"))
            elif m == 0xFE:
                items.append(("JPEG comment", data.decode("utf-8", "replace")))
            elif m == 0xDA:
                i = b.find(b"\xff\xd9", off + 2 + ln)
                if i != -1:
                    trail_start = i + 2
                break
            off += 2 + ln
        items.append(("Segments", " ".join(segs)))
    elif ext == "gif":
        i = b.rfind(b";")
        if i > 6:
            trail_start = i + 1
    trail = None
    if 0 < trail_start < len(b):
        trail = b[trail_start:]
        tn, _ = detect_type(trail)
        notes.append(("r", f"{len(trail)} bytes after the end of the image (offset 0x{trail_start:x}) — {tn}",
                      f"يوجد {len(trail)} بايت بعد نهاية الصورة (offset 0x{trail_start:x}) — {tn}"))
        items.append(("Start of the extra data", "".join(chr(c) if 32 <= c < 127 else "." for c in trail[:160])))
    # decode metadata values automatically
    for k, v in list(items):
        sv = str(v)
        if len(sv) < 6 or len(sv) > 3000 or k in ("Real type", "Size", "Chunks", "Segments", "Start of the extra data"):
            continue
        m = FLAG_RE.search(sv)
        if m:
            notes.append(("g", f"{k}: {m.group()}", f"{k}: {m.group()}"))
            continue
        res = [r for r in auto_decode(sv.strip(), 4) if FLAG_RE.search(r[2]) or r[0] > english_score(sv) + 25]
        if res:
            _, path, txt = res[0]
            lvl = "g" if FLAG_RE.search(txt) else "y"
            msg = f"{k}: {' → '.join(path)} = {txt[:200]}"
            notes.append((lvl, msg, msg))
    flags = sorted(set(m.decode("latin-1") for m in FLAG_B.findall(b)))
    if flags:
        notes.append(("g", "Flag visible in the raw bytes: " + "  ".join(flags[:5]),
                      "علم ظاهر داخل بايتات الصورة: " + "  ".join(flags[:5])))
    return dict(items=items, notes=notes, trail=trail, png_fix=png_fix)


def png_with_size(b: bytes, fix: dict) -> bytes:
    nb = bytearray(b)
    struct.pack_into(">II", nb, fix["off"] + 8, fix["w"], fix["h"])
    return bytes(nb)


# ---------------------------------------------------------------- pixels, bit planes, LSB
def bit_plane_modes(has_alpha: bool):
    modes = [("Original", "orig", 0, 0), ("Inverted", "inv", 0, 0)]
    ch = "RGBA" if has_alpha else "RGB"
    modes += [(f"{c} channel", "ch", i, 0) for i, c in enumerate(ch)]
    modes += [(f"RGB bit {b}", "rgbbit", b, 0) for b in range(8)]
    modes += [(f"{c} bit {b}", "bit", i, b) for i, c in enumerate(ch) for b in range(8)]
    modes += [("Random colour map", "rand", 0, 0), ("Gray stretch", "stretch", 0, 0)]
    return modes


_LUT = np.random.RandomState(12345).randint(0, 256, size=(3, 256)).astype(np.uint8)


def render_mode(rgba: np.ndarray, kind: str, a: int, b: int) -> np.ndarray:
    """rgba: HxWx4 uint8 → HxWx4 uint8 view."""
    out = np.empty_like(rgba)
    out[..., 3] = 255
    rgb = rgba[..., :3]
    if kind == "orig":
        return rgba.copy()
    if kind == "inv":
        out[..., :3] = 255 - rgb
    elif kind == "ch":
        out[..., :3] = rgba[..., a:a + 1]
    elif kind == "bit":
        out[..., :3] = (((rgba[..., a] >> b) & 1) * 255)[..., None]
    elif kind == "rgbbit":
        out[..., :3] = ((rgb >> a) & 1) * 255
    elif kind == "rand":
        for i in range(3):
            out[..., i] = _LUT[i][rgb[..., i]]
    elif kind == "stretch":
        g = rgb.astype(np.float32).mean(axis=2)
        mn, mx = g.min(), g.max()
        out[..., :3] = (((g - mn) / max(mx - mn, 1)) * 255).astype(np.uint8)[..., None]
    return out


def lsb_extract(rgba: np.ndarray, chans, bits, order="row", pack="msb", max_bytes=400_000) -> bytes:
    """Collect bits from pixels. chans: list of channel indices in order; bits: bit numbers."""
    px = rgba if order == "row" else rgba.transpose(1, 0, 2)
    need_bits = max_bytes * 8
    per_px = len(chans) * len(bits)
    n_px = min(px.shape[0] * px.shape[1], need_bits // max(per_px, 1) + 1)
    flat = px.reshape(-1, 4)[:n_px]
    cols = []
    for c in chans:
        for bt in sorted(bits, reverse=True):
            cols.append((flat[:, c] >> bt) & 1)
    stream = np.stack(cols, axis=1).reshape(-1).astype(np.uint8)
    stream = stream[: len(stream) // 8 * 8][:need_bits]
    return np.packbits(stream, bitorder="big" if pack == "msb" else "little").tobytes()


LSB_SETS = {"rgb": [0, 1, 2], "bgr": [2, 1, 0], "r": [0], "g": [1], "b": [2], "rgba": [0, 1, 2, 3], "a": [3],
            "abgr": [3, 2, 1, 0]}


def lsb_scan(rgba: np.ndarray, has_alpha: bool):
    """Try common zsteg-like combinations. Returns list of dicts best first."""
    found = []
    for cn, ch in LSB_SETS.items():
        if 3 in ch and not has_alpha:
            continue
        for bits in ([0], [1], [0, 1], [2], [7]):
            for order in ("row", "col"):
                for pack in ("msb", "lsb"):
                    r = lsb_extract(rgba, ch, bits, order, pack, 6000)
                    s = r.decode("latin-1")
                    fm = FLAG_RE.search(s)
                    tn, te = detect_type(r)
                    magic = te not in ("?", "txt", "bmp", "exe", "ico", "sh", "tif", "mp4")
                    pr = printable_ratio(s[:48])
                    distinct = len(set(s[:48]))
                    if fm or magic or (pr > 0.93 and distinct >= 8):
                        found.append(dict(cfg=f"b{','.join(map(str, bits))} · {cn} · {pack} · {'xy' if order == 'row' else 'yx'}",
                                          flag=fm.group() if fm else "", type=tn if magic else "",
                                          text="".join(c if 32 <= ord(c) < 127 else "·" for c in s[:200]),
                                          score=(100 if fm else 0) + (50 if magic else 0) + pr * 10,
                                          ch=ch, bits=bits, order=order, pack=pack))
    found.sort(key=lambda f: -f["score"])
    return found


# ------------------------------------------------------------------ extra image tools
def palette_info(rgba: np.ndarray):
    """Return (unique_colour_count, [(rgba_tuple, count)] top 12)."""
    flat = rgba.reshape(-1, rgba.shape[-1])
    view = np.ascontiguousarray(flat).view(np.dtype((np.void, flat.dtype.itemsize * flat.shape[1])))
    uniq, counts = np.unique(view, return_counts=True)
    order = np.argsort(-counts)[:12]
    cols = uniq.view(flat.dtype).reshape(-1, flat.shape[1])
    top = [(tuple(int(x) for x in cols[i]), int(counts[i])) for i in order]
    return len(uniq), top


def _line_segments(colors):
    """Split a 1-D list of colours into runs; return the centre index of each run."""
    centres, start = [], 0
    for i in range(1, len(colors) + 1):
        if i == len(colors) or colors[i] != colors[start]:
            centres.append((start + i - 1) // 2)
            start = i
    return centres


def color_grid_decode(rgba: np.ndarray, max_cells: int = 8192):
    """Read a grid of solid-colour cells left-to-right, top-to-bottom and turn each
    cell's R,G,B into three bytes. Many stego challenges hide ASCII this way.
    Returns (rows, cols, data_bytes) or None if no clean grid is found."""
    arr = rgba[..., :3]
    h, w = arr.shape[:2]
    if h < 2 or w < 2:
        return None
    mid_row = [tuple(int(v) for v in arr[h // 2, x]) for x in range(w)]
    mid_col = [tuple(int(v) for v in arr[y, w // 2]) for y in range(h)]
    xs = _line_segments(mid_row)
    ys = _line_segments(mid_col)
    if not xs or not ys or len(xs) * len(ys) > max_cells:
        return None
    data = bytearray()
    for y in ys:
        for x in xs:
            r, g, bb = (int(v) for v in arr[y, x][:3])
            data += bytes([r, g, bb])
    return len(ys), len(xs), bytes(data)


def combine_images(a: np.ndarray, b: np.ndarray, op: str) -> np.ndarray:
    """XOR / difference / AND / OR / add two RGBA images (clipped to the smaller size)."""
    h = min(a.shape[0], b.shape[0])
    w = min(a.shape[1], b.shape[1])
    x, y = a[:h, :w, :3].astype(np.int16), b[:h, :w, :3].astype(np.int16)
    if op == "xor":
        out = np.bitwise_xor(x.astype(np.uint8), y.astype(np.uint8)).astype(np.int16)
    elif op == "diff":
        out = np.abs(x - y)
    elif op == "and":
        out = np.bitwise_and(x.astype(np.uint8), y.astype(np.uint8)).astype(np.int16)
    elif op == "or":
        out = np.bitwise_or(x.astype(np.uint8), y.astype(np.uint8)).astype(np.int16)
    else:  # add
        out = np.clip(x + y, 0, 255)
    rgba = np.dstack([out.astype(np.uint8), np.full((h, w), 255, np.uint8)])
    return rgba
