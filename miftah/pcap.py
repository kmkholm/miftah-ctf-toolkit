"""A quick first-look analyzer for pcap / pcapng captures, in pure Python.

It is NOT a replacement for Wireshark: it gives the summary a CTF player wants in
seconds -- protocols, who talked to whom, HTTP requests, DNS queries, flags in
payloads, and credentials sent in the clear (which is exactly what these
challenges hide). Everything is read-only.
"""
import struct
from collections import Counter

from .core import FLAG_B, b2s

ETHERTYPE = {0x0800: "IPv4", 0x86DD: "IPv6", 0x0806: "ARP"}
IPPROTO = {1: "ICMP", 6: "TCP", 17: "UDP"}


def _iter_classic(data):
    endian = "<" if data[:4] == b"\xd4\xc3\xb2\xa1" else ">"
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    pos = 24
    while pos + 16 <= len(data):
        _, _, incl, orig = struct.unpack(endian + "IIII", data[pos:pos + 16])
        pos += 16
        if incl > len(data) - pos or incl > 10_000_000:
            break
        yield linktype, data[pos:pos + incl]
        pos += incl


def _iter_pcapng(data):
    pos = 0
    linktype = 1
    while pos + 12 <= len(data):
        btype, blen = struct.unpack("<II", data[pos:pos + 8])
        if blen < 12 or pos + blen > len(data):
            break
        body = data[pos + 8:pos + blen - 4]
        if btype == 0x00000001:  # Interface Description
            linktype = struct.unpack("<H", body[0:2])[0]
        elif btype == 0x00000006:  # Enhanced Packet
            caplen = struct.unpack("<I", body[12:16])[0]
            yield linktype, body[20:20 + caplen]
        elif btype == 0x00000003:  # Simple Packet
            yield linktype, body[4:]
        pos += blen


def packets(data):
    if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        return list(_iter_classic(data))
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        return list(_iter_pcapng(data))
    return []


def _parse(linktype, pkt):
    """Return (src, dst, proto, sport, dport, payload) or None."""
    off = 14 if linktype == 1 else (4 if linktype == 0 else 0)  # Ethernet or null/loopback
    if linktype == 1:
        if len(pkt) < 14:
            return None
        eth = struct.unpack(">H", pkt[12:14])[0]
        if eth != 0x0800:
            return None
    ip = pkt[off:]
    if len(ip) < 20 or (ip[0] >> 4) != 4:
        return None
    ihl = (ip[0] & 0xF) * 4
    proto = ip[9]
    src = ".".join(map(str, ip[12:16]))
    dst = ".".join(map(str, ip[16:20]))
    l4 = ip[ihl:]
    sport = dport = 0
    payload = b""
    if proto == 6 and len(l4) >= 20:  # TCP
        sport, dport = struct.unpack(">HH", l4[0:4])
        doff = (l4[12] >> 4) * 4
        payload = l4[doff:]
    elif proto == 17 and len(l4) >= 8:  # UDP
        sport, dport = struct.unpack(">HH", l4[0:4])
        payload = l4[8:]
    return src, dst, IPPROTO.get(proto, str(proto)), sport, dport, payload


def analyze(data):
    """Return a dict summarizing the capture."""
    pkts = packets(data)
    r = {"count": len(pkts), "protocols": Counter(), "talkers": Counter(), "ports": Counter(),
         "http": [], "dns": [], "creds": [], "flags": [], "format": "unknown"}
    if not pkts:
        return r
    r["format"] = "pcapng" if data[:4] == b"\x0a\x0d\x0d\x0a" else "pcap"
    seen_flag = set()
    for linktype, pkt in pkts:
        p = _parse(linktype, pkt)
        if not p:
            r["protocols"]["non-IPv4"] += 1
            continue
        src, dst, proto, sport, dport, payload = p
        r["protocols"][proto] += 1
        r["talkers"][src] += 1
        if dport:
            r["ports"][dport] += 1
        # flags anywhere in payload
        for m in FLAG_B.findall(payload):
            f = b2s(m)
            if f not in seen_flag:
                seen_flag.add(f)
                r["flags"].append((f, f"{src} -> {dst}:{dport}"))
        if not payload:
            continue
        # HTTP
        if payload[:3] in (b"GET", b"POS", b"PUT", b"HEA", b"DEL") or payload[:4] == b"HTTP":
            _http(payload, src, dst, dport, r)
        # DNS (UDP/53)
        if proto == "UDP" and (dport == 53 or sport == 53):
            q = _dns_query(payload)
            if q and q not in r["dns"]:
                r["dns"].append(q)
        # FTP / plaintext creds on common ports
        if proto == "TCP" and dport in (21, 23, 25, 110, 143):
            _ftp_like(payload, src, dst, dport, r)
    return r


def _http(payload, src, dst, dport, r):
    try:
        head = payload.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    except Exception:
        return
    lines = head.split("\r\n")
    first = lines[0]
    host = ""
    auth = ""
    for ln in lines[1:]:
        low = ln.lower()
        if low.startswith("host:"):
            host = ln[5:].strip()
        elif low.startswith("authorization: basic "):
            import base64
            try:
                auth = base64.b64decode(ln.split(" ", 2)[2]).decode("latin-1")
            except Exception:
                auth = ln.split(" ", 2)[2]
    if first.split(" ")[0] in ("GET", "POST", "PUT", "HEAD", "DELETE"):
        entry = f"{first}   (Host: {host})" if host else first
        if entry not in r["http"]:
            r["http"].append(entry)
        body = payload.split(b"\r\n\r\n", 1)
        if first.startswith("POST") and len(body) > 1 and body[1]:
            snippet = body[1][:200].decode("latin-1", "replace")
            if any(w in snippet.lower() for w in ("pass", "pwd", "user", "login", "token")):
                r["creds"].append(("HTTP POST body", f"{src} -> {host or dst}", snippet))
    if auth:
        r["creds"].append(("HTTP Basic auth", f"{src} -> {host or dst}", auth))


def _ftp_like(payload, src, dst, dport, r):
    try:
        text = payload.decode("latin-1")
    except Exception:
        return
    for ln in text.split("\r\n"):
        up = ln.upper()
        if up.startswith(("USER ", "PASS ")):
            r["creds"].append((f"{'FTP' if dport == 21 else 'cleartext'} {ln[:4].strip()}", f"{src} -> {dst}:{dport}", ln.strip()))
        elif up.startswith("AUTH ") and "LOGIN" in up:
            pass


def _dns_query(payload):
    if len(payload) < 13:
        return None
    try:
        qd = struct.unpack(">H", payload[4:6])[0]
        if qd == 0:
            return None
        pos = 12
        labels = []
        for _ in range(40):
            if pos >= len(payload):
                break
            ln = payload[pos]
            if ln == 0 or ln > 63 or pos + 1 + ln > len(payload):
                break
            labels.append(payload[pos + 1:pos + 1 + ln].decode("latin-1", "replace"))
            pos += 1 + ln
        name = ".".join(labels)
        return name or None
    except Exception:
        return None
