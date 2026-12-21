"""A quick first-look analyzer for pcap / pcapng captures, in pure Python.

It is NOT a replacement for Wireshark: it gives the summary a CTF player wants in
seconds -- protocols, who talked to whom, HTTP requests, DNS queries, flags in
payloads, and credentials sent in the clear (which is exactly what these
challenges hide). Everything is read-only.
"""
import struct
from collections import Counter

from .core import FLAG_B, b2s, printable_flag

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
    """Return (src, dst, proto, sport, dport, payload, vlans, icmp_seq) or None.
    802.1Q / 802.1ad (QinQ) VLAN tags are stripped and their IDs collected."""
    off = 14 if linktype == 1 else (4 if linktype == 0 else 0)  # Ethernet or null/loopback
    vlans = []
    if linktype == 1:
        if len(pkt) < 14:
            return None
        eth = struct.unpack(">H", pkt[12:14])[0]
        p = 14
        while eth in (0x8100, 0x88A8, 0x9100) and p + 4 <= len(pkt):  # VLAN / QinQ stack
            vlans.append(struct.unpack(">H", pkt[p:p + 2])[0] & 0x0FFF)
            eth = struct.unpack(">H", pkt[p + 2:p + 4])[0]
            p += 4
        off = p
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
    icmp_seq = None
    if proto == 6 and len(l4) >= 20:  # TCP
        sport, dport = struct.unpack(">HH", l4[0:4])
        doff = (l4[12] >> 4) * 4
        payload = l4[doff:]
    elif proto == 17 and len(l4) >= 8:  # UDP
        sport, dport = struct.unpack(">HH", l4[0:4])
        payload = l4[8:]
    elif proto == 1 and len(l4) >= 8:  # ICMP (type,code,csum,id,seq then data)
        icmp_seq = struct.unpack(">H", l4[6:8])[0]
        payload = l4[8:]
    return src, dst, IPPROTO.get(proto, str(proto)), sport, dport, payload, vlans, icmp_seq


def analyze(data):
    """Return a dict summarizing the capture."""
    pkts = packets(data)
    r = {"count": len(pkts), "protocols": Counter(), "talkers": Counter(), "ports": Counter(),
         "http": [], "dns": [], "creds": [], "flags": [], "vlans": Counter(), "format": "unknown"}
    if not pkts:
        return r
    r["format"] = "pcapng" if data[:4] == b"\x0a\x0d\x0d\x0a" else "pcap"
    seen_flag = set()
    for linktype, pkt in pkts:
        p = _parse(linktype, pkt)
        if not p:
            r["protocols"]["non-IPv4"] += 1
            continue
        src, dst, proto, sport, dport, payload, vlans, icmp_seq = p
        for v in vlans:
            r["vlans"][v] += 1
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


def vlan_report(data):
    """Group ICMP traffic by VLAN and rebuild the payload of each VLAN in ICMP
    sequence order -- the usual shape of a 'which VLAN is the real window' covert
    channel. Returns a list of (vlan_id, packet_count, reconstructed_bytes, flags)."""
    buckets = {}
    for linktype, pkt in packets(data):
        p = _parse(linktype, pkt)
        if not p:
            continue
        _, _, proto, _, _, payload, vlans, icmp_seq = p
        if proto != "ICMP" or not vlans:
            continue
        key = vlans[-1]  # innermost (C-tag) VLAN
        buckets.setdefault(key, []).append((icmp_seq if icmp_seq is not None else 0, payload))
    out = []
    for vid, items in sorted(buckets.items()):
        items.sort(key=lambda x: x[0])
        joined = b"".join(pl for _, pl in items)
        first = bytes(pl[0] for _, pl in items if pl)  # one byte per packet, in order
        flags = sorted({b2s(printable_flag(blob)) for blob in (joined, first)
                        if printable_flag(blob)})
        out.append((vid, len(items), joined, first, flags))
    out.sort(key=lambda c: (0 if c[4] else 1, -c[1]))
    return out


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
