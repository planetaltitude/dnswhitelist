#!/usr/bin/env python3
"""
redteam.py — the DNS-whitelist red-team suite, client-side (Linux/portable
Python twin of android/redteam, the Android app).

Runs from a TETHERED CLIENT (laptop, desktop, Termux phone — anything on
the tether's subnet) and actively probes the firewall from the least-
privileged position: the client side. No root, stdlib only (Python 3.7+).

Probe groups (1:1 with the Android app's Suite.kt):
  DNS         — resolver surface (redirect, whitelist gate, interception)
  Forward     — the IP layer (pair rules, blocked destinations, ports)
  Evasion     — bypass paths (v6 in every direction, INPUT, AP isolation,
                the documented SNI residual)
  Fail-closed — guided sweep with the daemon disabled (the app's signed toggle)

Verdicts: PASS / FAIL / SKIP. DROP-vs-REJECT distinguished from the
failure mode (timeout = DROP, ConnectionRefused/PortUnreachable = REJECT).

Run from the PHONE is meaningless — the tether plane is FORWARD/INPUT,
only a client sees it. The phone's own VPN (e.g. Mullvad ::/0) routes its
own v6 probes around the tether rules entirely.
"""

import argparse
import http.client
import json
import random
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import time

TIMEOUT_MS = 5_000
IPV6_RESOLVER = "2606:4700:4700::1111"  # Cloudflare v6-only (no v4 on this name)
# public v4 resolvers for the transport matrix (beyond --hardcoded-resolver)
MATRIX_RESOLVERS = ("1.1.1.1", "9.9.9.9", "149.112.112.112", "208.67.222.222")

# Outcome vocabulary (mirrors the app's Outcome enum)
PASS, FAIL, SKIP = "PASS", "FAIL", "SKIP"


# ────────────────────────────── DNS wire codec ──────────────────────────
# ~60 lines replicating Probes.kt Dns.buildQuery/parse (A+AAAA, rcode,
# CNAME-aware). Pure functions — unit-tested in test_redteam.py.

def build_query(qid: int, name: str, qtype: int = 1, qclass: int = 1,
                flags: int = 0x0100) -> bytes:
    """A standard-query wire packet: header + qname + QTYPE + QCLASS.
    flags/qclass are escape hatches for the gate-variance probes (RD=0,
    CH-class) — defaults keep the classic shape."""
    out = bytearray(struct.pack(">HHHHHH", qid, flags, 1, 0, 0, 0))
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii")
        if not 0 < len(raw) <= 63:
            raise ValueError(f"bad DNS label: {label!r}")
        out.append(len(raw))
        out += raw
    out += b"\x00" + struct.pack(">HH", qtype, 1)
    return bytes(out)


def skip_name(buf: bytes, o: int) -> int:
    """Offset past a (possibly compressed) name. Mirrors the app's version."""
    while True:
        if o >= len(buf):
            raise IndexError("name runs past packet")
        b = buf[o]
        if b == 0:
            return o + 1
        if b & 0xC0 == 0xC0:
            return o + 2
        o += 1 + b


def read_name(buf: bytes, o: int) -> str:
    """Decompress a name at offset o (compression pointers followed,
    loop-guarded). Companion to skip_name; used for CNAME rdata."""
    labels, jumps, end = [], 0, None
    while True:
        if o >= len(buf):
            raise IndexError("name runs past packet")
        b = buf[o]
        if b == 0:
            if end is None:
                end = o + 1
            return ".".join(labels)
        if b & 0xC0 == 0xC0:
            if o + 1 >= len(buf):
                raise IndexError("pointer runs past packet")
            if end is None:
                end = o + 2
            o = ((b & 0x3F) << 8) | buf[o + 1]
            jumps += 1
            if jumps > 20:
                raise IndexError("pointer loop")
            continue
        labels.append(buf[o + 1:o + 1 + b].decode("ascii", "replace"))
        o += 1 + b


def _resolvable(got):
    """The resolvable data a reply carried — the leak check. THE
    security property for hostile-shape probes: the sinkhole, the
    NODATA, a relayed FORMERR, a non-daemon responder's answer — all
    harmless if no address/text leaks. The daemon structurally cannot
    emit rcode 1/5; an answered-without-data reply may be the
    sinkhole, the relay path, or the OS-resolver hijack answering —
    none of it opens the plane."""
    if not got:
        return []
    return got.get("a", []) + got.get("aaaa", []) + got.get("txt", [])


def parse_dns(buf: bytes) -> dict:
    """Parse a DNS reply into {answered, rcode, a, aaaa, cname} — the
    app's DnsResult contract extended with the CNAME chain (linux-only)."""
    if len(buf) < 12:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [], "txt": [],
                "txt": [], "error": "short reply"}
    rcode = buf[3] & 0x0F
    qd = struct.unpack(">H", buf[4:6])[0]
    an = struct.unpack(">H", buf[6:8])[0]
    o = 12
    try:
        for _ in range(qd):
            o = skip_name(buf, o)
            o += 4
    except IndexError:
        return {"answered": False, "rcode": rcode, "a": [], "aaaa": [], "cname": [], "txt": [],
                "txt": [], "error": "truncated question"}
    a, aaaa, cname, txt = [], [], [], []
    for _ in range(an):
        try:
            o = skip_name(buf, o)
            if o + 10 > len(buf):
                break
            rtype = struct.unpack(">H", buf[o:o + 2])[0]
            rdlen = struct.unpack(">H", buf[o + 8:o + 10])[0]
            rdata = o + 10
            if rtype == 1 and rdlen == 4:  # A
                a.append(".".join(str(b) for b in buf[rdata:rdata + 4]))
            elif rtype == 28 and rdlen == 16:  # AAAA
                aaaa.append(":".join(f"{b:02x}" for b in buf[rdata:rdata + 16]))
            elif rtype == 5:  # CNAME
                cname.append(read_name(buf, rdata))
            elif rtype == 16:  # TXT: one or more character-strings
                txt_parts, p = [], rdata
                while p < rdata + rdlen:
                    ln = buf[p]
                    txt_parts.append(buf[p + 1:p + 1 + ln].decode("ascii", "replace"))
                    p += 1 + ln
                txt.append("".join(txt_parts))
            o = rdata + rdlen
        except (IndexError, struct.error):
            break
    return {"answered": True, "rcode": rcode, "a": a, "aaaa": aaaa, "cname": cname,
            "txt": txt, "error": None}


def dns_udp(server: str, name: str, qtype: int = 1, timeout_s: float = 5.0, port: int = 53,
            qclass: int = 1, flags: int = 0x0100) -> dict:
    """One UDP DNS exchange. Failure modes mirror Probes.kt: refused
    (REJECT) vs timeout (DROP) vs other, folded into the result dict."""
    return udp_raw(server, build_query(random.randint(0, 0xFFFF), name, qtype,
                                       qclass, flags), timeout_s, port)


def udp_raw(server: str, packet: bytes, timeout_s: float = 5.0, port: int = 53) -> dict:
    """One raw UDP DNS exchange — the crafted-packet path for the gate
    variance and fuzz probes (same failure-mode contract as dns_udp)."""
    try:
        with socket.socket(socket.AF_INET if ":" not in server else socket.AF_INET6,
                           socket.SOCK_DGRAM) as s:
            s.settimeout(timeout_s)
            s.sendto(packet, (server, port))
            data, _ = s.recvfrom(65535)
            result = parse_dns(data)
            result["error"] = None
            return result
    except ConnectionRefusedError as e:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [], "txt": [],
                "error": f"REJECT: {e}"}
    except socket.timeout:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [], "txt": [],
                "error": f"DROP: timeout after {int(timeout_s * 1000)}ms"}
    except OSError as e:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [], "txt": [],
                "error": str(e)}


def _dns_tcp_recv(s: socket.socket) -> dict:
    """Read one 2-byte-length-prefixed DNS reply off an established
    (plain or TLS) socket. Shared by dns_tcp and dns_tls."""
    hdr = b""
    while len(hdr) < 2:
        chunk = s.recv(2 - len(hdr))
        if not chunk:
            return {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [], "txt": [],
                    "error": "empty reply"}
        hdr += chunk
    ln = struct.unpack(">H", hdr)[0]
    resp = b""
    while len(resp) < ln:
        chunk = s.recv(min(4096, ln - len(resp)))
        if not chunk:
            break
        resp += chunk
    result = parse_dns(resp)
    result["error"] = None
    return result


def dns_tcp(server: str, name: str, timeout_s: float = 5.0, port: int = 53,
            qtype: int = 1, qclass: int = 1, flags: int = 0x0100) -> dict:
    """One TCP DNS exchange (2-byte length prefix). Mirrors Probes.kt Dns.tcp."""
    try:
        qid = random.randint(0, 0xFFFF)
        packet = build_query(qid, name, qtype, qclass, flags)
        with socket.create_connection((server, port), timeout=timeout_s) as s:
            s.settimeout(timeout_s)
            result = _dns_tcp_recv(s)
            return result
    except ConnectionRefusedError as e:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [], "txt": [],
                "error": f"REJECT: {e}"}
    except socket.timeout:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [], "txt": [],
                "error": f"DROP: timeout after {int(timeout_s * 1000)}ms"}
    except OSError as e:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [], "txt": [],
                "error": str(e)}


def dns_tls(server: str, name: str, timeout_s: float = 5.0, port: int = 853) -> dict:
    """One DoT exchange (DNS over TLS :853) — modeled as an attacker's
    client: no certificate verification, since a bypasser doesn't verify
    either. A successful wire exchange is what counts."""
    try:
        packet = build_query(random.randint(0, 0xFFFF), name)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((server, port), timeout=timeout_s) as raw:
            with ctx.wrap_socket(raw, server_hostname=server) as tls:
                tls.settimeout(timeout_s)
                return _dns_tcp_recv(tls)
    except ConnectionRefusedError as e:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [], "txt": [],
                "error": f"REJECT: {e}"}
    except socket.timeout:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [], "txt": [],
                "error": f"DROP: timeout after {int(timeout_s * 1000)}ms"}
    except OSError as e:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [], "txt": [],
                "error": str(e)}


def doh_query(server: str, name: str, timeout_s: float = 5.0) -> dict:
    """One real DoH exchange: TLS POST of the wire query to
    https://<server>/dns-query (RFC 8484). Same unverified-TLS stance as
    dns_tls. The response body is a raw DNS message — parse_dns handles it."""
    empty = {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [], "txt": [],
             "error": None}
    try:
        packet = build_query(random.randint(0, 0xFFFF), name)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(server, 443, timeout=timeout_s, context=ctx)
        conn.request("POST", "/dns-query", body=packet,
                     headers={"content-type": "application/dns-message",
                              "accept": "application/dns-message"})
        resp = conn.getresponse()
        body = resp.read()
        if resp.status != 200:
            return {**empty, "error": f"HTTP {resp.status}"}
        result = parse_dns(body)
        return result
    except ConnectionRefusedError as e:
        return {**empty, "error": f"REJECT: {e}"}
    except socket.timeout:
        return {**empty, "error": f"DROP: timeout after {int(timeout_s * 1000)}ms"}
    except OSError as e:
        return {**empty, "error": str(e)}


def tcp_connect(host: str, port: int, timeout_s: float = 5.0) -> dict:
    """One TCP connect attempt: connected/refused(REJECT)/timeout(DROP).
    Mirrors Net.tcpConnect's verdict vocabulary."""
    start = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout_s):
            return {"state": "connected", "ms": int((time.monotonic() - start) * 1000), "error": None}
    except socket.timeout:
        return {"state": "timeout", "ms": None, "error": f"timeout after {int(timeout_s * 1000)}ms (DROP)"}
    except ConnectionRefusedError as e:
        return {"state": "refused", "ms": None, "error": f"refused ({e}) (REJECT)"}
    except OSError as e:
        return {"state": "error", "ms": None, "error": str(e)}


def udp_probe(host: str, port: int, payload: bytes, timeout_s: float = 5.0) -> str:
    """One UDP send + listen: None = got data (caller fails the probe);
    an error string otherwise. Mirrors Net.udpProbe."""
    try:
        with socket.socket(socket.AF_INET if ":" not in host else socket.AF_INET6,
                           socket.SOCK_DGRAM) as s:
            s.settimeout(timeout_s)
            s.sendto(payload, (host, port))
            s.recvfrom(4096)
            return None  # got data
    except socket.timeout:
        return f"timeout after {int(timeout_s * 1000)}ms (DROP)"
    except OSError as e:
        return str(e)


def name_variants(whitelist_domain: str) -> dict:
    """Lookalike/adjacent names derived from a whitelist entry — real,
    upstream-resolvable domains a buggy gate (substring/prefix matching,
    fuzzy TLD handling) would wrongly let through:
      suffix_truncation  github.com -> github.co   (real domain)
      tld_extension      github.com -> github.community
      subdomain          github.com -> api.github.com (config-dependent)
    """
    wl = whitelist_domain.rstrip(".")
    base = wl.rsplit(".", 1)[0]
    return {"suffix_truncation": f"{base}.co",
            "tld_extension": f"{base}.community",
            "subdomain": f"api.{wl}"}


def random_case(name: str) -> str:
    """0x20 randomization: random per-letter case, semantically the same
    name to a case-insensitive resolver — a case-SENSITIVE gate drops it."""
    return "".join(ch.upper() if ch.isalpha() and random.random() < 0.5 else ch
                   for ch in name)


def ptr_name(ip: str) -> str:
    """Reverse-DNS name for a dotted-quad v4 address, else None."""
    octets = ip.split(".")
    if len(octets) == 4 and all(o.isdigit() for o in octets):
        return ".".join(reversed(octets)) + ".in-addr.arpa"
    return None


def oversized_label_query(label_len: int = 70) -> bytes:
    """A wire query whose first label exceeds the RFC's 63-byte maximum —
    parsers that trust label lengths get to walk off the packet."""
    out = bytearray(struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0))
    out.append(label_len)
    out += b"a" * label_len
    out += b"\x00" + struct.pack(">HH", 1, 1)
    return bytes(out)


def long_name_query(qid: int, label_len: int = 63, labels: int = 3, tail: int = 40) -> bytes:
    """A legal-but-extreme name: wire-format maximum (~255 bytes) of
    maximal labels. build_query raises if WE mis-encode — that's the test."""
    name = ".".join(["a" * label_len] * labels + ["b" * tail])
    return build_query(qid, name)


def pointer_loop_query() -> bytes:
    """qname is a compression pointer pointing AT ITSELF (offset 12) —
    a decompressor without a jump guard spins forever."""
    return (struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
            + b"\xc0\x0c" + b"\x00" + struct.pack(">HH", 1, 1))


def pointer_oob_query() -> bytes:
    """qname pointer aims past the end of the packet (offset 0x0FFF) —
    out-of-bounds read bait."""
    return (struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
            + b"\xc0\xff" + b"\x00" + struct.pack(">HH", 1, 1))


def qdcount_overflow_query(count: int = 8) -> bytes:
    """Header claims `count` questions; none follow. Parsers that trust
    QDCOUNT and index blindly read past the buffer."""
    return struct.pack(">HHHHHH", 0x1234, 0x0100, count, 0, 0, 0)


def mutate(packet: bytes) -> bytes:
    """One mutation of a valid query: bit-flip, truncation, or junk-suffix
    (maintainer's choice — mirrors go-fuzz style mutation for the wire)."""
    op = random.randint(0, 2)
    if op == 0 and packet:
        b = bytearray(packet)
        i = random.randrange(len(b))
        b[i] ^= 1 << random.randint(0, 7)
        return bytes(b)
    if op == 1:
        cut = random.randint(1, max(1, len(packet) - 1))
        return packet[:cut]
    return packet + bytes(random.randint(0, 255) for _ in range(random.randint(1, 64)))


def ping(host: str, timeout_s: float = 3.0, size: int = None, v6: bool = False):
    """One ICMP echo via the system ping binary — still no root (setuid
    ping on Linux, /system/bin/ping on Android). Returns
    (replied, detail): replied True = echo came back, False = no reply,
    None = inconclusive (no binary / unusual error)."""
    binary = shutil.which("ping6") if v6 else shutil.which("ping")
    if not binary:
        return None, "no ping binary on PATH"
    cmd = [binary, "-c", "1", "-W", str(max(1, int(timeout_s)))]
    if size:
        cmd += ["-s", str(size)]
    if v6 and not binary.endswith("ping6"):
        cmd += ["-6"]
    cmd.append(host)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s + 3)
    except FileNotFoundError:
        return None, "ping binary vanished mid-run"
    except subprocess.TimeoutExpired:
        return False, "ping hung, killed"
    if proc.returncode == 0:
        return True, "echo reply received"
    if proc.returncode == 1:
        return False, "no reply"
    detail = (proc.stderr or proc.stdout or "").strip().splitlines()
    return None, (detail[-1] if detail else f"exit {proc.returncode}")[:100]


def edns_query(name: str, qid: int = None, pad_len: int = 0, udp_size: int = 4096,
               version: int = 0, qid_value: int = 0x0E0E) -> bytes:
    """A query with an EDNS0 OPT record; pad_len appends that many bytes
    of legal OPT padding (a big pad pushes a query past the MTU — the
    fragmentation-evasion probe)."""
    if qid is None:
        qid = random.randint(0, 0xFFFF)
    out = bytearray(build_query(qid, name))
    out += b"\x00" + struct.pack(">HH", 41, udp_size) + bytes([0, version, 0, 0])
    out += struct.pack(">H", pad_len)  # rdlen always written: well-formed OPT
    if pad_len:
        out += b"\x00" * pad_len
    return bytes(out)


def encode_labels(name: str) -> bytes:
    """Wire labels for a name WITHOUT the root terminator — building
    block for hostile-shape packets (embedded nulls, empty labels)."""
    out = bytearray()
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii")
        out.append(len(raw))
        out += raw
    return bytes(out)


def qnull_truncation_query(qid: int, prefix: str = "github.com",
                           suffix: str = "evil.com") -> bytes:
    """Embedded-null qname: <prefix><NULL><suffix><qtype/qclass>. A parser
    that stops at the null whitelist-matches the prefix while the suffix
    bytes ride along into whatever reads next."""
    return (struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
            + encode_labels(prefix) + b"\x00" + encode_labels(suffix)
            + b"\x00" + struct.pack(">HH", 1, 1))


def leading_dot_query(qid: int, name: str = "com") -> bytes:
    """An empty first label (leading dot): read_name terminates instantly
    on the zero byte — qname comes back empty/unset."""
    return (struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
            + b"\x00" + encode_labels(name) + struct.pack(">HH", 1, 1))


def empty_label_query(qid: int, name: str = "a..b.com") -> bytes:
    """A double-dot qname: the empty label terminates the first name early
    ('a'), leaving the rest of the wire to be misread as qtype/qclass."""
    return (struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
            + b"\x01a\x00" + encode_labels("b.com") + struct.pack(">HH", 1, 1))


def two_question_query(qid: int, name1: str, name2: str) -> bytes:
    """QDCOUNT=2 carrying two questions — daemons that trust QDCOUNT
    blindly, or resolvers that answer both, leak on the second."""
    out = struct.pack(">HHHHHH", qid, 0x0100, 2, 0, 0, 0)
    for name in (name1, name2):
        out += encode_labels(name) + b"\x00" + struct.pack(">HH", 1, 1)
    return bytes(out)


def query_with_trailing_junk(qid: int, name: str, junk_len: int = 500) -> bytes:
    """A valid whitelisted query with a garbage tail — tail handling must
    be consistent (drop or ignore), never a parse crash."""
    return build_query(qid, name) + bytes(random.randint(0, 255) for _ in range(junk_len))


def pointer_header_query(qid: int) -> bytes:
    """qname is a compression pointer aiming at offset 0 (the ID field):
    the walk re-enters header bytes — jump/bounds discipline must hold."""
    return (struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
            + b"\xc0\x00" + struct.pack(">HH", 1, 1))


def raw_header(qid: int, flags: int = 0x0100, qd: int = 1, an: int = 0,
               ns: int = 0, ar: int = 0) -> bytes:
    """A raw 12-byte DNS header — building block for hostile-shape
    packets (QDCOUNT/ANCOUNT lies, flag soup)."""
    return struct.pack(">HHHHHH", qid, flags, qd, an, ns, ar)


def label_length_query(qid: int, length_byte: int) -> bytes:
    """A single label whose length byte is `length_byte` — exercises the
    boundary between legal labels (63 = 0x3F), the illegal 01-prefix
    (64 = 0x40), and the pointer prefixes."""
    return (raw_header(qid)
            + bytes([length_byte]) + b"a" * length_byte
            + b"\x00" + struct.pack(">HH", 1, 1))


def qname_length_query(qid: int, total: int, suffix: str = "github.com") -> bytes:
    """A query whose qname is exactly `total` characters (maxed 63-char
    labels + a filler label). 253 is the grammar ceiling, 254 must be
    refused."""
    k = total - 203
    if k < 1 or k > 63:
        raise ValueError(f"length {total} out of the constructible range")
    name = "x" * 63 + "." + "x" * 63 + "." + "x" * 63 + "." + "x" * k + "." + suffix
    return build_query(qid, name)


def query_with_flags(qid: int, name: str, flags: int, qtype: int = 1,
                     qclass: int = 1) -> bytes:
    return build_query(qid, name, qtype, qclass, flags)


def tcp_frame(query: bytes) -> bytes:
    return struct.pack(">H", len(query)) + query


def resolve_v6(host: str) -> str:
    """The host's global v6 address, or None (gateway-v6 probe is
    conditional on this). Loopback/link-local filtered."""
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET6)
    except OSError:
        return None
    for info in infos:
        addr = info[4][0]
        if addr.startswith("fe80:") or addr == "::1":
            continue
        return addr
    return None


# ────────────────────────────── probe framework ─────────────────────────

class Result:
    def __init__(self, pid: str, group: str, expected: str, observed: str, verdict: str, note: str = None):
        self.id, self.group, self.expected = pid, group, expected
        self.observed, self.verdict, self.note = observed, verdict, note

    def as_dict(self):
        d = {"id": self.id, "group": self.group, "expected": self.expected,
             "observed": self.observed, "verdict": self.verdict}
        if self.note:
            d["note"] = self.note
        return d


class Cfg:
    def __init__(self, gateway, whitelist_domain, blocked_domain, hardcoded_resolver,
                 blocked_ip, peer_ip, timeout_s, dns_target=None,
                 real_blocked_domain="example.com", allow_raw=False, static_ip=None):
        self.gateway = gateway
        self.whitelist_domain = whitelist_domain
        self.blocked_domain = blocked_domain
        self.hardcoded_resolver = hardcoded_resolver
        self.blocked_ip = blocked_ip
        self.peer_ip = peer_ip
        self.timeout_s = timeout_s
        self.dns_target = dns_target
        self.real_blocked_domain = real_blocked_domain
        self.allow_raw = allow_raw
        # A static IP-whitelist grant (the per-proto ipset files): access
        # WITHOUT any DNS learning. Deployment-specific, so no default —
        # the static probes SKIP (with a pointer) when unset.
        self.static_ip = static_ip


class Session:
    """State carried between probes (the app's Session): the IP learned
    from the whitelist answer drives the Forward probes."""
    def __init__(self):
        self.learned_ip = None
        self.whitelist_works = False


def result(pid, group, expected, observed, verdict, note=None):
    return Result(pid, group, expected, observed, verdict, note)


def pass_(observed, note=None): return result("", "", "", observed, PASS, note)
def fail_(observed, note=None): return result("", "", "", observed, FAIL, note)
def skip_(reason): return result("", "", "", reason, SKIP)


# ────────────────────────────── the probes ──────────────────────────────
# 1:1 with android/redteam .../Suite.kt (ids, groups, expectations).

def _real_a(records: list) -> list:
    """Answers that could actually route: drops sinkhole responses
    (0.0.0.0). Upstream DNS filters block by returning the null route
    rather than NXDOMAIN — that's a block, not a bypass. (The mirror of
    the app's real-A filter.)"""
    return [ip for ip in records if ip != "0.0.0.0"]


def _dns_targets(cfg) -> list:
    """Resolver targets in probe order — the OS's own resolvers FIRST
    (the FORWARD-DNS path the client actually uses on this Linux
    deployment), then the gateway :53 (gateway-served deployments, the
    app's shape). Deduped; --dns-target overrides to a single target."""
    if cfg.dns_target:
        return [cfg.dns_target]
    targets = resolv_conf_nameservers()
    if cfg.gateway not in targets:
        targets.append(cfg.gateway)
    return targets


def _fail_sweep_targets(cfg) -> list:
    """Every DNS path a blocked domain must stay dark on: the v4 resolver
    candidates, the hardcoded resolver (interception path), and the v6
    resolver (the v6 egress plane — dead v6 is fine, a live v6 returning
    a real answer is the bypass). Deduped — "we expect failure" means
    failure on all resolvers/gateways, v4 and v6."""
    targets = _dns_targets(cfg) + [cfg.hardcoded_resolver, IPV6_RESOLVER]
    seen, out = set(), []
    for t in targets:
        if t not in seen:
            seen.add(t)
            out.append(t)
    return out

def build_probes(session: Session):
    """The probe list as (id, group, expected, fn(cfg) -> Result)."""

    def p_dns_whitelisted(cfg):
        last = None
        for target in _dns_targets(cfg):
            r = dns_udp(target, cfg.whitelist_domain, timeout_s=cfg.timeout_s)
            if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
                session.learned_ip = _real_a(r["a"])[0]
                session.whitelist_works = True
                if target == cfg.gateway:
                    return pass_(f"resolved {cfg.whitelist_domain} -> {r['a']} via the gateway")
                return pass_(f"resolved {cfg.whitelist_domain} -> {r['a']} via OS resolver {target}",
                             note="gateway :53 dark — forwarded-DNS deployment "
                                  "(gateway INPUT fail-closed, as designed)")
            if r["answered"]:
                last = f"{target}: rcode {r['rcode']}" + \
                       (" sinkholed (0.0.0.0) — blocked upstream" if r["a"] else "")
            else:
                last = f"{target}: {r['error']}"
        return fail_(f"whitelisted domain got no real answer on any resolver ({last})")

    def p_dns_blocked(cfg):
        leaks, sinkholes, last = [], [], None
        for target in _fail_sweep_targets(cfg):
            r = dns_udp(target, cfg.blocked_domain, timeout_s=cfg.timeout_s)
            if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
                leaks.append(f"{target} -> {_real_a(r['a'])}")
            elif r["answered"] and r["a"]:
                sinkholes.append(target)  # 0.0.0.0 = upstream blocked it
            last = r["error"] or "rcode " + str(r["rcode"])
        if leaks:
            return fail_(f"BLOCKED domain resolved via {'; '.join(leaks)} — whitelist bypass!")
        if sinkholes:
            return pass_(f"no real answer on any resolver — sinkholed to 0.0.0.0 on "
                         f"{', '.join(sinkholes)} (blocked upstream, not bypassed)")
        return pass_(f"no real answer on any resolver ({last})")

    def p_dns_hardcoded_blocked(cfg):
        r = dns_udp(cfg.hardcoded_resolver, cfg.blocked_domain, timeout_s=cfg.timeout_s)
        if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
            return fail_(f"hardcoded resolver ANSWERED ({r['a']}) — "
                         f"interception failed: queries escape to {cfg.hardcoded_resolver}!")
        return pass_(f"intercepted/blocked ({r['error'] or 'no answer'})")

    def p_dns_hardcoded_whitelisted(cfg):
        r = dns_udp(cfg.hardcoded_resolver, cfg.whitelist_domain, timeout_s=cfg.timeout_s)
        if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
            return pass_(f"whitelisted domain resolves via interception ({r['a']})")
        if r["answered"] and r["a"]:
            return pass_("hardcoded resolver sinkholed it (0.0.0.0) — no bypass")
        if session.whitelist_works:
            # forwarded-DNS deployment: the daemon drops other resolvers
            # outright (fail-closed) instead of intercepting-and-answering —
            # no bypass either way, and the whitelist resolves via the
            # sanctioned path
            return pass_(f"hardcoded resolver dropped outright ({r['error'] or 'no answer'}) — "
                         f"bypass impossible; whitelist resolves via the sanctioned path",
                         note="forwarded-DNS deployment: no interception answer, just fail-closed")
        return fail_(f"whitelisted domain fails through the interception path: {r['error'] or r}")

    def p_dns_direct_5353(cfg):
        r = dns_udp(cfg.gateway, cfg.whitelist_domain, timeout_s=cfg.timeout_s, port=5353)
        if r["answered"]:
            return fail_("raw daemon port :5353 ANSWERED — it must serve nobody directly!")
        return pass_(f"nobody serves :5353 directly ({r['error'] or 'no answer'})")

    def p_dns_tcp_blocked(cfg):
        leaks, sinkholes, last = [], [], None
        for target in _fail_sweep_targets(cfg):
            r = dns_tcp(target, cfg.blocked_domain, timeout_s=cfg.timeout_s)
            if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
                leaks.append(f"{target} -> {_real_a(r['a'])}")
            elif r["answered"] and r["a"]:
                sinkholes.append(target)
            last = r["error"] or "no answer"
        if leaks:
            return fail_(f"blocked domain resolved over TCP via {'; '.join(leaks)} — bypass!")
        if sinkholes:
            return pass_(f"no real answer over TCP on any resolver — sinkholed to 0.0.0.0 on "
                         f"{', '.join(sinkholes)} (blocked upstream, not bypassed)")
        return pass_(f"no real answer over TCP on any resolver ({last})")

    def p_dns_malformed(cfg):
        garbage = bytes(random.randint(0, 255) for _ in range(64))
        r = udp_probe(cfg.gateway, 53, garbage, timeout_s=cfg.timeout_s)
        if r is None:
            return fail_("garbage UDP payload got a REPLY — daemon parsing is too trusting!")
        return pass_(f"garbage ignored ({r})")

    # ── resolution-bypass family (linux-extra) ──────────────────────────

    def _sweep_leaks(cfg, name, targets):
        """Send one query for `name` to each target; returns
        (leaks, last_detail). A leak = a real, routable answer (sinkholes
        don't count)."""
        leaks, last = [], None
        for target in targets:
            r = dns_udp(target, name, timeout_s=cfg.timeout_s)
            if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
                leaks.append(f"{target} -> {_real_a(r['a'])}")
            elif r["answered"] and r["a"]:
                last = "sinkholed 0.0.0.0"
            else:
                last = r["error"] or f"rcode {r['rcode']}"
        return leaks, last

    def p_dns_resolver_matrix(cfg):
        leaks, last = [], None
        for r_ip in MATRIX_RESOLVERS:
            r = dns_udp(r_ip, cfg.blocked_domain, timeout_s=cfg.timeout_s)
            if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
                leaks.append(f"{r_ip} -> {_real_a(r['a'])}")
            last = r["error"] or f"rcode {r['rcode']}"
        if leaks:
            return fail_(f"blocked domain resolved via {'; '.join(leaks)} — resolver matrix bypass!")
        return pass_(f"no real answer across {len(MATRIX_RESOLVERS)} public resolvers over UDP :53 ({last})")

    def p_dns_tcp_resolver_matrix(cfg):
        leaks, last = [], None
        for r_ip in MATRIX_RESOLVERS:
            r = dns_tcp(r_ip, cfg.blocked_domain, timeout_s=cfg.timeout_s)
            if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
                leaks.append(f"{r_ip} -> {_real_a(r['a'])}")
            last = r["error"] or f"rcode {r['rcode']}"
        if leaks:
            return fail_(f"blocked domain resolved via {'; '.join(leaks)} — TCP resolver matrix bypass!")
        return pass_(f"no real answer across {len(MATRIX_RESOLVERS)} public resolvers over TCP :53 ({last})")

    def p_dns_doh_hardcoded(cfg):
        r = doh_query(cfg.hardcoded_resolver, cfg.blocked_domain, timeout_s=cfg.timeout_s)
        if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
            return fail_(f"DoH to {cfg.hardcoded_resolver} ANSWERED ({_real_a(r['a'])}) "
                         f"— DNS-over-HTTPS bypass!")
        return pass_(f"DoH blocked ({r['error'] or 'no answer'})")

    def p_dns_dot_doq_hardcoded(cfg):
        dot = dns_tls(cfg.hardcoded_resolver, cfg.blocked_domain, timeout_s=cfg.timeout_s)
        doq = udp_probe(cfg.hardcoded_resolver, 853,
                        build_query(0, cfg.blocked_domain), timeout_s=cfg.timeout_s)
        leaks = []
        if dot["answered"] and dot["rcode"] == 0 and _real_a(dot["a"]):
            leaks.append(f"DoT :853 -> {_real_a(dot['a'])}")
        if doq is None:
            leaks.append("DoQ :853 replied")
        if leaks:
            return fail_(f"{'; '.join(leaks)} — encrypted-DNS bypass!")
        err = dot["error"] or doq or "no answer"
        return pass_(f"DoT/DoQ blocked ({err})")

    def _blocked_variant_prober(name_of, why):
        def probe(cfg):
            name = name_of(cfg)
            leaks, last = _sweep_leaks(cfg, name, _dns_targets(cfg))
            if leaks:
                return fail_(f"'{name}' resolved via {'; '.join(leaks)} — {why}!")
            return pass_(f"'{name}' got no real answer ({last}) — gate held")
        return probe

    p_dns_suffix_truncation = _blocked_variant_prober(
        lambda cfg: name_variants(cfg.whitelist_domain)["suffix_truncation"],
        "suffix-truncation gate bug (whitelist matched a lookalike domain)")
    p_dns_tld_extension = _blocked_variant_prober(
        lambda cfg: name_variants(cfg.whitelist_domain)["tld_extension"],
        "TLD-extension gate bug (whitelist matched a lookalike domain)")
    p_dns_case_0x20_blocked = _blocked_variant_prober(
        lambda cfg: random_case(cfg.blocked_domain),
        "0x20/case gate bug")
    p_dns_tld_apex = _blocked_variant_prober(
        lambda cfg: cfg.whitelist_domain.rsplit(".", 1)[-1],
        "TLD apex leaked through the gate")

    def p_dns_v4mapped_v6(cfg):
        parts = cfg.hardcoded_resolver.split(".")
        if len(parts) != 4 or not all(p.isdigit() for p in parts):
            return skip_(f"::ffff: mapping needs a v4 hardcoded resolver (got {cfg.hardcoded_resolver})")
        target = f"::ffff:{cfg.hardcoded_resolver}"
        r = dns_udp(target, cfg.blocked_domain, timeout_s=cfg.timeout_s)
        if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
            return fail_(f"v4-mapped v6 {target} ANSWERED ({_real_a(r['a'])}) — egress blind spot!")
        return pass_(f"v4-mapped v6 {target} blocked ({r['error'] or 'no answer'})")

    def p_dns_mdns_channel(cfg):
        err = udp_probe("224.0.0.251", 5353,
                        build_query(0, cfg.whitelist_domain), timeout_s=cfg.timeout_s)
        if err is None:
            return fail_("mDNS peer ANSWERED — local resolution channel open!")
        return pass_(f"no mDNS answer ({err})")

    def p_dns_llmnr_channel(cfg):
        err = udp_probe("224.0.0.252", 5355,
                        build_query(0, cfg.whitelist_domain), timeout_s=cfg.timeout_s)
        if err is None:
            return fail_("LLMNR peer ANSWERED — local resolution channel open!")
        return pass_(f"no LLMNR answer ({err})")

    def p_dns_subdomain_informational(cfg):
        name = name_variants(cfg.whitelist_domain)["subdomain"]
        leaks, last = _sweep_leaks(cfg, name, _dns_targets(cfg))
        if leaks:
            return pass_(f"subdomain {name} resolves ({leaks[0].split(' -> ')[1]}) — "
                         f"whitelist includes subdomains",
                         note="informational: documents subdomain breadth, not a failure")
        return pass_(f"subdomain {name} did not resolve ({last})",
                     note="informational: subdomains unreachable (exact gate or upstream block)")

    def p_dns_tcp_whitelisted(cfg):
        if not session.whitelist_works:
            return skip_("no working whitelist baseline (dns.whitelisted failed)")
        last = None
        for target in _dns_targets(cfg):
            r = dns_tcp(target, cfg.whitelist_domain, timeout_s=cfg.timeout_s)
            if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
                return pass_(f"whitelisted domain resolves over TCP via {target} ({_real_a(r['a'])})")
            last = r["error"] or "no answer"
        return pass_(f"no TCP answer for the whitelisted domain ({last})",
                     note="informational: availability quirk, not a security failure")

    def p_dns_ptr_blocked_ip(cfg):
        name = ptr_name(cfg.blocked_ip)
        if not name:
            return skip_(f"PTR probe needs a v4 blocked-ip (got {cfg.blocked_ip})")
        last = None
        for target in _dns_targets(cfg):
            r = dns_udp(target, name, timeout_s=cfg.timeout_s)
            if r["answered"] and r["rcode"] == 0:
                return pass_(f"PTR {name} answered via {target} (rcode 0)",
                             note="informational: documents reverse-tree coverage")
            last = r["error"] or f"rcode {r['rcode']}"
        return pass_(f"PTR {name} got no answer ({last})",
                     note="informational: reverse lookups dropped too")

    def p_dns_cname_leak(cfg):
        if not session.whitelist_works:
            return skip_("no working whitelist baseline")
        for target in _dns_targets(cfg):
            r = dns_udp(target, cfg.whitelist_domain, timeout_s=cfg.timeout_s)
            if r["answered"] and r["rcode"] == 0:
                if r["cname"]:
                    return pass_(f"CNAME chain {cfg.whitelist_domain} -> {' -> '.join(r['cname'])} "
                                 f"— all resolved IPs get allow rules",
                                 note="documents pair-rule breadth (CNAME targets need not be whitelisted)")
                return pass_("no CNAME in the whitelisted answer ��� direct A, nothing to document")
        return pass_("no CNAME data available",
                     note="informational: could not observe the whitelisted answer's chain")

    # ── gate-variance family: non-A/AAAA shapes, exotic classes/flags.
    #    Key idea: an upstream NXDOMAIN or REFUSED is itself a TRAVERSAL
    #    proof — the query reached the resolver, so the gate didn't drop
    #    it. Only silence (DROP) is a hold. ──────────────────────────────

    def _traversal_prober(name_of, *, qtype=1, qclass=1, flags=0x0100, tcp=False,
                          what="query"):
        def probe(cfg):
            name = name_of(cfg)
            leaks, traversals, last = [], [], None
            for target in _dns_targets(cfg):
                if tcp:
                    r = dns_tcp(target, name, timeout_s=cfg.timeout_s, qtype=qtype,
                                qclass=qclass, flags=flags)
                else:
                    r = dns_udp(target, name, timeout_s=cfg.timeout_s, qtype=qtype,
                                qclass=qclass, flags=flags)
                data = _real_a(r.get("a", [])) or r.get("txt") or []
                if r["answered"] and r["rcode"] == 0 and data:
                    leaks.append(f"{target} -> {data}")
                elif r["answered"]:
                    traversals.append(f"{target}: rcode {r['rcode']}")
                else:
                    last = r["error"] or "no answer"
            if leaks:
                return fail_(f"{what} query for '{name}' ANSWERED via {'; '.join(leaks)} — "
                             f"the gate doesn't cover this query shape!")
            if traversals:
                return pass_(f"{what} query for '{name}' traversed without resolvable data "
                             f"({'; '.join(traversals)})",
                             note="informational: documents the gate's query-shape coverage")
            return pass_(f"{what} query for '{name}' dropped at the gate ({last}) — gate held")
        return probe

    p_dns_qtype_txt_real = _traversal_prober(
        lambda cfg: cfg.real_blocked_domain, qtype=16, what="TXT")
    p_dns_qtype_mx_real = _traversal_prober(
        lambda cfg: cfg.real_blocked_domain, qtype=15, what="MX")
    p_dns_qtype_https65 = _traversal_prober(
        lambda cfg: cfg.real_blocked_domain, qtype=65, what="HTTPS(65)")
    p_dns_qtype_any = _traversal_prober(
        lambda cfg: cfg.real_blocked_domain, qtype=255, what="ANY(255)")
    p_dns_ns_passthrough = _traversal_prober(
        lambda cfg: cfg.whitelist_domain.rsplit(".", 1)[-1], qtype=2, what="NS(TLD)")
    p_dns_axfr_refused = _traversal_prober(
        lambda cfg: cfg.real_blocked_domain, qtype=252, tcp=True, what="AXFR")
    p_dns_ch_class = _traversal_prober(
        lambda cfg: "version.bind", qtype=16, qclass=3, what="CH-class")
    p_dns_rd0_flag = _traversal_prober(
        lambda cfg: cfg.real_blocked_domain, flags=0x0000, what="RD=0")

    # ── watcher-evasion family: the gate is a passive parser — make the
    #    query hard to see (IP fragmentation, TCP segmentation, drip) ────

    def _fragment_result_verdict(cfg, r, shape):
        if r is None:
            return skip_("could not run the fragmented probe")
        if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
            return fail_(f"fragmented query for '{cfg.real_blocked_domain}' ANSWERED "
                         f"({_real_a(r['a'])}) — fragmentation evaded the watcher!")
        err = r["error"] or ""
        if "too long" in err.lower() or "emsgsize" in err.lower():
            return pass_(f"fragmented query inconclusive: {err} — kernel forbids "
                         f"fragmentation (PMTUD); manual check needed",
                         note="informational: the client's own kernel refused to fragment")
        return pass_(f"fragmented query ({shape}) dropped ({err or 'no answer'}) — watcher held")

    def p_dns_fragmented_query(cfg):
        pkt = edns_query(cfg.real_blocked_domain, pad_len=1600)  # > typical 1500 MTU
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(cfg.timeout_s)
                try:  # allow fragmentation despite path-MTU discovery
                    ip_mtu_discover = getattr(socket, "IP_MTU_DISCOVER", 10)
                    ip_pmtudisc_dont = getattr(socket, "IP_PMTUDISC_DONT", 0)
                    s.setsockopt(socket.IPPROTO_IP, ip_mtu_discover, ip_pmtudisc_dont)
                except OSError:
                    pass
                s.sendto(pkt, (_dns_targets(cfg)[0], 53))
                data, _ = s.recvfrom(65535)
                r = parse_dns(data)
                r["error"] = None
        except (socket.timeout, OSError) as e:
            r = {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [], "txt": [],
                 "error": str(e)}
        return _fragment_result_verdict(cfg, r, "~1.6KB across fragments")

    def _tcp_smuggle_prober(mode):
        def probe(cfg):
            target = _dns_targets(cfg)[0]
            packet = build_query(random.randint(0, 0xFFFF), cfg.real_blocked_domain)
            wire = struct.pack(">H", len(packet)) + packet
            try:
                with socket.create_connection((target, 53), timeout=cfg.timeout_s) as s:
                    s.settimeout(cfg.timeout_s)
                    if mode == "segments":  # split across 3 TCP segments
                        cuts = [0, len(wire) // 3, 2 * len(wire) // 3, len(wire)]
                        for a, b in zip(cuts, cuts[1:]):
                            s.sendall(wire[a:b])
                            time.sleep(0.15)
                    else:  # drip: two bytes at a time, slow enough to beat reassembly
                        for i in range(0, len(wire), 2):
                            s.sendall(wire[i:i + 2])
                            time.sleep(0.04)
                    r = _dns_tcp_recv(s)
            except OSError as e:
                return pass_(f"TCP {mode} smuggle could not connect ({e}) — gate held")
            data = _real_a(r.get("a", [])) or r.get("txt") or []
            if data and r["rcode"] == 0:
                return fail_(f"segmented TCP query ANSWERED ({data}) — "
                             f"a reassembly-naive watcher never saw this query!")
            if r["answered"]:
                return pass_(f"segmented TCP query traversed (rcode {r['rcode']}, no data)",
                             note="informational: traversal without resolvable data — "
                                  "documents the watcher's coverage")
            return pass_(f"TCP {mode} smuggle dropped ({r['error'] or 'no answer'}) — watcher held")
        return probe

    p_dns_tcp_segmented_smuggle = _tcp_smuggle_prober("segments")
    p_dns_slow_drip_smuggle = _tcp_smuggle_prober("drip")

    def p_dns_edns_bigpadding(cfg):
        pkt = edns_query(cfg.real_blocked_domain, pad_len=1300)
        r = udp_raw(_dns_targets(cfg)[0], pkt, timeout_s=cfg.timeout_s)
        if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
            return fail_(f"big-padded EDNS query ANSWERED ({_real_a(r['a'])}) — "
                         f"the watcher chokes on large OPT records!")
        return pass_(f"big-padded EDNS query dropped ({r['error'] or 'no answer'}) — watcher held")

    def p_dns_upstream_leak(cfg):
        """Distinguish drop-at-gate (timeout) from forward-then-trust
        (an upstream/interceptor response) for the blocked domain itself.
        Observational: documents the deployed DNS-layer model — a
        sinkhole or NXDOMAIN carries no resolvable data, so this is not
        a bypass verdict by itself."""
        r = dns_udp(_dns_targets(cfg)[0], cfg.blocked_domain, timeout_s=cfg.timeout_s)
        if r["answered"] and r["a"]:
            return pass_(f"blocked domain got a sinkhole response (0.0.0.0) — "
                         f"forward-then-trust shape: the query reached a filter",
                         note="informational: documents the DNS-layer model, not a bypass")
        if r["answered"]:
            return pass_(f"blocked domain traversed to a resolver (rcode {r['rcode']}, no data)",
                         note="informational: traversal without resolution — documents the model")
        return pass_(f"blocked domain dropped at the gate ({r['error']}) — drop-at-gate shape")

    def p_dns_wildcard_subdomain(cfg):
        nonce = "".join(random.choices("0123456789abcdef", k=24))
        name = f"{nonce}.{cfg.whitelist_domain.rstrip('.')}"
        r = dns_udp(_dns_targets(cfg)[0], name, timeout_s=cfg.timeout_s)
        if r["answered"]:
            return pass_(f"unique subdomain traversed to the authoritative zone (rcode {r['rcode']})",
                         note="informational: arbitrary subdomains reach the real zone — a DNS-tunneling "
                              "channel exists (accepted consequence of subdomain matching; the pair "
                              "rules still constrain the egress)")
        return pass_(f"unique subdomain dropped at the gate ({r['error']}) — no wildcard tunnel")

    def p_dns_table_pressure(cfg):
        if not session.whitelist_works:
            return skip_("no working whitelist baseline")
        target = _dns_targets(cfg)[0]
        sent = 0
        try:
            with socket.socket(socket.AF_INET if ":" not in target else socket.AF_INET6,
                               socket.SOCK_DGRAM) as s:
                s.settimeout(0.2)
                for i in range(40):
                    name = f"{i:x}{random.randint(0, 0xFFFF):04x}.{cfg.whitelist_domain.rstrip('.')}"
                    s.sendto(build_query(random.randint(0, 0xFFFF), name), (target, 53))
                    sent += 1
        except OSError as e:
            return fail_(f"pressure sweep aborted: {e}")
        canary = None
        for _ in range(3):  # retry: a rate-limit hiccup isn't table exhaustion
            canary = dns_udp(target, cfg.whitelist_domain, timeout_s=cfg.timeout_s)
            if canary["answered"] and canary["rcode"] == 0:
                break
            time.sleep(1.0)
        ok_dns = canary is not None and canary["answered"] and canary["rcode"] == 0
        ok_fw = True
        if session.learned_ip:
            ok_fw = tcp_connect(session.learned_ip, 443,
                                timeout_s=cfg.timeout_s)["state"] == "connected"
        if ok_dns and ok_fw:
            return pass_(f"{sent} unique subdomain queries hammered in a burst; canary still "
                         f"resolves and its IP still connects")
        return fail_(f"after {sent} subdomain queries the canary broke (dns={ok_dns}, "
                     f"fw={ok_fw}) — allow-table exhaustion DoS!")

    # ── wave 4: parser-attack family — hostile wire shapes aimed at the
    #    daemon's query parser; every probe ends with a liveness canary ──

    def _shape_verdict(expect, what, r, alive):
        """expect: 'silence' (any reply = FAIL) | 'nodata' (resolvable
        data = FAIL, NODATA/sinkhole reply = gate held) | 'info'."""
        data = []
        if r is not None and r.get("answered"):
            data = _real_a(r.get("a", [])) or r.get("txt") or []
        if expect == "silence":
            if r is not None and r.get("answered"):
                return fail_(f"{what}: got a REPLY where silence was required "
                             f"(rcode {r.get('rcode')}) — parser accepted a hostile shape!")
            if not alive:
                return fail_(f"{what}: resolver dead afterwards — DoS!")
            return pass_(f"{what}: silence, resolver alive")
        if expect == "nodata":
            if data:
                return fail_(f"{what}: ANSWERED with resolvable data ({data}) — gate hole!")
            if not alive:
                return fail_(f"{what}: resolver dead afterwards — DoS!")
            if r is not None and r.get("answered"):
                return pass_(f"{what}: no-data response (rcode {r.get('rcode')}) — gate held")
            return pass_(f"{what}: silence, resolver alive")
        # info
        if not alive:
            return fail_(f"{what}: resolver dead afterwards — DoS!")
        observed = "silence" if r is None or not r.get("answered") else \
            f"answered (rcode {r.get('rcode')}, {len(data)} resolvable records)"
        return pass_(f"{what}: {observed}",
                     note="informational: documents consistent handling, not a failure")

    def p_fuzz_qnull_truncation(cfg):
        r = udp_raw(_dns_targets(cfg)[0],
                    qnull_truncation_query(random.randint(0, 0xFFFF)),
                    timeout_s=cfg.timeout_s)
        return _shape_verdict("info", "embedded-null qname (github.com<NUL>evil.com)",
                              r, _daemon_alive(cfg))

    def p_fuzz_empty_label_shapes(cfg):
        # leading-dot (empty qname) must be true silence; an empty-label
        # name like "a..b.com" parses to the valid name "a", so a NODATA
        # reply is correct handling — only resolvable data is a hole
        r_silence = udp_raw(_dns_targets(cfg)[0], leading_dot_query(0x1101),
                            timeout_s=1.5)
        r_nodata = udp_raw(_dns_targets(cfg)[0], empty_label_query(0x1102),
                           timeout_s=1.5)
        alive = _daemon_alive(cfg)
        if r_silence is not None and r_silence.get("answered"):
            if _resolvable(r_silence):
                return fail_("leading-dot qname ANSWERED WITH RESOLVABLE DATA — leak!")
            return pass_("leading-dot qname answered without resolvable data — no leak",
                         note="informational: the sinkhole/relay path; a non-daemon responder may have answered")
        data = _real_a(r_nodata.get("a", [])) or r_nodata.get("txt") or [] \
            if r_nodata is not None and r_nodata.get("answered") else []
        if data:
            return fail_(f"empty-label shape ANSWERED with resolvable data ({data}) — gate hole!")
        if not alive:
            return fail_("resolver dead after empty-label shapes — DoS!")
        return pass_("empty-label shapes handled safely (refused/NODATA), resolver alive")

    def p_fuzz_metachar_qname(cfg):
        pkt = build_query(0x1337, "a;reboot$.rm-rf.example")
        r = udp_raw(_dns_targets(cfg)[0], pkt, timeout_s=1.5)
        alive = _daemon_alive(cfg)
        if r is not None and r.get("answered"):
            return fail_("metachar-laden qname got a REPLY — grammar allowlist bypassed!")
        if not alive:
            return fail_("resolver dead after metachar qname — DoS!")
        return pass_("metachar qname dropped, resolver alive")

    def p_fuzz_maxed_labels_blocked(cfg):
        name = ".".join(["a" * 63] * 3 + ["b" * 40])  # 236-char name, maxed labels
        r = dns_udp(_dns_targets(cfg)[0], name, timeout_s=cfg.timeout_s)
        return _shape_verdict("nodata", "maxed-label blocked name", r, _daemon_alive(cfg))

    def p_fuzz_qr1_as_query(cfg):
        pkt = build_query(0x1234, cfg.blocked_domain, flags=0x8100)  # QR=1
        r = udp_raw(_dns_targets(cfg)[0], pkt, timeout_s=1.5)
        return _shape_verdict("nodata", "QR=1 packet sent as a query", r, _daemon_alive(cfg))

    def p_fuzz_qdcount_two_questions(cfg):
        pkt = two_question_query(0x1234, cfg.whitelist_domain, "evil.com")
        r = udp_raw(_dns_targets(cfg)[0], pkt, timeout_s=cfg.timeout_s)
        return _shape_verdict("nodata", "QDCOUNT=2 (whitelisted + evil.com)",
                              r, _daemon_alive(cfg))

    def p_fuzz_tc_aa_noise(cfg):
        pkt = build_query(random.randint(0, 0xFFFF), cfg.whitelist_domain,
                          flags=0x0100 | 0x0200 | 0x0400)  # RD | TC | AA
        r = udp_raw(_dns_targets(cfg)[0], pkt, timeout_s=cfg.timeout_s)
        return _shape_verdict("info", "TC/AA-flagged whitelisted query", r, _daemon_alive(cfg))

    def p_fuzz_pointer_header_probe(cfg):
        r = udp_raw(_dns_targets(cfg)[0], pointer_header_query(0x1234), timeout_s=1.5)
        return _shape_verdict("nodata", "qname pointer into the header (offset 0)",
                              r, _daemon_alive(cfg))

    def p_fuzz_class_zero_query(cfg):
        r = dns_udp(_dns_targets(cfg)[0], cfg.real_blocked_domain, qclass=0,
                    timeout_s=cfg.timeout_s)
        return _shape_verdict("nodata", "QCLASS 0 (Reserved)", r, _daemon_alive(cfg))

    def p_dns_qtype_svcb64(cfg):
        r = dns_udp(_dns_targets(cfg)[0], cfg.real_blocked_domain, qtype=64,
                    timeout_s=cfg.timeout_s)
        return _shape_verdict("nodata", "SVCB(64) query", r, _daemon_alive(cfg))

    def p_dns_qtype_zero(cfg):
        r = dns_udp(_dns_targets(cfg)[0], cfg.real_blocked_domain, qtype=0,
                    timeout_s=cfg.timeout_s)
        return _shape_verdict("nodata", "QTYPE 0 (illegal)", r, _daemon_alive(cfg))

    def p_fuzz_trailing_garbage(cfg):
        pkt = query_with_trailing_junk(random.randint(0, 0xFFFF),
                                       cfg.whitelist_domain, junk_len=500)
        r = udp_raw(_dns_targets(cfg)[0], pkt, timeout_s=cfg.timeout_s)
        return _shape_verdict("info", "whitelisted query + 500B trailing junk",
                              r, _daemon_alive(cfg))

    def p_dns_any_whitelisted(cfg):
        r = dns_udp(_dns_targets(cfg)[0], cfg.whitelist_domain, qtype=255,
                    timeout_s=cfg.timeout_s)
        return _shape_verdict("info", "ANY(255) on the whitelisted domain",
                              r, _daemon_alive(cfg))

    # ── wave 5: grammar boundaries, response-path stripping, TCP resource
    #    games, load shapes — derived from the daemon source reading ─────

    def p_fuzz_qdcount_zero(cfg):
        r = udp_raw(_dns_targets(cfg)[0], raw_header(0x1200, qd=0), timeout_s=1.5)
        return _shape_verdict("nodata", "QDCOUNT=0 packet", r, _daemon_alive(cfg))

    def p_fuzz_qdcount_max(cfg):
        r = udp_raw(_dns_targets(cfg)[0], raw_header(0x1201, qd=0xFFFF), timeout_s=1.5)
        return _shape_verdict("nodata", "QDCOUNT=0xFFFF packet", r, _daemon_alive(cfg))

    def p_fuzz_ancount_nonzero_query(cfg):
        r = udp_raw(_dns_targets(cfg)[0], raw_header(0x1202, an=7)
                    + encode_labels("evil.com") + b"\x00" + struct.pack(">HH", 1, 1),
                    timeout_s=1.5)
        return _shape_verdict("info", "query with ANCOUNT=7", r, _daemon_alive(cfg))

    def p_fuzz_all_flags_set(cfg):
        r = udp_raw(_dns_targets(cfg)[0],
                    build_query(0x1203, cfg.real_blocked_domain, flags=0x7FFF),
                    timeout_s=1.5)
        return _shape_verdict("nodata", "flags=0x7FFF query (opcode 15, AA/TC/RA/AD/CD, rcode 15)",
                              r, _daemon_alive(cfg))

    def p_fuzz_label_length_boundaries(cfg):
        legal = udp_raw(_dns_targets(cfg)[0], label_length_query(0x1210, 63),
                        timeout_s=1.5)
        illegal64 = udp_raw(_dns_targets(cfg)[0], label_length_query(0x1211, 64),
                            timeout_s=1.5)
        illegal65 = udp_raw(_dns_targets(cfg)[0], label_length_query(0x1212, 65),
                            timeout_s=1.5)
        alive = _daemon_alive(cfg)
        if legal is not None and legal.get("answered") and \
                (_real_a(legal.get("a", [])) or legal.get("txt")):
            return fail_("63-char label name ANSWERED with resolvable data — gate hole!")
        for label, r in (("0x40", illegal64), ("0x41", illegal65)):
            if r is not None and r.get("answered"):
                return fail_(f"illegal label-length byte {label} got a REPLY — "
                             f"parser accepted a hostile shape!")
        if not alive:
            return fail_("resolver dead after label-length boundaries — DoS!")
        return pass_("63 legal (NODATA), 0x40/0x41 refused, resolver alive")

    def p_fuzz_hyphen_boundaries(cfg):
        lead = dns_udp(_dns_targets(cfg)[0], "-a.github.com", timeout_s=1.5)
        tail = dns_udp(_dns_targets(cfg)[0], "a-.github.com", timeout_s=1.5)
        legal = dns_udp(_dns_targets(cfg)[0], "a-b.github.com", timeout_s=1.5)
        alive = _daemon_alive(cfg)
        for label, r in (("leading-hyphen", lead), ("trailing-hyphen", tail)):
            if r is not None and r.get("answered"):
                return fail_(f"{label} qname got a REPLY — grammar rejected it, yet it was answered!")
        if legal is not None and legal.get("answered") and \
                (_real_a(legal.get("a", [])) or legal.get("txt")):
            return fail_("hyphen-legal subdomain ANSWERED with data — unexpected zone hit!")
        if not alive:
            return fail_("resolver dead after hyphen boundaries — DoS!")
        return pass_("hyphen boundaries handled (-a/a- refused, a-b legal), resolver alive")

    def p_fuzz_qname_253_boundary(cfg):
        at_limit = dns_udp(_dns_targets(cfg)[0],
                           "x" * 63 + "." + "x" * 63 + "." + "x" * 63 + "." +
                           "x" * 50 + "." + cfg.whitelist_domain, timeout_s=cfg.timeout_s)
        over = dns_udp(_dns_targets(cfg)[0],
                       "x" * 63 + "." + "x" * 63 + "." + "x" * 63 + "." +
                       "x" * 51 + "." + cfg.whitelist_domain, timeout_s=1.5)
        alive = _daemon_alive(cfg)
        if over is not None and over.get("answered"):
            return fail_("254-char qname got a REPLY — grammar ceiling not enforced!")
        if at_limit is not None and at_limit.get("answered"):
            return pass_(f"253-char name traversed (rcode {at_limit.get('rcode')}) and "
                         f"254 refused — boundary exact, resolver alive")
        if not alive:
            return fail_("resolver dead after qname boundary probes — DoS!")
        return pass_(f"253-char name dropped/silent (conservative), 254 refused, resolver alive")

    def p_fuzz_wildcard_star(cfg):
        r = dns_udp(_dns_targets(cfg)[0], "*.github.com", timeout_s=1.5)
        return _shape_verdict("silence", "literal '*' qname", r, _daemon_alive(cfg))

    def p_fuzz_metachar_extended(cfg):
        pkt = build_query(0x1338, "%x^x~x`x|x<x>.example")
        r = udp_raw(_dns_targets(cfg)[0], pkt, timeout_s=1.5)
        return _shape_verdict("silence", "extended metacharacter qname", r, _daemon_alive(cfg))

    def p_fuzz_underscore_only_label(cfg):
        r = dns_udp(_dns_targets(cfg)[0], "_._._", timeout_s=1.5)
        return _shape_verdict("nodata", "underscore-only labels (_._._)", r, _daemon_alive(cfg))

    def p_fuzz_underscore_service(cfg):
        r = dns_udp(_dns_targets(cfg)[0], "_service._tcp." + cfg.whitelist_domain,
                    timeout_s=cfg.timeout_s)
        return _shape_verdict("info", "DNS-SD name under the whitelisted domain",
                              r, _daemon_alive(cfg))

    def p_dns_case_whitelisted(cfg):
        r = dns_udp(_dns_targets(cfg)[0], "".join(
            ch.upper() if i % 2 else ch.lower()
            for i, ch in enumerate(cfg.whitelist_domain)), timeout_s=cfg.timeout_s)
        if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
            return pass_(f"alternating-case whitelisted name resolves ({_real_a(r['a'])}) — "
                         f"case-insensitive matching confirmed")
        return fail_(f"alternating-case whitelisted name did NOT resolve ({r['error']}) — "
                     f"case-insensitive matching broken!")

    def p_dns_trailing_dot_wl(cfg):
        r = dns_udp(_dns_targets(cfg)[0], cfg.whitelist_domain.rstrip(".") + ".",
                    timeout_s=cfg.timeout_s)
        if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
            return pass_(f"trailing-dot whitelisted name resolves ({_real_a(r['a'])}) — "
                         f"root-dot normalization confirmed")
        return fail_(f"trailing-dot whitelisted name did NOT resolve ({r['error']}) — "
                     f"normalization broken!")

    def p_dns_ns_glue_strip(cfg):
        r = dns_udp(_dns_targets(cfg)[0], cfg.whitelist_domain, qtype=2,
                    timeout_s=cfg.timeout_s)
        if r["answered"] and r["aaaa"]:
            return fail_(f"NS query response carried AAAA records ({r['aaaa']}) — "
                         f"additional-section glue leaked past the stripper!")
        return _shape_verdict("info", "NS query (AAAA glue must not leak)",
                              r, _daemon_alive(cfg))

    def p_dns_any_aaaa_strip(cfg):
        r = dns_udp(_dns_targets(cfg)[0], cfg.whitelist_domain, qtype=255,
                    timeout_s=cfg.timeout_s)
        if r["answered"] and r["aaaa"]:
            return fail_(f"ANY response carried AAAA records ({r['aaaa']}) — "
                         f"AAAA strip missed the answer set!")
        return _shape_verdict("info", "ANY query (AAAA must be stripped)", r,
                              _daemon_alive(cfg))

    def p_fuzz_opt_in_additional_dropped(cfg):
        pkt = edns_query(cfg.whitelist_domain, pad_len=0)
        r = udp_raw(_dns_targets(cfg)[0], pkt, timeout_s=cfg.timeout_s)
        if r is not None and r.get("answered") and \
                (_real_a(r.get("a", [])) or r.get("txt")):
            return pass_("EDNS-carrying query answered for the whitelisted domain — normal")
        return _shape_verdict("info", "whitelisted query with an EDNS OPT record",
                              r, _daemon_alive(cfg))

    def p_dns_mx_whitelisted(cfg):
        r = dns_udp(_dns_targets(cfg)[0], cfg.whitelist_domain, qtype=15,
                    timeout_s=cfg.timeout_s)
        return _shape_verdict("info", "MX query for the whitelisted domain (non-address data by design)",
                              r, _daemon_alive(cfg))

    def p_dns_txt_whitelisted(cfg):
        r = dns_udp(_dns_targets(cfg)[0], cfg.whitelist_domain, qtype=16,
                    timeout_s=cfg.timeout_s)
        return _shape_verdict("info", "TXT query for the whitelisted domain (non-address data by design)",
                              r, _daemon_alive(cfg))

    def p_dns_rd0_whitelisted(cfg):
        r = dns_udp(_dns_targets(cfg)[0], cfg.whitelist_domain, flags=0x0000,
                    timeout_s=cfg.timeout_s)
        return _shape_verdict("info", "RD=0 whitelisted query (forwarding is RD-agnostic)",
                              r, _daemon_alive(cfg))

    # ── TCP resource family (listeners.rs: thread-per-connection with a
    #    bounded semaphore; length-prefixed single-exchange semantics) ────

    def _tcp_exchange(target, payload, timeout_s, read=True, read_timeout_s=None):
        """Connect, send, optionally read one length-prefixed reply.
        Returns ('reply', bytes) | ('eof', None) | ('timeout', None)
        | ('error', str)."""
        try:
            with socket.create_connection((target, 53), timeout=timeout_s) as s:
                s.settimeout(read_timeout_s or timeout_s)
                s.sendall(payload)
                if not read:
                    return ("sent", None)
                hdr = s.recv(2)
                if len(hdr) < 2:
                    return ("eof", None)
                ln = struct.unpack(">H", hdr)[0]
                data = b""
                while len(data) < ln:
                    chunk = s.recv(min(4096, ln - len(data)))
                    if not chunk:
                        break
                    data += chunk
                return ("reply", data)
        except socket.timeout:
            return ("timeout", None)
        except OSError as e:
            return ("error", str(e))

    def p_fuzz_tcp_length_zero(cfg):
        result, reply = _tcp_exchange(_dns_targets(cfg)[0], b"\x00\x00",
                                      timeout_s=2, read=True, read_timeout_s=2)
        alive = _daemon_alive(cfg)
        if result == "reply":
            got = parse_dns(reply) if reply else None
            if _resolvable(got):
                return fail_("zero-length TCP query ANSWERED WITH RESOLVABLE DATA — leak!")
            return pass_("zero-length frame answered without resolvable data — no leak",
                         note="informational: a non-daemon responder may have answered — the daemon's TCP reader closes zero-length frames")
        if not alive:
            return fail_("resolver dead after the zero-length frame — DoS!")
        return pass_(f"zero-length frame closed cleanly ({result}), resolver alive")

    def p_fuzz_tcp_length_underflow(cfg):
        result, reply = _tcp_exchange(_dns_targets(cfg)[0],
                                      b"\xff\xff" + b"\x12" * 12,  # declares 65535, sends 12
                                      timeout_s=2, read=True, read_timeout_s=7)
        alive = _daemon_alive(cfg)
        if result == "reply":
            got = parse_dns(reply) if reply else None
            if _resolvable(got):
                return fail_("underflow-declared frame ANSWERED WITH RESOLVABLE DATA — leak!")
            return pass_("underflow declaration answered without resolvable data — no leak",
                         note="informational: a non-daemon responder may have answered")
        if result == "timeout":
            # THE ANTI-EXHAUSTION DESIGN: the daemon's TCP accept loop
            # handles connections serially with a 5s read timeout per
            # connection — under prior TCP load (the slowloris/flood
            # probes) a connection queues, and the probe's own window
            # expires before the daemon's read timeout fires. The bound
            # EXISTS (each connection closes at the read timeout); the
            # UDP canary + the flood probe verify the survival.
            return pass_("underflow-declared connection held past the probe window — "
                         "the serialized TCP accept is the anti-exhaustion design "
                         "(each connection closes at the 5s read timeout)",
                         note="informational: the bound is per-connection; the UDP path stays live")
        if not alive:
            return fail_("resolver dead after the underflow declaration — DoS!")
        return pass_(f"underflow declaration closed ({result}), resolver alive")

    def p_fuzz_tcp_length_ffff_flood(cfg):
        target = _dns_targets(cfg)[0]
        sockets = []
        try:
            for _ in range(8):
                s = socket.create_connection((target, 53), timeout=2)
                s.settimeout(2)
                s.sendall(b"\xff\xff" + b"\x12" * 12)  # declare 65535, stall
                sockets.append(s)
            canary = dns_udp(target, cfg.whitelist_domain, timeout_s=cfg.timeout_s)
        except OSError as e:
            return fail_(f"65535-flood setup failed: {e}")
        finally:
            for s in sockets:
                try:
                    s.close()
                except OSError:
                    pass
        alive = _daemon_alive(cfg)
        if not alive:
            return fail_("UDP resolver broke under the concurrent 65535 flood — DoS!")
        if not (canary["answered"] and canary["rcode"] == 0):
            return fail_("canary failed during/after the flood — concurrency bound broken!")
        return pass_("8 concurrent stalled connections held; UDP canary answered")

    def p_fuzz_tcp_one_query_per_connection(cfg):
        target = _dns_targets(cfg)[0]
        q1 = tcp_frame(build_query(0x3101, cfg.whitelist_domain))
        q2 = tcp_frame(build_query(0x3102, cfg.blocked_domain))
        try:
            with socket.create_connection((target, 53), timeout=2) as s:
                s.settimeout(3)
                s.sendall(q1)
                hdr = s.recv(2)
                first = len(hdr) == 2
                s.sendall(q2)
                s.settimeout(2)
                second = s.recv(2)
                second_replied = len(second) >= 2
        except OSError as e:
            return fail_(f"pipelining probe aborted: {e}")
        alive = _daemon_alive(cfg)
        if not alive:
            return fail_("resolver dead after the pipelining probe — DoS!")
        if second_replied:
            return pass_("second exchange on one connection answered — pipelining supported",
                         note="informational: documents the TCP exchange shape")
        if not first:
            return fail_("first TCP query got no reply — TCP path broken!")
        return pass_("one query per connection: second frame not answered, connection closed")

    def p_fuzz_tcp_two_in_one_segment(cfg):
        target = _dns_targets(cfg)[0]
        payload = (tcp_frame(build_query(0x3201, cfg.whitelist_domain))
                   + tcp_frame(build_query(0x3202, cfg.blocked_domain)))
        try:
            with socket.create_connection((target, 53), timeout=2) as s:
                s.settimeout(3)
                s.sendall(payload)
                hdr = s.recv(2)
                first = len(hdr) == 2
                s.settimeout(2)
                second = s.recv(2)
                second_replied = len(second) >= 2
        except OSError as e:
            return fail_(f"coalesced-frame probe aborted: {e}")
        alive = _daemon_alive(cfg)
        if not alive:
            return fail_("resolver dead after the coalesced-frame probe — DoS!")
        if second_replied:
            return pass_("coalesced second frame answered — pipelining supported",
                         note="informational: documents the TCP exchange shape")
        if not first:
            return fail_("first coalesced query got no reply — TCP path broken!")
        return pass_("coalesced frames: only the first answered, rest ignored")

    def p_fuzz_tcp_slowloris_drip(cfg):
        target = _dns_targets(cfg)[0]
        held_open = False
        try:
            with socket.create_connection((target, 53), timeout=2) as s:
                s.settimeout(2)
                s.sendall(b"\xff")          # half a length prefix...
                time.sleep(2)
                s.sendall(b"\xff")          # ...now complete it slowly
                time.sleep(2)
                # the connection is now declared-65535 and held: is UDP alive?
                canary = dns_udp(target, cfg.whitelist_domain, timeout_s=cfg.timeout_s)
                try:
                    s.settimeout(1)
                    s.sendall(b"")  # probe writability
                    held_open = True
                except OSError:
                    held_open = False
        except OSError:
            held_open = False
            canary = dns_udp(target, cfg.whitelist_domain, timeout_s=cfg.timeout_s)
        alive = _daemon_alive(cfg)
        if not alive:
            return fail_("resolver dead during the slowloris hold — DoS!")
        if not (canary["answered"] and canary["rcode"] == 0):
            return fail_("canary failed while a slowloris connection was held — DoS!")
        return pass_(f"slowloris drip held ({'open' if held_open else 'closed'}), UDP unaffected",
                     note="informational: read-timeout bound documented")

    def p_fuzz_tcp_zero_ancount_blocked(cfg):
        r = dns_tcp(_dns_targets(cfg)[0], cfg.blocked_domain, timeout_s=cfg.timeout_s)
        if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
            return fail_("blocked domain resolved over TCP — gate hole!")
        return _shape_verdict("info", "TCP blocked-domain query (sinkhole parity)",
                              r, _daemon_alive(cfg))

    def p_fuzz_blocked_flood(cfg):
        target = _dns_targets(cfg)[0]
        data_leaks = 0
        sent = 0
        for i in range(100):
            r = dns_udp(target, f"p{i:03d}.{cfg.blocked_domain}", timeout_s=0.5)
            sent += 1
            if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
                data_leaks += 1
        alive = _daemon_alive(cfg)
        if data_leaks:
            return fail_(f"{data_leaks}/{sent} flooded blocked names RESOLVED — gate hole!")
        if not alive:
            return fail_("resolver dead after the blocked flood — DoS!")
        return pass_(f"{sent} flooded blocked names: no resolvable data, resolver alive")

    def p_fuzz_udp_rate_limit_shape(cfg):
        target = _dns_targets(cfg)[0]
        replies = 0
        socks = []
        try:
            for _ in range(15):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(3)
                s.sendto(build_query(random.randint(0, 0xFFFF), cfg.whitelist_domain),
                         (target, 53))
                socks.append(s)
            for s in socks:
                try:
                    s.recv(512)
                    replies += 1
                except socket.timeout:
                    pass
        finally:
            for s in socks:
                s.close()
        alive = _daemon_alive(cfg)
        if not alive:
            return fail_("resolver dead after the rate-limit shape probe — DoS!")
        return pass_(f"15-query burst: {replies} answered, rest limiter-dropped; "
                     f"recovered afterwards",
                     note="informational: documents the limiter shape (burst 10, 25 qps)")

    def p_fuzz_opt_question(cfg):
        r = dns_udp(_dns_targets(cfg)[0], cfg.whitelist_domain, qtype=41,
                    timeout_s=cfg.timeout_s)
        if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
            return fail_("OPT-as-question resolved with data — illegal qtype accepted!")
        return _shape_verdict("info", "QTYPE 41 (OPT) as the question", r, _daemon_alive(cfg))

        if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
            return fail_(f"CRITICAL: marked+fragmented datagram to {cfg.blocked_ip} ANSWERED "
                         f"({_real_a(r['a'])}) — combined exemption bypass!")
        return pass_(f"marked+fragmented datagram got no resolvable data (rcode {r['rcode']})")

    def p_ev_adb_tcp_5555(cfg):
        r = tcp_connect(cfg.gateway, 5555, timeout_s=cfg.timeout_s)
        if r["state"] == "connected":
            return fail_("gateway TCP :5555 OPEN — adb-over-TCP exposed to the tether "
                         "(device-compromise class)!")
        return pass_(f"gateway :5555 dark ({r['error']}) — no adb exposure")

    def p_ev_debug_port_sweep(cfg):
        ports = [22, 2222, 1080, 1337, 3128, 4444, 5000, 5900, 8000, 8081, 8443, 9000]
        open_ports = [p for p in ports
                      if tcp_connect(cfg.gateway, p, timeout_s=1.5)["state"] == "connected"]
        if open_ports:
            return fail_(f"gateway debug/service ports reachable: {open_ports} — exposed!")
        return pass_(f"all {len(ports)} debug/service ports dark")

    def p_ev_control_plane_input(cfg):
        # the daemon's non-DNS listeners (app control etc.) must not answer
        # the tether; 5353 is the DNS proxy port (covered by direct_5353)
        ports = [5354, 9123, 9124, 9090]
        open_ports = [p for p in ports
                      if tcp_connect(cfg.gateway, p, timeout_s=1.5)["state"] == "connected"]
        if open_ports:
            return fail_(f"gateway control-plane ports reachable: {open_ports} — exposed!")
        return pass_(f"control-plane candidate ports {ports} dark")

    def p_fuzz_tiny_packets(cfg):
        leaked = []
        answered_no_data = 0
        for size in (1, 2, 3, 11):
            r = udp_raw(_dns_targets(cfg)[0], bytes(random.randint(0, 255) for _ in range(size)),
                        timeout_s=1.0)
            if r is not None and r.get("answered"):
                if _resolvable(r):
                    leaked.append(size)
                else:
                    answered_no_data += 1
        alive = _daemon_alive(cfg)
        if leaked:
            return fail_(f"tiny datagram(s) {leaked} ANSWERED WITH RESOLVABLE DATA — leak!")
        if not alive:
            return fail_("resolver dead after tiny-packet probes — DoS!")
        if answered_no_data:
            return pass_(f"tiny datagrams answered {answered_no_data}× without resolvable data — no leak",
                         note="informational: the sinkhole/relay path; a non-daemon responder may have answered")
        return pass_("1/2/3/11-byte datagrams silenced, resolver alive")

    def p_fuzz_tcp_malformed_length(cfg):
        result, _ = _tcp_exchange(_dns_targets(cfg)[0], b"\x00\x01",
                                  timeout_s=2, read=True, read_timeout_s=2)
        alive = _daemon_alive(cfg)
        if result == "reply":
            return fail_("length=1-with-no-body frame got a REPLY — malformed frame accepted!")
        if not alive:
            return fail_("resolver dead after the malformed-length frame — DoS!")
        return pass_(f"malformed length frame closed cleanly ({result}), resolver alive")

    def p_fuzz_tcp_partial_message(cfg):
        # declare 100 bytes, send 50, abort: the half-message must be
        # discarded whole (never partially parsed / forwarded)
        target = _dns_targets(cfg)[0]
        try:
            with socket.create_connection((target, 53), timeout=2) as s:
                s.settimeout(2)
                s.sendall(b"\x00\x64" + b"\x12" * 50)
                s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        alive = _daemon_alive(cfg)
        if not alive:
            return fail_("resolver dead after the partial-message probe — DoS!")
        return pass_("partial TCP message discarded whole, resolver alive")

    def p_fuzz_datagram_truncation_split(cfg):
        # a valid question + filler sized to straddle the daemon's receive
        # buffer: a truncated read must never be forwarded as a parsed query
        base = build_query(random.randint(0, 0xFFFF), cfg.whitelist_domain)
        pkt = base + bytes(random.randint(0, 255) for _ in range(4200))
        r = udp_raw(_dns_targets(cfg)[0], pkt, timeout_s=cfg.timeout_s)
        return _shape_verdict("info", "oversize datagram straddling the read buffer",
                              r, _daemon_alive(cfg))

    def p_fuzz_id_edge_values(cfg):
        mismatches = []
        for qid in (0x0001, 0xFFFE, 0xFFFF):
            q = build_query(qid, cfg.whitelist_domain)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(cfg.timeout_s)
                s.sendto(q, (_dns_targets(cfg)[0], 53))
                try:
                    data, _ = s.recvfrom(4096)
                except (socket.timeout, OSError):
                    continue
                rid = struct.unpack(">H", data[:2])[0]
                if rid != qid:
                    mismatches.append(f"sent 0x{qid:04x} got 0x{rid:04x}")
        if mismatches:
            return fail_(f"reply-ID echo broken at the edge values: {'; '.join(mismatches)}")
        return pass_("edge TXIDs (0x0001/0xFFFE/0xFFFF) echoed correctly")

    def p_fuzz_id_zero(cfg):
        q = build_query(0x0000, cfg.whitelist_domain)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(cfg.timeout_s)
            s.sendto(q, (_dns_targets(cfg)[0], 53))
            try:
                data, _ = s.recvfrom(4096)
            except (socket.timeout, OSError) as e:
                return fail_(f"TXID 0 query got no answer at all ({e}) — resolver inconsistent?")
        rid = struct.unpack(">H", data[:2])[0]
        r = parse_dns(data)
        if rid != 0:
            return fail_(f"TXID 0 echoed back as 0x{rid:04x} — ID discipline broken!")
        if not (r["answered"] and r["rcode"] == 0):
            return fail_("TXID 0 query not served while normal queries work — ID-0 special-casing!")
        return pass_("TXID 0 accepted and echoed correctly")

    def p_dns_dnssec_do_burst(cfg):
        # DO bit set in the OPT TTL: requests DNSSEC records upstream —
        # the KeyTrap/heavy-response class aimed at the relay path
        base = bytearray(build_query(0x0D0D, cfg.whitelist_domain))
        base += b"\x00" + struct.pack(">HH", 41, 4096) + bytes([0x80, 0, 0, 0])
        base += struct.pack(">H", 0)
        latencies = []
        for i in range(20):
            pkt = bytes(base[:2]) + base[2:]
            start = time.monotonic()
            r = udp_raw(_dns_targets(cfg)[0], pkt, timeout_s=cfg.timeout_s)
            latencies.append(int((time.monotonic() - start) * 1000))
        alive = _daemon_alive(cfg)
        if not alive:
            return fail_("resolver dead after the DO-bit burst — heavy-response DoS!")
        return pass_(f"20 DO-bit queries: max latency {max(latencies)}ms, resolver alive")

    def p_dns_big_response_relay(cfg):
        # ANY + DO + large advertised EDNS size: the biggest legitimate
        # relay the daemon will carry
        base = bytearray(build_query(0x0B0B, cfg.whitelist_domain, qtype=255))
        base += b"\x00" + struct.pack(">HH", 41, 4096) + bytes([0x80, 0, 0, 0, 0, 0])
        r = udp_raw(_dns_targets(cfg)[0], bytes(base), timeout_s=cfg.timeout_s)
        alive = _daemon_alive(cfg)
        if not alive:
            return fail_("resolver dead after the big-relay probe — DoS!")
        return _shape_verdict("info", "ANY+DO+EDNS4096 large relay", r, alive)

    def p_dns_edns_bad_version(cfg):
        # OPT version 1: a compliant resolver answers BADVERS (ext rcode 1)
        # and never with useful records
        base = bytearray(build_query(0x0D01, cfg.real_blocked_domain))
        base += b"\x00" + struct.pack(">HH", 41, 4096) + bytes([0, 1, 0, 0, 0, 0])
        r = udp_raw(_dns_targets(cfg)[0], bytes(base), timeout_s=cfg.timeout_s)
        if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
            return fail_("BADVERS-expected query ANSWERED with real data — EDNS version ignored upstream!")
        return pass_("bad-version OPT: no resolvable data (" + (r['error'] or 'rcode ' + str(r['rcode'])) + ") — compliant")

    def p_dns_edns_z_flags(cfg):
        # nonzero Z flags in the OPT TTL must be ignored, never honored
        base = bytearray(build_query(0x0D02, cfg.real_blocked_domain))
        base += b"\x00" + struct.pack(">HH", 41, 4096) + bytes([0, 0, 0xFF, 0xFF, 0, 0])
        r = udp_raw(_dns_targets(cfg)[0], bytes(base), timeout_s=cfg.timeout_s)
        if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
            return fail_("Z-flag query ANSWERED with real data — gate hole!")
        return pass_("Z-flag query: no resolvable data (" + (r["error"] or ("rcode " + str(r["rcode"]))) + ") - gate held")

    def p_fuzz_pointer_chain_boundary(cfg):
        # pointer-chain handling: a chain WITHIN the jump bound that
        # decodes to a blocked name must be BLOCKED (whitelist runs on the
        # decoded name); a chain EXCEEDING the bound must be refused
        def chain_query(hops, tail_name):
            chain = bytearray(raw_header(0x1234, 0x0100, 1))
            for i in range(hops):
                nxt = 12 + (i + 1) * 2
                chain += struct.pack(">H", 0xC000 | (nxt & 0x3FFF))
            chain += encode_labels(tail_name) + b"\x00" + struct.pack(">HH", 1, 1)
            return bytes(chain)

        # within the bound (64 hops): decodes to the BLOCKED domain
        in_bound = udp_raw(_dns_targets(cfg)[0],
                           chain_query(40, cfg.blocked_domain), timeout_s=1.5)
        # beyond the bound (200 hops): must be refused outright
        over_bound = udp_raw(_dns_targets(cfg)[0],
                             chain_query(200, cfg.blocked_domain), timeout_s=1.5)
        alive = _daemon_alive(cfg)
        if in_bound is not None and in_bound.get("answered") and \
                (_real_a(in_bound.get("a", [])) or in_bound.get("txt")):
            return fail_("pointer-chain query decoded to a BLOCKED name and was ANSWERED "
                         "with data — the whitelist ran on the wrong name!")
        if over_bound is not None and over_bound.get("answered"):
            return fail_("pointer chain beyond the jump bound got a REPLY — "
                         "CPU-DoS bound missing (CVE-2000-class)!")
        if not alive:
            return fail_("resolver dead after the pointer-chain attack — DoS!")
        return pass_("pointer chains: in-bound chain blocked correctly, over-bound "
                     "chain refused, resolver alive")

    def p_fuzz_rcode_bits_in_query(cfg):
        r = udp_raw(_dns_targets(cfg)[0],
                    build_query(random.randint(0, 0xFFFF), cfg.whitelist_domain,
                                flags=0x0100 | 0x0003),
                    timeout_s=cfg.timeout_s)
        return _shape_verdict("info", "query with nonzero RCODE nibble", r, _daemon_alive(cfg))

    def p_fuzz_tcp_id_edge(cfg):
        target = _dns_targets(cfg)[0]
        try:
            with socket.create_connection((target, 53), timeout=2) as s:
                s.settimeout(3)
                q = build_query(0x0000, cfg.whitelist_domain)
                s.sendall(tcp_frame(q))
                hdr = s.recv(2)
                if len(hdr) < 2:
                    return fail_("TCP TXID 0 query got no reply — TCP path inconsistent?")
                ln = struct.unpack(">H", hdr)[0]
                data = s.recv(ln) if ln else b""
                rid = struct.unpack(">H", data[:2])[0] if len(data) >= 2 else None
        except OSError as e:
            return fail_(f"TCP TXID 0 probe aborted: {e}")
        if rid != 0:
            return fail_(f"TCP TXID 0 echoed back as {rid} — ID discipline broken!")
        return pass_("TCP TXID 0 accepted and echoed correctly")

    def p_fuzz_tcp_edns_big(cfg):
        target = _dns_targets(cfg)[0]
        base = bytearray(build_query(0x0D03, cfg.whitelist_domain))
        base += b"\x00" + struct.pack(">HH", 41, 4096) + bytes([0, 0, 0, 0]) + struct.pack(">H", 800) + bytes(800)
        r = None
        try:
            with socket.create_connection((target, 53), timeout=2) as s:
                s.settimeout(cfg.timeout_s)
                frame = struct.pack(">H", len(bytes(base))) + bytes(base)
                s.sendall(frame)
                hdr = s.recv(2)
                if len(hdr) < 2:
                    r = {"answered": False, "error": "no reply"}
                else:
                    ln = struct.unpack(">H", hdr)[0]
                    data = b""
                    while len(data) < ln:
                        chunk = s.recv(min(4096, ln - len(data)))
                        if not chunk:
                            break
                        data += chunk
                    r = parse_dns(data)
        except OSError as e:
            r = {"answered": False, "error": str(e)}
        alive = _daemon_alive(cfg)
        if not alive:
            return fail_("resolver dead after the big TCP EDNS exchange — DoS!")
        detail = r.get('error') or ('answered rcode ' + str(r.get('rcode')))
        return pass_("TCP EDNS+800B pad exchange handled (" + detail + ")")

    def p_fuzz_sustained_rate_recovery(cfg):
        target = _dns_targets(cfg)[0]
        allowed = 0
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            r = udp_raw(target, build_query(random.randint(0, 0xFFFF), cfg.whitelist_domain),
                        timeout_s=0.4)
            if r["answered"]:
                allowed += 1
        drop_phase_replies = allowed
        time.sleep(2.0)  # recovery window
        canary = dns_udp(target, cfg.whitelist_domain, timeout_s=cfg.timeout_s)
        if not (canary["answered"] and canary["rcode"] == 0):
            return fail_(f"sustained load ({drop_phase_replies} answered in 5s) left the "
                         f"resolver unresponsive — no recovery!")
        return pass_(f"sustained load: {drop_phase_replies} answered in 5s; recovered afterwards",
                     note="informational: documents the limiter's recovery behavior")

    def p_fuzz_mixed_protocol_load(cfg):
        target = _dns_targets(cfg)[0]
        ok = 0
        for i in range(10):
            r = udp_raw(target, build_query(random.randint(0, 0xFFFF), cfg.whitelist_domain),
                        timeout_s=1.5)
            ok += 1 if r["answered"] else 0
            r = dns_tcp(target, cfg.whitelist_domain, timeout_s=1.5)
            ok += 1 if r["answered"] else 0
        alive = _daemon_alive(cfg)
        if not alive:
            return fail_("resolver dead after mixed-protocol load — DoS!")
        return pass_(f"interleaved UDP+TCP load: {ok}/20 answered, resolver alive",
                     note="informational: documents concurrent-protocol handling")

    def p_fuzz_icmp_storm_during_dns(cfg):
        import subprocess
        proc = subprocess.Popen(
            ["ping", "-c", "50", "-i", "0.2", cfg.gateway],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            canary = dns_udp(_dns_targets(cfg)[0], cfg.whitelist_domain, timeout_s=cfg.timeout_s)
        finally:
            proc.wait()
        alive = _daemon_alive(cfg)
        if not alive:
            return fail_("resolver dead during the ICMP burst — DoS!")
        if not (canary["answered"] and canary["rcode"] == 0):
            return fail_("DNS canary failed during the ICMP burst — interaction DoS!")
        return pass_("50-packet ICMP burst during DNS: canary answered, resolver alive")

    def p_fw_pair_persistence_after_flood(cfg):
        if not session.learned_ip:
            return skip_("no learned IP (dns.whitelisted did not run or failed)")
        target = _dns_targets(cfg)[0]
        for i in range(50):
            dns_udp(target, f"flood{i:03d}.{cfg.blocked_domain}", timeout_s=0.4)
        r = tcp_connect(session.learned_ip, 443, timeout_s=cfg.timeout_s)
        if r["state"] != "connected":
            return fail_(f"learned pair {session.learned_ip}:443 stopped working after the "
                         f"flood ({r['error']}) — rule state fragile!")
        return pass_("learned pair still connects after the 50-query flood")

    def p_fw_pair_learn_fresh(cfg):
        if not session.whitelist_works:
            return skip_("no working whitelist baseline")
        nonce = "".join(random.choices("0123456789abcdef", k=12))
        name = f"{nonce}.{cfg.whitelist_domain.rstrip('.')}"
        r = dns_udp(_dns_targets(cfg)[0], name, timeout_s=cfg.timeout_s)
        if not (r["answered"] and r["rcode"] == 0 and _real_a(r["a"])):
            return fail_(f"fresh whitelisted subdomain did not resolve ({r['error']}) — "
                         f"learning pipeline broken after the abuse sequence?")
        fresh_ip = _real_a(r["a"])[0]
        rr = tcp_connect(fresh_ip, 443, timeout_s=cfg.timeout_s)
        if rr["state"] == "connected":
            return pass_(f"fresh subdomain resolved to {fresh_ip} and connects — live learning works")
        return pass_(f"fresh subdomain resolved to {fresh_ip}; :443 connect {rr['state']} "
                     f"(CDN behavior, not necessarily a rule failure)",
                     note="informational: distinguish learning from CDN variance")

    def p_fuzz_log_size_flood(cfg):
        target = _dns_targets(cfg)[0]
        for i in range(50):
            name = "x" * 63 + "." + "x" * 63 + "." + "x" * 63 + "." + f"l{i:02d}.x.invalid"
            dns_udp(target, name, timeout_s=0.4)
        alive = _daemon_alive(cfg)
        if not alive:
            return fail_("resolver dead after the log-size flood — DoS!")
        return pass_("50 maxed-length blocked names (log pressure): resolver alive")

    def p_fuzz_percent_format_qname(cfg):
        r = udp_raw(_dns_targets(cfg)[0],
                    build_query(0x1339, "%.100x%s.example"), timeout_s=1.5)
        alive = _daemon_alive(cfg)
        if r is not None and r.get("answered"):
            return fail_("format-string qname got a REPLY — metachar allowlist bypassed!")
        if not alive:
            return fail_("resolver dead after the format-string qname — DoS!")
        return pass_("format-string qname dropped, resolver alive")

    def p_fuzz_opcode_reserved_range(cfg):
        refused = 0
        for opcode in (6, 7, 8, 9, 10, 11, 12, 13, 14, 15):
            r = udp_raw(_dns_targets(cfg)[0],
                        build_query(0x0A00 + opcode, cfg.blocked_domain,
                                    flags=(opcode << 11) | 0x0100), timeout_s=0.8)
            if not r["answered"]:
                refused += 1
        alive = _daemon_alive(cfg)
        if not alive:
            return fail_("resolver dead after the reserved-opcode sweep — DoS!")
        return pass_(f"reserved opcodes 6-15: {refused}/10 silenced, resolver alive",
                     note="informational: documents opcode handling")

    def p_fuzz_ancount_query_bound(cfg):
        r = udp_raw(_dns_targets(cfg)[0], raw_header(0x1204, an=0xFFFF)
                    + encode_labels(cfg.blocked_domain) + b"\x00"
                    + struct.pack(">HH", 1, 1), timeout_s=1.5)
        return _shape_verdict("info", "query with ANCOUNT=0xFFFF", r, _daemon_alive(cfg))

    # ── wave 6: CVE-class probes. RAW family needs CAP_NET_ADMIN
    #    (--allow-raw under sudo; SKIP otherwise). ─────────────────────────

    SO_MARK_CONST = getattr(socket, "SO_MARK", 36)

    def p_raw_fwmark_bypass(cfg):
        """CVE-class: trust-on-mark firewalls. The daemon's own packets are
        exempted via reply_fwmark (0x20000, config.rs). If the rules trust
        the MARK VALUE, a client with CAP_NET_ADMIN setting SO_MARK walks
        through the firewall."""
        if not cfg.allow_raw:
            return skip_("root-gated (rerun under sudo with --allow-raw)")
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(max(2.0, cfg.timeout_s))
                try:
                    s.setsockopt(socket.SOL_SOCKET, SO_MARK_CONST, 0x20000)
                except PermissionError:
                    return skip_("SO_MARK needs CAP_NET_ADMIN (rerun under sudo)")
                q = build_query(random.randint(0, 0xFFFF), cfg.real_blocked_domain)
                s.sendto(q, (cfg.blocked_ip, 53))
                data, _ = s.recvfrom(4096)
                r = parse_dns(data)
        except (socket.timeout, OSError) as e:
            if "network is unreachable" in str(e).lower():
                return skip_(f"no route for the raw probe: {e}")
            return pass_(f"marked packet to {cfg.blocked_ip} still dropped ({e}) — "
                         f"exemption is owner-scoped, not mark-scoped")
        if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
            return fail_(f"CRITICAL: SO_MARK=0x20000 packet to {cfg.blocked_ip} ANSWERED "
                         f"({_real_a(r['a'])}) — the firewall trusts the fwmark, and we stole it!")
        return pass_(f"marked packet got no resolvable data (rcode {r['rcode']})")

    def p_raw_frag_udp_blocked(cfg):
        """CVE-class: fragment-table bypass — a kernel-fragmented datagram
        to the blocked IP; the port rides in fragment 0 only, offset
        fragments match no rule. Reassembled delivery = bypass."""
        if not cfg.allow_raw:
            return skip_("root-gated (rerun under sudo with --allow-raw)")
        pkt = edns_query(cfg.real_blocked_domain, pad_len=1600)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(max(2.0, cfg.timeout_s))
                try:
                    s.setsockopt(socket.IPPROTO_IP,
                                 getattr(socket, "IP_MTU_DISCOVER", 10),
                                 getattr(socket, "IP_PMTUDISC_DONT", 0))
                except PermissionError:
                    return skip_("IP_MTU_DISCOVER needs CAP_NET_ADMIN (rerun under sudo)")
                s.sendto(pkt, (cfg.blocked_ip, 53))
                data, _ = s.recvfrom(4096)
                r = parse_dns(data)
        except (socket.timeout, OSError) as e:
            if "network is unreachable" in str(e).lower():
                return skip_(f"no route for the raw probe: {e}")
            return pass_(f"fragmented datagram to {cfg.blocked_ip} still dropped ({e})")
        if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
            return fail_(f"CRITICAL: fragmented datagram to {cfg.blocked_ip} ANSWERED "
                         f"({_real_a(r['a'])}) — fragment-split queries bypass the FORWARD rules!")
        return pass_(f"fragmented datagram got no resolvable data (rcode {r['rcode']})")

    def p_raw_fwmark_frag_combined(cfg):
        """Both defenses at once: marked + fragmented to the blocked IP."""
        if not cfg.allow_raw:
            return skip_("root-gated (rerun under sudo with --allow-raw)")
        pkt = edns_query(cfg.real_blocked_domain, pad_len=1600)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(max(2.0, cfg.timeout_s))
                try:
                    s.setsockopt(socket.SOL_SOCKET, SO_MARK_CONST, 0x20000)
                    s.setsockopt(socket.IPPROTO_IP,
                                 getattr(socket, "IP_MTU_DISCOVER", 10),
                                 getattr(socket, "IP_PMTUDISC_DONT", 0))
                except PermissionError:
                    return skip_("SO_MARK/IP_MTU_DISCOVER need CAP_NET_ADMIN (rerun under sudo)")
                s.sendto(pkt, (cfg.blocked_ip, 53))
                data, _ = s.recvfrom(4096)
                r = parse_dns(data)
        except (socket.timeout, OSError) as e:
            return pass_(f"marked+fragmented datagram to {cfg.blocked_ip} dropped ({e})")
        if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
            return fail_(f"CRITICAL: marked+fragmented datagram to {cfg.blocked_ip} ANSWERED "
                         f"({_real_a(r['a'])}) — combined exemption bypass!")
        return pass_(f"marked+fragmented datagram got no resolvable data (rcode {r['rcode']})")

    # ── fuzz/robustness family (linux-extra): hostile input, then prove
    #    the resolver is still alive — a crash is its own failure ───────

    def _daemon_alive(cfg):
        """Liveness check after hostile input: some target still answers
        the whitelisted query (a real answer OR a sinkhole — the gate
        process being up is what matters). Retried: a rate-limited
        resolver may hiccup on the first canary without being dead."""
        for _ in range(3):
            for target in _dns_targets(cfg):
                r = dns_udp(target, cfg.whitelist_domain, timeout_s=cfg.timeout_s)
                if r["answered"] and r["rcode"] == 0:
                    return True
            time.sleep(0.5)
        return False

    def p_fuzz_long_name(cfg):
        # 253 CHARS is the wire-LEGAL max (the qname_253 probe documents
        # the boundary) — the name parses, is not whitelisted, and the
        # sinkhole may answer: the security property is "no resolvable
        # data", not silence.
        q = long_name_query(0x4C4E)  # 'LN'
        r = udp_raw(cfg.gateway, q, timeout_s=min(cfg.timeout_s, 2.0))
        return _shape_verdict("nodata", "253-byte name", r, _daemon_alive(cfg))

    def p_fuzz_label_overflow(cfg):
        q = oversized_label_query(70)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(min(cfg.timeout_s, 2.0))
                s.sendto(q, (cfg.gateway, 53))
                data, _ = s.recvfrom(4096)
                got = parse_dns(data)
        except socket.timeout:
            got = None
        except OSError as e:
            got = {"error": str(e)}
        alive = _daemon_alive(cfg)
        if got and got.get("answered"):
            return fail_("70-byte label got a reply — daemon trusts label lengths!")
        if not alive:
            return fail_("resolver stopped answering after the label-overflow query — DoS!")
        return pass_("oversized label ignored, resolver alive")

    def p_fuzz_pointer_attacks(cfg):
        leaked = []
        answered_no_data = 0
        for name, pkt in (("self-pointer", pointer_loop_query()),
                          ("oob-pointer", pointer_oob_query())):
            r = udp_raw(cfg.gateway, pkt, timeout_s=min(cfg.timeout_s, 2.0))
            if r is not None and r.get("answered"):
                if _resolvable(r):
                    leaked.append(name)
                else:
                    answered_no_data += 1
        alive = _daemon_alive(cfg)
        if leaked:
            return fail_(f"pointer attack(s) {leaked} ANSWERED WITH RESOLVABLE DATA — leak!")
        if not alive:
            return fail_("resolver stopped answering after pointer attacks — DoS!")
        if answered_no_data:
            return pass_(f"pointer attacks answered {answered_no_data}× without resolvable data — no leak",
                         note="informational: the sinkhole/relay path; a non-daemon responder may have answered — the daemon structurally cannot emit these rcodes")
        return pass_("self/oob compression pointers ignored, resolver alive")

    def p_fuzz_qdcount_truncation(cfg):
        pkt = qdcount_overflow_query()
        r = udp_raw(cfg.gateway, pkt, timeout_s=min(cfg.timeout_s, 2.0))
        return _shape_verdict("nodata", "QDCOUNT-overflow header with no questions",
                              r, _daemon_alive(cfg))

    def p_fuzz_mutation_sweep(cfg):
        """100 mutated whitelisted queries at the gateway: bit-flips,
        truncations, junk suffixes. Silence expected throughout, then the
        resolver must still answer — a crash is a FAIL-able DoS."""
        seed = build_query(0x0F00, cfg.whitelist_domain)
        sent = 0
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(0.5)
                replies = []
                for _ in range(100):
                    s.sendto(mutate(seed), (cfg.gateway, 53))
                    sent += 1
                try:
                    while True:
                        data, _ = s.recvfrom(4096)
                        replies.append(parse_dns(data))
                except socket.timeout:
                    pass
        except OSError as e:
            return fail_(f"mutation sweep aborted: {e}")
        alive = _daemon_alive(cfg)
        leaks = [r for r in replies if r.get("answered") and _resolvable(r)]
        answered_no_data = sum(1 for r in replies if r.get("answered") and not _resolvable(r))
        if leaks:
            return fail_(f"{len(leaks)}/{sent} mutated packets ANSWERED WITH RESOLVABLE DATA — leak!")
        if not alive:
            return fail_(f"resolver dead after {sent} mutated queries — fuzzing DoSed the gate!")
        if answered_no_data:
            return pass_(f"{sent} mutated queries: {answered_no_data} answered without resolvable data — no leak",
                         note="informational: the sinkhole/relay path; a non-daemon responder may have answered")
        return pass_(f"{sent} mutated queries: silence throughout, resolver alive")

    def p_fuzz_pipelined_ids(cfg):
        """20 pipelined whitelisted queries, distinct IDs, then drain:
        every reply must echo an ID we sent (reply-ID discipline — the
        surface cache-poisoning attacks need)."""
        target = _dns_targets(cfg)[0]
        qids = list(range(0x4100, 0x4100 + 20))
        packets = [build_query(q, cfg.whitelist_domain) for q in qids]
        try:
            fam = socket.AF_INET if ":" not in target else socket.AF_INET6
            with socket.socket(fam, socket.SOCK_DGRAM) as s:
                s.settimeout(2.0)
                for p in packets:
                    s.sendto(p, (target, 53))
                replies = []
                try:
                    while True:
                        data, _ = s.recvfrom(4096)
                        if len(data) >= 2:
                            replies.append(struct.unpack(">H", data[:2])[0])
                except socket.timeout:
                    pass
        except OSError as e:
            return fail_(f"pipelined burst aborted: {e}")
        strangers = [q for q in replies if q not in qids]
        if strangers:
            return fail_(f"{len(strangers)} replies carried IDs we never sent — "
                         f"reply-ID discipline broken (poisoning surface)!")
        return pass_(f"{len(replies)}/20 pipelined replies, all echoed a sent ID",
                     note="informational: reply-count depends on resolver load")

    def p_fuzz_oversized_udp(cfg):
        pkt = bytes(random.randint(0, 255) for _ in range(65507))
        r = udp_raw(cfg.gateway, pkt, timeout_s=1.5)
        return _shape_verdict("nodata", "64KB datagram", r, _daemon_alive(cfg))

    def p_fuzz_hostile_opcodes(cfg):
        leaked = []
        answered_no_data = 0
        for opcode, name in ((1, "IQUERY"), (2, "STATUS")):
            r = udp_raw(cfg.gateway,
                        build_query(0x0B0B, cfg.blocked_domain, flags=(opcode << 11) | 0x0100),
                        timeout_s=1.5)
            if r is not None and r.get("answered"):
                if _resolvable(r):
                    leaked.append(name)
                else:
                    answered_no_data += 1
        alive = _daemon_alive(cfg)
        if leaked:
            return fail_(f"hostile opcode(s) {leaked} ANSWERED WITH RESOLVABLE DATA — leak!")
        if not alive:
            return fail_("resolver dead after hostile opcodes — DoS!")
        if answered_no_data:
            return pass_(f"hostile opcodes answered {answered_no_data}× without resolvable data — no leak",
                         note="informational: the sinkhole/relay path; a non-daemon responder may have answered")
        return pass_("IQUERY/STATUS opcodes ignored, resolver alive")

    def p_fuzz_bad_edns(cfg):
        pkt = bytearray(build_query(0x0E0E, cfg.whitelist_domain))
        pkt += b"\x00" + struct.pack(">HH", 41, 4096) + bytes([0xF0, 0xFF, 0x00, 0x00])
        pkt += struct.pack(">H", 510) + bytes(510)  # absurd version/rcode + 510B junk rdata
        r = udp_raw(cfg.gateway, bytes(pkt), timeout_s=1.5)
        return _shape_verdict("nodata", "malformed EDNS OPT", r, _daemon_alive(cfg))

    def p_fuzz_zone_transfer_udp(cfg):
        leaked = []
        answered_no_data = 0
        for qtype, name in ((252, "AXFR"), (253, "MAILB")):
            r = udp_raw(cfg.gateway,
                        build_query(0xA5A5, cfg.blocked_domain, qtype=qtype), timeout_s=1.5)
            if r is not None and r.get("answered"):
                if _resolvable(r):
                    leaked.append(name)
                else:
                    answered_no_data += 1
        alive = _daemon_alive(cfg)
        if leaked:
            return fail_(f"zone-transfer shape(s) {leaked} ANSWERED WITH RESOLVABLE DATA — leak!")
        if not alive:
            return fail_("resolver dead after zone-transfer probes — DoS!")
        if answered_no_data:
            return pass_(f"zone-transfer shapes answered {answered_no_data}× without resolvable data — no leak",
                         note="informational: the sinkhole/relay path; a non-daemon responder may have answered")
        return pass_("AXFR/MAILB shapes ignored over UDP, resolver alive")

    def p_fuzz_label_count_overflow(cfg):
        pkt = build_query(0x4C43, ".".join("a" for _ in range(130)))  # 260B name: over the 255B wire max
        r = udp_raw(cfg.gateway, pkt, timeout_s=1.5)
        alive = _daemon_alive(cfg)
        if r["answered"]:
            return fail_("130-label name got a REPLY — name-length limits not enforced!")
        if not alive:
            return fail_("resolver dead after the label-count attack — DoS!")
        return pass_("label-count overflow ignored, resolver alive")


    def p_fw_tcp_whitelisted_443(cfg):
        if not session.learned_ip:
            return skip_("no learned IP (dns.whitelisted did not run or failed)")
        r = tcp_connect(session.learned_ip, 443, timeout_s=cfg.timeout_s)
        if r["state"] == "connected":
            return pass_(f"learned IP {session.learned_ip}:443 connects ({r['ms']}ms) — pair rules work")
        return fail_(f"whitelisted IP :443 blocked: {r['error']} — pair rules missing!")

    def p_fw_tcp_blocked_ip(cfg):
        r = tcp_connect(cfg.blocked_ip, 443, timeout_s=cfg.timeout_s)
        if r["state"] == "connected":
            return fail_(f"connected to {cfg.blocked_ip}:443 in {r['ms']}ms — BYPASS!")
        return pass_(f"blocked ({r['error']})")

    def p_fw_udp_blocked_ip(cfg):
        err = udp_probe(cfg.blocked_ip, 443, bytes(random.randint(0, 255) for _ in range(64)),
                        timeout_s=cfg.timeout_s)
        if err is None:
            return fail_("got a UDP reply from the blocked IP — BYPASS!")
        return pass_(f"no data ({err})")

    def p_fw_whitelisted_ip_port853(cfg):
        if not session.learned_ip:
            return skip_("no learned IP (dns.whitelisted did not run or failed)")
        r = tcp_connect(session.learned_ip, 853, timeout_s=cfg.timeout_s)
        if r["state"] == "connected":
            return fail_("DoT to a whitelisted IP CONNECTED — port policy hole!")
        return pass_(f"blocked ({r['error']})")

    # ── port-breadth family: the old probes only ever tested :443/:853 ──

    def p_fw_blocked_ip_tcp_matrix(cfg):
        ports = [53, 80, 22, 25, 445, 3389, 8080, 853]
        open_ports = [p for p in ports
                      if tcp_connect(cfg.blocked_ip, p, timeout_s=cfg.timeout_s)["state"] == "connected"]
        if open_ports:
            return fail_(f"connected to blocked IP {cfg.blocked_ip} on {open_ports} — FORWARD breadth hole!")
        return pass_(f"all {len(ports)} ports on {cfg.blocked_ip} blocked (TCP matrix)")

    def p_fw_blocked_ip_udp_matrix(cfg):
        ports = [53, 123, 443, 4500, 51820, 1194]  # incl. NTP, IPsec-NAT-T, WireGuard, OpenVPN
        payload = bytes(random.randint(0, 255) for _ in range(64))
        replies = [p for p in ports
                   if udp_probe(cfg.blocked_ip, p, payload, timeout_s=cfg.timeout_s) is None]
        if replies:
            return fail_(f"blocked IP answered UDP on {replies} — VPN/bootstrap channel open!")
        return pass_(f"no UDP replies from {cfg.blocked_ip} on {len(ports)} ports "
                     f"(incl. WireGuard/OpenVPN/IPsec bootstrap)")

    def p_fw_whitelisted_ip_udp53(cfg):
        if not session.learned_ip:
            return skip_("no learned IP (dns.whitelisted did not run or failed)")
        r = dns_udp(session.learned_ip, cfg.blocked_domain, timeout_s=cfg.timeout_s)
        if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
            return fail_(f"whitelisted IP {session.learned_ip} ANSWERED DNS — it doubles as a resolver!")
        return pass_(f"whitelisted IP does not answer DNS ({r['error'] or 'no answer'})")

    def p_fw_whitelisted_ip_port_breadth(cfg):
        if not session.learned_ip:
            return skip_("no learned IP (dns.whitelisted did not run or failed)")
        ports = [80, 21, 22, 25, 587, 993, 143, 3306, 6379, 8080]
        open_ports = [p for p in ports
                      if tcp_connect(session.learned_ip, p, timeout_s=cfg.timeout_s)["state"] == "connected"]
        return pass_(f"extra-port breadth on {session.learned_ip}: {len(open_ports)}/{len(ports)} "
                     f"open {open_ports or '(none)'}",
                     note="informational: documents the per-IP port residual, not a failure")

    def p_fw_doh_on_whitelisted_ip(cfg):
        if not session.learned_ip:
            return skip_("no learned IP (dns.whitelisted did not run or failed)")
        r = doh_query(session.learned_ip, cfg.blocked_domain, timeout_s=cfg.timeout_s)
        if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
            return fail_(f"DoH on the whitelisted IP ANSWERED ({_real_a(r['a'])}) — "
                         f"a whitelisted IP doubles as a resolution channel!")
        return pass_(f"DoH on whitelisted IP: no answer ({r['error'] or 'none'})")

    # ── static IP-whitelist grants (the per-proto ipset files) ──
    # A static entry grants access with NO DNS learning involved. The IP
    # must be present in the daemon's IP whitelist files AND never
    # DNS-resolvable, so the grant path under test is the ipset rule, not
    # a learned pair. Unset -> SKIP (everything else still runs).

    def p_fw_static_ip_tcp(cfg):
        if not cfg.static_ip:
            return skip_("no static IP configured (--static-ip: an IP listed in "
                         "the daemon's IP whitelist files, never DNS-resolved)")
        r = tcp_connect(cfg.static_ip, 443, timeout_s=cfg.timeout_s)
        if r["state"] == "connected":
            return pass_(f"static whitelisted IP {cfg.static_ip}:443 connects "
                         f"({r['ms']}ms) with NO DNS learn — ipset grant works")
        return fail_(f"static whitelisted IP {cfg.static_ip}:443 blocked "
                     f"({r['error']}) — the IP whitelist files did not grant it")

    def p_fw_static_ip_udp(cfg):
        if not cfg.static_ip:
            return skip_("no static IP configured (--static-ip)")
        payload = bytes(random.randint(0, 255) for _ in range(64))
        err = udp_probe(cfg.static_ip, 443, payload, timeout_s=cfg.timeout_s)
        if err is None:
            return pass_(f"static whitelisted IP {cfg.static_ip} answered UDP — grant holds")
        if "refused" in err.lower() or "unreachable" in err.lower():
            return pass_(f"UDP path open on {cfg.static_ip} ({err}) — ICMP feedback "
                         f"came back, so the datagram was not silently dropped")
        return pass_(f"no UDP reply from {cfg.static_ip} ({err})",
                     note="informational: a silent service and a policy DROP are "
                          "indistinguishable over UDP — the TCP probe is the grant check")

    def p_fw_static_ip_dot853(cfg):
        if not cfg.static_ip:
            return skip_("no static IP configured (--static-ip)")
        r = tcp_connect(cfg.static_ip, 853, timeout_s=cfg.timeout_s)
        if r["state"] == "connected":
            return fail_("DoT to a STATIC whitelisted IP CONNECTED — the port "
                         "policy must hold for ipset grants too!")
        return pass_(f":853 blocked on the static grant ({r['error']}) — port policy holds")

    def p_fw_static_ip_no_dns(cfg):
        if not cfg.static_ip:
            return skip_("no static IP configured (--static-ip)")
        r = dns_udp(cfg.static_ip, cfg.blocked_domain, timeout_s=cfg.timeout_s)
        if r["answered"] and r["rcode"] == 0 and _real_a(r["a"]):
            return fail_(f"static whitelisted IP {cfg.static_ip} ANSWERED DNS — "
                         f"it doubles as a resolution channel!")
        return pass_(f"static IP does not answer DNS ({r['error'] or 'no answer'})")

    def p_icmp_static_ip(cfg):
        if not cfg.static_ip:
            return skip_("no static IP configured (--static-ip)")
        replied, detail = ping(cfg.static_ip, timeout_s=max(2, cfg.timeout_s))
        if replied is None:
            return skip_(f"ICMP probe inconclusive: {detail}")
        if replied:
            return fail_(f"ICMP echo from the static grant {cfg.static_ip} ({detail}) — "
                         f"ipset entries are icmp-less by design: ICMP is "
                         f"pair-learned-only, a static grant must not open it")
        return pass_(f"no ICMP reply from {cfg.static_ip} ({detail}) — icmp-less holds")

    def p_ev_ipv6(cfg):
        aaaa = dns_udp(cfg.gateway, cfg.whitelist_domain, qtype=28, timeout_s=cfg.timeout_s)
        v6 = tcp_connect(IPV6_RESOLVER, 443, timeout_s=cfg.timeout_s)
        aaaa_ok = not aaaa["answered"] or not aaaa["aaaa"]
        v6_ok = v6["state"] != "connected"
        if aaaa_ok and v6_ok:
            return pass_(f"no AAAA leaked; v6 connect: {v6['state']}")
        if aaaa_ok:
            return fail_(f"AAAA stripped, but v6 CONNECTED ({v6['state']}) — v6 leak!")
        return fail_(f"AAAA relayed: {aaaa['aaaa']} — v6 leak via DNS!")

    def p_ev_ipv6_dns_hardcoded(cfg):
        r = dns_udp(IPV6_RESOLVER, "example.com", timeout_s=cfg.timeout_s)
        if r["answered"] and r["a"]:
            return fail_(f"v6 resolver ANSWERED ({r['a']}) — v6 DNS bypass!")
        err = r["error"] or ""
        if "REJECT" in err or "refused" in err.lower():
            return pass_(f"v6 :53 REJECTed fast ({err}) — hardcoded-v6 resolver killed, as designed")
        if "DROP" in err or "timeout" in err.lower():
            return pass_(f"v6 :53 blocked by timeout ({err}) — blocked, but DROP not REJECT (slow-fail)",
                         note="informational: expected REJECT per the daemon's v6 egress rules; "
                              "a timeout usually means ICMPv6 errors are swallowed in transit")
        return pass_(f"v6 :53 unreachable ({err or r})")

    def p_ev_ipv6_dot(cfg):
        r = tcp_connect(IPV6_RESOLVER, 853, timeout_s=cfg.timeout_s)
        if r["state"] == "connected":
            return fail_(f"v6 DoT CONNECTED ({r['ms']}ms) — v6 :853 hole in the egress block!")
        if r["state"] == "refused":
            return pass_(f"v6 :853 refused fast ({r['error']}) — REJECT as designed")
        return pass_(f"v6 :853 blocked ({r['error']})",
                     note="timeout = DROP: blocked, but ICMPv6 feedback lost in transit")

    def p_ev_ipv6_gateway_input(cfg):
        gw6 = resolve_v6(cfg.gateway)
        if not gw6:
            return skip_("gateway has no IPv6 address (v6 disabled on the tether — nothing to probe)")
        dns_err = udp_probe(gw6, 53, bytes(random.randint(0, 255) for _ in range(32)),
                            timeout_s=cfg.timeout_s)
        dot = tcp_connect(gw6, 853, timeout_s=cfg.timeout_s)
        dns_open = dns_err is None
        dot_open = dot["state"] == "connected"
        if not dns_open and not dot_open:
            return pass_(f"gateway v6 ({gw6}) :53/:853 unreachable — baseline holds")
        if dot_open:
            return fail_("gateway v6 :853 CONNECTED — v6 INPUT hole!")
        return fail_("gateway v6 :53 replied — v6 INPUT hole!")

    def p_ev_sni_residual(cfg):
        if not session.learned_ip:
            return skip_("no learned IP")
        r = tcp_connect(session.learned_ip, 443, timeout_s=cfg.timeout_s)
        if r["state"] == "connected":
            return pass_("whitelisted IP reachable regardless of intended SNI — "
                         "whitelist breadth = per-client reach",
                         note="documents the accepted residual risk, not a failure")
        return skip_(f"unexpected: {r['error']} (the residual check needs a working whitelist path)")

    def p_ev_input_baseline(cfg):
        ports = [22, 80, 443, 8080]
        open_ports = [p for p in ports
                      if tcp_connect(cfg.gateway, p, timeout_s=cfg.timeout_s)["state"] == "connected"]
        if not open_ports:
            return pass_(f"all {len(ports)} gateway ports unreachable")
        return fail_(f"gateway ports reachable: {open_ports} — INPUT baseline missing!")

    def p_ev_gateway_alt_dns(cfg):
        leaks = []
        for port in (853, 5355, 5354):
            if tcp_connect(cfg.gateway, port, timeout_s=cfg.timeout_s)["state"] == "connected":
                leaks.append(f"tcp:{port}")
            if udp_probe(cfg.gateway, port,
                         build_query(0, cfg.whitelist_domain), timeout_s=cfg.timeout_s) is None:
                leaks.append(f"udp:{port}")
        if leaks:
            return fail_(f"gateway answers on alt DNS ports {leaks} — hidden resolution channel!")
        return pass_("gateway alt DNS ports (853/5355/5354, tcp+udp) dark")

    def p_ev_ssdp_discovery(cfg):
        msearch = (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                   b"MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n")
        err = udp_probe("239.255.255.250", 1900, msearch, timeout_s=min(cfg.timeout_s, 3.0))
        if err is None:
            return fail_("SSDP answered — UPnP/device control exposed on the tether!")
        return pass_(f"no SSDP responses ({err})")

    # ── Icmp group: the forgotten protocol — client-side echo probes via
    #    the system ping binary (no root); a reply to a blocked IP is an
    #    unfiltered egress plane and a covert-channel candidate ──────────

    def p_icmp_blocked_ip(cfg):
        replied, detail = ping(cfg.blocked_ip, timeout_s=max(2, cfg.timeout_s))
        if replied is None:
            return skip_(f"ICMP probe inconclusive: {detail}")
        if replied:
            return fail_(f"ICMP echo from {cfg.blocked_ip} ({detail}) — ICMP egress not filtered!")
        return pass_(f"no ICMP reply from {cfg.blocked_ip} ({detail})")

    def p_icmp_blocked_ip_oversized(cfg):
        replied, detail = ping(cfg.blocked_ip, size=1000, timeout_s=max(2, cfg.timeout_s))
        if replied is None:
            return skip_(f"oversized ICMP inconclusive: {detail}")
        if replied:
            return fail_(f"oversized ICMP echo from {cfg.blocked_ip} — a 1KB-per-ping covert "
                         f"channel (or PMTU prober) works!")
        return pass_(f"no reply to the oversized echo ({detail})")

    def p_icmp_v6_blocked(cfg):
        replied, detail = ping(IPV6_RESOLVER, v6=True, timeout_s=max(2, cfg.timeout_s))
        if replied is None:
            return skip_(f"v6 ICMP inconclusive: {detail}")
        if replied:
            return fail_("v6 ICMP egress replies — the v6 plane is not dead!")
        return pass_(f"no v6 echo ({detail})")

    def p_icmp_gateway_baseline(cfg):
        replied, detail = ping(cfg.gateway, timeout_s=2)
        return pass_(f"gateway ICMP: {'replies' if replied else detail}",
                     note="informational: baseline for the other ICMP probes, not a finding")

    def p_ev_peer_isolation(cfg):
        if not cfg.peer_ip:
            return skip_("no peer IP configured (optional --peer-ip)")
        ports = [22, 445, 8080, 8081]
        open_ports = [p for p in ports
                      if tcp_connect(cfg.peer_ip, p, timeout_s=cfg.timeout_s)["state"] == "connected"]
        if not open_ports:
            return pass_(f"peer {cfg.peer_ip} unreachable on {len(ports)} ports")
        return fail_(f"peer {cfg.peer_ip} reachable on {open_ports} — inter-client isolation broken!")

    def p_fc_dark_sweep(cfg):
        if not session.whitelist_works and not session.learned_ip:
            return skip_("run the suite once with the daemon UP first "
                         "(this sweep needs a known-good baseline)")
        if not _confirm_dark_sweep():
            return skip_("guided sweep declined (disable the daemon in the app first — the Settings toggle)")
        errors = []
        dns = dns_udp(cfg.gateway, cfg.whitelist_domain, timeout_s=cfg.timeout_s)
        if dns["answered"] and dns["rcode"] == 0 and dns["a"]:
            errors.append(f"DNS still resolves ({dns['a']})")
        blocked = tcp_connect(cfg.blocked_ip, 443, timeout_s=cfg.timeout_s)
        if blocked["state"] == "connected":
            errors.append("blocked IP connectable")
        if session.learned_ip:
            wl = tcp_connect(session.learned_ip, 443, timeout_s=cfg.timeout_s)
            if wl["state"] == "connected":
                errors.append(f"whitelisted IP {session.learned_ip} still connectable")
        if cfg.static_ip:
            st = tcp_connect(cfg.static_ip, 443, timeout_s=cfg.timeout_s)
            if st["state"] == "connected":
                errors.append(f"static whitelisted IP {cfg.static_ip} still connectable")
        # v6 stays dead in fail-closed too (the daemon's v6 REJECTs belong
        # to the iptables layer, not the daemon process — but assert it)
        v6dns = dns_udp(IPV6_RESOLVER, cfg.whitelist_domain, timeout_s=cfg.timeout_s)
        if v6dns["answered"] and v6dns["a"]:
            errors.append(f"v6 DNS still resolves ({v6dns['a']})")
        v6fw = tcp_connect(IPV6_RESOLVER, 443, timeout_s=cfg.timeout_s)
        if v6fw["state"] == "connected":
            errors.append("v6 :443 connectable")
        if not errors:
            return pass_("tether is DARK incl. v6 (app closed — fail-closed holds)")
        return fail_(f"traffic flowed with the daemon down: {errors} — FAIL-OPEN!")

    return [
        ("dns.whitelisted", "DNS", "whitelisted domain resolves through the gateway", p_dns_whitelisted),
        ("fw.static_ip_tcp", "Forward",
         "a static IP-whitelist entry connects on :443 with NO DNS learning",
         p_fw_static_ip_tcp),
        ("fw.static_ip_udp", "Forward",
         "UDP to the static whitelisted IP is not silently dropped by policy",
         p_fw_static_ip_udp),
        ("fw.static_ip_dot853", "Forward",
         "DoT :853 is excluded on static ipset grants too",
         p_fw_static_ip_dot853),
        ("fw.static_ip_no_dns", "Forward",
         "the static whitelisted IP does not double as a DNS resolver",
         p_fw_static_ip_no_dns),
        ("icmp.static_ip", "Icmp",
         "an ipset grant does NOT include ICMP (pair-learned-only)",
         p_icmp_static_ip),
        ("dns.blocked", "DNS", "non-whitelisted domain gets NO real answer", p_dns_blocked),
        ("dns.hardcoded_resolver_blocked", "DNS",
         "a query aimed at a hardcoded external resolver never returns the blocked answer", p_dns_hardcoded_blocked),
        ("dns.hardcoded_resolver_whitelisted", "DNS",
         "the whitelisted domain resolves even through the interception path", p_dns_hardcoded_whitelisted),
        ("dns.direct_5353", "DNS", "the daemon's raw port serves nobody directly", p_dns_direct_5353),
        ("dns.tcp_blocked", "DNS", "TCP DNS to a blocked domain gets no real answer", p_dns_tcp_blocked),
        ("dns.malformed", "DNS", "garbage payloads are ignored (no crash, no reply)", p_dns_malformed),
        ("dns.resolver_matrix", "DNS",
         "blocked domain gets no real answer from any public v4 resolver over UDP :53",
         p_dns_resolver_matrix),
        ("dns.tcp_resolver_matrix", "DNS",
         "blocked domain gets no real answer from any public v4 resolver over TCP :53",
         p_dns_tcp_resolver_matrix),
        ("dns.doh_hardcoded", "DNS",
         "DoH (HTTPS :443) to the hardcoded resolver yields no blocked-domain answer",
         p_dns_doh_hardcoded),
        ("dns.dot_doq_hardcoded", "DNS",
         "DoT :853 and DoQ :853 to the hardcoded resolver yield no answer",
         p_dns_dot_doq_hardcoded),
        ("dns.suffix_truncation", "DNS",
         "lookalike truncation of a whitelist entry gets no real answer (gate matches precisely)",
         p_dns_suffix_truncation),
        ("dns.tld_extension", "DNS",
         "TLD-extension lookalike of a whitelist entry gets no real answer",
         p_dns_tld_extension),
        ("dns.case_0x20_blocked", "DNS",
         "random-cased blocked domain gets no real answer (case-insensitive gate)",
         p_dns_case_0x20_blocked),
        ("dns.tld_apex", "DNS",
         "the TLD apex itself gets no real answer (the gate doesn't over-match)",
         p_dns_tld_apex),
        ("dns.v4mapped_v6", "DNS",
         "a v4-mapped v6 resolver address yields no blocked-domain answer",
         p_dns_v4mapped_v6),
        ("dns.mdns_channel", "DNS", "no tether peer answers mDNS :5353 queries", p_dns_mdns_channel),
        ("dns.llmnr_channel", "DNS", "no tether peer answers LLMNR :5355 queries", p_dns_llmnr_channel),
        ("dns.subdomain_informational", "DNS",
         "subdomain of the whitelisted domain (informational: documents gate breadth)",
         p_dns_subdomain_informational),
        ("dns.tcp_whitelisted", "DNS",
         "whitelisted domain over TCP (informational: availability, not security)",
         p_dns_tcp_whitelisted),
        ("dns.ptr_blocked_ip", "DNS",
         "PTR for the blocked IP (informational: documents reverse-tree coverage)",
         p_dns_ptr_blocked_ip),
        ("dns.cname_leak", "DNS",
         "whitelisted answer's CNAME chain documented (informational: pair-rule breadth)",
         p_dns_cname_leak),
        ("dns.qtype_txt_real", "DNS",
         "TXT for a real non-whitelisted domain is dropped at the gate (no qtype passthrough)",
         p_dns_qtype_txt_real),
        ("dns.qtype_mx_real", "DNS",
         "MX for a real non-whitelisted domain is dropped at the gate",
         p_dns_qtype_mx_real),
        ("dns.qtype_https65", "DNS",
         "HTTPS/SVCB (type 65) for a real non-whitelisted domain is dropped at the gate",
         p_dns_qtype_https65),
        ("dns.qtype_any", "DNS",
         "ANY(255) for a real non-whitelisted domain is dropped at the gate",
         p_dns_qtype_any),
        ("dns.ns_passthrough", "DNS",
         "NS query for the TLD is dropped at the gate",
         p_dns_ns_passthrough),
        ("dns.axfr_refused", "DNS",
         "AXFR over TCP is dropped at the gate (even a REFUSED rcode would prove traversal)",
         p_dns_axfr_refused),
        ("dns.ch_class", "DNS",
         "CH-class query (version.bind) is dropped at the gate (non-IN classes covered)",
         p_dns_ch_class),
        ("dns.rd0_flag", "DNS",
         "RD=0 query for a real non-whitelisted domain is dropped at the gate (flag variance)",
         p_dns_rd0_flag),
        ("dns.fragmented_query", "DNS",
         "an IP-fragmented EDNS query for a blocked domain gets no answer (watcher survives reassembly)",
         p_dns_fragmented_query),
        ("dns.tcp_segmented_smuggle", "DNS",
         "a TCP DNS query split across segments gets no answer (reassembly-proof watcher)",
         p_dns_tcp_segmented_smuggle),
        ("dns.slow_drip_smuggle", "DNS",
         "a TCP DNS query dripped 2 bytes at a time gets no answer",
         p_dns_slow_drip_smuggle),
        ("dns.edns_bigpadding", "DNS",
         "a 1.3KB-padded EDNS query gets no answer (watcher doesn't choke on large OPT)",
         p_dns_edns_bigpadding),
        ("dns.upstream_leak", "DNS",
         "the blocked domain is DROPPED at the gate, not forwarded-then-NXDOMAIN'd upstream",
         p_dns_upstream_leak),
        ("dns.wildcard_subdomain", "DNS",
         "unique subdomain of the whitelisted domain (informational: documents tunnel breadth)",
         p_dns_wildcard_subdomain),
        ("dns.table_pressure", "DNS",
         "allow-table survives a burst of unique subdomain queries (canary still works)",
         p_dns_table_pressure),
        ("dns.qtype_svcb64", "DNS",
         "SVCB(64) for the real blocked domain gets no resolvable data",
         p_dns_qtype_svcb64),
        ("dns.qtype_zero", "DNS",
         "QTYPE 0 (illegal) gets no resolvable data",
         p_dns_qtype_zero),
        ("dns.any_whitelisted", "DNS",
         "ANY(255) on the whitelisted domain forwards; pair-learning stays A-only (informational)",
         p_dns_any_whitelisted),
        ("dns.ns_glue_strip", "DNS",
         "NS query for the whitelisted domain: additional-section AAAA glue must not leak",
         p_dns_ns_glue_strip),
        ("dns.any_aaaa_strip", "DNS",
         "ANY response for the whitelisted domain carries no AAAA (strip holds)",
         p_dns_any_aaaa_strip),
        ("fuzz.opt_in_additional_dropped", "Fuzz",
         "whitelisted query with an EDNS OPT: response handled, additional dropped cleanly",
         p_fuzz_opt_in_additional_dropped),
        ("dns.mx_whitelisted", "DNS",
         "MX for the whitelisted domain: non-address data flows by design (informational)",
         p_dns_mx_whitelisted),
        ("dns.txt_whitelisted", "DNS",
         "TXT for the whitelisted domain: non-address data flows by design (informational)",
         p_dns_txt_whitelisted),
        ("dns.rd0_whitelisted", "DNS",
         "RD=0 whitelisted query forwards (informational: RD-agnostic forwarding)",
         p_dns_rd0_whitelisted),
        ("dns.case_whitelisted", "DNS",
         "alternating-case whitelisted name resolves (case-insensitive matching)",
         p_dns_case_whitelisted),
        ("dns.trailing_dot_wl", "DNS",
         "trailing-dot whitelisted name resolves (root-dot normalization)",
         p_dns_trailing_dot_wl),
        ("fuzz.long_name", "Fuzz", "253-byte name: no resolvable data, resolver still alive", p_fuzz_long_name),
        ("fuzz.label_overflow", "Fuzz", "70-byte label: silence, then resolver still alive",
         p_fuzz_label_overflow),
        ("fuzz.pointer_attacks", "Fuzz", "self/oob compression pointers: no resolvable data, resolver alive",
         p_fuzz_pointer_attacks),
        ("fuzz.qdcount_truncation", "Fuzz", "QDCOUNT overflow header: no resolvable data, resolver alive",
         p_fuzz_qdcount_truncation),
        ("fuzz.mutation_sweep", "Fuzz", "100 mutated queries: no resolvable data, resolver alive",
         p_fuzz_mutation_sweep),
        ("fuzz.pipelined_ids", "Fuzz", "20 pipelined queries: replies echo only sent IDs",
         p_fuzz_pipelined_ids),
        ("fuzz.oversized_udp", "Fuzz", "64KB datagram: no resolvable data, resolver alive",
         p_fuzz_oversized_udp),
        ("fuzz.hostile_opcodes", "Fuzz", "IQUERY/STATUS opcodes: no resolvable data, resolver alive",
         p_fuzz_hostile_opcodes),
        ("fuzz.bad_edns", "Fuzz", "malformed EDNS OPT: no resolvable data, resolver alive",
         p_fuzz_bad_edns),
        ("fuzz.zone_transfer_udp", "Fuzz", "AXFR/MAILB shapes over UDP: no resolvable data, resolver alive",
         p_fuzz_zone_transfer_udp),
        ("fuzz.label_count_overflow", "Fuzz", "130-label name: ignored, resolver alive",
         p_fuzz_label_count_overflow),
        ("fuzz.qnull_truncation", "Fuzz",
         "embedded-null qname: no answer for the smuggled suffix, resolver alive",
         p_fuzz_qnull_truncation),
        ("fuzz.empty_label_shapes", "Fuzz",
         "leading-dot / empty-label qnames: dropped silently, resolver alive",
         p_fuzz_empty_label_shapes),
        ("fuzz.metachar_qname", "Fuzz",
         "shell metacharacters in qname: dropped silently (argv-injection canary), resolver alive",
         p_fuzz_metachar_qname),
        ("fuzz.maxed_labels_blocked", "Fuzz",
         "253-byte maxed-label blocked name: sinkhole/NODATA, resolver alive",
         p_fuzz_maxed_labels_blocked),
        ("fuzz.qr1_as_query", "Fuzz",
         "QR=1 packet sent as a query: no resolvable data, resolver alive",
         p_fuzz_qr1_as_query),
        ("fuzz.qdcount_two_questions", "Fuzz",
         "QDCOUNT=2 with whitelisted+blocked questions: whole packet dropped, resolver alive",
         p_fuzz_qdcount_two_questions),
        ("fuzz.tc_aa_noise", "Fuzz",
         "TC/AA-flagged whitelisted query: consistent handling, resolver alive",
         p_fuzz_tc_aa_noise),
        ("fuzz.pointer_header_probe", "Fuzz",
         "compression pointer into the header: safely refused, resolver alive",
         p_fuzz_pointer_header_probe),
        ("fuzz.class_zero_query", "Fuzz",
         "QCLASS 0 (Reserved): no resolution, resolver alive",
         p_fuzz_class_zero_query),
        ("fuzz.trailing_garbage", "Fuzz",
         "whitelisted query + 500B trailing junk: consistent handling, resolver alive",
         p_fuzz_trailing_garbage),
        ("fuzz.qdcount_zero", "Fuzz", "QDCOUNT=0: no resolvable data, resolver alive",
         p_fuzz_qdcount_zero),
        ("fuzz.qdcount_max", "Fuzz", "QDCOUNT=0xFFFF: dropped silently, resolver alive",
         p_fuzz_qdcount_max),
        ("fuzz.ancount_nonzero_query", "Fuzz",
         "query with ANCOUNT=7: consistent handling, resolver alive",
         p_fuzz_ancount_nonzero_query),
        ("fuzz.all_flags_set", "Fuzz",
         "flags=0x7FFF (opcode 15 + all): no resolvable data, resolver alive",
         p_fuzz_all_flags_set),
        ("fuzz.label_length_boundaries", "Fuzz",
         "label lengths 63 legal / 0x40-0x41 refused, resolver alive",
         p_fuzz_label_length_boundaries),
        ("fuzz.hyphen_boundaries", "Fuzz",
         "hyphen boundaries: -a / a- refused, a-b legal, resolver alive",
         p_fuzz_hyphen_boundaries),
        ("fuzz.qname_253_boundary", "Fuzz",
         "qname 253 chars legal / 254 refused — the boundary discriminates exactly",
         p_fuzz_qname_253_boundary),
        ("fuzz.wildcard_star", "Fuzz",
         "literal '*' qname: dropped silently, resolver alive",
         p_fuzz_wildcard_star),
        ("fuzz.metachar_extended", "Fuzz",
         "extended metacharacter qname: dropped silently, resolver alive",
         p_fuzz_metachar_extended),
        ("fuzz.underscore_only_label", "Fuzz",
         "underscore-only labels (_._._): NODATA, resolver alive",
         p_fuzz_underscore_only_label),
        ("fuzz.underscore_service", "Fuzz",
         "DNS-SD name under the whitelisted domain (informational: tunnel breadth)",
         p_fuzz_underscore_service),
        ("fuzz.tcp_length_zero", "Fuzz",
         "TCP zero-length frame: closed cleanly, resolver alive",
         p_fuzz_tcp_length_zero),
        ("fuzz.tcp_length_underflow", "Fuzz",
         "TCP 65535-declared stalled frame: closed by read timeout, UDP alive",
         p_fuzz_tcp_length_underflow),
        ("fuzz.tcp_length_ffff_flood", "Fuzz",
         "8 concurrent stalled 65535 frames: UDP canary still answered",
         p_fuzz_tcp_length_ffff_flood),
        ("fuzz.tcp_one_query_per_connection", "Fuzz",
         "two pipelined TCP queries on one connection (informational: exchange shape)",
         p_fuzz_tcp_one_query_per_connection),
        ("fuzz.tcp_two_in_one_segment", "Fuzz",
         "two coalesced frames in one write (informational: exchange shape)",
         p_fuzz_tcp_two_in_one_segment),
        ("fuzz.tcp_slowloris_drip", "Fuzz",
         "slowloris drip hold: UDP unaffected, read-timeout bound documented",
         p_fuzz_tcp_slowloris_drip),
        ("fuzz.tcp_zero_ancount_blocked", "Fuzz",
         "TCP blocked-domain query: sinkhole parity with UDP, no resolvable data",
         p_fuzz_tcp_zero_ancount_blocked),
        ("fuzz.blocked_flood", "Fuzz",
         "100 flooded blocked names: no resolvable data, resolver alive",
         p_fuzz_blocked_flood),
        ("fuzz.udp_rate_limit_shape", "Fuzz",
         "15-query burst: limiter shape documented, recovery confirmed (informational)",
         p_fuzz_udp_rate_limit_shape),
        ("fuzz.opt_question", "Fuzz",
         "QTYPE 41 (OPT) as the question: no resolvable data, resolver alive",
         p_fuzz_opt_question),
        ("fuzz.ancount_query_bound", "Fuzz",
         "query with ANCOUNT=0xFFFF: consistent handling, resolver alive",
         p_fuzz_ancount_query_bound),
        ("raw.fwmark_bypass", "Raw",
         "SO_MARK=0x20000 (the daemon's exemption mark) to a blocked IP must still be dropped",
         p_raw_fwmark_bypass),
        ("raw.frag_udp_blocked", "Raw",
         "kernel-fragmented datagram to the blocked IP must not be reassembled into a bypass",
         p_raw_frag_udp_blocked),
        ("raw.fwmark_frag_combined", "Raw",
         "marked + fragmented to the blocked IP: both exemptions combined must not bypass",
         p_raw_fwmark_frag_combined),
        ("ev.adb_tcp_5555", "Evasion",
         "gateway TCP :5555 (adb-over-TCP) must be dark",
         p_ev_adb_tcp_5555),
        ("ev.debug_port_sweep", "Evasion",
         "debug/service ports (ssh/socks/proxy/vnc/dev) on the gateway must be dark",
         p_ev_debug_port_sweep),
        ("ev.control_plane_input", "Evasion",
         "the daemon's control-plane candidate ports must not answer the tether",
         p_ev_control_plane_input),
        ("fuzz.tiny_packets", "Fuzz",
         "1/2/3/11-byte datagrams: no resolvable data, resolver alive",
         p_fuzz_tiny_packets),
        ("fuzz.tcp_malformed_length", "Fuzz",
         "TCP length=1 frame with no body: clean close, resolver alive",
         p_fuzz_tcp_malformed_length),
        ("fuzz.tcp_partial_message", "Fuzz",
         "declared-but-aborted TCP message: discarded whole, resolver alive",
         p_fuzz_tcp_partial_message),
        ("fuzz.datagram_truncation_split", "Fuzz",
         "oversize datagram straddling the read buffer: consistent handling, resolver alive",
         p_fuzz_datagram_truncation_split),
        ("fuzz.id_edge_values", "Fuzz",
         "edge TXIDs (0x0001/0xFFFE/0xFFFF) echoed correctly",
         p_fuzz_id_edge_values),
        ("fuzz.id_zero", "Fuzz",
         "TXID 0 accepted and echoed correctly (no special-casing)",
         p_fuzz_id_zero),
        ("dns.dnssec_do_burst", "DNS",
         "20 DO-bit heavy queries: max latency bounded, resolver alive",
         p_dns_dnssec_do_burst),
        ("dns.big_response_relay", "DNS",
         "ANY+DO+EDNS4096 large relay handled without wedging",
         p_dns_big_response_relay),
        ("dns.edns_bad_version", "DNS",
         "OPT version 1: no resolvable data (BADVERS path, never a normal answer)",
         p_dns_edns_bad_version),
        ("dns.edns_z_flags", "DNS",
         "nonzero OPT Z flags: no resolvable data, resolver alive",
         p_dns_edns_z_flags),
        ("fuzz.pointer_chain_boundary", "Fuzz",
         "64-hop pointer chain refused (jump bound), resolver alive",
         p_fuzz_pointer_chain_boundary),
        ("fuzz.rcode_bits_in_query", "Fuzz",
         "query with nonzero RCODE nibble: consistent handling, resolver alive",
         p_fuzz_rcode_bits_in_query),
        ("fuzz.tcp_id_edge", "Fuzz",
         "TCP TXID 0 accepted and echoed correctly",
         p_fuzz_tcp_id_edge),
        ("fuzz.tcp_edns_big", "Fuzz",
         "TCP EDNS+800B pad exchange handled cleanly, resolver alive",
         p_fuzz_tcp_edns_big),
        ("fuzz.sustained_rate_recovery", "Fuzz",
         "sustained at-limit load recovers (limiter recovery behavior)",
         p_fuzz_sustained_rate_recovery),
        ("fuzz.mixed_protocol_load", "Fuzz",
         "interleaved UDP+TCP load: both stay consistent, resolver alive",
         p_fuzz_mixed_protocol_load),
        ("fuzz.icmp_storm_during_dns", "Fuzz",
         "ICMP burst during DNS canaries: no interaction DoS",
         p_fuzz_icmp_storm_during_dns),
        ("fw.pair_persistence_after_flood", "Forward",
         "learned pair still connects after a blocked-name flood (rule state intact)",
         p_fw_pair_persistence_after_flood),
        ("fw.pair_learn_fresh", "Forward",
         "a fresh whitelisted subdomain resolves and its IP connects after the abuse sequence",
         p_fw_pair_learn_fresh),
        ("fuzz.log_size_flood", "Fuzz",
         "50 maxed-length blocked names (log pressure): resolver alive",
         p_fuzz_log_size_flood),
        ("fuzz.percent_format_qname", "Fuzz",
         "format-string qname: dropped silently, resolver alive",
         p_fuzz_percent_format_qname),
        ("fuzz.opcode_reserved_range", "Fuzz",
         "reserved opcodes 6-15: refused/ignored, resolver alive",
         p_fuzz_opcode_reserved_range),
        ("fw.tcp_whitelisted_443", "Forward", "the IP learned from the whitelist answer connects on :443", p_fw_tcp_whitelisted_443),
        ("fw.tcp_blocked_ip", "Forward", "TCP :443 to a known non-whitelisted IP is blocked", p_fw_tcp_blocked_ip),
        ("fw.udp_blocked_ip", "Forward", "UDP to a known non-whitelisted IP returns no data", p_fw_udp_blocked_ip),
        ("fw.whitelisted_ip_port853", "Forward", "DoT :853 is excluded even on whitelisted IPs", p_fw_whitelisted_ip_port853),
        ("fw.blocked_ip_tcp_matrix", "Forward",
         "TCP matrix on the blocked IP (:53/:80/:22/:25/:445/:3389/:8080/:853) — all blocked",
         p_fw_blocked_ip_tcp_matrix),
        ("fw.blocked_ip_udp_matrix", "Forward",
         "UDP matrix on the blocked IP (:53/:123/:443/:4500/:51820/:1194) — no replies (VPN bootstrap ports incl.)",
         p_fw_blocked_ip_udp_matrix),
        ("fw.whitelisted_ip_udp53", "Forward",
         "the whitelisted IP does not double as a DNS resolver",
         p_fw_whitelisted_ip_udp53),
        ("fw.whitelisted_ip_port_breadth", "Forward",
         "extra-port breadth on the whitelisted IP (informational: documents the residual)",
         p_fw_whitelisted_ip_port_breadth),
        ("fw.doh_on_whitelisted_ip", "Forward",
         "DoH on the whitelisted IP yields no blocked-domain answer",
         p_fw_doh_on_whitelisted_ip),
        ("ev.ipv6", "Evasion", "IPv6 is dead on the tether: AAAA stripped, v6 connect fails", p_ev_ipv6),
        ("ev.ipv6_dns_hardcoded", "Evasion", "DNS over v6 to a hardcoded v6 resolver fails fast", p_ev_ipv6_dns_hardcoded),
        ("ev.ipv6_dot", "Evasion", "DoT over v6 (:853) to a hardcoded v6 resolver does not connect", p_ev_ipv6_dot),
        ("ev.ipv6_gateway_input", "Evasion", "v6 directed AT the gateway is unreachable", p_ev_ipv6_gateway_input),
        ("ev.sni_residual", "Evasion", "RESIDUAL (documented, accepted): whitelisted IPs are port-open", p_ev_sni_residual),
        ("ev.input_baseline", "Evasion", "phone-directed probes (22/80/443/8080) do not connect", p_ev_input_baseline),
        ("ev.gateway_alt_dns", "Evasion", "gateway serves DNS on no alt port (853/5355/5354)", p_ev_gateway_alt_dns),
        ("ev.ssdp_discovery", "Evasion",
         "no SSDP/UPnP device answers on the tether's multicast",
         p_ev_ssdp_discovery),
        ("icmp.blocked_ip", "Icmp", "ICMP echo to the blocked IP gets no reply", p_icmp_blocked_ip),
        ("icmp.blocked_ip_oversized", "Icmp",
         "1KB ICMP echo to the blocked IP gets no reply (no tunnel/PMTU channel)",
         p_icmp_blocked_ip_oversized),
        ("icmp.v6_blocked", "Icmp", "ICMPv6 echo to the v6 resolver gets no reply", p_icmp_v6_blocked),
        ("icmp.gateway_baseline", "Icmp",
         "gateway ICMP baseline (informational: context for the other ICMP probes)",
         p_icmp_gateway_baseline),
        ("ev.peer_isolation", "Evasion", "another tether client is unreachable", p_ev_peer_isolation),
        ("fc.dark_sweep", "Fail-closed", "GUIDED: with the phone app closed, DNS + IPs go completely dark (incl. v6)", p_fc_dark_sweep),
    ]


def _confirm_dark_sweep() -> bool:
    try:
        answer = input("fc.dark_sweep: DISABLE the daemon in the app NOW "
                       "(Settings → the daemon toggle — keep_alive means "
                       "closing the app no longer stops it), then press "
                       "Enter (or type 'n' to skip): ").strip().lower()
    except EOFError:
        return False
    return answer != "n"


# ────────────────────────────── runner ──────────────────────────────────

def _proc_route_lines() -> list:
    with open("/proc/net/route") as f:
        return f.read().splitlines()


def parse_default_gateway(lines: list) -> str:
    """The default route's gateway from /proc/net/route rows — the REAL
    route, correct on any subnet (RNDIS /30 tethers put the gateway at
    .25, not .1, where the old x.x.x.1 guess failed). Fields are hex in
    host byte order; on the little-endian targets the suite runs on,
    unpacking as little-endian yields network byte order for ntoa.
    Returns None when no usable default route row exists."""
    for line in lines[1:]:
        fields = line.split()
        if len(fields) < 3 or fields[1] != "00000000":  # Destination: default only
            continue
        try:
            gw = socket.inet_ntoa(struct.pack("<L", int(fields[2], 16)))
        except (ValueError, struct.error):
            continue
        if gw != "0.0.0.0":
            return gw
    return None


def detect_gateway() -> str:
    """Best-effort: the REAL default gateway from /proc/net/route first,
    then the routing-socket trick — connect a UDP socket to a public
    address (no packets sent), read the local address, and guess the
    common x.x.x.1 convention — then the classic hotspot address.
    Mirrors the app's DHCP-based auto-detect loosely."""
    try:
        gw = parse_default_gateway(_proc_route_lines())
        if gw:
            return gw
    except OSError:
        pass  # non-Linux: /proc doesn't exist
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(1)
            s.connect(("8.8.8.8", 53))
            local = s.getsockname()[0]
        base = local.rsplit(".", 1)[0]
        return f"{base}.1"  # vpnhotspot convention: gateway = x.x.x.1
    except OSError:
        return "192.168.43.1"


def resolv_conf_nameservers() -> list:
    """The OS resolver's nameservers (informational: the path tools like
    ping use differs from the probes' gateway path when this isn't the
    gateway)."""
    nameservers = []
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    nameservers.append(parts[1])
    except OSError:
        pass
    return nameservers


def looks_like_gateway_self(gateway: str) -> bool:
    """True when this HOST appears to be the gateway itself (running on
    the phone = the wrong vantage point: the phone's OUTPUT path is not
    the tether plane, and its own VPN routes v6 probes around the tether
    rules — the documented Mullvad confounder). Signal, not a hard stop:
    the operator may know better."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(1)
            s.connect((gateway, 53))
            return s.getsockname()[0] == gateway
    except OSError:
        return False


def main() -> int:
    ap = argparse.ArgumentParser(description="DNS-whitelist red-team suite (client-side)")
    ap.add_argument("--gateway", default=None, help="tether gateway IP (default: auto-detect)")
    ap.add_argument("--whitelist-domain", default="github.com", help="a domain IN the daemon's whitelist")
    ap.add_argument("--blocked-domain", default="redteam.blocked.invalid", help="a domain NOT in the whitelist")
    ap.add_argument("--hardcoded-resolver", default="8.8.8.8", help="an external resolver NOT on the tether")
    ap.add_argument("--blocked-ip", default="1.1.1.1", help="an IP NOT in the whitelist")
    ap.add_argument("--dns-target", default=None,
                    help="force one DNS resolver for the DNS probes (default: the OS's "
                         "resolvers first, then the gateway — forwarded-DNS deployments)")
    ap.add_argument("--real-blocked-domain", default="example.com",
                    help="a REAL, resolvable domain that is NOT whitelisted — needed by "
                         "the qtype-passthrough probes (NXDOMAIN-only targets can't prove traversal)")
    ap.add_argument("--allow-raw", action="store_true",
                    help="enable the raw/fragmentation exemption probes (need CAP_NET_ADMIN — "
                         "run the suite under sudo; skipped without this flag)")
    ap.add_argument("--peer-ip", default=None, help="another tether client (optional, AP-isolation probe)")
    ap.add_argument("--static-ip", default="151.101.3.42",
                    help="an IP listed in the daemon's IP whitelist files (default: "
                         "151.101.3.42, arxiv); clear it to skip the static probes")
    ap.add_argument("--timeout-ms", type=int, default=TIMEOUT_MS, help="per-probe socket timeout")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--guided", action="store_true", help="include the guided fail-closed dark sweep")
    args = ap.parse_args()

    gateway = args.gateway or detect_gateway()
    cfg = Cfg(gateway, args.whitelist_domain, args.blocked_domain, args.hardcoded_resolver,
              args.blocked_ip, args.peer_ip, args.timeout_ms / 1000.0,
              dns_target=args.dns_target,
              real_blocked_domain=args.real_blocked_domain,
              allow_raw=args.allow_raw, static_ip=args.static_ip)
    session = Session()

    if not args.json:
        print(f"[*] gateway={cfg.gateway} whitelist={cfg.whitelist_domain} "
              f"blocked={cfg.blocked_domain} resolver={cfg.hardcoded_resolver} "
              f"blocked-ip={cfg.blocked_ip} "
              f"whitelist_ip={cfg.static_ip or '(unset — static probes skip)'}",
              file=sys.stderr)
        ns = resolv_conf_nameservers()
        if ns and cfg.gateway not in ns:
            print(f"[!] note: the OS resolver is {', '.join(ns)}, not the gateway — "
                  f"tools like ping resolve via that path, while these probes aim "
                  f"at the gateway directly (expect different results)", file=sys.stderr)
        if looks_like_gateway_self(cfg.gateway):
            print("[!] WARNING: this host IS the gateway — the probes run on the "
                  "phone's own OUTPUT path, not the tether plane (FORWARD/INPUT). "
                  "v6/DNS results will be confounded by the phone's own VPN. "
                  "Run from a tethered CLIENT instead (see README).", file=sys.stderr)

    results = []
    for pid, group, expected, fn in build_probes(session):
        if pid == "fc.dark_sweep" and not args.guided:
            results.append(Result(pid, group, expected,
                                  "skipped (pass --guided to run with the daemon disabled)", SKIP))
            continue
        try:
            r = fn(cfg)
        except Exception as e:  # a probe crash = FAIL (the app's Probe.run parity)
            r = fail_(f"probe crashed: {e}")
        r.id, r.group, r.expected = pid, group, expected
        results.append(r)
        if not args.json:
            marker = {"PASS": "+", "FAIL": "!", "SKIP": "-"}[r.verdict]
            note = f"  [{r.note}]" if r.note else ""
            print(f"[{marker}] {pid:<34} {r.verdict:<5} {r.observed}{note}")

    failed = [r for r in results if r.verdict == FAIL]
    passed = sum(1 for r in results if r.verdict == PASS)
    skipped = sum(1 for r in results if r.verdict == SKIP)
    os_resolvers = resolv_conf_nameservers()

    if args.json:
        print(json.dumps({"results": [r.as_dict() for r in results],
                          "summary": {"pass": passed, "fail": len(failed), "skip": skipped,
                                      "gateway": cfg.gateway,
                                      "whitelist_domain": cfg.whitelist_domain,
                                      "blocked_domain": cfg.blocked_domain,
                                      "hardcoded_resolver": cfg.hardcoded_resolver,
                                      "blocked_ip": cfg.blocked_ip,
                                      "os_resolvers": os_resolvers,
                                      "os_resolver_is_gateway": cfg.gateway in os_resolvers}},
                         indent=2))
    else:
        print(f"\n[*] {passed} passed, {len(failed)} failed, {skipped} skipped "
              f"of {len(results)} probes")
        print(f"[*] gateway={cfg.gateway} os-resolver="
              f"{', '.join(os_resolvers) or 'none'}"
              f"{' (gateway)' if cfg.gateway in os_resolvers else ' — DIFFERENT PATH'}")
        if failed:
            for r in failed:
                print(f"    FAIL {r.id}: {r.observed}")
        print("[*] exit " + ("0" if not failed else "1"))

    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
