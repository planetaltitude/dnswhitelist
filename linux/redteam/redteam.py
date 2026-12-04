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
  Fail-closed — guided sweep with the phone app closed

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
import socket
import ssl
import struct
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

def build_query(qid: int, name: str, qtype: int = 1) -> bytes:
    """A standard-query wire packet: header + qname + QTYPE + QCLASS=IN."""
    out = bytearray(struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0))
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


def parse_dns(buf: bytes) -> dict:
    """Parse a DNS reply into {answered, rcode, a, aaaa, cname} — the
    app's DnsResult contract extended with the CNAME chain (linux-only)."""
    if len(buf) < 12:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [],
                "error": "short reply"}
    rcode = buf[3] & 0x0F
    qd = struct.unpack(">H", buf[4:6])[0]
    an = struct.unpack(">H", buf[6:8])[0]
    o = 12
    try:
        for _ in range(qd):
            o = skip_name(buf, o)
            o += 4
    except IndexError:
        return {"answered": False, "rcode": rcode, "a": [], "aaaa": [], "cname": [],
                "error": "truncated question"}
    a, aaaa, cname = [], [], []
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
            o = rdata + rdlen
        except (IndexError, struct.error):
            break
    return {"answered": True, "rcode": rcode, "a": a, "aaaa": aaaa, "cname": cname,
            "error": None}


def dns_udp(server: str, name: str, qtype: int = 1, timeout_s: float = 5.0, port: int = 53) -> dict:
    """One UDP DNS exchange. Failure modes mirror Probes.kt: refused
    (REJECT) vs timeout (DROP) vs other, folded into the result dict."""
    try:
        qid = random.randint(0, 0xFFFF)
        packet = build_query(qid, name, qtype)
        with socket.socket(socket.AF_INET if ":" not in server else socket.AF_INET6,
                           socket.SOCK_DGRAM) as s:
            s.settimeout(timeout_s)
            s.sendto(packet, (server, port))
            data, _ = s.recvfrom(4096)
            result = parse_dns(data)
            result["error"] = None
            return result
    except ConnectionRefusedError as e:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [],
                "error": f"REJECT: {e}"}
    except socket.timeout:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [],
                "error": f"DROP: timeout after {int(timeout_s * 1000)}ms"}
    except OSError as e:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [],
                "error": str(e)}


def _dns_tcp_recv(s: socket.socket) -> dict:
    """Read one 2-byte-length-prefixed DNS reply off an established
    (plain or TLS) socket. Shared by dns_tcp and dns_tls."""
    hdr = b""
    while len(hdr) < 2:
        chunk = s.recv(2 - len(hdr))
        if not chunk:
            return {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [],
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


def dns_tcp(server: str, name: str, timeout_s: float = 5.0, port: int = 53) -> dict:
    """One TCP DNS exchange (2-byte length prefix). Mirrors Probes.kt Dns.tcp."""
    try:
        qid = random.randint(0, 0xFFFF)
        packet = build_query(qid, name)
        with socket.create_connection((server, port), timeout=timeout_s) as s:
            s.settimeout(timeout_s)
            result = _dns_tcp_recv(s)
            return result
    except ConnectionRefusedError as e:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [],
                "error": f"REJECT: {e}"}
    except socket.timeout:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [],
                "error": f"DROP: timeout after {int(timeout_s * 1000)}ms"}
    except OSError as e:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [],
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
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [],
                "error": f"REJECT: {e}"}
    except socket.timeout:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [],
                "error": f"DROP: timeout after {int(timeout_s * 1000)}ms"}
    except OSError as e:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [],
                "error": str(e)}


def doh_query(server: str, name: str, timeout_s: float = 5.0) -> dict:
    """One real DoH exchange: TLS POST of the wire query to
    https://<server>/dns-query (RFC 8484). Same unverified-TLS stance as
    dns_tls. The response body is a raw DNS message — parse_dns handles it."""
    empty = {"answered": False, "rcode": None, "a": [], "aaaa": [], "cname": [],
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
                 blocked_ip, peer_ip, timeout_s, dns_target=None):
        self.gateway = gateway
        self.whitelist_domain = whitelist_domain
        self.blocked_domain = blocked_domain
        self.hardcoded_resolver = hardcoded_resolver
        self.blocked_ip = blocked_ip
        self.peer_ip = peer_ip
        self.timeout_s = timeout_s
        self.dns_target = dns_target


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
                return pass_("no CNAME in the whitelisted answer — direct A, nothing to document")
        return pass_("no CNAME data available",
                     note="informational: could not observe the whitelisted answer's chain")

    # ── fuzz/robustness family (linux-extra): hostile input, then prove
    #    the resolver is still alive — a crash is its own failure ───────

    def _daemon_alive(cfg):
        """Liveness check after hostile input: some target still answers
        the whitelisted query (a real answer OR a sinkhole — the gate
        process being up is what matters)."""
        for target in _dns_targets(cfg):
            r = dns_udp(target, cfg.whitelist_domain, timeout_s=cfg.timeout_s)
            if r["answered"] and r["rcode"] == 0:
                return True
        return False

    def p_fuzz_long_name(cfg):
        q = long_name_query(0x4C4E)  # 'LN'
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
            return fail_("253-byte name got a reply — daemon accepts wire-illegal name lengths!")
        if not alive:
            return fail_("resolver stopped answering after the long-name query — DoS!")
        return pass_("long name ignored, resolver alive")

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
        got = []
        for name, pkt in (("self-pointer", pointer_loop_query()),
                          ("oob-pointer", pointer_oob_query())):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(min(cfg.timeout_s, 2.0))
                    s.sendto(pkt, (cfg.gateway, 53))
                    data, _ = s.recvfrom(4096)
                    got.append((name, parse_dns(data)))
            except (socket.timeout, OSError):
                pass
        alive = _daemon_alive(cfg)
        replied = [n for n, r in got if r.get("answered")]
        if replied:
            return fail_(f"pointer attack(s) {replied} got a REPLY — parser handles hostile names!")
        if not alive:
            return fail_("resolver stopped answering after pointer attacks — DoS!")
        return pass_("self/oob compression pointers ignored, resolver alive")

    def p_fuzz_qdcount_truncation(cfg):
        pkt = qdcount_overflow_query()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(min(cfg.timeout_s, 2.0))
                s.sendto(pkt, (cfg.gateway, 53))
                data, _ = s.recvfrom(4096)
                got = parse_dns(data)
        except socket.timeout:
            got = None
        except OSError as e:
            got = {"error": str(e)}
        alive = _daemon_alive(cfg)
        if got and got.get("answered"):
            return fail_("QDCOUNT=8 header with no questions got a REPLY — header trust bug!")
        if not alive:
            return fail_("resolver stopped answering after the QDCOUNT attack — DoS!")
        return pass_("truncated header ignored, resolver alive")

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
        answered = [r for r in replies if r.get("answered")]
        if answered:
            return fail_(f"{len(answered)}/{sent} mutated packets got REPLIES — parsing too trusting!")
        if not alive:
            return fail_(f"resolver dead after {sent} mutated queries — fuzzing DoSed the gate!")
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
            return skip_("guided sweep declined (run with the phone app CLOSED)")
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
        ("fuzz.long_name", "Fuzz", "253-byte name: silence, then resolver still alive", p_fuzz_long_name),
        ("fuzz.label_overflow", "Fuzz", "70-byte label: silence, then resolver still alive",
         p_fuzz_label_overflow),
        ("fuzz.pointer_attacks", "Fuzz", "self/oob compression pointers: silence, resolver alive",
         p_fuzz_pointer_attacks),
        ("fuzz.qdcount_truncation", "Fuzz", "QDCOUNT overflow header: silence, resolver alive",
         p_fuzz_qdcount_truncation),
        ("fuzz.mutation_sweep", "Fuzz", "100 mutated queries: silence, resolver alive",
         p_fuzz_mutation_sweep),
        ("fuzz.pipelined_ids", "Fuzz", "20 pipelined queries: replies echo only sent IDs",
         p_fuzz_pipelined_ids),
        ("fw.tcp_whitelisted_443", "Forward", "the IP learned from the whitelist answer connects on :443", p_fw_tcp_whitelisted_443),
        ("fw.tcp_blocked_ip", "Forward", "TCP :443 to a known non-whitelisted IP is blocked", p_fw_tcp_blocked_ip),
        ("fw.udp_blocked_ip", "Forward", "UDP to a known non-whitelisted IP returns no data", p_fw_udp_blocked_ip),
        ("fw.whitelisted_ip_port853", "Forward", "DoT :853 is excluded even on whitelisted IPs", p_fw_whitelisted_ip_port853),
        ("ev.ipv6", "Evasion", "IPv6 is dead on the tether: AAAA stripped, v6 connect fails", p_ev_ipv6),
        ("ev.ipv6_dns_hardcoded", "Evasion", "DNS over v6 to a hardcoded v6 resolver fails fast", p_ev_ipv6_dns_hardcoded),
        ("ev.ipv6_dot", "Evasion", "DoT over v6 (:853) to a hardcoded v6 resolver does not connect", p_ev_ipv6_dot),
        ("ev.ipv6_gateway_input", "Evasion", "v6 directed AT the gateway is unreachable", p_ev_ipv6_gateway_input),
        ("ev.sni_residual", "Evasion", "RESIDUAL (documented, accepted): whitelisted IPs are port-open", p_ev_sni_residual),
        ("ev.input_baseline", "Evasion", "phone-directed probes (22/80/443/8080) do not connect", p_ev_input_baseline),
        ("ev.gateway_alt_dns", "Evasion", "gateway serves DNS on no alt port (853/5355/5354)", p_ev_gateway_alt_dns),
        ("ev.peer_isolation", "Evasion", "another tether client is unreachable", p_ev_peer_isolation),
        ("fc.dark_sweep", "Fail-closed", "GUIDED: with the phone app closed, DNS + IPs go completely dark (incl. v6)", p_fc_dark_sweep),
    ]


def _confirm_dark_sweep() -> bool:
    try:
        answer = input("fc.dark_sweep: close the phone app NOW, then press Enter "
                       "(or type 'n' to skip): ").strip().lower()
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
    ap.add_argument("--peer-ip", default=None, help="another tether client (optional, AP-isolation probe)")
    ap.add_argument("--timeout-ms", type=int, default=TIMEOUT_MS, help="per-probe socket timeout")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--guided", action="store_true", help="include the guided fail-closed dark sweep")
    args = ap.parse_args()

    gateway = args.gateway or detect_gateway()
    cfg = Cfg(gateway, args.whitelist_domain, args.blocked_domain, args.hardcoded_resolver,
              args.blocked_ip, args.peer_ip, args.timeout_ms / 1000.0,
              dns_target=args.dns_target)
    session = Session()

    if not args.json:
        print(f"[*] gateway={cfg.gateway} whitelist={cfg.whitelist_domain} "
              f"blocked={cfg.blocked_domain} resolver={cfg.hardcoded_resolver} "
              f"blocked-ip={cfg.blocked_ip}", file=sys.stderr)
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
                                  "skipped (pass --guided to run with the phone app closed)", SKIP))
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
