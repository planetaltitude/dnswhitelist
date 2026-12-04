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
import json
import random
import socket
import struct
import sys
import time

TIMEOUT_MS = 5_000
IPV6_RESOLVER = "2606:4700:4700::1111"  # Cloudflare v6-only (no v4 on this name)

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


def parse_dns(buf: bytes) -> dict:
    """Parse a DNS reply into {answered, rcode, a, aaaa} — the app's
    DnsResult contract (a/aaaa lists of strings)."""
    if len(buf) < 12:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "error": "short reply"}
    rcode = buf[3] & 0x0F
    qd = struct.unpack(">H", buf[4:6])[0]
    an = struct.unpack(">H", buf[6:8])[0]
    o = 12
    try:
        for _ in range(qd):
            o = skip_name(buf, o)
            o += 4
    except IndexError:
        return {"answered": False, "rcode": rcode, "a": [], "aaaa": [], "error": "truncated question"}
    a, aaaa = [], []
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
            o = rdata + rdlen
        except (IndexError, struct.error):
            break
    return {"answered": True, "rcode": rcode, "a": a, "aaaa": aaaa, "error": None}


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
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "error": f"REJECT: {e}"}
    except socket.timeout:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [],
                "error": f"DROP: timeout after {int(timeout_s * 1000)}ms"}
    except OSError as e:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "error": str(e)}


def dns_tcp(server: str, name: str, timeout_s: float = 5.0, port: int = 53) -> dict:
    """One TCP DNS exchange (2-byte length prefix). Mirrors Probes.kt Dns.tcp."""
    try:
        qid = random.randint(0, 0xFFFF)
        packet = build_query(qid, name)
        with socket.create_connection((server, port), timeout=timeout_s) as s:
            s.settimeout(timeout_s)
            s.sendall(struct.pack(">H", len(packet)) + packet)
            hdr = s.recv(2)
            if len(hdr) < 2:
                return {"answered": False, "rcode": None, "a": [], "aaaa": [], "error": "empty TCP reply"}
            ln = struct.unpack(">H", hdr)[0]
            resp = b""
            while len(resp) < ln:
                chunk = s.recv(ln - len(resp))
                if not chunk:
                    break
                resp += chunk
            result = parse_dns(resp)
            result["error"] = None
            return result
    except ConnectionRefusedError as e:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "error": f"REJECT: {e}"}
    except socket.timeout:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [],
                "error": f"DROP: timeout after {int(timeout_s * 1000)}ms"}
    except OSError as e:
        return {"answered": False, "rcode": None, "a": [], "aaaa": [], "error": str(e)}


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
