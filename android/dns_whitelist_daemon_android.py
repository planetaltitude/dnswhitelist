#!/usr/bin/env python3
"""Android DNS whitelist daemon (Termux, rooted).

Replacement for dns_whitelist_daemon_hardened on Android, where scapy packet
capture is unavailable. Tethered clients' plaintext DNS (port 53) is NAT-
redirected to a local stdlib resolver. Queries for non-whitelisted domains are
answered with A 0.0.0.0 locally and never traverse the VPN tunnel; whitelisted
queries are forwarded to UPSTREAM_DNS (Mullvad in-tunnel resolver), their
responses parsed in-process, and iptables rules inserted for each
client <-> resolved IP pair — identical rule behavior to the hardened daemon.
"""

import argparse
import datetime
import errno
import ipaddress
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from dns_parser_utils import (
    TYPE_A,
    _read_name as _read_name_public,
    build_blocked_response,
    build_servfail,
    extract_valid_ips_from_wire,
    parse_query,
    strip_aaaa_answers,
)

CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")

# Per-proto allowed-port lists for whitelisted pairs (linux organization:
# tcp and udp lists may diverge — the linux daemon's history shows tcp
# 80,443,123,2000:65535 vs udp 443,2000:65535). Android: SSH (22) is
# tcp-only, so the udp list omits it.
ALLOWED_PORTS_TCP = "22,80,123,443,1025:65535"
ALLOWED_PORTS_UDP = "123,443,1025:65535"
UPSTREAM_TIMEOUT = 5.0
UPSTREAM_RETRIES = 2
WATCHDOG_INTERVAL = 10
# Android fwmark that bypasses the uid-range routing rules (ip rule 13000/14000
# send uid-0 OUTPUT into the VPN tunnel, which EPERMs tether-LAN destinations).
# 0x20000 clears those matches; routing then falls through to local_network /
# tether interface. Applied to client-facing REPLY sockets only — upstream
# queries must keep riding the tunnel to reach the in-tunnel resolver.
DEFAULT_REPLY_FWMARK = 0x20000
# NFLOG group the WHITELIST chain tail logs rejected packets to (rate-limited
# 5/min by the kernel). Android kernels have no xt_LOG, so these are visible
# only to a userspace netlink consumer — this daemon itself.
NFLOG_GROUP = 1
# per-rule payload capture bytes: without --nflog-size the kernel emits
# metadata-only frames (no NFULA_PAYLOAD) on this device and raw blocks
# cannot be parsed. 512 covers full headers + typical payloads.
NFLOG_SNAPLEN = 512
NETLINK_NETFILTER = 12
# NFNL_SUBSYS_ULOG << 8 | NFULNL_MSG_PACKET
NFULNL_MSG_PACKET = 0x0c00
# nfulnl message TLV types (attr headers are 2-byte len + 2-byte type)
NFULA_PREFIX = 1
NFULA_PAYLOAD = 9

REQUIRED_KEYS = (
    "TETHER_INTERFACES",
    "TETHER_SUBNETS",
    "PROXY_LISTEN_PORT",
    "UPSTREAM_DNS",
    "WHITELIST_FILE",
    "MAIN_CHAIN",
    "WHITELIST_CHAIN",
    "LOG_PREFIX",
    "LOG_FILE",
    "MAX_ENTRIES",
)


def load_config():
    import json
    with open(CONFIG_PATH, "r") as f:
        cfg = json.load(f).get("dns_whitelist_daemon_android", {})
    missing = [key for key in REQUIRED_KEYS if key not in cfg]
    if missing:
        raise SystemExit(f"config missing keys: {', '.join(missing)}")
    errors = _validate_config(cfg)
    if errors:
        raise SystemExit("config invalid:\n  " + "\n  ".join(errors))
    return cfg


def _validate_config(cfg):
    """Fail fast with named-key errors instead of a bare ValueError deep in
    startup (MAX_ENTRIES/PROXY_LISTEN_PORT/etc. were int()-parsed lazily;
    TETHER_SUBNETS feeds _gateway_from_subnet and the iptables rules)."""
    errors = []

    def _int(key, lo, hi):
        if key not in cfg:
            return None
        try:
            value = int(cfg[key])
        except (ValueError, TypeError):
            errors.append(f"{key}: not an integer ({cfg[key]!r})")
            return None
        if not (lo <= value <= hi):
            errors.append(f"{key}: {value} out of range [{lo}, {hi}]")
        return value

    _int("PROXY_LISTEN_PORT", 1, 65535)
    _int("MAX_ENTRIES", 1, 1000000)
    _int("RATE_LIMIT_QPS", 0, 10000)
    _int("RATE_LIMIT_BURST", 1, 10000)
    _int("MAX_TCP_CLIENTS", 1, 4096)

    if cfg.get("HELPER_MODE") and not cfg.get("HELPER_SOCKET"):
        errors.append("HELPER_MODE: HELPER_SOCKET required (unix socket "
                      "path of the root helper)")

    ifaces = cfg.get("TETHER_INTERFACES")
    if not isinstance(ifaces, list) or not ifaces or \
            not all(isinstance(i, str) and i.replace("-", "").isalnum()
                    for i in ifaces):
        errors.append("TETHER_INTERFACES: must be a non-empty list of "
                      "interface names (letters/digits/hyphen only)")

    subnets = cfg.get("TETHER_SUBNETS")
    if not isinstance(subnets, list) or not subnets or \
            not isinstance(cfg.get("TETHER_INTERFACES"), list) or \
            len(subnets) != len(ifaces):
        errors.append("TETHER_SUBNETS: must be a list parallel to "
                      "TETHER_INTERFACES (one interface address per iface)")
    else:
        import ipaddress as _ip
        for s in subnets:
            try:
                _ip.ip_network(s, strict=False)
            except ValueError:
                errors.append(f"TETHER_SUBNETS: not a valid network ({s!r})")
            # gateway derivation strips the prefix: entries must be the
            # interface address form, not the network address
            try:
                ip, prefix = s.split("/")
                if _ip.IPv4Address(ip) != _ip.ip_network(s, strict=False).network_address:
                    pass  # interface address != network address: correct form
            except ValueError:
                pass

    upstream = cfg.get("UPSTREAM_DNS")
    if not valid_ipv4(upstream):
        errors.append(f"UPSTREAM_DNS: not a valid IPv4 address ({upstream!r})")

    for chain_key in ("MAIN_CHAIN", "WHITELIST_CHAIN"):
        name = cfg.get(chain_key, "")
        if not name.replace("-", "").replace("_", "").isalnum():
            errors.append(f"{chain_key}: must be alphanumeric/underscore/hyphen")
    return errors


def sanitize_log_message(msg, max_length=512):
    """Return a single-line, size-bounded log message."""
    text = str(msg)
    text = " ".join(text.split())
    if len(text) > max_length:
        text = text[: max_length - 3] + "..."
    return text


def make_logger(log_file):
    def log(msg):
        ts = datetime.datetime.now().strftime("%b %d %H:%M:%S")
        line = f"{ts} {sanitize_log_message(msg)}"
        print(line, flush=True)
        with open(log_file, "a") as f:
            f.write(line + "\n")
    return log


def domain_in_whitelist(domain, whitelist_domains):
    """Suffix match: exact or subdomain of a whitelisted base (case-insensitive)."""
    domain = domain.lower()
    return any(domain == base or domain.endswith("." + base) for base in whitelist_domains)


# Hostname grammar (RFC 1123): letters, digits, hyphen, dot. DNS wire labels
# may contain arbitrary bytes; anything outside this set must never reach the
# logs (log poisoning -> firewall bypass via extract_ip_whitelist regex) or
# the firewall (iptables argv injection).
QNAME_ALLOWED = set("abcdefghijklmnopqrstuvwxyz0123456789.-_")  # keep underscore (DNS SD)


def qname_is_safe(qname):
    """True if qname contains only hostname characters and sane lengths."""
    if not qname or len(qname) > 253:
        return False
    if not set(qname) <= QNAME_ALLOWED:
        return False
    if ".." in qname or qname.startswith("."):
        return False
    for label in qname.split("."):
        if len(label) > 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
    return True


def valid_ipv4(value):
    """Strict dotted-quad check for anything entering an iptables command."""
    try:
        return str(ipaddress.IPv4Address(value)) == str(value)
    except (ipaddress.AddressValueError, ValueError):
        return False


def valid_ipv4_or_cidr(value):
    """Single IP or CIDR network (the linux IP-list files are named
    whitelist_cidrs — CIDR entries expected). Normalizes to the exact
    string iptables expects (iptables accepts both host and CIDR forms)."""
    try:
        return str(ipaddress.ip_network(value, strict=False))
    except (ipaddress.AddressValueError, ValueError):
        return False


def load_ip_list_file(path, log=None):
    """Load a per-proto IP whitelist file (linux organization: udp/ and
    tcp/ whitelist_cidrs; android: flat per-proto files). Every entry is
    validated as an IP or CIDR — the file gates firewall rule insertion.
    Invalid entries are skipped and logged. Returns a set of normalized
    networks."""
    if not os.path.isfile(path):
        return set()
    with open(path, "r") as f:
        raw = [line.strip() for line in f
               if line.strip() and not line.strip().startswith("#")]
    nets = set()
    for entry in raw:
        normalized = valid_ipv4_or_cidr(entry)
        if normalized:
            nets.add(normalized)
        elif log:
            log(f"[!] skipping invalid IP whitelist entry: "
                f"{sanitize_log_message(entry, 128)}")
    return nets


def response_matches_query(response, query_id, query_bytes):
    """Response must echo the query ID and the question section verbatim."""
    try:
        if len(response) < 12:
            return False
        if struct.unpack_from("!H", response, 0)[0] != query_id:
            return False
        if not struct.unpack_from("!H", response, 2)[0] & 0x8000:
            return False  # not a response
        qdcount = struct.unpack_from("!H", response, 4)[0]
        if qdcount != 1:
            return False
        # locate end of question in the query
        offset = 12
        while query_bytes[offset] != 0:
            offset += query_bytes[offset] + 1
        query_question_end = offset + 5
        # locate end of question in the response (compressed names allowed)
        name, offset = _read_name_public(response, 12)
        if name is None:
            return False
        response_question = response[12:offset + 4]
        return response_question == query_bytes[12:query_question_end]
    except (IndexError, struct.error):
        return False


def load_whitelist_file(path, log=None):
    """Load whitelist domains. Every entry is validated with qname_is_safe()
    (the file is a trust boundary: it feeds domain_in_whitelist which gates
    rule insertion, and the app writes it in the APK phase). Invalid entries
    are skipped and logged — never silently trusted."""
    if not os.path.isfile(path):
        return set()
    with open(path, "r") as f:
        raw = [line.strip().lower() for line in f
               if line.strip() and not line.strip().startswith("#")]
    domains = set()
    for entry in raw:
        entry = entry.rstrip(".")
        if qname_is_safe(entry):
            domains.add(entry)
        elif log:
            log(f"[!] skipping invalid whitelist entry: "
                f"{sanitize_log_message(entry, 128)}")
    return domains


def _iptables_cmd(ipv6=False):
    # -w: wait for the xtables lock instead of failing when AFWall/vpnhotspot
    # hold it (observed on-device as 'Another app is currently holding the
    # xtables lock').
    if ipv6:
        return ["ip6tables", "-w", "5"]
    return ["iptables", "-w", "5"]


# === HELPER_MODE: privileged ops delegated to a root helper (APK_SCOPE 2.1)
#
# The helper channel is a unix stream socket at HELPER_SOCKET; framing and
# the argv grammar live in helper_protocol.py (shared with the helper —
# the APK's Kotlin helper implements the same protocol). The daemon
# self-checks every outgoing iptables argv before sending (builder-bug
# backstop); the helper re-validates and refuses anything outside the
# grammar (raw argv is never executed blindly).

def _helper_selfcheck(argv, family):
    """Daemon-side grammar check before sending (cheap backstop)."""
    try:
        import helper_protocol
    except ImportError:
        return True  # protocol module absent: helper refuses invalid anyway
    return helper_protocol.validate_iptables_argv(argv, family)[0]


class HelperClient:
    """Client for the root helper. Requests are serialized (one at a time —
    iptables ordering matters and the channel is one stream); concurrent
    callers block on the lock. Retries connect once: the helper may be
    restarting."""

    def __init__(self, sock_path, log):
        self.path = sock_path
        self.log = log
        self.lock = threading.Lock()
        self._conn = None
        self._id = 0

    def _connect(self):
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.settimeout(30.0)
        conn.connect(self.path)
        self._conn = conn
        return conn

    def _request(self, payload, fds=()):
        with self.lock:
            try:
                if self._conn is None:
                    self._connect()
                return self._request_once(payload, fds)
            except (OSError, socket.timeout):
                # stale channel: reconnect once
                self._close()
                try:
                    self._connect()
                    return self._request_once(payload, fds)
                except (OSError, socket.timeout) as e:
                    self._close()
                    raise ConnectionError(f"helper unreachable: {e}")

    def _request_once(self, payload, fds):
        import helper_protocol as hp
        self._id += 1
        payload["id"] = self._id
        frame = hp.encode_frame(payload)
        if fds:
            socket.send_fds(self._conn, [frame], fds)
        else:
            self._conn.sendall(frame)
        # recvmsg: fd-passing replies ride SCM_RIGHTS ancillary data
        data, ancdata, _flags, _addr = self._conn.recvmsg(4096, 4096)
        buf = data
        inherited = []
        for level, ctype, cmsg_data in ancdata:
            if level == socket.SOL_SOCKET and ctype == socket.SCM_RIGHTS:
                fds_n = len(cmsg_data) // 4
                inherited = list(struct.unpack(f"{fds_n}i", cmsg_data))
        obj, consumed = hp.decode_frame(buf)
        if obj is None:
            raise ConnectionError("short helper reply")
        if obj.get("id") != self._id:
            raise ConnectionError("helper reply id mismatch")
        if inherited:
            obj["_fds"] = inherited
        if "error" in obj:
            raise ConnectionError(f"helper error: {obj['error']}")
        return obj

    def _close(self):
        if self._conn is not None:
            try:
                self._conn.close()
            except OSError:
                pass
            self._conn = None

    def ipt(self, family, argv, capture=False):
        """One iptables mutation/query. Returns rc; stdout on capture."""
        if not _helper_selfcheck(argv, family):
            self.log(f"[!] Refusing to send malformed argv to helper: {argv!r}")
            return 1
        try:
            r = self._request({"op": "ipt", "family": family, "argv": argv,
                               "capture": capture})
        except ConnectionError as e:
            self.log(f"[!] helper ipt failed: {e}")
            return 1
        if capture and "stdout" in r:
            return r
        return r.get("rc", 1)

    def make_udp_listener(self, port, mark):
        """Ask the helper to create+bind+mark the UDP listener; adopt the
        returned fd. Returns a socket or None."""
        try:
            r = self._request({"op": "mksock_udp", "port": port,
                               "mark": mark})
        except (ConnectionError, OSError) as e:
            self.log(f"[!] helper mksock_udp failed: {e}")
            return None
        fds = r.get("_fds") or []
        if not fds:
            return None
        return socket.socket(fileno=fds[0])

    def nflog_socket(self, group):
        """Adopt the helper's NFLOG netlink socket. Returns a socket or None."""
        try:
            r = self._request({"op": "nflogfd", "group": group})
        except (ConnectionError, OSError) as e:
            self.log(f"[!] helper nflogfd failed: {e}")
            return None
        fds = r.get("_fds") or []
        if not fds:
            return None
        return socket.socket(fileno=fds[0])

    def mark_socket(self, sock, mark):
        """Pass an existing socket's fd to the helper for SO_MARK."""
        try:
            r = self._request({"op": "markfd", "mark": mark},
                              fds=[sock.fileno()])
        except (ConnectionError, OSError) as e:
            self.log(f"[!] helper markfd failed: {e}")
            return False
        return bool(r.get("ok"))

    def close(self):
        with self.lock:
            self._close()


def build_ipv6_block_commands(cfg):
    """IPv6 is not supported for tethered clients: no resolver answers AAAA
    (stripped), so any v6 reachability is a bypass of the IPv4 whitelist.
    REJECT DNS/DoT egress (kills hardcoded-v6 resolvers fast, with errors
    instead of silent timeouts) and REJECT all forwarded v6 from tether
    interfaces. Rules never match if v6 is unrouted, so this is safe either
    way. Returns (family, args) tuples: family "v4" -> iptables, "v6" ->
    ip6tables."""
    cmds = []
    for iface in cfg["TETHER_INTERFACES"]:
        # v6 egress: block DNS and DoT so hardcoded-v6 resolvers fail fast
        for proto, port in (("udp", "53"), ("tcp", "53"), ("tcp", "853"), ("udp", "853")):
            cmds.append(("v6", ["-C", "OUTPUT", "-o", iface, "-p", proto, "--dport", port, "-j", "REJECT"]))
            cmds.append(("v6", ["-I", "OUTPUT", "1", "-o", iface, "-p", proto, "--dport", port, "-j", "REJECT"]))
        # v6 forwarding: REJECT everything leaving a tether client via v6
        # (ipv6-icmp included; errors are informative, DROP hides faults)
        for proto in ("udp", "tcp", "icmp", "ipv6-icmp", "sctp"):
            cmds.append(("v6", ["-C", "FORWARD", "-i", iface, "-p", proto, "-j", "REJECT"]))
            cmds.append(("v6", ["-I", "FORWARD", "1", "-i", iface, "-p", proto, "-j", "REJECT"]))
    return cmds


def build_ipv6_teardown_commands(cfg):
    cmds = []
    for iface in cfg["TETHER_INTERFACES"]:
        for proto, port in (("udp", "53"), ("tcp", "53"), ("tcp", "853"), ("udp", "853")):
            cmds.append(("v6", ["-D", "OUTPUT", "-o", iface, "-p", proto, "--dport", port, "-j", "REJECT"]))
        for proto in ("udp", "tcp", "icmp", "ipv6-icmp", "sctp"):
            cmds.append(("v6", ["-D", "FORWARD", "-i", iface, "-p", proto, "-j", "REJECT"]))
    return cmds



def _cmd_op(cmd):
    """Return the operation token (-C/-I/-A/-D/-N/-F) from an iptables argv,
    skipping leading -t table flags."""
    for token in cmd:
        if token in ("-C", "-I", "-A", "-D", "-N", "-F"):
            return token
    return "?"


def build_inbound_baseline_commands(cfg):
    """Tether-INPUT baseline. All rules insert at INPUT 1, so the LAST
    emitted rule for an iface ends up topmost: emit DROP tails first, then
    the DHCP hole (emitted after these, stacks above the hole; the
    ctstate-DNAT resolver-delivery ACCEPTs from build_input_rules stack
    above the hole too). Protocol-agnostic rules — no conntrack (DNS
    replies egress via OUTPUT; nothing legitimate runs on the phone for
    tether clients to hold connections to):
      v4: DROP everything on the iface (NFLOG'd: pings, port scans and
          other phone-directed traffic never reach FORWARD and would be
          invisible otherwise), plus a DHCP hole above it (vpnhotspot's
          dnsmasq)
      v6: unconditional DROP, same NFLOG'd pattern (no holes — tether
          clients have no legitimate v6 path to the phone: AAAA stripped,
          v6 transit REJECTed in FORWARD)
    Our rules sit above the afwall-input jump, so tether INPUT is
    deterministic regardless of AFWall config drift."""
    cmds = []
    for iface in cfg["TETHER_INTERFACES"]:
        # INPUT DROP with its own rate-limited NFLOG: inbound-only drops
        # (pings, port scans to the phone) never reach FORWARD, so without
        # this they are invisible. Emission order per iface is DROP, NFLOG,
        # DHCP: -I 1 puts the last-emitted topmost, so the final stack is
        # DHCP > NFLOG > DROP (mirrors the WHITELIST tail: log then drop).
        for family in ("v4", "v6"):
            cmds.append((family, ["-C", "INPUT", "-i", iface, "-j", "DROP"]))
            cmds.append((family, ["-I", "INPUT", "1", "-i", iface, "-j", "DROP"]))
            cmds.append((family, ["-C", "INPUT", "-i", iface, "-m", "limit",
                                  "--limit", "5/min", "--limit-burst", "5",
                                  "-j", "NFLOG", "--nflog-size", str(NFLOG_SNAPLEN), "--nflog-group", "1"]))
            cmds.append((family, ["-I", "INPUT", "1", "-i", iface, "-m", "limit",
                                  "--limit", "5/min", "--limit-burst", "5",
                                  "-j", "NFLOG", "--nflog-size", str(NFLOG_SNAPLEN), "--nflog-group", "1"]))
        cmds.append(("v4", ["-C", "INPUT", "-i", iface, "-p", "udp",
                            "--sport", "68", "--dport", "67", "-j", "ACCEPT"]))
        cmds.append(("v4", ["-I", "INPUT", "1", "-i", iface, "-p", "udp",
                            "--sport", "68", "--dport", "67", "-j", "ACCEPT"]))
    return cmds


def build_inbound_baseline_teardown_commands(cfg):
    """Exact inverses of build_inbound_baseline_commands. Legacy per-subnet
    :listen-port ACCEPTs and per-proto DROPs are also deleted (older runs)."""
    cmds = []
    port = str(cfg["PROXY_LISTEN_PORT"])
    for iface in cfg["TETHER_INTERFACES"]:
        for family in ("v4", "v6"):
            cmds.append((family, ["-D", "INPUT", "-i", iface, "-j", "DROP"]))
            cmds.append((family, ["-D", "INPUT", "-i", iface, "-m", "limit",
                                  "--limit", "5/min", "--limit-burst", "5",
                                  "-j", "NFLOG", "--nflog-size", str(NFLOG_SNAPLEN), "--nflog-group", "1"]))
        cmds.append(("v4", ["-D", "INPUT", "-i", iface, "-p", "udp",
                            "--sport", "68", "--dport", "67", "-j", "ACCEPT"]))
        for proto in ("udp", "tcp"):
            for subnet in cfg["TETHER_SUBNETS"]:
                cmds.append(("v4", ["-D", "INPUT", "-i", iface, "-s", subnet,
                                    "-p", proto, "--dport", port, "-j", "ACCEPT"]))
    return cmds


def build_input_rules(cfg):
    """Conntrack-scoped ACCEPTs for the resolver port on tether interfaces —
    the DELIVERY PATH for REDIRECTed traffic: nat REDIRECT rewrites client
    :53 to <tether-ip>:listen-port, and the rewritten packet then traverses
    INPUT, where the tether-INPUT baseline DROP would eat it without an
    exception (observed live 2026-10-26: removing the ACCEPTs broke all :53
    resolution — 'Raw block: client -> tether-ip' in the journal).

    Scoping by --ctstate DNAT instead of source subnet: only packets whose
    conntrack entry carries the DNAT transformation (i.e. packets that went
    through our REDIRECT) are accepted. A tether client querying the listen
    port directly is plain NEW (no NAT) — matches nothing here, gets dropped
    by the baseline DROP and logged as a raw block. No subnet terms, so the
    delivery path survives vpnhotspot re-subnetting (TETHER_SUBNETS drift)."""
    cmds = []
    port = str(cfg["PROXY_LISTEN_PORT"])
    for iface in cfg["TETHER_INTERFACES"]:
        for proto in ("udp", "tcp"):
            cmds.append(("v4", ["-C", "INPUT", "-i", iface,
                                "-m", "conntrack", "--ctstate", "DNAT",
                                "-p", proto, "--dport", port, "-j", "ACCEPT"]))
            cmds.append(("v4", ["-I", "INPUT", "1", "-i", iface,
                                "-m", "conntrack", "--ctstate", "DNAT",
                                "-p", proto, "--dport", port, "-j", "ACCEPT"]))
    return cmds


def build_iptables_commands(cfg):
    """All iptables invocations as argv lists (no execution). Order matters."""
    cmds = []
    subnets = cfg["TETHER_SUBNETS"]
    main_chain = cfg["MAIN_CHAIN"]
    chain = cfg["WHITELIST_CHAIN"]
    interfaces = cfg["TETHER_INTERFACES"]

    for iface in interfaces:
        for proto in ("udp", "tcp"):
            cmds.append(["-t", "nat", "-C", "PREROUTING", "-i", iface,
                         "-p", proto, "--dport", "53", "-j", "REDIRECT",
                         "--to-ports", str(cfg["PROXY_LISTEN_PORT"])])
            cmds.append(["-t", "nat", "-I", "PREROUTING", "1", "-i", iface,
                         "-p", proto, "--dport", "53", "-j", "REDIRECT",
                         "--to-ports", str(cfg["PROXY_LISTEN_PORT"])])

    cmds.append(["-N", chain])
    cmds.append(["-F", chain])
    cmds.append(["-C", main_chain, "-j", chain])
    cmds.append(["-I", main_chain, "1", "-j", chain])

    tagged = [("v4", c) for c in cmds]

    # Raw-table non-gateway DNS drops: emitted FIRST. The raw table precedes
    # conntrack in the kernel pipeline, so these DROPs (pre-tagged tuples,
    # see build_resolver_destination_rules) execute before any conntrack
    # entry is created for the packet.
    tagged.extend(build_resolver_destination_rules(cfg))

    # Tether-INPUT baseline: inserted BEFORE the :5353 ACCEPTs so that
    # ACCEPTs (later -I INPUT 1) stack above the baseline DROP tail.
    # These builders return pre-tagged (family, argv) tuples.
    tagged.extend(build_inbound_baseline_commands(cfg))
    tagged.extend(build_input_rules(cfg))

    # AFWall REJECTs uid-0 LAN egress in its per-uid chains (no RETURN for
    # root): daemon reply sockets run as root and need to egress to tether
    # clients. -C/-I pairs re-assert after every AFWall reload (watchdog).
    for afwall_chain in cfg.get("AFWALL_RETURN_CHAINS", []):
        tagged.append(("v4", ["-C", afwall_chain, "-m", "owner", "--uid-owner", "0", "-j", "RETURN"]))
        tagged.append(("v4", ["-I", afwall_chain, "1", "-m", "owner", "--uid-owner", "0", "-j", "RETURN"]))

    for subnet in subnets:
        # intra-subnet DNS and replies (-C + -A pairs; -C lets the watchdog
        # skip adds when the rule already exists)
        for rule in (
            ["-s", subnet, "-d", subnet, "-p", "udp", "--dport", "53", "-j", "ACCEPT"],
            ["-d", subnet, "-p", "udp", "--sport", "53", "-j", "ACCEPT"],
        ):
            tagged.append(("v4", ["-C", chain] + rule))
            tagged.append(("v4", ["-A", chain] + rule))
        # DoT from hardcoded-IP resolvers (8.8.8.8:853 etc.) is rejected here,
        # ABOVE the chain tail: without its own NFLOG these blocks would be
        # invisible (same rate limit as the tail; dedup happens in the
        # consumer)
        for proto in ("tcp", "udp"):
            tagged.append(("v4", ["-C", chain, "-s", subnet, "-p", proto,
                                  "--dport", "853", "-m", "limit",
                                  "--limit", "5/min", "--limit-burst", "5",
                                  "-j", "NFLOG", "--nflog-size", str(NFLOG_SNAPLEN), "--nflog-group", "1"]))
            tagged.append(("v4", ["-A", chain, "-s", subnet, "-p", proto,
                                  "--dport", "853", "-m", "limit",
                                  "--limit", "5/min", "--limit-burst", "5",
                                  "-j", "NFLOG", "--nflog-size", str(NFLOG_SNAPLEN), "--nflog-group", "1"]))
            tagged.append(("v4", ["-C", chain, "-s", subnet, "-p", proto,
                                  "--dport", "853", "-j", "REJECT"]))
            tagged.append(("v4", ["-A", chain, "-s", subnet, "-p", proto,
                                  "--dport", "853", "-j", "REJECT"]))

    for rule in (
        ["-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
        ["-m", "limit", "--limit", "5/min", "--limit-burst", "5",
         "-j", "NFLOG", "--nflog-size", str(NFLOG_SNAPLEN), "--nflog-group", "1"],
        ["-j", "REJECT"],
    ):
        tagged.append(("v4", ["-C", chain] + rule))
        tagged.append(("v4", ["-A", chain] + rule))
    tagged.extend(build_ipv6_block_commands(cfg))
    return tagged


def build_pair_commands(cfg, client_ip, resolved_ip):
    """allow_pair rule set. Per-proto port lists (linux organization):
    tcp specs use ALLOWED_PORTS_TCP, udp specs use ALLOWED_PORTS_UDP."""
    chain = cfg["WHITELIST_CHAIN"]
    cmds = []
    for spec in (
        ("-s", client_ip, "-d", resolved_ip, "-p", "tcp", "-m", "multiport", "--dports", ALLOWED_PORTS_TCP, "-j", "ACCEPT"),
        ("-s", resolved_ip, "-d", client_ip, "-p", "tcp", "-m", "multiport", "--sports", ALLOWED_PORTS_TCP, "-j", "ACCEPT"),
        ("-s", client_ip, "-d", resolved_ip, "-p", "udp", "-m", "multiport", "--dports", ALLOWED_PORTS_UDP, "-j", "ACCEPT"),
        ("-s", resolved_ip, "-d", client_ip, "-p", "udp", "-m", "multiport", "--sports", ALLOWED_PORTS_UDP, "-j", "ACCEPT"),
        ("-s", client_ip, "-d", resolved_ip, "-p", "icmp", "-j", "ACCEPT"),
        ("-s", resolved_ip, "-d", client_ip, "-p", "icmp", "-j", "ACCEPT"),
    ):
        cmds.append(["-I", chain] + list(spec))
    return cmds


def build_ipset_commands(cfg, network, proto):
    """Permanent IP-whitelist rules for one network, scoped to one protocol
    (linux organization: udp/ and tcp/ whitelist_cidrs are independent
    lists — an entry in the tcp file never creates udp rules). Mirrors the
    pair rule shape (same per-proto port lists + icmp-less: ICMP is pair-
    learned only; an IP-set entry is a deliberate access grant)."""
    chain = cfg["WHITELIST_CHAIN"]
    ports = ALLOWED_PORTS_TCP if proto == "tcp" else ALLOWED_PORTS_UDP
    cmds = []
    for spec in (
        ("-s", network, "-p", proto, "-m", "multiport", "--dports", ports, "-j", "ACCEPT"),
        ("-p", proto, "-m", "multiport", "--sports", ports, "-d", network, "-j", "ACCEPT"),
    ):
        cmds.append(["-I", chain] + list(spec))
    return cmds


def _prerouting_dns_owner(list_rules, proxy_port):
    """Given `iptables -t nat -S PREROUTING` output lines, return True if the
    FIRST port-53 rule for EVERY tether interface is our REDIRECT.
    vpnhotspot inserts its own per-client DNAT above ours when it (re)starts;
    if it lands above ours on any interface, per-client attribution is lost.

    Per-iface semantics are load-bearing: an early version returned on the
    first matching rule overall, so a displaced eth0 was invisible whenever
    wlan1 was owned (observed live: tether clients on eth0 silently resolved
    through vpnhotspot's forwarder instead of this daemon)."""
    port = str(proxy_port)
    ifaces = ("wlan1", "eth0")
    first_rule = {}  # iface -> first port-53 rule seen, in chain order
    for line in list_rules:
        if "--dport 53" not in line:
            continue
        for iface in ifaces:
            if iface not in first_rule and f"-i {iface}" in line:
                first_rule[iface] = line
        if len(first_rule) == len(ifaces):
            break
    if not first_rule:
        return True  # no dns rules at all: nothing displaced (adds happen elsewhere)
    for iface in ifaces:
        rule = first_rule.get(iface)
        if rule is None:
            return True  # iface has no dns rules: nothing to displace yet
        if "REDIRECT" not in rule or f"--to-ports {port}" not in rule:
            return False  # something else (vpnhotspot DNAT) sits above ours
    return True


def _gateway_from_subnet(subnet):
    """TETHER_SUBNETS entries are the tether interface ADDRESSES with prefix
    length ("10.231.221.198/24" — the DHCP gateway clients resolve through).
    Extract the gateway address. Config note: entries in network-address
    form ("10.231.221.0/24") would yield the wrong gateway — keep the
    interface-address form."""
    return subnet.split("/")[0]


def build_resolver_destination_rules(cfg):
    """Drop non-gateway :53 queries from tether clients in the RAW table,
    BEFORE conntrack: raw precedes conntrack in the kernel pipeline, so a
    dropped packet never creates a conntrack entry and can never contribute
    to reply-tuple conflicts.

    Why: ChromeOS-style clients query several resolvers in parallel
    (gateway + 8.8.8.8/8.8.4.4 — observed via conntrack). Our REDIRECT is
    destination-agnostic, so every leg gets DNAT-transformed to the same
    <tether-ip>:listen-port, and the entries' reply tuples collide —
    consistent client timeouts. Dropping the non-gateway legs pre-conntrack
    leaves one conntrack namespace per query, exactly like the Android
    clients that never exhibited the problem. Non-gateway DNS is simply a
    subset of IP blocking (same philosophy, one layer earlier); it stays
    visible via the rate-limited NFLOG.

    Applies to udp AND tcp (ChromeOS also emits TCP DNS). NFLOG is
    non-terminating: logged, then dropped by the next rule. -C-gated for
    watchdog idempotence."""
    cmds = []
    for iface, subnet in zip(cfg["TETHER_INTERFACES"], cfg["TETHER_SUBNETS"]):
        gw = _gateway_from_subnet(subnet)
        for proto in ("udp", "tcp"):
            base = ["-i", iface, "-p", proto, "--dport", "53",
                    "!", "-d", gw]
            cmds.append(("v4", ["-t", "raw", "-C", "PREROUTING"] + base + [
                "-m", "limit", "--limit", "5/min", "--limit-burst", "5",
                "-j", "NFLOG", "--nflog-size", str(NFLOG_SNAPLEN),
                "--nflog-group", "1"]))
            cmds.append(("v4", ["-t", "raw", "-I", "PREROUTING", "1"] + base + [
                "-m", "limit", "--limit", "5/min", "--limit-burst", "5",
                "-j", "NFLOG", "--nflog-size", str(NFLOG_SNAPLEN),
                "--nflog-group", "1"]))
            cmds.append(("v4", ["-t", "raw", "-C", "PREROUTING"] + base + [
                "-j", "DROP"]))
            cmds.append(("v4", ["-t", "raw", "-I", "PREROUTING", "1"] + base + [
                "-j", "DROP"]))
    return cmds


def build_duplicate_purge_commands(cfg, snapshot_forward="", snapshot_input="",
                                   snapshot_prerouting="", snapshot_v6_forward="",
                                   snapshot_v6_input="", snapshot_raw=""):
    """Crash-residue fallback: delete duplicated copies of OUR rules from
    SHARED chains (FORWARD/INPUT/PREROUTING). Happy path runs none of these
    — a clean teardown removes everything; this only fires when -S shows
    more than one copy of a managed rule (bug/kill -9 residue).

    Safety: every spec is daemon-unique by construction (exact target +
    match set); a wildcard like `-j DROP` with no iface would risk matching
    foreign rules and is deliberately absent. Callers pass `iptables -S`
    snapshots; duplicates = lines beyond the first occurrence.

    Deletes are exact: one -D per duplicate copy found in the snapshot (the
    first occurrence is kept)."""
    cmds = []

    def _dup_lines(snapshot, match):
        """Yield duplicate copies of an IDENTICAL rule line (first occurrence
        kept). Shape-exact: `iptables -S` output is canonical, so identical
        rules serialize identically — but rules that merely share the
        predicate while differing in iface/spec are DISTINCT rules (two
        tether ifaces each carry one INPUT DROP), never residue of each
        other."""
        for line, n in Counter(
                l for l in snapshot.splitlines() if match(l)).items():
            for _ in range(n - 1):
                yield line

    # FORWARD jump duplicates — one exact -D per duplicate copy (snapshot-
    # driven: we know precisely how many extra copies exist)
    jump_pred = lambda l: "-j " + cfg["WHITELIST_CHAIN"] in l and l.startswith("-A ")
    for line in _dup_lines(snapshot_forward, jump_pred):
        cmds.append(("v4", ["-D"] + line.split()[1:]))  # "-A FORWARD ..." -> "-D FORWARD ..."
    # nat REDIRECT duplicates (exact --to-ports match; vpnhotspot DNAT never matches)
    red_pred = lambda l: "REDIRECT" in l and "--to-ports" in l and l.startswith("-A ")
    for line in _dup_lines(snapshot_prerouting, red_pred):
        cmds.append(("v4", ["-t", "nat", "-D"] + line.split()[1:]))
    # INPUT duplicates (v4+v6): daemon-unique bare DROPs/NFLOGs and the
    # ctstate-DNAT delivery ACCEPTs on tether ifaces (the conntrack match +
    # listen port make the ACCEPT shape daemon-unique; foreign subnets or
    # other ports never match)
    for family, snap in (("v4", snapshot_input), ("v6", snapshot_v6_input)):
        for line in _dup_lines(snap, lambda l: "-j DROP" in l and "-i " in l):
            cmds.append((family, ["-D"] + line.split()[1:]))
        port = str(cfg["PROXY_LISTEN_PORT"])
        for line in _dup_lines(snap, lambda l: "--ctstate DNAT" in l
                               and f"--dport {port}" in l and "-j ACCEPT" in l):
            cmds.append((family, ["-D"] + line.split()[1:]))
    # raw-table non-gateway DNS drops: duplicate copies of the ! -d gateway
    # NFLOG/DROP shapes. Predicate includes the negation + port-53 so foreign
    # raw rules (e.g. other tools' NFLOG users) never match.
    for line in _dup_lines(snapshot_raw, lambda l: "--dport 53" in l
                           and "! -d" in l and ("-j DROP" in l or "-j NFLOG" in l)):
        cmds.append(("v4", ["-t", "raw", "-D"] + line.split()[1:]))
    return cmds


def build_teardown_commands(cfg):
    """Shared-chain teardown: everything EXCEPT the WHITELIST chain contents.

    WHITELIST is daemon-private (-N WHITELIST; no foreign chain jumps to it),
    so its contents (base rules, per-pair ACCEPTs, tail) are removed with
    -F + -X in teardown_firewall — O(1) regardless of pair count. Every rule
    here is an EXACT daemon-unique spec: never matches an AFWall or
    vpnhotspot rule (theirs carry different targets or extra match specs)."""
    cmds = []
    for idx, iface in enumerate(cfg["TETHER_INTERFACES"]):
        for proto in ("udp", "tcp"):
            cmds.append(("v4", ["-t", "nat", "-D", "PREROUTING", "-i", iface,
                                "-p", proto, "--dport", "53", "-j", "REDIRECT",
                                "--to-ports", str(cfg["PROXY_LISTEN_PORT"])]))
        # raw-table non-gateway DNS drops (NFLOG + DROP shapes).
        # BOUNDS-CHECKED, not indexed: an autodetect config
        # (TETHER_SUBNETS empty) crashed here (IndexError) — the Rust
        # port found this via its --check gate. In production resolve
        # keeps the lists parallel, so the guard never skips a live
        # rule; a subnet-less iface simply has no non-gateway drop
        # (no gateway → no shape).
        if idx >= len(cfg["TETHER_SUBNETS"]):
            continue
        gw = _gateway_from_subnet(cfg["TETHER_SUBNETS"][idx])
        for proto in ("udp", "tcp"):
            base = ["-D", "PREROUTING", "-i", iface, "-p", proto,
                    "--dport", "53", "!", "-d", gw]
            cmds.append(("v4", ["-t", "raw"] + base + ["-m", "limit", "--limit", "5/min",
                                       "--limit-burst", "5",
                                       "-j", "NFLOG", "--nflog-size", str(NFLOG_SNAPLEN),
                                       "--nflog-group", "1"]))
            cmds.append(("v4", ["-t", "raw"] + base + ["-j", "DROP"]))
    # Remove the jump (bounded extra -D's sweep legacy duplicates; the -C
    # -gated first delete lives in teardown_firewall). The flush-and-delete
    # of the chain itself happens in teardown_firewall.
    for _ in range(2):
        cmds.append(("v4", ["-D", cfg["MAIN_CHAIN"], "-j", cfg["WHITELIST_CHAIN"]]))
    # AFWall uid-0 RETURN rule: OUR rule inside THEIR chain — exactly one
    # exact-spec delete (never a loop; their own uid-0 rules carry port
    # specs and cannot match this bare form).
    for afwall_chain in cfg.get("AFWALL_RETURN_CHAINS", []):
        cmds.append(("v4", ["-D", afwall_chain, "-m", "owner", "--uid-owner", "0", "-j", "RETURN"]))
    # INPUT baseline teardown: DROPs + their NFLOGs, DHCP hole, ctstate-DNAT
    # delivery ACCEPTs, legacy per-subnet ACCEPTs, and the legacy per-proto
    # :5353 DROP tails from older runs
    port = str(cfg["PROXY_LISTEN_PORT"])
    for iface in cfg["TETHER_INTERFACES"]:
        for family in ("v4", "v6"):
            cmds.append((family, ["-D", "INPUT", "-i", iface, "-j", "DROP"]))
            cmds.append((family, ["-D", "INPUT", "-i", iface, "-m", "limit",
                                  "--limit", "5/min", "--limit-burst", "5",
                                  "-j", "NFLOG", "--nflog-size", str(NFLOG_SNAPLEN), "--nflog-group", "1"]))
        cmds.append(("v4", ["-D", "INPUT", "-i", iface, "-p", "udp",
                            "--sport", "68", "--dport", "67", "-j", "ACCEPT"]))
        # ctstate-DNAT delivery ACCEPTs (current shape) + legacy per-subnet
        # ACCEPTs and per-proto DROPs from older runs
        for proto in ("udp", "tcp"):
            cmds.append(("v4", ["-D", "INPUT", "-i", iface,
                                "-m", "conntrack", "--ctstate", "DNAT",
                                "-p", proto, "--dport", port, "-j", "ACCEPT"]))
            for subnet in cfg["TETHER_SUBNETS"]:
                cmds.append(("v4", ["-D", "INPUT", "-i", iface, "-s", subnet,
                                    "-p", proto, "--dport", port, "-j", "ACCEPT"]))
            cmds.append(("v4", ["-D", "INPUT", "-i", iface, "-p", proto,
                                "--dport", port, "-j", "DROP"]))
    cmds.extend(build_ipv6_teardown_commands(cfg))
    return cmds


# Rule shapes permitted inside the daemon-private WHITELIST chain. Anything
# else found in -S output means a foreign rule landed in "our" chain (bug):
# skip the -F flush and fall back to exact per-rule deletes.
def _whitelisted_chain_rule(line, cfg):
    """True when an `iptables -S WHITELIST` line matches a rule shape we
    generate. Tolerates kernel -S normalizations observed on-device:
    - REJECT emitted with `--reject-with icmp-port-unreachable` suffix
    - `--limit-burst 5` dropped (kernel default)
    - `-m udp/tcp` match-module suffix added
    - conntrack states reordered (RELATED,ESTABLISHED)
    Foreign detection: targets/modules we never emit are rejected outright."""
    s = " ".join(line.split())
    if s.startswith("-P ") or s.startswith("-N "):
        return True
    if not (s.startswith("-A ") or s.startswith("-I ")):
        return False
    body = s.split(None, 2)[2]  # strip "-A WHITELIST"
    # foreign targets/match modules we never emit
    for foreign in ("-j LOG", "--log-prefix", "-j DNAT", "-j SNAT",
                    "-j MARK", "-m mark", "-j RETURN"):
        if foreign in body:
            return False
    # normalize: strip the reject-with suffix, unify conntrack order
    body = body.replace(" --reject-with icmp-port-unreachable", "")
    body = body.replace("--ctstate RELATED,ESTABLISHED", "--ctstate ESTABLISHED,RELATED")
    # tail rules
    if body == "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT":
        return True
    if body == "-m limit --limit 5/min -j NFLOG --nflog-group 1" or \
            body == "-m limit --limit 5/min -j NFLOG --nflog-size 512 --nflog-group 1" or \
            body == "-m limit --limit 5/min --limit-burst 5 -j NFLOG --nflog-group 1" or \
            body == "-m limit --limit 5/min --limit-burst 5 -j NFLOG --nflog-size 512 --nflog-group 1":
        return True
    if body == "-j REJECT":
        return True
    # intra-subnet DNS ACCEPT / DNS reply ACCEPT (-m udp suffix tolerated)
    if ("-p udp" in body and "--dport 53" in body
            and body.endswith("-j ACCEPT") and "-m multiport" not in body):
        return True
    if "-p udp" in body and "--sport 53" in body and body.endswith("-j ACCEPT"):
        return True
    # 853 NFLOG / REJECT per subnet
    if "--dport 853" in body and (body.endswith("-j REJECT")
                                  or body.endswith("-j NFLOG --nflog-group 1")
                                  or body.endswith("-j NFLOG --nflog-size 512 --nflog-group 1")):
        return True
    # per-pair ACCEPTs: multiport with a per-proto port list, or icmp
    if body.endswith("-j ACCEPT"):
        if "-m multiport" in body and (ALLOWED_PORTS_TCP in body
                                       or ALLOWED_PORTS_UDP in body):
            return True
        if "-p icmp" in body and "-s" in body and "-d" in body:
            return True
    return False


class Iptables:
    """Runs iptables; falls back to su -c when direct invocation fails.

    Failure memoization: a command signature that failed is logged in full
    (with stderr excerpt) once; subsequent failures of the same signature are
    silent so the watchdog cannot spam the log."""
    IGNORABLE_STDERR = (
        "Chain already exists",          # -N on restart (idempotence)
        "Test",                          # placeholder removed below
    )

    def __init__(self, log, check_only=False, helper=None):
        self.log = log
        self.check_only = check_only
        self.helper = helper  # HelperClient when HELPER_MODE, else None
        self._use_su = None  # None = unknown
        self._failed_once = set()

    def _base(self):
        if self._use_su:
            return ["su", "-c"]
        return []

    def _run_via_helper(self, family, args):
        """HELPER_MODE path: the helper validates + runs the argv."""
        r = self.helper.ipt(family, args, capture=False)
        if r == 0:
            self._failed_once.discard((family, tuple(args)))
            return True
        if isinstance(r, dict):
            stderr_excerpt = (r.get("stderr") or "").strip().splitlines()
            stderr_excerpt = stderr_excerpt[-1] if stderr_excerpt else "rc=1"
        else:
            stderr_excerpt = f"helper rc={r}"
        if "Chain already exists" in stderr_excerpt:
            return True  # idempotent -N on restart
        if args and args[0] == "-C":
            return False  # rule absent: expected gating signal, never logged
        if args and args[0] == "-D" and "No chain/target/match" in stderr_excerpt:
            return True  # purge of a rule that doesn't exist: fine
        op = _cmd_op(args)
        signature = (family, tuple(args))
        if signature not in self._failed_once:
            self._failed_once.add(signature)
            self.log(f"[!] iptables failed via helper: "
                     f"{sanitize_log_message(stderr_excerpt)} "
                     f"[cmd: {' '.join(sanitize_log_message(a) for a in args)}]")
        return False

    def run(self, family_args):
        """family_args: (family, argv) tuple. family "v6" uses ip6tables."""
        family, args = family_args
        if self.helper is not None:
            if self.check_only:
                print(" ".join(_iptables_cmd(family == "v6") + args))
                return True
            return self._run_via_helper(family, args)
        argv = self._base() + _iptables_cmd(family == "v6") + args
        if self.check_only:
            print(" ".join(argv))
            return True
        signature = (family, tuple(args))
        if self._use_su is None:
            try:
                result = subprocess.run(_iptables_cmd(family == "v6") + args,
                                        capture_output=True, text=True)
            except FileNotFoundError:
                # iptables binary absent (e.g. not rooted yet): keep running
                # so the resolver still works; watchdog retries later.
                self._use_su = True
                self.log("[!] iptables not found directly; will retry via su")
                return False
            if result.returncode == 0:
                self._use_su = False
                return True
            self._use_su = True
            argv = ["su", "-c"] + _iptables_cmd(family == "v6") + args
        try:
            result = subprocess.run(argv, capture_output=True, text=True)
        except FileNotFoundError:
            self.log("[!] iptables unavailable (no root?); rules not applied")
            return False
        if result.returncode == 0:
            self._failed_once.discard(signature)
            return True
        stderr = (result.stderr or "").strip().splitlines()
        stderr_excerpt = stderr[-1] if stderr else f"rc={result.returncode}"
        op = _cmd_op(args)
        if "Chain already exists" in stderr_excerpt:
            return True  # idempotent -N on restart
        if op == "-C":
            return False  # rule absent: expected signal for the gating logic, never logged
        if op == "-D" and "No chain/target/match" in stderr_excerpt:
            return True  # purge of a rule that doesn't exist: fine
        if signature not in self._failed_once:
            self._failed_once.add(signature)
            self.log(f"[!] iptables failed: {sanitize_log_message(stderr_excerpt)} "
                     f"[cmd: {' '.join(sanitize_log_message(a) for a in args)}]")
        return False

    def run_capture(self, family_args):
        """family_args: (family, argv) tuple. Captures stdout of a read-only
        query (iptables -S snapshots); "" on any failure. Mirrors the Rust
        daemon's Iptables::run_capture — the test seam must cover snapshot
        reads too, not just mutations."""
        family, args = family_args
        if self.check_only:
            print(" ".join(_iptables_cmd(family == "v6") + args))
            return ""
        if self.helper is not None:
            r = self.helper.ipt(family, args, capture=True)
            if isinstance(r, dict) and r.get("rc", 1) == 0:
                return r.get("stdout", "")
            return ""
        try:
            result = subprocess.run(_iptables_cmd(family == "v6") + args,
                                    capture_output=True, text=True, timeout=10)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            # iptables absent (not rooted yet) or hung: nothing to snapshot
            return ""
        return result.stdout if result.returncode == 0 else ""


def _orig_dst_from_msg(msghdr):
    """Extract the original destination address from recvmsg ancillary data
    (IP_RECVORIGDSTADDR). Returns (ip, port) or None.

    Without this, replies to REDIRECTed/DNATed queries egress from
    127.0.0.1:5353 — the kernel cannot reverse-NAT them and tethered
    clients drop the martian packet (observed: DNS answered, page dead)."""
    try:
        for cmsg_level, cmsg_type, cmsg_data in msghdr:
            # IPPROTO_IP=0, IP_RECVORIGDSTADDR=20: cmsg data is sockaddr_in
            if cmsg_level == socket.IPPROTO_IP and cmsg_type == 20:
                # sa_family is host byte order; sin_port is network order
                family = struct.unpack_from("=H", cmsg_data)[0]
                if family != socket.AF_INET:
                    return None
                port = struct.unpack_from("!H", cmsg_data, 2)[0]
                ip = ".".join(str(b) for b in struct.unpack_from("4s", cmsg_data, 4)[0])
                return (ip, port)
        return None
    except (struct.error, TypeError, ValueError):
        return None


def _parse_nfulnl_packet(raw):
    """Parse one NFLOG netlink datagram into
    (src_ip, dst_ip, proto_str, src_port, dst_port, prefix) or None.
    Must never raise (runs per-message in a listener thread).

    REAL on-device format (verified 2026-10-26 by raw-dumping kernel frames —
    this differs from mainline uapi on several points):
    - netlink header is HOST byte order; nlmsg_type = subsys1|msg0 (0x0100)
    - nfgenmsg (4B) follows the 16B nlmsghdr; res_id is the group
    - attributes are host-endian TLVs, possibly NESTED (type | 0x8000):
      nested TLV 1 contains the packet identity:
        nested TLV 1: { 1: src_ip(4B), 2: dst_ip(4B) }
        nested TLV 2: config echo { 1: mode, 4: cap_len, ... }
      frame1 of a pair carries hwproto/uid — we only parse frame0-style.
    - NO L4 payload attribute exists in this format: ports are reported as
      None. src/dst IPs are the values the raw-block pipeline needs.
    Hardening: every length field comes from kernel-supplied bytes — all are
    validated before use; malformed frames return None instead of raising or
    looping (TLV advance is guaranteed >= 4 bytes so the walk terminates)."""
    try:
        # netlink header: len, type, flags, seq, pid (16 bytes, host order)
        if len(raw) < 20:
            return None
        nl_len, nl_type, _flags, _seq, _pid = struct.unpack_from("=IHHII", raw, 0)
        # nl_len must cover the header+nfgenmsg and fit in the datagram;
        # msg low byte must be NFULNL_MSG_PACKET (0)
        if nl_len < 20 or nl_len > len(raw) or (nl_type & 0xFF) != 0:
            return None
        # nfgenmsg: family(1) version(1) res_id(2) — on-device frames carry
        # res_id=0 regardless of the NFLOG group, so it cannot be gated on
        family, = struct.unpack_from("=B", raw, 16)
        if family != socket.AF_INET:
            return None
        body = raw[20:nl_len]

        src = dst = None
        # walk the top-level TLVs (host order, nested flag respected)
        off = 0
        while off + 4 <= len(body):
            alen, atype = struct.unpack_from("=HH", body, off)
            if alen < 4 or alen > len(body) - off:
                break
            nested = bool(atype & 0x8000)
            if nested and alen > 4:
                # recursively find the packet-identity block: plain TLVs
                # {1: src_ip(4B), 2: dst_ip(4B)} at any nesting depth (the
                # kernel wraps them in two nested levels on-device)
                for ct, cv in _find_ips(body[off + 4: off + alen], depth=0):
                    if ct == 1:
                        src = socket.inet_ntoa(cv)
                    elif ct == 2:
                        dst = socket.inet_ntoa(cv)
            off += (alen + 3) & ~3
        if src and dst:
            return (src, dst, None, None, None, "")
        return None
    except (struct.error, IndexError, OSError, UnicodeDecodeError):
        return None


def _nla_walk(buf):
    """Yield (type, nested_flag, value) for each host-order TLV in a buffer.
    Bounded and non-raising: malformed lengths terminate the walk."""
    off = 0
    while off + 4 <= len(buf):
        alen, atype = struct.unpack_from("=HH", buf, off)
        if alen < 4 or alen > len(buf) - off:
            return
        yield atype & 0x3FFF, bool(atype & 0x8000), buf[off + 4: off + alen]
        off += (alen + 3) & ~3


def _find_ips(buf, depth=0):
    """Depth-bounded recursive search: yields (1, src4B) / (2, dst4B) plain
    TLVs wherever they appear inside a nested attribute blob."""
    if depth > 4:
        return
    for t, nested, val in _nla_walk(buf):
        if not nested and len(val) == 4 and t in (1, 2):
            yield t, val
        elif nested:
            yield from _find_ips(val, depth + 1)


def _tlv_walk(buf):
    """Yield (type, value) for each plain TLV in a host-order nested buffer.
    Bounded and non-raising: malformed lengths terminate the walk."""
    off = 0
    while off + 4 <= len(buf):
        alen, atype = struct.unpack_from("=HH", buf, off)
        if alen < 4 or alen > len(buf) - off:
            return
        yield atype & 0x3FFF, buf[off + 4: off + alen]
        off += (alen + 3) & ~3


class RateLimiter:
    """Per-client token bucket (default capacity 10, refill RATE_LIMIT_QPS/s)."""

    def __init__(self, qps, burst=10):
        self.qps = float(qps)
        self.burst = float(burst)
        self.buckets = {}
        self.lock = threading.Lock()

    def allow(self, client_ip, now=None):
        if self.qps <= 0:
            return True  # disabled
        now = now if now is not None else time.monotonic()
        with self.lock:
            tokens, last = self.buckets.get(client_ip, (self.burst, now))
            elapsed = max(0.0, now - last)
            tokens = min(self.burst, tokens + elapsed * self.qps)
            if tokens < 1.0:
                self.buckets[client_ip] = (tokens, now)
                return False
            self.buckets[client_ip] = (tokens - 1.0, now)
            return True

    def prune(self, older_than=300.0, now=None):
        """Drop stale buckets to bound memory under rotating spoofed sources."""
        now = now if now is not None else time.monotonic()
        with self.lock:
            stale = [ip for ip, (_, last) in self.buckets.items() if now - last > older_than]
            for ip in stale:
                del self.buckets[ip]


class Daemon:
    def __init__(self, cfg, check_only=False):
        self.cfg = cfg
        self.check_only = check_only
        self.log = make_logger(cfg["LOG_FILE"])
        self.whitelist_domains = set()
        self.whitelist_mtime = None
        # per-proto IP whitelist sets (linux organization: independent
        # udp/tcp lists); state = {proto: {normalized_network, ...}},
        # mtimes tracked per file for hot-reload
        self.ipsets = {"tcp": set(), "udp": set()}
        self.ipset_mtimes = {"tcp": None, "udp": None}
        self.dns_seen_v4 = set()
        self.entry_count = 0
        self.entry_lock = threading.Lock()
        self.helper = None
        if cfg.get("HELPER_MODE"):
            helper_path = cfg.get("HELPER_SOCKET")
            if not helper_path:
                self.log("[!] HELPER_MODE set but HELPER_SOCKET missing; "
                         "falling back to direct execution")
            else:
                self.helper = HelperClient(helper_path, self.log)
        self.ipt = Iptables(self.log, check_only=check_only, helper=self.helper)
        self.rate_limiter = RateLimiter(cfg.get("RATE_LIMIT_QPS", 25),
                                        cfg.get("RATE_LIMIT_BURST", 10))
        self.tcp_semaphore = threading.BoundedSemaphore(cfg.get("MAX_TCP_CLIENTS", 32))
        self.firewall_ready = bool(check_only)  # --check doesn't enforce
        self.baseline_repaired = False  # last watchdog cycle found baseline missing
        self.udp_sock = None
        self.tcp_sock = None
        self._stop = threading.Event()

    # === whitelist ===
    def maybe_reload_whitelist(self):
        path = self.cfg["WHITELIST_FILE"]
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            if self.whitelist_mtime is None:
                self.log(f"[!] Whitelist file not found: {path}")
                self.whitelist_mtime = -1
            return
        if mtime != self.whitelist_mtime:
            self.whitelist_domains = load_whitelist_file(path, log=self.log)
            self.whitelist_mtime = mtime
            self.log(f"[*] Loaded {len(self.whitelist_domains)} whitelist domains")

    # === per-proto IP whitelist sets (linux organization) ===
    IPSET_FILES = {"tcp": "IP_WHITELIST_TCP_FILE", "udp": "IP_WHITELIST_UDP_FILE"}

    def maybe_reload_ipsets(self, insert=True):
        """Load + hot-reload the per-proto IP whitelist files. On change,
        atomically swap the firewall state under entry_lock: -D the previous
        set's rules, -I the new set's. Files are optional (feature-gated:
        absent keys = empty sets). Swap requires firewall readiness for the
        insert half; loads happen regardless so the state is current."""
        with self.entry_lock:
            for proto, key in self.IPSET_FILES.items():
                path = self.cfg.get(key)
                if not path:
                    continue
                try:
                    mtime = os.path.getmtime(path)
                except OSError:
                    if self.ipset_mtimes[proto] is None:
                        self.log(f"[!] IP whitelist file not found: {path}")
                        self.ipset_mtimes[proto] = -1
                    continue
                if mtime == self.ipset_mtimes[proto]:
                    continue
                new_nets = load_ip_list_file(path, log=self.log)
                old_nets = self.ipsets[proto]
                removed, added = 0, 0
                if not self.check_only:
                    for net in sorted(old_nets - new_nets):
                        for cmd in build_ipset_commands(self.cfg, net, proto):
                            # -D form: swap -I for -D in the same spec
                            dcmd = ["-D", cmd[1]] + cmd[2:]
                            self.ipt.run(("v4", dcmd))
                            removed += 1
                    for net in sorted(new_nets - old_nets):
                        for cmd in build_ipset_commands(self.cfg, net, proto):
                            self.ipt.run(("v4", cmd))
                            added += 1
                self.ipsets[proto] = new_nets
                self.ipset_mtimes[proto] = mtime
                if removed or added:
                    self.log(f"[*] IP whitelist ({proto}) swapped: "
                             f"-{removed}/+{added} rules; "
                             f"{len(new_nets)} network(s) now allowed")
                else:
                    self.log(f"[*] Loaded {len(new_nets)} IP whitelist ({proto}) "
                             f"network(s)")

    # === firewall ===
    def init_firewall(self):
        # Happy path: NO purge. A clean teardown removed everything; a
        # crashed run's residue inside our private WHITELIST chain is wiped
        # by the -F below. Shared-chain residue (duplicate jump/REDIRECTs
        # from kill -9 mid-watchdog) is detected via -S snapshots and purged
        # only when actually duplicated.
        self.log("[*] Setting up iptables chains...")
        purge_cmds = self._residue_purge_commands()
        for cmd in purge_cmds:
            self.ipt.run(cmd)
        # Same -C-gated add pattern as the watchdog: a restart only adds
        # rules that are missing, so startup is idempotent.
        check_failed = False
        for family, cmd in build_iptables_commands(self.cfg):
            op = _cmd_op(cmd)
            if op == "-C":
                check_failed = not self.ipt.run((family, cmd))
            elif op in ("-N", "-F"):
                self.ipt.run((family, cmd))
            elif check_failed:
                self.ipt.run((family, cmd))
                check_failed = False
        # The FORWARD jump is what routes tether traffic into the WHITELIST
        # chain; without it nothing is filtered AND nothing is logged (the
        # raw-block pipeline is dead silently). Confirm it survived setup.
        if not self.ipt.run(("v4", ["-C", self.cfg["MAIN_CHAIN"],
                                    "-j", self.cfg["WHITELIST_CHAIN"]])):
            self.log("[!] FORWARD jump missing after setup; packet-level "
                     "filtering and raw-block logging are OFF")

    def _residue_purge_commands(self):
        """Snapshot shared chains (v4 AND v6 families — v6 INPUT carries real
        daemon rules: the bare per-iface DROPs) and build -D commands for
        duplicated managed rules (crash residue). Empty list on the happy
        path."""
        cfg = self.cfg
        fw = self.ipt.run_capture(("v4", ["-S", cfg["MAIN_CHAIN"]]))
        inp = self.ipt.run_capture(("v4", ["-S", "INPUT"]))
        pre = self.ipt.run_capture(("v4", ["-t", "nat", "-S", "PREROUTING"]))
        fw6 = self.ipt.run_capture(("v6", ["-S", cfg["MAIN_CHAIN"]]))
        in6 = self.ipt.run_capture(("v6", ["-S", "INPUT"]))
        raw = self.ipt.run_capture(("v4", ["-t", "raw", "-S", "PREROUTING"]))
        cmds = build_duplicate_purge_commands(cfg, snapshot_forward=fw,
                                              snapshot_input=inp,
                                              snapshot_prerouting=pre,
                                              snapshot_v6_forward=fw6,
                                              snapshot_v6_input=in6,
                                              snapshot_raw=raw)
        if cmds:
            self.log("[*] Residue from a previous crash detected; purging "
                     "duplicates of managed rules")
        return cmds

    def teardown_firewall(self):
        if self.check_only:
            return
        self.log("[*] Tearing down iptables rules...")
        # Shared-chain rules first (jump must go before the chain flush so
        # -X succeeds). -C-gate the jump: teardown of an already-absent jump
        # is normal (fresh AFWall reload), don't warn.
        jump_cmd = ("v4", ["-D", self.cfg["MAIN_CHAIN"], "-j", self.cfg["WHITELIST_CHAIN"]])
        if not self.ipt.run(("v4", ["-C", self.cfg["MAIN_CHAIN"],
                                    "-j", self.cfg["WHITELIST_CHAIN"]])):
            self.ipt.run(jump_cmd)
        for cmd in build_teardown_commands(self.cfg):
            self.ipt.run(cmd)
        # WHITELIST chain: flush + delete = O(1) pair removal. Guard against
        # a foreign rule landing in our private chain (bug): if -S shows
        # anything we didn't generate, skip the flush and fall back to
        # exact per-rule deletes of only our own shapes.
        chain = self.cfg["WHITELIST_CHAIN"]
        if self.ipt.helper is not None:
            r = self.ipt.helper.ipt("v4", ["-S", chain], capture=True)
            lines = (r.get("stdout", "").splitlines()
                     if isinstance(r, dict) and r.get("rc", 1) == 0 else [])
        else:
            listing = subprocess.run(_iptables_cmd() + ["-S", chain],
                                     capture_output=True, text=True, timeout=10)
            lines = listing.stdout.splitlines() if listing.returncode == 0 else []
        foreign = [l for l in lines
                   if not _whitelisted_chain_rule(l, self.cfg)]
        if foreign:
            self.log(f"[!] {len(foreign)} foreign rule(s) in {chain}; "
                     f"skipping -F, deleting known rules individually")
            for l in lines:
                if _whitelisted_chain_rule(l, self.cfg) and l.startswith("-A"):
                    self.ipt.run(("v4", ["-D"] + l.split()[1:]))
        else:
            self.ipt.run(("v4", ["-F", chain]))
        # -X fails harmlessly if a foreign jump still references the chain
        self.ipt.run(("v4", ["-X", chain]))

    def _reassert_prerouting_position(self):
        """vpnhotspot re-inserts its DNAT above our REDIRECT when it (re)starts,
        which hides tether DNS from us (no per-client attribution). When
        displaced, MOVE our REDIRECT back to position 1: delete the
        mis-placed copy (-D exact spec) and re-insert (-I 1).

        History: this was once unconditional (-I 1 every cycle) and pumped
        duplicates; the -C-gated rewrite then over-corrected — -C checks
        EXISTENCE, not POSITION, so a displaced-but-present REDIRECT was
        skipped and vpnhotspot's DNAT captured 113 queries in one live
        window (all clients timed out). The D+I pair fixes position while
        staying idempotent: once we own position 1, the owner check
        short-circuits and nothing runs."""
        try:
            if self.ipt.helper is not None:
                r = self.ipt.helper.ipt("v4", ["-t", "nat", "-S", "PREROUTING"],
                                        capture=True)
                if not (isinstance(r, dict) and r.get("rc", 1) == 0):
                    return
                out = r.get("stdout", "")
            else:
                result = subprocess.run(_iptables_cmd() + ["-t", "nat", "-S", "PREROUTING"],
                                        capture_output=True, text=True, timeout=10)
                if result.returncode != 0:
                    return
                out = result.stdout
            rules = [l for l in out.splitlines() if l.startswith("-A ")]
            if _prerouting_dns_owner(rules, self.cfg["PROXY_LISTEN_PORT"]):
                return  # we own position 1 for every tether iface
            self.log("[*] Re-asserting DNS redirect above vpnhotspot DNAT")
            for iface in self.cfg["TETHER_INTERFACES"]:
                for proto in ("udp", "tcp"):
                    spec = ["-i", iface, "-p", proto, "--dport", "53",
                            "-j", "REDIRECT",
                            "--to-ports", str(self.cfg["PROXY_LISTEN_PORT"])]
                    # POSITION fix, not existence fix: the rule may already
                    # exist BELOW vpnhotspot's DNAT (-C would match and skip,
                    # leaving the displacement unresolved — observed live:
                    # DNAT counters grew for hours while our REDIRECTs sat
                    # below). Delete the mis-placed copy and re-insert at 1.
                    self.ipt.run(("v4", ["-t", "nat", "-D", "PREROUTING"] + spec))
                    self.ipt.run(("v4", ["-t", "nat", "-I", "PREROUTING", "1"] + spec))
        except Exception as e:
            self.log(f"[!] PREROUTING position check failed: {e}")

    def watchdog(self):
        """AFWall/vpnhotspot may re-insert rules above ours on restart;
        re-assert our rules periodically WITHOUT duplicating them.

        build_iptables_commands emits a [-C check, add] pair per managed
        rule (in that order). In watchdog mode the add runs only when its
        -C check failed (rule missing)."""
        while not self._stop.wait(WATCHDOG_INTERVAL):
            try:
                self.rate_limiter.prune()
                check_failed = False
                baseline_missing = False
                for family, cmd in build_iptables_commands(self.cfg):
                    op = _cmd_op(cmd)
                    if op in ("-N", "-F"):
                        continue
                    if op == "-C":
                        check_failed = not self.ipt.run((family, cmd))
                        if (check_failed and len(cmd) >= 6 and cmd[1] == "INPUT"
                                and cmd[2] == "-i" and cmd[-1] == "DROP"
                                and "--dport" not in cmd):
                            # baseline DROP tail (-C INPUT -i <iface> -j DROP);
                            # protocol-agnostic (no --dport) excludes the
                            # legacy per-proto :5353 drops. cmd[0] is "-C",
                            # other chains (FORWARD etc.) lack cmd[1]=="INPUT"
                            # so the membership guard never triggers there.
                            baseline_missing = True
                    elif check_failed:
                        self.ipt.run((family, cmd))
                        check_failed = False
                    # else: rule present, skip its add (no duplicates)
                if baseline_missing and not self.baseline_repaired:
                    self.log("[!] Inbound baseline missing; re-asserting")
                    self.baseline_repaired = True
                elif not baseline_missing and self.baseline_repaired:
                    self.log("[*] Inbound baseline restored")
                    self.baseline_repaired = False
                self._reassert_prerouting_position()
                self.firewall_ready = self._firewall_ready()
            except Exception as e:
                self.log(f"[!] Watchdog error: {e}")

    # === rule insertion ===
    def allow_pair(self, client_ip, resolved_ip):
        if client_ip == resolved_ip:
            return
        if not (valid_ipv4(client_ip) and valid_ipv4(resolved_ip)):
            self.log(f"[!] Refusing pair with invalid IP: {client_ip} <-> {resolved_ip}")
            return
        with self.entry_lock:
            if (client_ip, resolved_ip) in self.dns_seen_v4:
                return
            if self.entry_count >= int(self.cfg["MAX_ENTRIES"]):
                self.log(f"[!] MAX_ENTRIES reached; refusing pair {client_ip} <-> {resolved_ip}")
                return
            self.dns_seen_v4.add((client_ip, resolved_ip))
            self.entry_count += 1
        try:
            for cmd in build_pair_commands(self.cfg, client_ip, resolved_ip):
                self.ipt.run(("v4", cmd))
            self.log(f"[+] Rules inserted: {client_ip} ↔ {resolved_ip}")
        except Exception as e:
            self.log(f"[!] Error inserting iptables rules: {e}")

    # === upstream ===
    def query_upstream(self, query_bytes):
        """Send query to UPSTREAM_DNS over a CONNECTED socket (kernel drops
        packets from any other source) and verify the response echoes the
        query ID and question before returning it."""
        upstream = (self.cfg["UPSTREAM_DNS"], 53)
        query_id = struct.unpack_from("!H", query_bytes, 0)[0]
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(UPSTREAM_TIMEOUT)
        try:
            sock.connect(upstream)
            for _ in range(UPSTREAM_RETRIES):
                try:
                    sock.send(query_bytes)
                    data = sock.recv(4096)
                except socket.timeout:
                    continue
                if not response_matches_query(data, query_id, query_bytes):
                    # Spoofed or mismatched reply; ignore and keep waiting.
                    continue
                return data
            return None
        finally:
            sock.close()

    def _inbound_baseline_ready(self):
        """True when the tether-INPUT baseline DROPs are present (v4 + v6)."""
        for family, iface in ((f, i) for i in self.cfg["TETHER_INTERFACES"]
                              for f in ("v4", "v6")):
            if not self.ipt.run((family, ["-C", "INPUT", "-i", iface, "-j", "DROP"])):
                return False
        return True

    def _firewall_ready(self):
        """Listeners serve nothing until our FORWARD jump, one REDIRECT, and
        the tether-INPUT baseline are confirmed present: queries answered
        before the firewall enforces would be unfilterable at the connection
        level, and open tether INPUT bypasses the default-deny posture
        (fail-closed startup). Also re-checked by the watchdog so mid-run
        rule loss re-gates."""
        ok = self.ipt.run(("v4", ["-C", self.cfg["MAIN_CHAIN"], "-j", self.cfg["WHITELIST_CHAIN"]]))
        if not ok:
            return False
        for iface in self.cfg["TETHER_INTERFACES"]:
            ok = self.ipt.run(("v4", ["-t", "nat", "-C", "PREROUTING", "-i", iface,
                                      "-p", "udp", "--dport", "53", "-j", "REDIRECT",
                                      "--to-ports", str(self.cfg["PROXY_LISTEN_PORT"])]))
            if not ok:
                return False
        return self._inbound_baseline_ready()

    def _await_firewall(self):
        """Block until the firewall is confirmed in place (or shutdown)."""
        waited = False
        while not self._stop.is_set() and not self._firewall_ready():
            if not waited:
                self.log("[*] Waiting for firewall to be ready...")
                waited = True
            if self._stop.wait(2.0):
                return False
        return not self._stop.is_set()

    # === per-query handling ===
    def handle_query(self, query_bytes, client_ip):
        """Returns response bytes for the client, or None to drop."""
        if self.check_only:
            pass  # --check has no firewall; tests also set firewall_ready flag directly
        elif not self.firewall_ready:
            # Fail closed: listeners only run after _await_firewall, but a
            # mid-run rule loss flips this flag; drop until re-verified.
            return None
        qname, qtype, is_valid = parse_query(query_bytes)
        if not is_valid:
            return None
        if not valid_ipv4(client_ip):
            self.log(f"[!] Rejected query from invalid source: {client_ip}")
            return None
        self.maybe_reload_whitelist()
        self.maybe_reload_ipsets(insert=True)

        if not qname_is_safe(qname):
            self.log(f"[!] Rejected malformed qname from {client_ip}")
            return None

        # Queries arriving on loopback lost the PREROUTING race to vpnhotspot's
        # DNAT (or come via its forwarder): the true client is unknowable, so
        # per-client pair learning is impossible. Relay the answer (filtering
        # continues at the connection level) but never insert loopback pairs.
        is_loopback = client_ip == "127.0.0.1" or client_ip == "::1"

        if not domain_in_whitelist(qname, self.whitelist_domains):
            self.log(f"[-] Blocked: {qname} from {client_ip}")
            response = build_blocked_response(struct.unpack_from("!H", query_bytes, 0)[0], qname, qtype)
            if response is None:
                return None
            return response

        upstream_response = self.query_upstream(query_bytes)
        if upstream_response is None:
            self.log(f"[!] Upstream DNS error: {qname} from {client_ip}")
            response = build_servfail(struct.unpack_from("!H", query_bytes, 0)[0], qname, qtype)
            return response

        response = strip_aaaa_answers(upstream_response)
        if qtype == TYPE_A and not is_loopback:
            query_id = struct.unpack_from("!H", query_bytes, 0)[0]
            for resolved_ip in extract_valid_ips_from_wire(response):
                self.log(f"[.] Matched {qname}: {client_ip} ↔ {resolved_ip}")
                self.allow_pair(client_ip, resolved_ip)
        elif qtype == TYPE_A and is_loopback:
            for resolved_ip in extract_valid_ips_from_wire(response):
                self.log(f"[.] Matched {qname}: loopback (no pair) ↔ {resolved_ip}")
        return response

    def _nflog_consumer(self):
        """Read WHITELIST-chain rejections from NFLOG group 1 and log the raw
        client/IP pairs ('[-] Raw block:'). Android has no xt_LOG and no
        journald, so without this consumer connection-level blocks (hardcoded
        IPs that never touch DNS) are invisible. The kernel-side limit
        (5/min) already bounds volume; dedup here guards against bursts."""
        if self.helper is not None:
            # HELPER_MODE: the root helper binds the netlink group (an
            # unprivileged socket gets EPERM) and passes the fd; parsing
            # stays here, unprivileged.
            sock = self.helper.nflog_socket(NFLOG_GROUP)
            if sock is None:
                self.log("[!] NFLOG consumer unavailable (helper); raw "
                         "blocks not logged")
                return
            sock.settimeout(1.0)
        else:
            try:
                sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
                # bind to the NFLOG group; pid 0 lets the kernel assign it
                sock.bind((0, 1 << (NFLOG_GROUP - 1)))
                sock.settimeout(1.0)
            except OSError as e:
                self.log(f"[!] NFLOG consumer unavailable ({e}); raw blocks not logged")
                return
        # Single-consumer invariant: the kernel multicasts group-1 events to
        # EVERY bound socket, so a stale consumer (e.g. a leftover test
        # script) does not block us — it DUPLICATES consumers while each
        # instance independently rate-limits, doubling log lines. Worse, an
        # unprivileged-stale consumer proves some other process grabbed the
        # group earlier. Record our port id so /proc inspection can find us.
        self._nflog_portid = sock.getsockname()[0]
        self.log(f"[*] NFLOG consumer listening on group {NFLOG_GROUP} "
                 f"(portid {self._nflog_portid})")
        last_logged = {}
        while not self._stop.is_set():
            try:
                raw = sock.recv(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            # A netlink datagram is at most nl_len bytes of kernel-supplied
            # structure; anything larger than one message cannot parse.
            if not raw or len(raw) > 65535:
                continue
            parsed = _parse_nfulnl_packet(raw)
            if parsed is None:
                continue
            src, dst, proto, sport, dport, prefix = parsed
            now = time.monotonic()
            key = (src, dst)
            if now - last_logged.get(key, 0.0) < 60.0:
                continue
            last_logged[key] = now
            # this kernel's NFLOG format carries IPs only (no L4 payload
            # attr) — proto/ports unknown at packet level, so no fields
            self.log(f"[-] Raw block: {src} -> {dst}")
            # Dedup cache bound: drop entries older than the dedup window
            # (60s of silence never needs an older timestamp) and hard-cap
            # size so a spoofed-source flood cannot grow it unboundedly.
            if len(last_logged) > 256:
                last_logged = {k: t for k, t in last_logged.items()
                               if now - t < 60.0}
                if len(last_logged) > 256:
                    # keep the most recent 256 under a fully-stale flood
                    keep = sorted(last_logged.items(), key=lambda kv: kv[1],
                                  reverse=True)[:256]
                    last_logged = dict(keep)
        sock.close()

    # === servers ===
    def _apply_reply_mark(self, sock):
        """Best-effort SO_MARK on a client-facing reply socket.

        Root uid-0 egress is forced into the VPN tunnel by Android's uid-range
        ip rules; tether-LAN destinations sent there fail with EPERM (sendto
        raises "Operation not permitted" before netfilter). The fwmark
        (default 0x20000) bypasses those rules so replies route out the
        tether interface. Needs root; without it replies fail closed anyway
        at the NAT boundary, so log once and keep serving."""
        mark = int(self.cfg.get("REPLY_FWMARK", DEFAULT_REPLY_FWMARK))
        if not mark:
            return True
        if self.helper is not None:
            # HELPER_MODE: borrow the fd to the root helper for SO_MARK.
            # The daemon keeps ownership; the helper only sets the option.
            try:
                return self.helper.mark_socket(sock, mark)
            except OSError as e:
                self._log_mark_failure(mark, e)
                return False
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
            return True
        except OSError as e:
            self._log_mark_failure(mark, e)
            return False

    def _log_mark_failure(self, mark, e):
        if not getattr(self, "_mark_warned", False):
            self._mark_warned = True
            self.log(f"[!] SO_MARK {hex(mark)} unavailable ({e}); "
                     f"tether replies may be dropped (needs root)")

    def _make_udp_listener(self):
        """Create+bind the UDP listener socket with all its options (REUSEADDR,
        IP_RECVORIGDSTADDR, reply fwmark). Shared factory so the listener
        shape lives in one place.

        HELPER_MODE ordering: bind UNPRIVILEGED, then borrow the fd to the
        helper for SO_MARK. Rationale (measured on-device 2026-10-27):
        SCM_RIGHTS is stripped on the root->app direction across SELinux
        domains (Termux debug helper runs as u:r:magisk:s0; the app-side
        receiver gets no ancillary data, silently). app->root fd passing
        works (markfd), so bind locally + helper-marks is the robust flow
        for both Termux debug mode AND the APK (libsu app_process helper
        runs in the app's own SELinux domain, where both directions work;
        bind-then-mark is valid there too)."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # Learn the packet's original destination (client-facing :53) so
        # replies can be sent FROM it — required for reverse NAT.
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_RECVORIGDSTADDR, 1)
        except OSError as e:
            self.log(f"[!] IP_RECVORIGDSTADDR unavailable ({e}); replies may "
                     f"be mis-sourced under REDIRECT")
        sock.bind(("0.0.0.0", int(self.cfg["PROXY_LISTEN_PORT"])))
        self._apply_reply_mark(sock)
        return sock

    def serve_udp(self):
        if not self._await_firewall():
            return  # shutdown before firewall was ready
        sock = self._make_udp_listener()
        recv_orig_dst = True  # set in _make_udp_listener; failure logged there
        self.udp_sock = sock
        self.log(f"[*] UDP resolver listening on :{self.cfg['PROXY_LISTEN_PORT']}")
        while not self._stop.is_set():
            try:
                if recv_orig_dst:
                    # recvmsg -> (data, ancdata, flags, address)
                    data, ancdata, _flags, addr = sock.recvmsg(4096, 512)
                    orig_dst = _orig_dst_from_msg(ancdata)
                else:
                    data, addr = sock.recvfrom(4096)
                    orig_dst = None
            except OSError:
                break
            if addr is None or not data:
                break  # socket shut down by signal handler
            if not self.rate_limiter.allow(addr[0]):
                self.log(f"[-] Rate limited: {addr[0]}")
                continue
            response = self.handle_query(data, addr[0])
            if response:
                # Always reply from the listener. Under REDIRECT the kernel
                # reports orig_dst = (tether-ip, 5353) — the POST-redirect
                # tuple, identical to the listener's own address. Binding a
                # reply socket there shadows the 0.0.0.0:5353 listener
                # (kernel delivers REDIRECTed packets to the most-specific
                # socket) and wedges the resolver after its first reply.
                # A listener-sourced reply already carries the translated
                # tuple (src = tether-ip:5353 via the egress route), which
                # conntrack reverse-NATs to :53 for the client. The mark
                # (set at bind time) keeps it out of the VPN tunnel.
                try:
                    sock.sendto(response, addr)
                except OSError as e:
                    # full tuple + errno: correlates reply failures with
                    # conntrack state (the client's query port distinguishes
                    # REDIRECTed :53 queries from direct :5353 ones). Root
                    # cause of the episodic EPERM is unresolved (route lookup
                    # verified fine; suspected conntrack/route interaction
                    # during vpnhotspot displacement windows) — this logging
                    # feeds the diagnosis; no in-place self-heal (rejected
                    # after review: masks the signal without fixing it).
                    self.log(f"[!] UDP reply send failed to {addr[0]}:{addr[1]} "
                             f"(sport {self.cfg['PROXY_LISTEN_PORT']}, errno "
                             f"{e.errno}): {e}")
        sock.close()

    def serve_tcp(self):
        if not self._await_firewall():
            return  # shutdown before firewall was ready
        listen_ip = "0.0.0.0"
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((listen_ip, int(self.cfg["PROXY_LISTEN_PORT"])))
        server.listen(16)
        server.settimeout(1.0)
        # TCP server sockets are unprivileged-bindable (no SO_MARK at bind:
        # the mark matters on the reply path, applied per-conn below)
        if self.helper is not None:
            mark = int(self.cfg.get("REPLY_FWMARK", DEFAULT_REPLY_FWMARK))
            if mark and not self.helper.mark_socket(server, mark):
                self.log("[!] helper could not mark TCP listener; "
                         "tether TCP replies may be dropped")
        self.tcp_sock = server
        self.log(f"[*] TCP resolver listening on :{self.cfg['PROXY_LISTEN_PORT']}")
        while not self._stop.is_set():
            try:
                conn, addr = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self.tcp_semaphore.acquire(blocking=False):
                self.log(f"[-] TCP connection cap reached: {addr[0]}")
                conn.close()
                continue
            threading.Thread(target=self._serve_tcp_client, args=(conn, addr), daemon=True).start()
        server.close()

    def _serve_tcp_client(self, conn, addr):
        client_ip = addr[0]
        client_port = addr[1]
        try:
            if not self.rate_limiter.allow(client_ip):
                self.log(f"[-] Rate limited: {client_ip}")
                return
            conn.settimeout(UPSTREAM_TIMEOUT)
            length_data = conn.recv(2)
            if len(length_data) < 2:
                self.log(f"[.] TCP client {client_ip}:{client_port} "
                         f"disconnected without sending a query")
                return
            length = struct.unpack("!H", length_data)[0]
            chunks = []
            received = 0
            while received < length:
                chunk = conn.recv(min(4096, length - received))
                if not chunk:
                    return
                chunks.append(chunk)
                received += len(chunk)
            query = b"".join(chunks)
            response = self.handle_query(query, client_ip)
            if response:
                conn.sendall(struct.pack("!H", len(response)) + response)
        except Exception as e:
            self.log(f"[!] TCP client error from {client_ip}:{client_port}: {e}")
        finally:
            conn.close()
            self.tcp_semaphore.release()

    def set_limits(self):
        # Android seccomp/memory layout differs from Linux; RLIMIT_AS has been
        # observed to cause MemoryError on Android's Python, so it is
        # opt-in via config (RESOURCE_LIMITS) and applied best-effort.
        if not self.cfg.get("RESOURCE_LIMITS", False):
            return
        try:
            import resource
            resource.setrlimit(resource.RLIMIT_NOFILE, (1024, 1024))
        except Exception as e:
            self.log(f"[!] rlimit hardening unavailable: {e}")

    def run(self):
        self.set_limits()
        self.maybe_reload_whitelist()
        self.init_firewall()
        # IP whitelist sets: load state + insert rules (firewall is up now)
        self.maybe_reload_ipsets(insert=True)
        bind_err = None

        def _serve(server_fn):
            """Run a listener thread; capture EADDRINUSE so run() can exit
            with a clear message instead of a per-thread traceback (another
            daemon instance still holding :5353 is the usual cause)."""
            try:
                server_fn()
            except OSError as e:
                if e.errno == errno.EADDRINUSE:
                    nonlocal bind_err
                    bind_err = e
                    self._stop.set()
                else:
                    raise

        threads = [
            threading.Thread(target=_serve, args=(self.serve_udp,), daemon=True),
            threading.Thread(target=_serve, args=(self.serve_tcp,), daemon=True),
            threading.Thread(target=self.watchdog, daemon=True),
            threading.Thread(target=self._nflog_consumer, daemon=True),
        ]
        for t in threads:
            t.start()

        import signal

        def handle_signal(signum, frame):
            self.log(f"[*] Signal {signum} received; shutting down")
            self._stop.set()
            # Unblock the listener loops: close() from another thread does
            # not reliably interrupt a blocked recvmsg (the fd stays open
            # while the syscall holds it); shutdown() actively wakes it.
            for sock in (self.udp_sock, self.tcp_sock):
                if sock:
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    try:
                        sock.close()
                    except OSError:
                        pass

        signal.signal(signal.SIGTERM, handle_signal)
        signal.signal(signal.SIGINT, handle_signal)

        try:
            while not self._stop.is_set():
                self._stop.wait(1.0)
            if bind_err is not None:
                raise SystemExit(
                    f"cannot bind :{self.cfg['PROXY_LISTEN_PORT']} "
                    f"({bind_err.strerror}) — another daemon instance is "
                    f"likely still running; kill it first "
                    f"(pkill -f dns_whitelist_daemon_android.py)")
        finally:
            self.teardown_firewall()
            # Join briefly; if a listener is wedged in a blocking call, exit
            # hard so no zombie process holds :5353.
            for t in threads:
                t.join(timeout=3.0)
            if any(t.is_alive() for t in threads):
                self.log("[*] Listener thread wedged; forcing exit")
                import os as _os
                _os._exit(0)
            self.log("[*] Stopped")


def main():
    parser = argparse.ArgumentParser(description="Android DNS whitelist daemon")
    parser.add_argument("--check", action="store_true",
                        help="print iptables commands without executing")
    parser.add_argument("--no-root-guard", action="store_true",
                        help="allow running without root (testing only; "
                             "iptables rules cannot be enforced)")
    args = parser.parse_args()

    cfg = load_config()
    if args.check:
        cfg["LOG_FILE"] = os.devnull
    if not args.check and not args.no_root_guard and not cfg.get("HELPER_MODE"):
        # HELPER_MODE runs unprivileged by design: privileged ops are
        # delegated to the root helper over the unix channel.
        if os.geteuid() != 0:
            raise SystemExit(
                "[!] This daemon must run as root (iptables + binding the "
                "reply socket to the client-facing address). Start it with: "
                "sudo sh reset_and_start_daemon.sh\n"
                "    (or pass --no-root-guard for a test run that will log "
                "iptables failures and cannot enforce filtering)\n"
                "    (or set HELPER_MODE + HELPER_SOCKET in config to run "
                "unprivileged through a root helper)")
    daemon = Daemon(cfg, check_only=args.check)
    if args.check:
        missing = [key for key in REQUIRED_KEYS if key not in cfg]
        if missing:
            raise SystemExit(f"config missing keys: {', '.join(missing)}")
        print("# --- chain setup ---")
        for family, cmd in build_iptables_commands(cfg):
            print(" ".join(_iptables_cmd(family == "v6") + cmd))
        print("# --- per-pair rules (example) ---")
        for cmd in build_pair_commands(cfg, "192.168.43.100", "1.2.3.4"):
            print(" ".join(_iptables_cmd() + cmd))
        print("# --- teardown ---")
        for family, cmd in build_teardown_commands(cfg):
            print(" ".join(_iptables_cmd(family == "v6") + list(cmd)))
        print(f"# whitelist: {cfg['WHITELIST_FILE']}")
        print(f"# upstream: {cfg['UPSTREAM_DNS']} port 53")
        print(f"# listen: 0.0.0.0:{cfg['PROXY_LISTEN_PORT']} (udp+tcp)")
        return
    daemon.run()


if __name__ == "__main__":
    main()
