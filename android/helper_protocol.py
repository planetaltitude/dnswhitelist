"""Helper protocol — the daemon↔helper wire contract (APK_SCOPE §2.1/§3).

The helper process runs as root (libsu app_process in the APK; this module's
counterpart helper_daemon.py for Termux debug mode) and holds the privileged
surface: iptables mutations, NFLOG socket bind, SO_MARK socket setup. The
daemon stays unprivileged and only speaks this protocol.

Framing: one request = one 4-byte big-endian length prefix + JSON body over
an AF_UNIX SOCK_STREAM socket. FD-passing ops ride SCM_RIGHTS ancillary data
on the same sendmsg/recvmsg cycle (socket.send_fds / socket.recv_fds).

Security model: the helper NEVER executes raw argv. Every iptables request
is validated token-by-token against the daemon's known rule grammar
(validate_iptables_argv) before execution. This is the enforcement of
"prebuilt templates only": the daemon's builders emit argv shapes from a
fixed vocabulary (ops, tables, targets, match modules, value grammars), and
anything outside that vocabulary is refused. Pair rules embed DNS-derived
IPs by design, so grammar validation of untrusted content is required
regardless of transport; a named-template registry would add nothing
against a compromised daemon beyond this grammar.

Ops (request -> reply):
  ipt      {family, argv, capture}   -> {rc, stdout?, stderr?}
  mksock_udp {port, mark}            -> fd passed back (SCM_RIGHTS)
  nflogfd  {group}                   -> fd passed back (SCM_RIGHTS)
  markfd   {mark} + outbound fd      -> helper sets SO_MARK on the borrowed fd
  ping     {}                        -> {ok}

Every reply echoes the request id.
"""

import json
import re
import socket
import struct

MAX_FRAME = 1 << 20  # 1 MiB: largest legitimate payload is an iptables -S dump

OP_IPT = "ipt"
OP_MKSOCK_UDP = "mksock_udp"
OP_NFLOGFD = "nflogfd"
OP_MARKFD = "markfd"
OP_PING = "ping"

FAMILIES = ("v4", "v6")


# NFLOG family for the netlink socket (matches the daemon's constant)
NETLINK_NETFILTER = 12


def send_frame(conn, obj, fds=()):
    """Send one framed JSON object; fds ride SCM_RIGHTS ancillary data."""
    frame = encode_frame(obj)
    if fds:
        socket.send_fds(conn, [frame], fds)
    else:
        conn.sendall(frame)


class ProtocolError(Exception):
    """Malformed frame or op — helper closes the connection."""


# === framing ===

def encode_frame(obj):
    body = json.dumps(obj, separators=(",", ":")).encode()
    if len(body) > MAX_FRAME:
        raise ProtocolError(f"frame too large: {len(body)}")
    return struct.pack("!I", len(body)) + body


def decode_frame(buf):
    """Parse one framed message from buf. Returns (obj, consumed) or
    (None, 0) when buf does not yet hold a complete frame."""
    if len(buf) < 4:
        return None, 0
    (length,) = struct.unpack_from("!I", buf, 0)
    if length > MAX_FRAME:
        raise ProtocolError(f"frame too large: {length}")
    if len(buf) < 4 + length:
        return None, 0
    body = buf[4:4 + length]
    try:
        obj = json.loads(body.decode())
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ProtocolError(f"bad frame body: {e}")
    if not isinstance(obj, dict):
        raise ProtocolError("frame body must be a JSON object")
    return obj, 4 + length


def recv_frame(conn, timeout=10.0):
    """Read one framed JSON object via recvmsg. Returns
    (obj, leftover, inherited_fds): ancillary SCM_RIGHTS fds (frame and fd
    ride ONE sendmsg — plain recv() would silently drop them), and any
    extra bytes after the frame. Raises ProtocolError/timeout/OSError."""
    conn.settimeout(timeout)
    buf = b""
    inherited = []
    while True:
        try:
            data, ancdata, _flags, _addr = conn.recvmsg(
                4096, socket.CMSG_SPACE(4 * 16))
        except socket.timeout:
            raise
        except OSError as e:
            raise ProtocolError(f"recv failed: {e}")
        if not data:
            raise ProtocolError("connection closed by peer")
        for level, ctype, cmsg_data in ancdata:
            if level == socket.SOL_SOCKET and ctype == socket.SCM_RIGHTS:
                n = len(cmsg_data) // 4
                inherited.extend(struct.unpack(f"{n}i", cmsg_data))
        buf += data
        obj, consumed = decode_frame(buf)
        if obj is not None:
            return obj, buf[consumed:], inherited


def request_with_fds(op, payload=None, fds=()):
    """Build a (frame, [fd,...]) pair for sendmsg. fds ride SCM_RIGHTS."""
    obj = dict(payload or {})
    obj["op"] = op
    return encode_frame(obj), list(fds)


# === iptables argv grammar (the helper's whitelist) ===

OPS = frozenset(("-C", "-I", "-A", "-D", "-N", "-F", "-X", "-S"))
TABLES = frozenset(("nat", "raw", "mangle", "filter"))
TARGETS = frozenset(("ACCEPT", "DROP", "REJECT", "NFLOG", "RETURN", "REDIRECT"))
MATCHES = frozenset(("conntrack", "limit", "multiport", "owner"))
PROTOS = frozenset(("udp", "tcp", "icmp", "ipv6-icmp", "sctp"))
CTSTATES = frozenset(("NEW", "ESTABLISHED", "RELATED", "INVALID", "DNAT",
                      "UNTRACKED"))
CHAIN_RE = re.compile(r"^[A-Za-z0-9_-]{1,28}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9._-]{1,15}$")
LIMIT_RE = re.compile(r"^\d+/(sec|min|hour|day)$")
MULTIPORT_RE = re.compile(r"^\d+(?::\d+)?(,\d+(?::\d+)?)*$")


def _valid_port(token):
    try:
        return 1 <= int(token) <= 65535
    except (ValueError, TypeError):
        return False


def _valid_port_spec(token, allow_range):
    """Single port or (for multiport lists) comma-separated ports/ranges."""
    if allow_range:
        return bool(MULTIPORT_RE.match(token)) and all(
            _valid_port(p if ":" not in p else p.split(":")[0])
            and _valid_port(p if ":" not in p else p.split(":")[1])
            for p in token.split(","))
    return _valid_port(token)


def _valid_addr(token, family):
    import ipaddress as _ip
    try:
        net = _ip.ip_network(token, strict=False)
    except ValueError:
        return False
    if family == "v6":
        return net.version == 6
    return net.version == 4


def _validate_value(flag, value, family):
    """Validate the argument of a value-taking flag. Returns True/False;
    unknown flags are refused (the daemon's builders never emit them)."""
    if flag in ("-t",):
        return value in TABLES
    if flag in ("-C", "-I", "-A", "-D", "-N", "-F", "-X", "-S"):
        return bool(CHAIN_RE.match(value))
    if flag == "-p":
        return value in PROTOS
    if flag in ("-s", "-d"):
        return _valid_addr(value, family)
    if flag in ("-i", "-o"):
        return bool(IFACE_RE.match(value))
    if flag == "-j":
        return value in TARGETS
    if flag == "-m":
        return value in MATCHES
    if flag in ("--dport", "--sport", "--to-ports"):
        return _valid_port_spec(value, allow_range=False)
    if flag in ("--dports", "--sports"):
        return _valid_port_spec(value, allow_range=True)
    if flag == "--ctstate":
        parts = value.split(",")
        return bool(parts) and all(p in CTSTATES for p in parts)
    if flag == "--limit":
        return bool(LIMIT_RE.match(value))
    if flag in ("--limit-burst", "--nflog-size", "--nflog-group",
                "--uid-owner"):
        return value.isdigit()
    # unknown flags: refused (fail-closed)
    return False


# boolean flags that take no value
_BOOLEAN_FLAGS = frozenset(("!", "--nflog-size",))

FLAGS_WITH_VALUE = frozenset((
    "-t", "-C", "-I", "-A", "-D", "-N", "-F", "-X", "-S",
    "-p", "-s", "-d", "-i", "-o", "-j", "-m",
    "--dport", "--sport", "--dports", "--sports", "--to-ports",
    "--ctstate", "--limit", "--limit-burst", "--nflog-size",
    "--nflog-group", "--uid-owner",
))


def validate_iptables_argv(argv, family):
    """Validate one iptables invocation against the daemon's rule grammar.

    Returns (ok, reason). The helper MUST refuse anything that fails here;
    the daemon self-checks before sending (cheap builder-bug backstop).

    Shape: optional leading [-t table], then an op token, then the chain
    (position digit for -I), then flag/value pairs and bare '!' negations.
    """
    if not isinstance(argv, list) or not argv or \
            not all(isinstance(a, str) for a in argv):
        return False, "argv must be a non-empty list of strings"
    if len(argv) > 64:
        return False, "argv too long"
    family = family if family in FAMILIES else None
    if family is None:
        return False, "bad family"
    rest = list(argv)
    if rest[0] == "-t":
        if len(rest) < 2 or rest[1] not in TABLES:
            return False, "bad table"
        rest = rest[2:]
    if not rest:
        return False, "missing op"
    op = rest[0]
    if op not in OPS:
        return False, f"op not allowed: {op!r}"
    rest = rest[1:]
    if not rest:
        return False, "missing chain"
    chain = rest[0]
    if not CHAIN_RE.match(chain):
        return False, f"bad chain: {chain!r}"
    rest = rest[1:]
    if op == "-I":
        # optional position digit
        if rest and rest[0].isdigit():
            rest = rest[1:]
    i = 0
    saw_negation = False
    while i < len(rest):
        token = rest[i]
        if token == "!":
            saw_negation = True
            if i + 1 >= len(rest):
                return False, "dangling '!' negation"
            if rest[i + 1] not in FLAGS_WITH_VALUE:
                return False, f"'!' must negate a value flag, got {rest[i + 1]!r}"
            i += 1
            continue
        saw_negation = False
        if token in FLAGS_WITH_VALUE:
            if i + 1 >= len(rest):
                return False, f"{token} missing value"
            if not _validate_value(token, rest[i + 1], family):
                return False, f"{token} bad value: {rest[i + 1]!r}"
            i += 2
            continue
        return False, f"unknown token: {token!r}"
    if saw_negation:
        return False, "dangling '!' negation"
    # mutation/query ops must carry a target (the daemon's builders always
    # emit one; -N/-F/-X are chain-only ops)
    if op in ("-C", "-I", "-A", "-D") and "-j" not in argv:
        return False, "missing target"
    return True, ""


# === reference helpers (both sides) ===

def iptables_binary(family):
    """The -w flag waits for the xtables lock (AFWall/vpnhotspot hold it)."""
    return ["ip6tables", "-w", "5"] if family == "v6" else ["iptables", "-w", "5"]


def run_iptables(family, argv, capture=False):
    """Run one validated iptables command. Returns (rc, stdout, stderr).
    Called ONLY by the helper (root side) after validation."""
    import subprocess
    ok, reason = validate_iptables_argv(argv, family)
    if not ok:
        return 1, "", f"refused ({reason})"
    try:
        r = subprocess.run(iptables_binary(family) + argv,
                           capture_output=True, text=True, timeout=30)
    except FileNotFoundError:
        return 1, "", "iptables binary not found"
    except subprocess.TimeoutExpired:
        return 1, "", "iptables timed out"
    if capture:
        return r.returncode, r.stdout or "", r.stderr or ""
    return r.returncode, "", r.stderr or ""