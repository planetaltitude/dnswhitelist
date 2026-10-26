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
import ipaddress
import os
import socket
import struct
import subprocess
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from dns_parser_utils import (
    TYPE_A,
    build_blocked_response,
    build_servfail,
    extract_valid_ips_from_wire,
    parse_query,
    strip_aaaa_answers,
)

CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")

ALLOWED_PORTS = "80,123,443,1025:65535"
UPSTREAM_TIMEOUT = 5.0
UPSTREAM_RETRIES = 2
WATCHDOG_INTERVAL = 10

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
    return cfg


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


def load_whitelist_file(path):
    if not os.path.isfile(path):
        return set()
    with open(path, "r") as f:
        return {line.strip().lower() for line in f if line.strip() and not line.strip().startswith("#")}


def _iptables_cmd(ipv6=False):
    if ipv6:
        return ["ip6tables"]
    return ["iptables"]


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

    for subnet in subnets:
        # intra-subnet DNS and replies
        cmds.append(["-A", chain, "-s", subnet, "-d", subnet,
                     "-p", "udp", "--dport", "53", "-j", "ACCEPT"])
        cmds.append(["-A", chain, "-d", subnet,
                     "-p", "udp", "--sport", "53", "-j", "ACCEPT"])
        # block DoT bypass from tethered clients
        cmds.append(["-A", chain, "-s", subnet, "-p", "tcp", "--dport", "853", "-j", "REJECT"])
        cmds.append(["-A", chain, "-s", subnet, "-p", "udp", "--dport", "853", "-j", "REJECT"])

    cmds.append(["-A", chain, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
    cmds.append(["-A", chain, "-j", "LOG", "--log-prefix", cfg["LOG_PREFIX"], "--log-level", "4"])
    cmds.append(["-A", chain, "-j", "REJECT"])
    return cmds


def build_pair_commands(cfg, client_ip, resolved_ip):
    """allow_pair rule set, identical to dns_whitelist_daemon_hardened."""
    chain = cfg["WHITELIST_CHAIN"]
    cmds = []
    for spec in (
        ("-s", client_ip, "-d", resolved_ip, "-p", "tcp", "-m", "multiport", "--dports", ALLOWED_PORTS, "-j", "ACCEPT"),
        ("-s", resolved_ip, "-d", client_ip, "-p", "tcp", "-m", "multiport", "--sports", ALLOWED_PORTS, "-j", "ACCEPT"),
        ("-s", client_ip, "-d", resolved_ip, "-p", "udp", "-m", "multiport", "--dports", ALLOWED_PORTS, "-j", "ACCEPT"),
        ("-s", resolved_ip, "-d", client_ip, "-p", "udp", "-m", "multiport", "--sports", ALLOWED_PORTS, "-j", "ACCEPT"),
        ("-s", client_ip, "-d", resolved_ip, "-p", "icmp", "-j", "ACCEPT"),
        ("-s", resolved_ip, "-d", client_ip, "-p", "icmp", "-j", "ACCEPT"),
    ):
        cmds.append(["-I", chain] + list(spec))
    return cmds


def build_teardown_commands(cfg):
    cmds = []
    for iface in cfg["TETHER_INTERFACES"]:
        for proto in ("udp", "tcp"):
            cmds.append(["-t", "nat", "-D", "PREROUTING", "-i", iface,
                         "-p", proto, "--dport", "53", "-j", "REDIRECT",
                         "--to-ports", str(cfg["PROXY_LISTEN_PORT"])])
    main_chain = cfg["MAIN_CHAIN"]
    cmds.append(["-D", main_chain, "-j", cfg["WHITELIST_CHAIN"]])
    return cmds


class Iptables:
    """Runs iptables; falls back to su -c when direct invocation fails."""

    def __init__(self, log, check_only=False):
        self.log = log
        self.check_only = check_only
        self._use_su = None  # None = unknown

    def _base(self):
        if self._use_su:
            return ["su", "-c"]
        return []

    def run(self, args):
        argv = self._base() + _iptables_cmd() + args
        if self.check_only:
            print(" ".join(argv))
            return True
        if self._use_su is None:
            try:
                result = subprocess.run(_iptables_cmd() + args, capture_output=True)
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
            argv = ["su", "-c"] + _iptables_cmd() + args
        try:
            result = subprocess.run(argv, capture_output=True)
        except FileNotFoundError:
            self.log("[!] iptables unavailable (no root?); rules not applied")
            return False
        if result.returncode != 0:
            self.log(f"[!] iptables failed: {result.returncode} "
                     f"{' '.join(sanitize_log_message(a) for a in args)}")
        return result.returncode == 0


class Daemon:
    def __init__(self, cfg, check_only=False):
        self.cfg = cfg
        self.check_only = check_only
        self.log = make_logger(cfg["LOG_FILE"])
        self.whitelist_domains = set()
        self.whitelist_mtime = None
        self.dns_seen_v4 = set()
        self.entry_count = 0
        self.entry_lock = threading.Lock()
        self.ipt = Iptables(self.log, check_only=check_only)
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
            self.whitelist_domains = load_whitelist_file(path)
            self.whitelist_mtime = mtime
            self.log(f"[*] Loaded {len(self.whitelist_domains)} whitelist domains")

    # === firewall ===
    def init_firewall(self):
        self.log("[*] Setting up iptables chains...")
        for cmd in build_iptables_commands(self.cfg):
            self.ipt.run(cmd)

    def teardown_firewall(self):
        if self.check_only:
            return
        self.log("[*] Tearing down iptables rules...")
        for cmd in build_teardown_commands(self.cfg):
            self.ipt.run(cmd)

    def watchdog(self):
        """AFWall re-inserts blanket ACCEPT rules at the top of FORWARD on
        restart; re-assert our jump and nat redirects periodically."""
        while not self._stop.wait(WATCHDOG_INTERVAL):
            try:
                for cmd in build_iptables_commands(self.cfg):
                    if cmd[:2] in (["-N", self.cfg["WHITELIST_CHAIN"]],
                                   ["-F", self.cfg["WHITELIST_CHAIN"]]):
                        continue
                    self.ipt.run(cmd)
            except Exception as e:
                self.log(f"[!] Watchdog error: {e}")

    # === rule insertion ===
    def allow_pair(self, client_ip, resolved_ip):
        if client_ip == resolved_ip:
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
                self.ipt.run(cmd)
            self.log(f"[+] Rules inserted: {client_ip} ↔ {resolved_ip}")
        except Exception as e:
            self.log(f"[!] Error inserting iptables rules: {e}")

    # === upstream ===
    def query_upstream(self, query_bytes):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(UPSTREAM_TIMEOUT)
        try:
            for _ in range(UPSTREAM_RETRIES):
                try:
                    sock.sendto(query_bytes, (self.cfg["UPSTREAM_DNS"], 53))
                    data, _ = sock.recvfrom(4096)
                    return data
                except socket.timeout:
                    continue
            return None
        finally:
            sock.close()

    # === per-query handling ===
    def handle_query(self, query_bytes, client_ip):
        """Returns response bytes for the client, or None to drop."""
        qname, qtype, is_valid = parse_query(query_bytes)
        if not is_valid:
            return None
        self.maybe_reload_whitelist()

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
        if qtype == TYPE_A:
            query_id = struct.unpack_from("!H", query_bytes, 0)[0]
            for resolved_ip in extract_valid_ips_from_wire(response):
                self.log(f"[.] Matched {qname}: {client_ip} ↔ {resolved_ip}")
                self.allow_pair(client_ip, resolved_ip)
        return response

    # === servers ===
    def serve_udp(self):
        listen_ip = "0.0.0.0"
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((listen_ip, int(self.cfg["PROXY_LISTEN_PORT"])))
        self.log(f"[*] UDP resolver listening on :{self.cfg['PROXY_LISTEN_PORT']}")
        while not self._stop.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except OSError:
                break
            response = self.handle_query(data, addr[0])
            if response:
                try:
                    sock.sendto(response, addr)
                except OSError:
                    pass
        sock.close()

    def serve_tcp(self):
        listen_ip = "0.0.0.0"
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((listen_ip, int(self.cfg["PROXY_LISTEN_PORT"])))
        server.listen(16)
        server.settimeout(1.0)
        self.log(f"[*] TCP resolver listening on :{self.cfg['PROXY_LISTEN_PORT']}")
        while not self._stop.is_set():
            try:
                conn, addr = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._serve_tcp_client, args=(conn, addr), daemon=True).start()
        server.close()

    def _serve_tcp_client(self, conn, addr):
        client_ip = addr[0]
        try:
            conn.settimeout(UPSTREAM_TIMEOUT)
            length_data = conn.recv(2)
            if len(length_data) < 2:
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
            self.log(f"[!] TCP client error from {client_ip}: {e}")
        finally:
            conn.close()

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
        threads = [
            threading.Thread(target=self.serve_udp, daemon=True),
            threading.Thread(target=self.serve_tcp, daemon=True),
            threading.Thread(target=self.watchdog, daemon=True),
        ]
        for t in threads:
            t.start()

        import signal

        def handle_signal(signum, frame):
            self.log(f"[*] Signal {signum} received; shutting down")
            self._stop.set()

        signal.signal(signal.SIGTERM, handle_signal)
        signal.signal(signal.SIGINT, handle_signal)

        try:
            while not self._stop.is_set():
                self._stop.wait(1.0)
        finally:
            self.teardown_firewall()
            self.log("[*] Stopped")


def main():
    parser = argparse.ArgumentParser(description="Android DNS whitelist daemon")
    parser.add_argument("--check", action="store_true",
                        help="print iptables commands without executing")
    args = parser.parse_args()

    cfg = load_config()
    if args.check:
        cfg["LOG_FILE"] = os.devnull
    daemon = Daemon(cfg, check_only=args.check)
    if args.check:
        missing = [key for key in REQUIRED_KEYS if key not in cfg]
        if missing:
            raise SystemExit(f"config missing keys: {', '.join(missing)}")
        print("# --- chain setup ---")
        for cmd in build_iptables_commands(cfg):
            print(" ".join(_iptables_cmd() + cmd))
        print("# --- per-pair rules (example) ---")
        for cmd in build_pair_commands(cfg, "192.168.43.100", "1.2.3.4"):
            print(" ".join(_iptables_cmd() + cmd))
        print("# --- teardown ---")
        for cmd in build_teardown_commands(cfg):
            print(" ".join(_iptables_cmd() + cmd))
        print(f"# whitelist: {cfg['WHITELIST_FILE']}")
        print(f"# upstream: {cfg['UPSTREAM_DNS']} port 53")
        print(f"# listen: 0.0.0.0:{cfg['PROXY_LISTEN_PORT']} (udp+tcp)")
        return
    daemon.run()


if __name__ == "__main__":
    main()
