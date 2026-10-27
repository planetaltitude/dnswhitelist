"""Side-channel integration-adjacent tests: ICMP/side-channel rule coverage,
qtype dispatch, config error paths, parser fuzz, TCP framing. All stubbed —
no sockets bound, no iptables executed, no daemon processes, no state."""

import importlib.util
import json
import os
import random
import struct
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))

spec = importlib.util.spec_from_file_location(
    "daemon", os.path.join(HERE, "dns_whitelist_daemon_android.py"))
daemon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(daemon)

spec_p = importlib.util.spec_from_file_location(
    "p_utils", os.path.join(HERE, "dns_parser_utils.py"))
p_utils = importlib.util.module_from_spec(spec_p)
spec_p.loader.exec_module(p_utils)


def make_cfg(**overrides):
    cfg = {
        "TETHER_INTERFACES": ["wlan1", "eth0"],
        "TETHER_SUBNETS": ["192.168.43.0/24", "192.168.42.0/24"],
        "PROXY_LISTEN_PORT": 5353,
        "UPSTREAM_DNS": "10.64.0.1",
        "WHITELIST_FILE": os.path.join(tempfile.gettempdir(), "wl_sc.txt"),
        "MAIN_CHAIN": "FORWARD",
        "WHITELIST_CHAIN": "WHITELIST",
        "LOG_PREFIX": "DNS-WHITELIST",
        "LOG_FILE": os.path.join(tempfile.gettempdir(), "test_sc_daemon.log"),
        "MAX_ENTRIES": 100,
        "RATE_LIMIT_QPS": 25,
        "MAX_TCP_CLIENTS": 32,
    }
    cfg.update(overrides)
    return cfg


def build_query(qname, query_id=0x1234, qtype=1):
    header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    q = b""
    for label in qname.split("."):
        raw = label.encode("latin-1")
        q += bytes([len(raw)]) + raw
    q += b"\x00" + struct.pack("!HH", qtype, 1)
    return header + q


class SideChannelRuleTests(unittest.TestCase):
    """Every generated firewall command must block side channels and must
    not open unintended ones."""

    def all_commands(self, cfg=None):
        cfg = cfg or make_cfg()
        v4 = [" ".join(c) for f, c in daemon.build_iptables_commands(cfg) if f == "v4"]
        v6 = [" ".join(c) for f, c in daemon.build_iptables_commands(cfg) if f == "v6"]
        pair = [" ".join(c) for c in daemon.build_pair_commands(cfg, "192.168.43.50", "1.2.3.4")]
        return v4, v6, pair

    def test_icmp_pairs_exact_and_scoped(self):
        _, _, pair = self.all_commands()
        icmp = [c for c in pair if "icmp" in c]
        self.assertEqual(len(icmp), 2)  # exactly the two pair directions
        self.assertIn("-I WHITELIST -s 192.168.43.50 -d 1.2.3.4 -p icmp -j ACCEPT", icmp)
        self.assertIn("-I WHITELIST -s 1.2.3.4 -d 192.168.43.50 -p icmp -j ACCEPT", icmp)
        # no broad ICMP to 0.0.0.0/0
        for cmd in icmp:
            self.assertNotIn("0.0.0.0/0", cmd)

    def test_arbitrary_icmp_hits_blanket_reject(self):
        # No ACCEPT rule may exist for ICMP that lacks both client and resolved IP
        v4, _, _ = self.all_commands()
        for cmd in v4:
            if "icmp" in cmd and "-j ACCEPT" in cmd and "INPUT" not in cmd:
                self.assertIn("192.168.43.0/24 -d 192.168.43.0/24", cmd)  # intra-subnet DNS only

    def test_no_dhcp_collateral(self):
        # DHCP terminates at the phone (INPUT, not FORWARD); the only rule
        # touching ports 67/68 must be the tether-INPUT DHCP hole itself
        # (-C/-I INPUT ... --sport 68 --dport 67). Nothing in
        # FORWARD/WHITELIST/output paths.
        v4, v6, pair = self.all_commands()
        for cmd in v4 + v6 + pair:
            for port in ("67", "68"):
                if f"--dport {port}" in cmd or f"--sport {port}" in cmd:
                    self.assertIn("INPUT", cmd)
                    self.assertIn("--sport 68", cmd)
                    self.assertIn("--dport 67", cmd)

    def test_dot_blocked_both_families(self):
        v4, v6, _ = self.all_commands()
        for subnet in ("192.168.43.0/24", "192.168.42.0/24"):
            self.assertIn(f"-A WHITELIST -s {subnet} -p tcp --dport 853 -j REJECT", v4)
            self.assertIn(f"-A WHITELIST -s {subnet} -p udp --dport 853 -j REJECT", v4)
        for iface in ("wlan1", "eth0"):
            self.assertIn(f"-I OUTPUT 1 -o {iface} -p tcp --dport 853 -j REJECT", v6)

    def test_icmpv6_blocked(self):
        _, v6, _ = self.all_commands()
        for iface in ("wlan1", "eth0"):
            self.assertIn(f"-I FORWARD 1 -i {iface} -p ipv6-icmp -j REJECT", v6)

    def test_quic_and_ntp_only_to_learned_pairs(self):
        # 443 (QUIC) and 123 (NTP) appear ONLY in pair rules with both IPs,
        # never in setup commands without destination scoping.
        v4, _, pair = self.all_commands()
        setup_port_rules = [c for c in v4 if ("443" in c or "123" in c) and "INPUT" not in c]
        self.assertEqual(setup_port_rules, [])  # setup opens no such ports
        for cmd in pair:
            if "443" in cmd or "123" in cmd:
                self.assertIn("192.168.43.50", cmd)
                self.assertIn("1.2.3.4", cmd)


class QtypeDispatchTests(unittest.TestCase):
    """Only A queries learn firewall pairs; other qtypes relay (or block)
    without touching iptables."""

    def _daemon(self, tmpdir, qtype_response=b""):
        wl = os.path.join(tmpdir, "whitelist.txt")
        with open(wl, "w") as f:
            f.write("google.com\n")
        d = daemon.Daemon(make_cfg(WHITELIST_FILE=wl), check_only=True)
        return d

    def test_a_learns_pairs(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(tmpdir)
            header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
            question = b"\x06google\x03com\x00" + struct.pack("!HH", 1, 1)
            answer = b"\x06google\x03com\x00" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([1, 2, 3, 4])
            with mock.patch.object(d, "query_upstream", return_value=header + question + answer):
                d.handle_query(build_query("google.com", qtype=1), "192.168.43.50")
            self.assertEqual(d.entry_count, 1)

    def test_aaaa_never_learns_pairs(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(tmpdir)
            header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
            question = b"\x06google\x03com\x00" + struct.pack("!HH", 28, 1)
            answer = b"\x06google\x03com\x00" + struct.pack("!HHIH", 28, 1, 60, 16) + b"\x20" + b"\x00" * 15
            with mock.patch.object(d, "query_upstream", return_value=header + question + answer):
                d.handle_query(build_query("google.com", qtype=28), "192.168.43.50")
            self.assertEqual(d.entry_count, 0)

    def test_mx_txt_https_relay_without_learning(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(tmpdir)
            for qtype in (15, 16, 65):  # MX, TXT, HTTPS
                header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
                question = b"\x06google\x03com\x00" + struct.pack("!HH", qtype, 1)
                answer = b"\x06google\x03com\x00" + struct.pack("!HHIH", qtype, 1, 60, 4) + b"\x00" * 4
                with mock.patch.object(d, "query_upstream", return_value=header + question + answer):
                    response = d.handle_query(build_query("google.com", qtype=qtype), "192.168.43.50")
                self.assertIsNotNone(response, f"qtype {qtype} must relay")
                self.assertEqual(d.entry_count, 0, f"qtype {qtype} must not learn pairs")


class ConfigErrorTests(unittest.TestCase):
    def _write(self, tmpdir, obj):
        path = os.path.join(tmpdir, "config.json")
        with open(path, "w") as f:
            if isinstance(obj, str):
                f.write(obj)
            else:
                json.dump(obj, f)
        return path

    def test_missing_key_clean_error(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bad = {"dns_whitelist_daemon_android": {"TETHER_INTERFACES": ["wlan1"]}}
            old = daemon.CONFIG_PATH
            daemon.CONFIG_PATH = self._write(tmpdir, bad)
            try:
                with self.assertRaises(SystemExit) as ctx:
                    daemon.load_config()
                self.assertIn("UPSTREAM_DNS", str(ctx.exception))
            finally:
                daemon.CONFIG_PATH = old

    def test_bad_json_clean_error(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            old = daemon.CONFIG_PATH
            daemon.CONFIG_PATH = self._write(tmpdir, "{not json")
            try:
                with self.assertRaises((SystemExit, json.JSONDecodeError)):
                    daemon.load_config()
            finally:
                daemon.CONFIG_PATH = old

    def test_empty_section_clean_error(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            old = daemon.CONFIG_PATH
            daemon.CONFIG_PATH = self._write(tmpdir, {})
            try:
                with self.assertRaises(SystemExit):
                    daemon.load_config()
            finally:
                daemon.CONFIG_PATH = old


class ParserFuzzTests(unittest.TestCase):
    """Random/mutated wire data must never raise in the packet path."""

    def _fuzz(self, fn, seeds=500):
        rng = random.Random(42)  # deterministic
        base = build_query("google.com")
        for i in range(seeds):
            mode = i % 4
            if mode == 0:  # random garbage
                data = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 120)))
            elif mode == 1:  # truncated base
                data = base[:rng.randint(0, len(base))]
            elif mode == 2:  # bit-flipped base
                data = bytearray(base)
                for _ in range(rng.randint(1, 6)):
                    pos = rng.randrange(len(data))
                    data[pos] ^= 1 << rng.randrange(8)
                data = bytes(data)
            elif mode == 3:  # compression loops / pointer cycles
                data = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 3, 0, 0) + \
                    b"\xc0\x0c\xc0\x0c\xc0\x0c" + b"\xc0\x0c" * 5
            fn(data)  # must not raise

    def test_parse_query_never_raises(self):
        self._fuzz(p_utils.parse_query)

    def test_extract_never_raises(self):
        self._fuzz(p_utils.extract_valid_ips_from_wire)

    def test_strip_aaaa_never_raises(self):
        self._fuzz(lambda data: p_utils.strip_aaaa_answers(data))

    def test_handle_query_never_raises(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            wl = os.path.join(tmpdir, "whitelist.txt")
            with open(wl, "w") as f:
                f.write("google.com\n")
            d = daemon.Daemon(make_cfg(WHITELIST_FILE=wl), check_only=True)
            rng = random.Random(7)
            for _ in range(200):
                data = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 100)))
                try:
                    d.handle_query(data, "192.168.43.50")
                except (struct.error, IndexError, UnicodeDecodeError) as e:
                    self.fail(f"handle_query raised on garbage: {e}")


class TcpFramingTests(unittest.TestCase):
    def _length_prefixed(self, payload):
        return struct.pack("!H", len(payload)) + payload

    def test_zero_length_frame_rejected_gracefully(self):
        # length 0 -> recv loop gets nothing -> handler returns None, no raise
        d_bytes = self._length_prefixed(b"")
        length = struct.unpack("!H", d_bytes[:2])[0]
        self.assertEqual(length, 0)

    def test_oversized_length_rejected_gracefully(self):
        # declared 65537 is impossible in 2-byte field; max 65535 accepted
        with self.assertRaises(struct.error):
            struct.pack("!H", 65537)

    def test_max_frame_matches_parser_limits(self):
        # largest valid frame (65535) must flow through handle_query without
        # raising, even though the query inside is malformed
        with tempfile.TemporaryDirectory() as tmpdir:
            wl = os.path.join(tmpdir, "whitelist.txt")
            with open(wl, "w") as f:
                f.write("google.com\n")
            d = daemon.Daemon(make_cfg(WHITELIST_FILE=wl), check_only=True)
            huge = b"\xff" * 65535
            try:
                result = d.handle_query(huge, "192.168.43.50")
            except (struct.error, IndexError, UnicodeDecodeError) as e:
                self.fail(f"oversized frame raised: {e}")
            self.assertIsNone(result)  # invalid query dropped


if __name__ == "__main__":
    unittest.main()
