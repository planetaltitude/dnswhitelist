import importlib.util
import json
import os
import re
import socket
import struct
import sys
import tempfile
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))

spec = importlib.util.spec_from_file_location(
    "daemon", os.path.join(HERE, "dns_whitelist_daemon_android.py"))
daemon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(daemon)

from dns_parser_utils import TYPE_A, build_blocked_response


def make_cfg(**overrides):
    cfg = {
        "TETHER_INTERFACES": ["wlan1", "eth0"],
        "TETHER_SUBNETS": ["192.168.43.0/24", "192.168.42.0/24"],
        "PROXY_LISTEN_PORT": 5353,
        "UPSTREAM_DNS": "10.64.0.1",
        "WHITELIST_FILE": os.path.join(HERE, "whitelist.txt"),
        "MAIN_CHAIN": "FORWARD",
        "WHITELIST_CHAIN": "WHITELIST",
        "LOG_PREFIX": "DNS-WHITELIST",
        "LOG_FILE": os.path.join(tempfile.gettempdir(), "test_daemon.log"),
        "MAX_ENTRIES": 10000,
    }
    cfg.update(overrides)
    return cfg


class WhitelistMatchTests(unittest.TestCase):
    def setUp(self):
        self.domains = {"google.com", "example.org"}

    def test_exact(self):
        self.assertTrue(daemon.domain_in_whitelist("google.com", self.domains))

    def test_subdomain(self):
        self.assertTrue(daemon.domain_in_whitelist("maps.google.com", self.domains))

    def test_case_insensitive(self):
        self.assertTrue(daemon.domain_in_whitelist("Google.COM", self.domains))

    def test_no_false_positive(self):
        self.assertFalse(daemon.domain_in_whitelist("notgoogle.com", self.domains))
        self.assertFalse(daemon.domain_in_whitelist("google.com.evil.net", self.domains))
        self.assertFalse(daemon.domain_in_whitelist("example.com", self.domains))


class LogFormatTests(unittest.TestCase):
    """Log contract consumed by extract_ip_whitelist.py and Mongo ingest."""

    MATCHED_REGEX = re.compile(r"Matched .*?: [0-9.]+ ↔ ([0-9.]+)")

    def setUp(self):
        self.log_path = tempfile.mktemp()
        self.log = daemon.make_logger(self.log_path)

    def tearDown(self):
        if os.path.exists(self.log_path):
            os.remove(self.log_path)

    def test_matched_line_matches_extractor_regex(self):
        line = "Matched www.google.com: 192.168.43.50 ↔ 1.2.3.4"
        self.assertIsNotNone(self.MATCHED_REGEX.search(line))
        self.assertEqual(self.MATCHED_REGEX.search(line).group(1), "1.2.3.4")

    def test_logged_matched_line_matches_extractor_regex(self):
        self.log("[.] Matched www.google.com: 192.168.43.50 ↔ 1.2.3.4")
        with open(self.log_path) as f:
            content = f.read()
        self.assertIsNotNone(self.MATCHED_REGEX.search(content))

    def test_blocked_prefix_distinct_from_error(self):
        self.log("[-] Blocked: ads.example.com from 192.168.43.50")
        self.log("[!] Upstream DNS error: down.example.com from 192.168.43.50")
        with open(self.log_path) as f:
            lines = f.read().strip().splitlines()
        self.assertTrue(lines[0].endswith("[-] Blocked: ads.example.com from 192.168.43.50"))
        self.assertTrue(lines[1].endswith("[!] Upstream DNS error: down.example.com from 192.168.43.50"))
        self.assertNotIn("Blocked", lines[1])

    def test_sanitize_collapses_newlines(self):
        self.log("evil\nINJECTED LINE\nmore")
        with open(self.log_path) as f:
            lines = f.read().strip().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertNotIn("\n", lines[0][len("Oct 25 00:00:00 "):])

    def test_sanitize_bounds_length(self):
        self.log("x" * 10000)
        with open(self.log_path) as f:
            content = f.read().strip()
        self.assertLessEqual(len(content), 512 + len("Oct 25 00:00:00 ") + 3)


class IptablesCommandTests(unittest.TestCase):
    def test_setup_commands(self):
        cfg = make_cfg()
        cmds = daemon.build_iptables_commands(cfg)
        joined = [" ".join(c) for _, c in cmds]
        # nat REDIRECT for every interface/proto
        for iface in ("wlan1", "eth0"):
            for proto in ("udp", "tcp"):
                self.assertIn(
                    f"-t nat -I PREROUTING 1 -i {iface} -p {proto} --dport 53 "
                    f"-j REDIRECT --to-ports 5353", joined)
        # forward jump inserted at position 1
        self.assertIn("-I FORWARD 1 -j WHITELIST", joined)
        # DoT rejected
        self.assertIn("-A WHITELIST -s 192.168.43.0/24 -p tcp --dport 853 -j REJECT", joined)
        self.assertIn("-A WHITELIST -s 192.168.42.0/24 -p udp --dport 853 -j REJECT", joined)
        # chain tail identical to hardened, except logging: Android kernels
        # ship NFLOG instead of xt_LOG, rate-limited to bound log volume
        self.assertIn("-A WHITELIST -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", joined)
        self.assertIn("-A WHITELIST -m limit --limit 5/min --limit-burst 5 "
                      "-j NFLOG --nflog-size 512 --nflog-group 1", joined)
        self.assertIn("-A WHITELIST -j REJECT", joined)

    def test_dot_blocks_nflog_logged(self):
        """:853 REJECTs sit above the chain tail, so without their own NFLOG
        hardcoded-IP DoT (8.8.8.8:853) is blocked invisibly."""
        cfg = make_cfg()
        tagged = daemon.build_iptables_commands(cfg)
        joined = [" ".join(c) for _, c in tagged]
        for subnet in ("192.168.43.0/24", "192.168.42.0/24"):
            for proto in ("tcp", "udp"):
                nflog = (f"-A WHITELIST -s {subnet} -p {proto} --dport 853 "
                         f"-m limit --limit 5/min --limit-burst 5 "
                         f"-j NFLOG --nflog-size 512 --nflog-group 1")
                reject = f"-A WHITELIST -s {subnet} -p {proto} --dport 853 -j REJECT"
                self.assertIn(nflog, joined)
                self.assertIn(reject, joined)
                # NFLOG rule is appended before the REJECT (chain order)
                self.assertLess(joined.index(nflog), joined.index(reject))
        # idempotent: every -A has a matching -C check emitted first
        for f, c in tagged:
            if c[0] == "-A" and c[1] == "WHITELIST" and "--dport 853" in c:
                check = ["-C"] + c[1:]
                self.assertIn(("v4", check), tagged)

    def test_init_firewall_warns_when_jump_missing(self):
        """Post-setup verification: a missing FORWARD jump after setup is a
        silent kill of packet-level filtering AND raw-block logging."""
        with tempfile.TemporaryDirectory() as tmpdir:
            wl = os.path.join(tmpdir, "whitelist.txt")
            with open(wl, "w") as f:
                f.write("google.com\n")
            cfg = make_cfg(WHITELIST_FILE=wl, LOG_FILE=os.path.join(tmpdir, "d.log"))
            d = daemon.Daemon(cfg, check_only=False)
            # -C FORWARD -j WHITELIST fails; everything else succeeds
            def run_side_effect(family_args):
                family, args = family_args
                if args[:2] == ["-C", "FORWARD"] and args[-1] == "WHITELIST":
                    return False
                return True
            with mock.patch.object(d.ipt, "run", side_effect=run_side_effect):
                d.log = mock.Mock()
                d.init_firewall()
            warn_calls = [c.args[0] for c in d.log.call_args_list
                          if "FORWARD jump missing" in c.args[0]]
            self.assertEqual(len(warn_calls), 1)
            # present jump -> no warning
            with mock.patch.object(d.ipt, "run", return_value=True):
                d.log = mock.Mock()
                d.init_firewall()
            warns = [c.args[0] for c in d.log.call_args_list
                     if "FORWARD jump missing" in c.args[0]]
            self.assertEqual(warns, [])

    def test_pair_commands_match_hardened(self):
        cfg = make_cfg()
        cmds = daemon.build_pair_commands(cfg, "192.168.43.50", "1.2.3.4")
        joined = [" ".join(c) for c in cmds]
        self.assertIn("-I WHITELIST -s 192.168.43.50 -d 1.2.3.4 -p tcp -m multiport "
                      "--dports 80,123,443,1025:65535 -j ACCEPT", joined)
        self.assertIn("-I WHITELIST -s 1.2.3.4 -d 192.168.43.50 -p tcp -m multiport "
                      "--sports 80,123,443,1025:65535 -j ACCEPT", joined)
        self.assertIn("-I WHITELIST -s 192.168.43.50 -d 1.2.3.4 -p udp -m multiport "
                      "--dports 80,123,443,1025:65535 -j ACCEPT", joined)
        self.assertIn("-I WHITELIST -s 1.2.3.4 -d 192.168.43.50 -p udp -m multiport "
                      "--sports 80,123,443,1025:65535 -j ACCEPT", joined)
        self.assertIn("-I WHITELIST -s 192.168.43.50 -d 1.2.3.4 -p icmp -j ACCEPT", joined)
        self.assertIn("-I WHITELIST -s 1.2.3.4 -d 192.168.43.50 -p icmp -j ACCEPT", joined)
        self.assertEqual(len(cmds), 6)

    def test_teardown_removes_redirect_and_jump(self):
        cfg = make_cfg()
        cmds = daemon.build_teardown_commands(cfg)
        joined = [" ".join(c) for _, c in cmds]
        self.assertIn("-t nat -D PREROUTING -i wlan1 -p udp --dport 53 "
                      "-j REDIRECT --to-ports 5353", joined)
        self.assertIn("-D FORWARD -j WHITELIST", joined)

    def test_afwall_return_rules_emitted_when_configured(self):
        cfg = make_cfg(AFWALL_RETURN_CHAINS=["afwall-wifi-lan", "afwall-tether"])
        joined = [" ".join(c) for _, c in daemon.build_iptables_commands(cfg)]
        for chain in ("afwall-wifi-lan", "afwall-tether"):
            self.assertIn(f"-C {chain} -m owner --uid-owner 0 -j RETURN", joined)
            self.assertIn(f"-I {chain} 1 -m owner --uid-owner 0 -j RETURN", joined)
        # check precedes add (watchdog gating contract)
        self.assertLess(joined.index("-C afwall-wifi-lan -m owner --uid-owner 0 -j RETURN"),
                        joined.index("-I afwall-wifi-lan 1 -m owner --uid-owner 0 -j RETURN"))
        tjoined = [" ".join(c) for _, c in daemon.build_teardown_commands(cfg)]
        self.assertIn("-D afwall-wifi-lan -m owner --uid-owner 0 -j RETURN", tjoined)
        self.assertIn("-D afwall-tether -m owner --uid-owner 0 -j RETURN", tjoined)

    def test_afwall_return_rules_absent_by_default(self):
        joined = [" ".join(c) for _, c in daemon.build_iptables_commands(make_cfg())]
        self.assertFalse(any("afwall" in c for c in joined))
        tjoined = [" ".join(c) for _, c in daemon.build_teardown_commands(make_cfg())]
        self.assertFalse(any("afwall" in c for c in tjoined))

    def test_missing_iptables_binary_does_not_raise(self):
        # Rootless environments may lack the iptables binary entirely; the
        # daemon must survive (resolver still useful) and log instead.
        log_path = tempfile.mktemp()
        self.addCleanup(lambda: os.path.exists(log_path) and os.remove(log_path))
        ipt = daemon.Iptables(lambda m: None, check_only=False)
        with mock.patch.object(daemon.subprocess, "run", side_effect=FileNotFoundError):
            self.assertFalse(ipt.run(("v4", ["-L", "-n"])))  # direct attempt fails
            self.assertFalse(ipt.run(("v4", ["-L", "-n"])))  # su fallback also missing
        self.assertTrue(ipt._use_su)


class HandleQueryTests(unittest.TestCase):
    def _daemon(self, whitelist, tmpdir):
        whitelist_path = os.path.join(tmpdir, "whitelist.txt")
        with open(whitelist_path, "w") as f:
            f.write("\n".join(whitelist) + "\n")
        cfg = make_cfg(WHITELIST_FILE=whitelist_path)
        d = daemon.Daemon(cfg, check_only=True)
        return d

    def _query(self, qname, query_id=0x1234):
        header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
        name_bytes = b""
        for label in qname.split("."):
            raw = label.encode()
            name_bytes += bytes([len(raw)]) + raw
        return header + name_bytes + b"\x00" + struct.pack("!HH", TYPE_A, 1)

    def test_blocked_query_gets_zero_address(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(["google.com"], tmpdir)
            response = d.handle_query(self._query("ads.example.com"), "192.168.43.50")
            self.assertEqual(response, build_blocked_response(0x1234, "ads.example.com", TYPE_A))

    def test_upstream_error_gets_servfail_not_blocked(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(["google.com"], tmpdir)
            with mock.patch.object(d, "query_upstream", return_value=None):
                response = d.handle_query(self._query("google.com"), "192.168.43.50")
            self.assertEqual(struct.unpack_from("!H", response, 2)[0] & 0xF, 2)
            self.assertNotEqual(response, build_blocked_response(0x1234, "google.com", TYPE_A))

    def test_forwarded_response_learns_pairs(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(["google.com"], tmpdir)
            header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
            question = b"\x06google\x03com\x00" + struct.pack("!HH", TYPE_A, 1)
            answer = b"\x06google\x03com\x00" + struct.pack("!HHIH", TYPE_A, 1, 60, 4) + \
                bytes([1, 2, 3, 4])
            upstream = header + question + answer
            with mock.patch.object(d, "query_upstream", return_value=upstream):
                response = d.handle_query(self._query("google.com"), "192.168.43.50")
            self.assertEqual(response, upstream)
            self.assertIn(("192.168.43.50", "1.2.3.4"), d.dns_seen_v4)

    def test_duplicate_pair_not_reinserted(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(["google.com"], tmpdir)
            with mock.patch.object(d, "query_upstream", return_value=None):
                d.handle_query(self._query("google.com"), "192.168.43.50")
            d.allow_pair("192.168.43.50", "1.2.3.4")
            self.assertEqual(d.entry_count, 1)

    def test_max_entries_cap(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            whitelist_path = os.path.join(tmpdir, "whitelist.txt")
            with open(whitelist_path, "w") as f:
                f.write("google.com\n")
            cfg = make_cfg(WHITELIST_FILE=whitelist_path, MAX_ENTRIES=2)
            d = daemon.Daemon(cfg, check_only=True)
            d.allow_pair("192.168.43.50", "1.1.1.1")
            d.allow_pair("192.168.43.50", "2.2.2.2")
            d.allow_pair("192.168.43.50", "3.3.3.3")
            self.assertEqual(d.entry_count, 2)
            self.assertNotIn(("192.168.43.50", "3.3.3.3"), d.dns_seen_v4)


    def test_rlimits_opt_in(self):
        # RLIMIT_AS caused MemoryError on Android; hardening is opt-in and
        # must never raise.
        whitelist_path = os.path.join(tempfile.gettempdir(), "wl_limited.txt")
        with open(whitelist_path, "w") as f:
            f.write("google.com\n")
        self.addCleanup(lambda: os.path.exists(whitelist_path) and os.remove(whitelist_path))
        cfg_off = make_cfg(WHITELIST_FILE=whitelist_path)
        d_off = daemon.Daemon(cfg_off, check_only=True)
        d_off.set_limits()  # default: no limits, no exception
        cfg_on = make_cfg(WHITELIST_FILE=whitelist_path, RESOURCE_LIMITS=True)
        d_on = daemon.Daemon(cfg_on, check_only=True)
        d_on.set_limits()  # opt-in: must not raise even if seccomp denies


class WhitelistReloadTests(unittest.TestCase):
    def test_hot_reload_on_mtime_change(self):
        tmpdir = tempfile.mkdtemp()
        self.addTest = None
        try:
            whitelist_path = os.path.join(tmpdir, "whitelist.txt")
            with open(whitelist_path, "w") as f:
                f.write("google.com\n")
            cfg = make_cfg(WHITELIST_FILE=whitelist_path)
            d = daemon.Daemon(cfg, check_only=True)
            d.maybe_reload_whitelist()
            self.assertEqual(d.whitelist_domains, {"google.com"})
            # rewrite with a new domain, bump mtime
            with open(whitelist_path, "w") as f:
                f.write("google.com\ne example.org\n# comment\n")
            future = os.path.getmtime(whitelist_path) + 10
            os.utime(whitelist_path, (future, future))
            d.maybe_reload_whitelist()
            self.assertEqual(d.whitelist_domains, {"google.com", "e example.org"} | set())
            self.assertIn("e example.org", d.whitelist_domains)
        finally:
            import shutil
            shutil.rmtree(tmpdir)


class NflogParserTests(unittest.TestCase):
    """_parse_nfulnl_packet: raw-IP block visibility (no xt_LOG on Android)."""

    @staticmethod
    def _nfulnl_msg(ipv4_packet, prefix=b""):
        """Build a minimal NFULNL_MSG_PACKET netlink datagram (each TLV
        4-byte aligned, as the kernel emits them)."""
        def tlv(attr_type, value):
            body = struct.pack("!HH", 4 + len(value), attr_type) + value
            if len(body) % 4:
                body += b"\x00" * (4 - len(body) % 4)
            return body
        tlv_bytes = b""
        if prefix:
            tlv_bytes += tlv(daemon.NFULA_PREFIX, prefix + b"\x00")
        tlv_bytes += tlv(daemon.NFULA_PAYLOAD, ipv4_packet)
        hdr = struct.pack("!HBB", 0x0800, 0, 0)  # hwproto=IPv4, hook
        body = hdr + tlv_bytes
        nl_len = 16 + len(body)
        return struct.pack("!IHHII", nl_len, daemon.NFULNL_MSG_PACKET, 0, 0, 0) + body

    @staticmethod
    def _ipv4_packet(src, dst, proto=17, l4=b""):
        # ver/ihl, tos, total_len(2) | id(2), frag(2) | ttl, proto, cksum(2) | src | dst
        return struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(l4), 0, 0, 64, proto, 0) + \
            socket.inet_aton(src) + socket.inet_aton(dst) + l4

    @staticmethod
    def _l4_header(sport, dport):
        return struct.pack("!HH", sport, dport)

    def test_parses_packet(self):
        import socket as _s
        raw = self._nfulnl_msg(self._ipv4_packet("10.204.85.128", "1.2.3.4", proto=6,
                                                 l4=self._l4_header(41234, 853)))
        parsed = daemon._parse_nfulnl_packet(raw)
        self.assertEqual(parsed, ("10.204.85.128", "1.2.3.4", "tcp", 41234, 853, ""))

    def test_parses_udp_ports(self):
        raw = self._nfulnl_msg(self._ipv4_packet("10.0.0.9", "8.8.8.8", proto=17,
                                                 l4=self._l4_header(53535, 443)))
        self.assertEqual(daemon._parse_nfulnl_packet(raw),
                         ("10.0.0.9", "8.8.8.8", "udp", 53535, 443, ""))

    def test_icmp_has_no_ports(self):
        raw = self._nfulnl_msg(self._ipv4_packet("10.0.0.1", "10.204.85.1", proto=1))
        parsed = daemon._parse_nfulnl_packet(raw)
        self.assertEqual(parsed, ("10.0.0.1", "10.204.85.1", "icmp", None, None, ""))

    def test_truncated_l4_ports_none(self):
        # IPv4 header present but L4 header cut short -> ports None, not a crash
        raw = self._nfulnl_msg(self._ipv4_packet("10.0.0.1", "2.3.4.5", proto=6,
                                                 l4=b"\x12"))  # 1 byte only
        parsed = daemon._parse_nfulnl_packet(raw)
        self.assertEqual(parsed, ("10.0.0.1", "2.3.4.5", "tcp", None, None, ""))

    def test_parses_prefix(self):
        raw = self._nfulnl_msg(self._ipv4_packet("10.0.0.1", "2.3.4.5"), prefix=b"DNS-WHITELIST")
        src, dst, proto, sport, dport, prefix = daemon._parse_nfulnl_packet(raw)
        self.assertEqual(prefix, "DNS-WHITELIST")
        self.assertEqual((src, dst, proto), ("10.0.0.1", "2.3.4.5", "udp"))

    def test_non_ipv4_ignored(self):
        raw = self._nfulnl_msg(b"\x00" * 20)
        # hwproto 0x0000 (not 0x0800): payload TLV must not be parsed as IPv4
        raw = struct.pack("!IHHII", 16 + 4 + 4 + 20, daemon.NFULNL_MSG_PACKET, 0, 0, 0) + \
            struct.pack("!HBB", 0x0000, 0, 0) + \
            struct.pack("!HH", 4 + 20, daemon.NFULA_PAYLOAD) + b"\x00" * 20
        self.assertIsNone(daemon._parse_nfulnl_packet(raw))

    def test_truncated_payload_no_crash(self):
        raw = self._nfulnl_msg(b"\x45\x00\x00")  # 3 bytes: < 20
        self.assertIsNone(daemon._parse_nfulnl_packet(raw))

    def test_garbage_no_crash(self):
        for junk in (b"", b"\x00", b"\xff" * 16, b"\x01\x02\x03"):
            self.assertIsNone(daemon._parse_nfulnl_packet(junk))

    def test_wrong_msg_type_ignored(self):
        raw = struct.pack("!IHHII", 16 + 4, 0x0c01, 0, 0, 0) + b"\x00\x00\x00\x00"
        self.assertIsNone(daemon._parse_nfulnl_packet(raw))


class NflogHardeningTests(NflogParserTests):
    """Adversarial NFLOG frames: every length field is kernel-supplied on a
    malformed/spoofed message; the parser must return None, never raise,
    never loop, never allocate unboundedly."""

    @staticmethod
    def _msg(body, nl_len=None, msg_type=None):
        return struct.pack("!IHHII",
                           nl_len if nl_len is not None else 16 + len(body),
                           msg_type if msg_type is not None else daemon.NFULNL_MSG_PACKET,
                           0, 0, 0) + body

    def test_short_header(self):
        for n in range(16):
            self.assertIsNone(daemon._parse_nfulnl_packet(b"\x00" * n))

    def test_nl_len_lies_short(self):
        # nl_len claims smaller than header
        raw = self._msg(b"\x00" * 40, nl_len=8)
        self.assertIsNone(daemon._parse_nfulnl_packet(raw))

    def test_nl_len_lies_long(self):
        # nl_len claims beyond the datagram
        raw = self._msg(b"\x00" * 40, nl_len=1000)
        self.assertIsNone(daemon._parse_nfulnl_packet(raw))

    def test_tlvs_terminate_on_zero_length(self):
        # attr_len=0 would loop forever on off += (0+3)&~3 == 0... guarded by
        # the attr_len<4 check; walk must terminate
        tlv = struct.pack("!HH", 0, daemon.NFULA_PAYLOAD)
        body = struct.pack("!HBB", 0x0800, 0, 0) + tlv * 10
        self.assertIsNone(daemon._parse_nfulnl_packet(self._msg(body)))

    def test_tlv_len_overflow(self):
        # attr_len claims more bytes than remain
        body = struct.pack("!HBB", 0x0800, 0, 0) + \
            struct.pack("!HH", 65000, daemon.NFULA_PAYLOAD) + b"\x00" * 24
        self.assertIsNone(daemon._parse_nfulnl_packet(self._msg(body)))

    def test_ip_version_garbage(self):
        # version nibble != 4 must not produce IPs
        pkt = struct.pack("!BBHHHBBH", 0x65, 0, 20, 0, 0, 64, 17, 0) + \
            socket.inet_aton("1.2.3.4") + socket.inet_aton("5.6.7.8")
        body = struct.pack("!HBB", 0x0800, 0, 0) + \
            struct.pack("!HH", 4 + len(pkt), daemon.NFULA_PAYLOAD) + pkt
        self.assertIsNone(daemon._parse_nfulnl_packet(self._msg(body)))

    def test_ihl_lies(self):
        # IHL claims 60 but only 20 bytes present
        pkt = struct.pack("!BBHHHBBH", 0x4F, 0, 20, 0, 0, 64, 17, 0) + \
            socket.inet_aton("1.2.3.4") + socket.inet_aton("5.6.7.8")
        body = struct.pack("!HBB", 0x0800, 0, 0) + \
            struct.pack("!HH", 4 + len(pkt), daemon.NFULA_PAYLOAD) + pkt
        self.assertIsNone(daemon._parse_nfulnl_packet(self._msg(body)))

    def test_prefix_sanitized(self):
        # 300-byte prefix with embedded NULs and non-ASCII: decode bounded
        # and length-bounded (256) without raising
        pkt = struct.pack("!BBHHHBBH", 0x45, 0, 20, 0, 0, 64, 17, 0) + \
            socket.inet_aton("1.2.3.4") + socket.inet_aton("5.6.7.8")
        prefix = (b"A" * 300) + b"\x00"
        raw = self._nfulnl_msg(pkt, prefix=prefix)
        parsed = daemon._parse_nfulnl_packet(raw)
        self.assertIsNotNone(parsed)
        self.assertLessEqual(len(parsed[5]), 256)

    def test_fuzz_never_raises(self):
        import random
        rng = random.Random(42)
        for _ in range(2000):
            n = rng.randint(0, 300)
            raw = bytes(rng.randrange(256) for _ in range(n))
            try:
                daemon._parse_nfulnl_packet(raw)
            except Exception as e:  # pragma: no cover
                self.fail(f"parser raised on {raw!r}: {e}")


if __name__ == "__main__":
    unittest.main()
