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
            with mock.patch.object(d.ipt, "run", side_effect=run_side_effect), \
                    mock.patch.object(d.ipt, "run_capture", return_value=""):
                d.log = mock.Mock()
                d.init_firewall()
            warn_calls = [c.args[0] for c in d.log.call_args_list
                          if "FORWARD jump missing" in c.args[0]]
            self.assertEqual(len(warn_calls), 1)
            # present jump -> no warning
            with mock.patch.object(d.ipt, "run", return_value=True), \
                    mock.patch.object(d.ipt, "run_capture", return_value=""):
                d.log = mock.Mock()
                d.init_firewall()
            warns = [c.args[0] for c in d.log.call_args_list
                     if "FORWARD jump missing" in c.args[0]]
            self.assertEqual(warns, [])

    def test_pair_commands(self):
        """Pair rule shape; per-proto port lists (linux organization) —
        SSH (22) is tcp-only, udp omits it; allowed ports intentionally
        differ from hardened (Android adds 22 for whitelisted pairs)."""
        cfg = make_cfg()
        cmds = daemon.build_pair_commands(cfg, "192.168.43.50", "1.2.3.4")
        joined = [" ".join(c) for c in cmds]
        self.assertIn("-I WHITELIST -s 192.168.43.50 -d 1.2.3.4 -p tcp -m multiport "
                      "--dports 22,80,123,443,1025:65535 -j ACCEPT", joined)
        self.assertIn("-I WHITELIST -s 1.2.3.4 -d 192.168.43.50 -p tcp -m multiport "
                      "--sports 22,80,123,443,1025:65535 -j ACCEPT", joined)
        self.assertIn("-I WHITELIST -s 192.168.43.50 -d 1.2.3.4 -p udp -m multiport "
                      "--dports 123,443,1025:65535 -j ACCEPT", joined)
        self.assertIn("-I WHITELIST -s 1.2.3.4 -d 192.168.43.50 -p udp -m multiport "
                      "--sports 123,443,1025:65535 -j ACCEPT", joined)
        self.assertIn("-I WHITELIST -s 192.168.43.50 -d 1.2.3.4 -p icmp -j ACCEPT", joined)
        self.assertIn("-I WHITELIST -s 1.2.3.4 -d 192.168.43.50 -p icmp -j ACCEPT", joined)
        self.assertEqual(len(cmds), 6)

    def test_ssh_port_in_pair_rules(self):
        """22/SSH must stay in the TCP pair list for whitelisted pairs — a
        refactor dropping it would silently break tether-client SSH."""
        cfg = make_cfg()
        joined = [" ".join(c) for c in daemon.build_pair_commands(cfg, "192.168.43.50", "1.2.3.4")]
        self.assertTrue(any("--dports 22," in c and "-p tcp" in c for c in joined), joined)

    def test_no_ssh_in_udp_pair_rules(self):
        """Per-proto split: udp pair specs carry no port-22 spec."""
        cfg = make_cfg()
        joined = [" ".join(c) for c in daemon.build_pair_commands(cfg, "192.168.43.50", "1.2.3.4")]
        udp_specs = [c for c in joined if "-p udp" in c]
        self.assertTrue(udp_specs)
        self.assertFalse(any("22," in c for c in udp_specs), udp_specs)

    def test_853_never_in_pair_rules(self):
        """:853 (DoT) must stay out of whitelisted-pair ports — it is
        REJECTed at subnet level with NFLOG logging. ALLOWED_PORTS never
        includes it; a future port-list edit must not add it."""
        cfg = make_cfg()
        joined = [" ".join(c) for c in daemon.build_pair_commands(cfg, "192.168.43.50", "1.2.3.4")]
        self.assertFalse(any("853" in c for c in joined), joined)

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

    def _query(self, qname, query_id=0x1234, qtype=TYPE_A):
        header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
        name_bytes = b""
        for label in qname.split("."):
            raw = label.encode()
            name_bytes += bytes([len(raw)]) + raw
        return header + name_bytes + b"\x00" + struct.pack("!HH", qtype, 1)

    def test_blocked_query_gets_zero_address(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(["google.com"], tmpdir)
            response = d.handle_query(self._query("ads.example.com"), "192.168.43.50")
            self.assertEqual(response, build_blocked_response(0x1234, "ads.example.com", TYPE_A))

    def test_blocked_non_a_query_gets_nodata(self):
        """Blocked domain with a non-A qtype → NODATA (NOERROR, an=0),
        NOT an A 0.0.0.0 answer to a TXT question (wire-inconsistent).
        Rust parity: tests/dns_wire.rs::test_blocked_response_nodata_for_non_a."""
        from dns_parser_utils import build_blocked_response as bbr
        for qtype in (16, 28):  # TXT, AAAA
            with tempfile.TemporaryDirectory() as tmpdir:
                d = self._daemon(["google.com"], tmpdir)
                query = self._query("ads.example.com", qtype=qtype)
                response = d.handle_query(query, "192.168.43.50")
                self.assertEqual(response, bbr(0x1234, "ads.example.com", qtype))
                ancount = struct.unpack_from("!H", response, 6)[0]
                self.assertEqual(ancount, 0, "NODATA: empty answer section")
                self.assertEqual(struct.unpack_from("!H", response, 2)[0] & 0xF, 0)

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
                f.write("google.com\nexample.org\n# comment\n")
            future = os.path.getmtime(whitelist_path) + 10
            os.utime(whitelist_path, (future, future))
            d.maybe_reload_whitelist()
            self.assertEqual(d.whitelist_domains, {"google.com", "example.org"})
            self.assertIn("example.org", d.whitelist_domains)
        finally:
            import shutil
            shutil.rmtree(tmpdir)

    def test_invalid_entries_skipped_and_logged(self):
        """The whitelist file is a trust boundary: entries gate rule
        insertion. Malformed lines (spaces, path components, overlong
        labels) are skipped and logged — never silently trusted."""
        tmpdir = tempfile.mkdtemp()
        try:
            whitelist_path = os.path.join(tmpdir, "whitelist.txt")
            with open(whitelist_path, "w") as f:
                f.write("google.com\nfoo bar\nevil;com\nexample.org\n"
                        "-bad-.com\n" + "a" * 64 + ".com\n")
            cfg = make_cfg(WHITELIST_FILE=whitelist_path)
            d = daemon.Daemon(cfg, check_only=True)
            d.log = mock.Mock()
            d.maybe_reload_whitelist()
            self.assertEqual(d.whitelist_domains, {"google.com", "example.org"})
            warnings = [c.args[0] for c in d.log.call_args_list
                        if "invalid whitelist entry" in c.args[0]]
            self.assertEqual(len(warnings), 4)
        finally:
            import shutil
            shutil.rmtree(tmpdir)


class NflogParserTests(unittest.TestCase):
    """_parse_nfulnl_packet against the REAL kernel frame format (captured
    2026-10-26 by raw-dumping group-1 frames on-device: host-endian netlink,
    nested TLVs, IPs in nested TLV1, no L4 payload attribute)."""

    @staticmethod
    def _nla(t, val, nested=False):
        atype = t | (0x8000 if nested else 0)
        b = struct.pack("=HH", 4 + len(val), atype) + val
        if len(b) % 4:
            b += b"\x00" * (4 - len(b) % 4)
        return b

    @classmethod
    def _frame(cls, src, dst, group=1, copy_cap=0x48):
        """Build a frame exactly like the device kernel emits."""
        # 3-level nesting as the kernel emits: outer TLV1|N -> TLV1|N ->
        # plain {1: src, 2: dst}
        ident = cls._nla(1, cls._nla(1,
            cls._nla(1, socket.inet_aton(src)) + cls._nla(2, socket.inet_aton(dst)),
            nested=True), nested=True)
        meta = cls._nla(2, cls._nla(1, bytes([1]))
                        + cls._nla(4, struct.pack("!H", copy_cap), nested=True),
                        nested=True)
        body = ident + meta + cls._nla(12, b"\x00" * 4) + cls._nla(3, b"\x00\x01\x88\x00") \
            + cls._nla(7, b"\x00\x00\x00\x1e")
        nl = struct.pack("=IHHII", 0, 0x0100, 5, 1, 0)
        nl += struct.pack("=BB", 2, 0) + b"\x00\x00"
        nl = bytearray(nl + body)
        struct.pack_into("=I", nl, 0, len(nl))
        return bytes(nl)

    def test_parses_ips(self):
        raw = self._frame("10.144.21.188", "8.8.8.8")
        parsed = daemon._parse_nfulnl_packet(raw)
        self.assertEqual(parsed,
                         ("10.144.21.188", "8.8.8.8", None, None, None, ""))

    def test_frame_with_zero_res_id(self):
        """On-device frames carry res_id=0 regardless of NFLOG group (verified
        2026-10-26): the group cannot be gated at parse time — rules bound to
        the group are the only filter."""
        raw = bytearray(self._frame("10.144.21.188", "8.8.8.8", group=3))
        self.assertIsNotNone(daemon._parse_nfulnl_packet(bytes(raw)))

    def test_rejects_non_ipv4_family(self):
        raw = bytearray(self._frame("10.144.21.188", "8.8.8.8"))
        raw[16] = 10  # nfgenmsg family = AF_NETLINK, not AF_INET
        self.assertIsNone(daemon._parse_nfulnl_packet(bytes(raw)))

    def test_truncated_header(self):
        for n in range(20):
            self.assertIsNone(daemon._parse_nfulnl_packet(b"\x00" * n))

    def test_garbage_no_crash(self):
        for junk in (b"", b"\x00", b"\xff" * 32):
            self.assertIsNone(daemon._parse_nfulnl_packet(junk))


class NflogHardeningTests(NflogParserTests):
    """Adversarial frames: every length field is attacker-influencable on a
    malformed message; the parser must return None, never raise, never
    loop, never allocate unboundedly."""

    def test_nl_len_lies_short(self):
        raw = bytearray(self._frame("10.0.0.1", "2.3.4.5"))
        struct.pack_into("=I", raw, 0, 8)  # nl_len smaller than header
        self.assertIsNone(daemon._parse_nfulnl_packet(bytes(raw)))

    def test_nl_len_lies_long(self):
        raw = bytearray(self._frame("10.0.0.1", "2.3.4.5"))
        struct.pack_into("=I", raw, 0, 100000)  # nl_len beyond datagram
        self.assertIsNone(daemon._parse_nfulnl_packet(bytes(raw)))

    def test_tlv_len_overflow(self):
        raw = bytearray(self._frame("10.0.0.1", "2.3.4.5"))
        raw[20:24] = struct.pack("=HH", 60000, 0x8001)  # inner TLV claims huge len
        # must not raise; may or may not parse, but walk must terminate
        daemon._parse_nfulnl_packet(bytes(raw))

    def test_fuzz_never_raises(self):
        import random
        rng = random.Random(42)
        for _ in range(3000):
            n = rng.randint(0, 300)
            raw = bytes(rng.randrange(256) for _ in range(n))
            try:
                daemon._parse_nfulnl_packet(raw)
            except Exception as e:  # pragma: no cover
                self.fail(f"parser raised on {raw!r}: {e}")


class IpSetTests(unittest.TestCase):
    """Per-proto IP whitelist files (linux organization: independent udp/tcp
    lists). Entries gate firewall rule insertion."""

    def test_load_ip_list_validates(self):
        tmpdir = tempfile.mkdtemp()
        try:
            path = os.path.join(tmpdir, "ips_tcp.txt")
            with open(path, "w") as f:
                f.write("192.0.2.10\n# comment\n198.51.100.0/24\ngarbage line\n")
            d = daemon.Daemon(make_cfg(), check_only=True)
            d.log = mock.Mock()
            nets = daemon.load_ip_list_file(path, log=d.log)
            self.assertEqual(nets, {"192.0.2.10/32", "198.51.100.0/24"})
            warnings = [c.args[0] for c in d.log.call_args_list
                        if "invalid IP whitelist entry" in c.args[0]]
            self.assertEqual(len(warnings), 1)
        finally:
            import shutil
            shutil.rmtree(tmpdir)

    def test_load_missing_file_empty(self):
        self.assertEqual(daemon.load_ip_list_file("/nonexistent/ips.txt"), set())

    def test_ipset_commands_proto_scoped(self):
        """A tcp-file entry never creates udp rules (linux organization:
        independent per-proto lists)."""
        cfg = make_cfg()
        tcp_cmds = [" ".join(c) for c in daemon.build_ipset_commands(cfg, "192.0.2.0/24", "tcp")]
        udp_cmds = [" ".join(c) for c in daemon.build_ipset_commands(cfg, "192.0.2.0/24", "udp")]
        self.assertTrue(any("-p tcp" in c and "22,80,123,443,1025:65535" in c for c in tcp_cmds))
        self.assertTrue(any("-p udp" in c and "123,443,1025:65535" in c for c in udp_cmds))
        self.assertFalse(any("-p udp" in c for c in tcp_cmds))
        self.assertFalse(any("-p tcp" in c for c in udp_cmds))

    def test_ipset_commands_cidr(self):
        cfg = make_cfg()
        cmds = [" ".join(c) for c in daemon.build_ipset_commands(cfg, "198.51.100.0/24", "tcp")]
        self.assertTrue(any("-s 198.51.100.0/24" in c for c in cmds))
        self.assertTrue(any("-d 198.51.100.0/24" in c for c in cmds))

    def test_ipset_reload_swap(self):
        """mtime change swaps firewall state atomically under entry_lock:
        -D the previous set's rules, -I the new set's."""
        tmpdir = tempfile.mkdtemp()
        try:
            path = os.path.join(tmpdir, "ips_tcp.txt")
            with open(path, "w") as f:
                f.write("192.0.2.10\n")
            cfg = make_cfg(IP_WHITELIST_TCP_FILE=path)
            d = daemon.Daemon(cfg, check_only=False)
            d.log = mock.Mock()
            inserted = []
            with mock.patch.object(d.ipt, "run", side_effect=lambda fa: inserted.append(" ".join(fa[1]))) as run_mock:
                d.maybe_reload_ipsets()
            # initial load: 1 network x 2 rules inserted
            self.assertEqual(len([i for i in inserted if "-I WHITELIST" in i]), 2)
            # rewrite file: swap 192.0.2.10 out, 198.51.100.0/24 in
            with open(path, "w") as f:
                f.write("198.51.100.0/24\n")
            future = os.path.getmtime(path) + 10
            os.utime(path, (future, future))
            inserted.clear()
            with mock.patch.object(d.ipt, "run", side_effect=lambda fa: inserted.append(" ".join(fa[1]))) as run_mock:
                d.maybe_reload_ipsets()
            self.assertEqual(len([i for i in inserted if "-D WHITELIST" in i]), 2)
            self.assertEqual(len([i for i in inserted if "-I WHITELIST" in i]), 2)
            self.assertEqual(d.ipsets["tcp"], {"198.51.100.0/24"})
            # no-change reload is a no-op
            inserted.clear()
            d.maybe_reload_ipsets()
            self.assertEqual(inserted, [])
        finally:
            import shutil
            shutil.rmtree(tmpdir)

    def test_ipset_absent_config_is_noop(self):
        cfg = make_cfg()  # no IP_WHITELIST_* keys
        d = daemon.Daemon(cfg, check_only=True)
        d.maybe_reload_ipsets()
        self.assertEqual(d.ipsets, {"tcp": set(), "udp": set()})


if __name__ == "__main__":
    unittest.main()
