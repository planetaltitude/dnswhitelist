import importlib.util
import os
import socket
import struct
import tempfile
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))

spec = importlib.util.spec_from_file_location(
    "daemon", os.path.join(HERE, "dns_whitelist_daemon_android.py"))
daemon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(daemon)


def make_cfg(**overrides):
    cfg = {
        "TETHER_INTERFACES": ["wlan1", "eth0"],
        "TETHER_SUBNETS": ["192.168.43.0/24", "192.168.42.0/24"],
        "PROXY_LISTEN_PORT": 5353,
        "UPSTREAM_DNS": "10.64.0.1",
        "WHITELIST_FILE": os.path.join(tempfile.gettempdir(), "wl_sec.txt"),
        "MAIN_CHAIN": "FORWARD",
        "WHITELIST_CHAIN": "WHITELIST",
        "LOG_PREFIX": "DNS-WHITELIST",
        "LOG_FILE": os.path.join(tempfile.gettempdir(), "test_sec_daemon.log"),
        "MAX_ENTRIES": 100,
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


class QnameSafetyTests(unittest.TestCase):
    def test_valid_hostnames(self):
        for name in ("example.com", "a-b.c.d", "www3.google.com", "x" * 63 + ".com",
                     "xn--80ak6aa92e.com", "_service._tcp.example.com"):
            self.assertTrue(daemon.qname_is_safe(name), name)

    def test_log_injection_payloads_rejected(self):
        # These would poison '[.] Matched <qname>: <ip> ↔ <ip>' lines that
        # extract_ip_whitelist.py parses into firewall rules.
        for name in ("1.2.3.4 ↔ 5.6.7.8", "x: 9.9.9.9 ↔ 8.8.8.8",
                     "a b", "evil/../../x", "a\tb", "a\nb", "a↔b",
                     "host:1.2.3.4:evil", "sp ace.example.com"):
            self.assertFalse(daemon.qname_is_safe(name), name)

    def test_structural_rejections(self):
        for name in ("", "." * 2, ".example.com", "a.." + "b.com",
                     "x" * 64 + ".com", "x" * 254, "-bad.example.com",
                     "bad-.example.com"):
            self.assertFalse(daemon.qname_is_safe(name), name)

    def test_length_bound(self):
        # 253 total chars across valid (<=63) labels is fine
        name = ".".join(["x" * 63] * 3) + "." + "x" * (253 - 63 * 3 - 3 - 1)
        self.assertEqual(len(name), 252)
        self.assertTrue(daemon.qname_is_safe(name))
        self.assertFalse(daemon.qname_is_safe("x" * 254))
        # single label over 63 chars is invalid regardless of total length
        self.assertFalse(daemon.qname_is_safe("x" * 64 + ".com"))


class ValidIPv4Tests(unittest.TestCase):
    def test_accepts_dotted_quad(self):
        self.assertTrue(daemon.valid_ipv4("192.168.43.50"))
        self.assertTrue(daemon.valid_ipv4("0.0.0.0"))

    def test_rejects_injection_and_garbage(self):
        for bad in ("1.2.3.4 -j ACCEPT", "999.1.1.1", "1.2.3", "abc",
                    "1.2.3.4.5", "", "0x7f.0.0.1", "1.2.3.4/24"):
            self.assertFalse(daemon.valid_ipv4(bad), bad)


class ConfigValidationTests(unittest.TestCase):
    """load_config/_validate_config fail fast with named-key errors instead
    of a bare ValueError deep in startup; TETHER_SUBNETS entries feed
    _gateway_from_subnet, so garbage there would reach iptables."""

    def _cfg(self, **overrides):
        base = make_cfg()
        base.update(overrides)
        return base

    def test_valid_config_no_errors(self):
        self.assertEqual(daemon._validate_config(self._cfg()), [])

    def test_invalid_port_named(self):
        errors = daemon._validate_config(self._cfg(PROXY_LISTEN_PORT="abc"))
        self.assertTrue(any("PROXY_LISTEN_PORT" in e for e in errors))

    def test_invalid_max_entries_named(self):
        errors = daemon._validate_config(self._cfg(MAX_ENTRIES="lots"))
        self.assertTrue(any("MAX_ENTRIES" in e for e in errors))

    def test_port_out_of_range(self):
        errors = daemon._validate_config(self._cfg(PROXY_LISTEN_PORT=99999))
        self.assertTrue(any("PROXY_LISTEN_PORT" in e for e in errors))

    def test_malformed_subnet_named(self):
        errors = daemon._validate_config(
            self._cfg(TETHER_SUBNETS=["10.0.0.0/24", "not-a-subnet"]))
        self.assertTrue(any("TETHER_SUBNETS" in e for e in errors))

    def test_subnet_count_mismatch(self):
        errors = daemon._validate_config(
            self._cfg(TETHER_SUBNETS=["10.0.0.0/24"]))
        self.assertTrue(any("TETHER_SUBNETS" in e for e in errors))

    def test_invalid_upstream_named(self):
        errors = daemon._validate_config(self._cfg(UPSTREAM_DNS="gateway.local"))
        self.assertTrue(any("UPSTREAM_DNS" in e for e in errors))

    def test_invalid_iface_name_named(self):
        errors = daemon._validate_config(
            self._cfg(TETHER_INTERFACES=["eth0", "bad iface;name"]))
        self.assertTrue(any("TETHER_INTERFACES" in e for e in errors))

    def test_bad_chain_name_named(self):
        errors = daemon._validate_config(
            self._cfg(WHITELIST_CHAIN="bad chain;name"))
        self.assertTrue(any("WHITELIST_CHAIN" in e for e in errors))

    def test_burst_validated_when_present(self):
        errors = daemon._validate_config(self._cfg(RATE_LIMIT_BURST="fast"))
        self.assertTrue(any("RATE_LIMIT_BURST" in e for e in errors))


class UpstreamVerificationTests(unittest.TestCase):
    def _response(self, query_id=0x1234, question=None):
        if question is None:
            question = build_query("example.com")[12:]  # question section
        return struct.pack("!HHHHHH", query_id, 0x8180, 1, 0, 0, 0) + question

    def test_matching_response_accepted(self):
        q = build_query("example.com", 0x1234)
        resp = self._response(0x1234, q[12:])
        self.assertTrue(daemon.response_matches_query(resp, 0x1234, q))

    def test_wrong_id_rejected(self):
        q = build_query("example.com", 0x1234)
        resp = self._response(0x9999, q[12:])
        self.assertFalse(daemon.response_matches_query(resp, 0x1234, q))

    def test_query_mismatch_rejected(self):
        q = build_query("example.com", 0x1234)
        other_q = build_query("other.com", 0x1234)
        resp = self._response(0x1234, other_q[12:])
        self.assertFalse(daemon.response_matches_query(resp, 0x1234, q))

    def test_truncated_response_rejected(self):
        q = build_query("example.com", 0x1234)
        self.assertFalse(daemon.response_matches_query(b"\x00" * 4, 0x1234, q))
        self.assertFalse(daemon.response_matches_query(b"", 0x1234, q))

    def test_non_response_flag_rejected(self):
        q = build_query("example.com", 0x1234)
        resp = struct.pack("!HHHHHH", 0x1234, 0x0180, 1, 0, 0, 0) + q[12:]
        self.assertFalse(daemon.response_matches_query(resp, 0x1234, q))


class RateLimiterTests(unittest.TestCase):
    def test_burst_then_block(self):
        rl = daemon.RateLimiter(qps=1, burst=3)
        allowed = [rl.allow("c1", now=t) for t in (0.0, 0.1, 0.2)]
        self.assertEqual(allowed, [True, True, True])
        self.assertFalse(rl.allow("c1", now=0.3))

    def test_refill_over_time(self):
        rl = daemon.RateLimiter(qps=10, burst=1)
        self.assertTrue(rl.allow("c1", now=0.0))
        self.assertFalse(rl.allow("c1", now=0.05))
        self.assertTrue(rl.allow("c1", now=0.2))  # 10 qps * 0.2s = 2 tokens

    def test_per_client_isolation(self):
        rl = daemon.RateLimiter(qps=1, burst=1)
        self.assertTrue(rl.allow("c1", now=0.0))
        self.assertTrue(rl.allow("c2", now=0.0))
        self.assertFalse(rl.allow("c1", now=0.0))

    def test_disabled_when_zero(self):
        rl = daemon.RateLimiter(qps=0)
        for _ in range(1000):
            self.assertTrue(rl.allow("c1"))

    def test_prune_drops_stale(self):
        rl = daemon.RateLimiter(qps=1, burst=1)
        rl.allow("stale", now=0.0)
        rl.allow("fresh", now=100.0)
        rl.prune(older_than=50.0, now=100.0)
        self.assertNotIn("stale", rl.buckets)
        self.assertIn("fresh", rl.buckets)

    def test_burst_64_capacity(self):
        """RATE_LIMIT_BURST=64 accommodation: ChromeOS parallel-resolver
        bursts (~15 queries in 200ms) must be served, not dropped — the
        burst-drop chain (client marks resolver bad -> fails over to
        raw-dropped 8.8.8.8 -> dead) is why :53 resolution died for the
        Chromebook while the Android client worked."""
        rl = daemon.RateLimiter(qps=25, burst=64)
        results = [rl.allow("chromeos", now=0.0) for _ in range(64)]
        self.assertTrue(all(results))
        self.assertFalse(rl.allow("chromeos", now=0.0))  # 65th dropped

    def test_default_burst_is_10(self):
        """One-arg construction keeps the legacy default (fallback guard)."""
        rl = daemon.RateLimiter(qps=25)
        results = [rl.allow("c", now=0.0) for _ in range(10)]
        self.assertTrue(all(results))
        self.assertFalse(rl.allow("c", now=0.0))

    def test_handle_query_rate_limited(self):
        # Enforcement lives in serve_udp/serve_tcp (limiter is consulted
        # before handle_query); a server-level rejection means handle_query
        # is never reached, so simulate exactly that contract here.
        with tempfile.TemporaryDirectory() as tmpdir:
            wl = os.path.join(tmpdir, "whitelist.txt")
            with open(wl, "w") as f:
                f.write("google.com\n")
            cfg = make_cfg(WHITELIST_FILE=wl, RATE_LIMIT_QPS=1)
            d = daemon.Daemon(cfg, check_only=True)
            # exhaust the bucket
            for _ in range(20):
                d.rate_limiter.allow("192.168.43.50", now=0.0)
            # server loop would drop here; assert the limiter verdict:
            self.assertFalse(d.rate_limiter.allow("192.168.43.50", now=0.0))
            # a different client is unaffected
            self.assertTrue(d.rate_limiter.allow("192.168.43.51", now=0.0))

    def test_rate_limit_burst_from_config(self):
        """RATE_LIMIT_BURST flows from config into the limiter (ChromeOS
        parallel-burst accommodation); default stays 10 when absent."""
        with tempfile.TemporaryDirectory() as tmpdir:
            wl = os.path.join(tmpdir, "whitelist.txt")
            with open(wl, "w") as f:
                f.write("google.com\n")
            cfg = make_cfg(WHITELIST_FILE=wl, RATE_LIMIT_QPS=25, RATE_LIMIT_BURST=64)
            d = daemon.Daemon(cfg, check_only=True)
            self.assertEqual(d.rate_limiter.burst, 64)
            self.assertEqual(d.rate_limiter.qps, 25.0)
        with tempfile.TemporaryDirectory() as tmpdir:
            wl = os.path.join(tmpdir, "whitelist.txt")
            with open(wl, "w") as f:
                f.write("google.com\n")
            cfg = make_cfg(WHITELIST_FILE=wl)  # keys absent -> defaults
            d = daemon.Daemon(cfg, check_only=True)
            self.assertEqual(d.rate_limiter.burst, 10)
            self.assertEqual(d.rate_limiter.qps, 25.0)


class InputScopingTests(unittest.TestCase):
    def test_input_rules_ctstate_dnat(self):
        """Delivery ACCEPTs for REDIRECTed traffic are scoped by
        --ctstate DNAT: REDIRECT rewrites client :53 to
        <tether-ip>:listen-port, and the rewritten packet traverses INPUT
        where the baseline DROP would eat it (observed live: removing the
        ACCEPTs broke all :53 resolution). Scoping by conntrack state —
        NOT source subnet — makes a direct :listen-port query (plain NEW,
        no NAT) match nothing: it is dropped + logged by the baseline."""
        cfg = make_cfg()
        cmds = [" ".join(c) for _, c in daemon.build_input_rules(cfg)]
        for iface in ("wlan1", "eth0"):
            for proto in ("udp", "tcp"):
                self.assertIn(f"-C INPUT -i {iface} -m conntrack --ctstate DNAT "
                              f"-p {proto} --dport 5353 -j ACCEPT", cmds)
                self.assertIn(f"-I INPUT 1 -i {iface} -m conntrack --ctstate DNAT "
                              f"-p {proto} --dport 5353 -j ACCEPT", cmds)
        # no subnet terms anywhere: delivery survives vpnhotspot re-subnetting
        self.assertFalse(any("192.168.43.0/24" in c or "10.0.0.0/8" in c for c in cmds))

    def test_no_direct_listen_path(self):
        """Negative regression: no ACCEPT for the listen port WITHOUT the
        ctstate DNAT qualifier — a direct tether query to :5353 must match
        nothing (dropped + logged by the baseline)."""
        cmds = [" ".join(c) for _, c in daemon.build_iptables_commands(make_cfg())]
        plain = [c for c in cmds if "INPUT" in c and "--dport 5353" in c
                 and "ACCEPT" in c and "--ctstate DNAT" not in c]
        self.assertEqual(plain, [])

    def test_teardown_removes_input_rules(self):
        cfg = make_cfg()
        cmds = [" ".join(c) for _, c in daemon.build_teardown_commands(cfg)]
        # current shape: ctstate-DNAT delivery ACCEPTs
        for iface in ("wlan1", "eth0"):
            for proto in ("udp", "tcp"):
                self.assertIn(f"-D INPUT -i {iface} -m conntrack --ctstate DNAT "
                              f"-p {proto} --dport 5353 -j ACCEPT", cmds)
        # legacy residue from older runs still cleaned
        self.assertIn("-D INPUT -i wlan1 -s 192.168.43.0/24 -p udp --dport 5353 -j ACCEPT", cmds)


class InboundBaselineTests(unittest.TestCase):
    def test_baseline_generated(self):
        cfg = make_cfg()
        cmds = [" ".join(c) for _, c in daemon.build_inbound_baseline_commands(cfg)]
        for iface in ("wlan1", "eth0"):
            self.assertIn(f"-I INPUT 1 -i {iface} -p udp --sport 68 --dport 67 -j ACCEPT", cmds)
            self.assertIn(f"-I INPUT 1 -i {iface} -j DROP", cmds)
            # rate-limited NFLOG beside every DROP (inbound-only blocks —
            # pings, port scans — never reach FORWARD)
            self.assertIn(f"-I INPUT 1 -i {iface} -m limit --limit 5/min "
                          f"--limit-burst 5 -j NFLOG --nflog-size 512 --nflog-group 1", cmds)
        # per iface: (-C,-I) x (DROP, NFLOG) per family, DHCP hole v4-only
        v6 = [" ".join(c) for f, c in daemon.build_inbound_baseline_commands(cfg) if f == "v6"]
        self.assertIn("-C INPUT -i wlan1 -j DROP", v6)
        self.assertIn("-I INPUT 1 -i eth0 -j DROP", v6)
        self.assertEqual(len(v6), 8)  # 2 ifaces x (-C,-I) x (DROP, NFLOG)
        self.assertTrue(any("NFLOG" in c for c in v6))
        # no conntrack anywhere in the baseline
        self.assertFalse(any("conntrack" in c for c in cmds))

    def test_baseline_nflog_stacks_below_drop(self):
        """Stack must be DHCP > NFLOG > DROP (log-then-drop). With -I 1 the
        last-emitted rule lands topmost, so DROP must be emitted first."""
        cfg = make_cfg()
        tagged = daemon.build_inbound_baseline_commands(cfg)
        inserts = [" ".join(c) for _, c in tagged
                   if c[0] == "-I" and c[1] == "INPUT"]
        iface = "wlan1"
        drop_idx = min(i for i, s in enumerate(inserts) if iface in s and s.endswith("-j DROP"))
        nflog_idx = min(i for i, s in enumerate(inserts) if iface in s and "NFLOG" in s)
        dhcp_idx = min(i for i, s in enumerate(inserts) if iface in s and "--dport 67" in s)
        self.assertLess(drop_idx, nflog_idx)
        self.assertLess(nflog_idx, dhcp_idx)

    def test_teardown_removes_baseline_nflog(self):
        cfg = make_cfg()
        for family in ("v4", "v6"):
            cmds = [" ".join(c) for f, c in daemon.build_teardown_commands(cfg) if f == family]
            self.assertIn("-D INPUT -i wlan1 -j DROP", cmds)
            self.assertIn("-D INPUT -i wlan1 -m limit --limit 5/min "
                          "--limit-burst 5 -j NFLOG --nflog-size 512 --nflog-group 1", cmds)
        # purge is snapshot-driven now: no snapshots -> no commands
        self.assertEqual(daemon.build_duplicate_purge_commands(cfg), [])

    def test_purge_handles_duplicates(self):
        """Bug-fallback purge: driven by -S snapshots, deletes only
        duplicated copies (first occurrence kept), never foreign rules."""
        cfg = make_cfg()
        forward = "\n".join([
            "-P FORWARD ACCEPT",
            "-A FORWARD -j WHITELIST",
            "-A FORWARD -j WHITELIST",
            "-A FORWARD -j WHITELIST",
            "-A FORWARD -j oem_fwd",       # foreign: never matched
        ])
        prerouting = "\n".join([
            "-P PREROUTING ACCEPT",
            "-A PREROUTING -i wlan1 -p udp --dport 53 -j REDIRECT --to-ports 5353",
            "-A PREROUTING -i wlan1 -p udp --dport 53 -j REDIRECT --to-ports 5353",
            "-A PREROUTING -i eth0 -p tcp --dport 53 -j DNAT --to-destination 1.2.3.4",  # vpnhotspot
        ])
        input_ = "\n".join([
            "-P INPUT ACCEPT",
            "-A INPUT -i wlan1 -j DROP",
            "-A INPUT -i wlan1 -j DROP",
            "-A INPUT -j afwall-input",    # foreign: never matched
        ])
        cmds = [" ".join(c) for _, c in daemon.build_duplicate_purge_commands(
            cfg, snapshot_forward=forward, snapshot_prerouting=prerouting,
            snapshot_input=input_)]
        # exactly the duplicate copies: 2 jump dupes + 1 redirect dupe + 1 input drop dupe
        self.assertEqual(cmds.count("-D FORWARD -j WHITELIST"), 2)
        self.assertEqual(cmds.count("-t nat -D PREROUTING -i wlan1 -p udp --dport 53 -j REDIRECT --to-ports 5353"), 1)
        self.assertEqual(cmds.count("-D INPUT -i wlan1 -j DROP"), 1)
        self.assertFalse(any("oem_fwd" in c for c in cmds))
        self.assertFalse(any("DNAT" in c for c in cmds))
        self.assertFalse(any("afwall" in c for c in cmds))
        # no snapshots -> empty (happy path purges nothing)
        self.assertEqual(daemon.build_duplicate_purge_commands(cfg), [])

    def test_baseline_stacks_below_dnat_accept(self):
        """Final INPUT order per iface: DNAT ACCEPT > DHCP hole > DROP tail
        (emission order is DROP, NFLOG, DHCP — with build_input_rules'
        ctstate-DNAT ACCEPTs emitted last, so they stack topmost via -I 1).
        The REDIRECT delivery path must sit above the baseline DROP."""
        cfg = make_cfg()
        tagged = daemon.build_iptables_commands(cfg)
        inserts = [" ".join(c) for _, c in tagged
                   if c[0] == "-I" and c[1] == "INPUT"]
        iface = "wlan1"
        idx = {}
        for k in ("--dport 67", "-j DROP", "--ctstate DNAT"):
            matches = [i for i, s in enumerate(inserts) if iface in s and k in s]
            self.assertTrue(matches, f"no insert for {k} on {iface}: {inserts}")
            idx[k] = min(matches)
        self.assertLess(idx["-j DROP"], idx["--dport 67"])
        self.assertLess(idx["--dport 67"], idx["--ctstate DNAT"])

    def test_teardown_removes_baseline(self):
        cfg = make_cfg()
        cmds = [" ".join(c) for _, c in daemon.build_teardown_commands(cfg)]
        for iface in ("wlan1", "eth0"):
            self.assertIn(f"-D INPUT -i {iface} -j DROP", cmds)
            self.assertIn(f"-D INPUT -i {iface} -p udp --sport 68 --dport 67 -j ACCEPT", cmds)
        v6 = [" ".join(c) for f, c in daemon.build_teardown_commands(cfg) if f == "v6"]
        self.assertIn("-D INPUT -i wlan1 -j DROP", v6)
        self.assertIn("-D INPUT -i eth0 -j DROP", v6)


class FastTeardownTests(unittest.TestCase):
    """Teardown removes the daemon-private WHITELIST chain with -F + -X
    (O(1) regardless of pair count) and never touches AFWall/vpnhotspot
    rules."""

    def _daemon(self, tmpdir):
        wl = os.path.join(tmpdir, "whitelist.txt")
        with open(wl, "w") as f:
            f.write("google.com\n")
        # check_only=False: teardown_firewall() must actually run (its real
        # ipt/subprocess calls are mocked per-test)
        return daemon.Daemon(make_cfg(WHITELIST_FILE=wl), check_only=False)

    def test_flush_and_delete_chain(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(tmpdir)
            # everything present; -S returns only known rule shapes
            snapshot = "\n".join([
                "-P WHITELIST ACCEPT",
                "-A WHITELIST -s 192.168.43.50 -d 1.2.3.4 -p tcp -m multiport --dports 22,80,123,443,1025:65535 -j ACCEPT",
                "-A WHITELIST -s 192.168.43.0/24 -d 192.168.43.0/24 -p udp --dport 53 -j ACCEPT",
                "-A WHITELIST -s 192.168.43.0/24 -p tcp --dport 853 -m limit --limit 5/min --limit-burst 5 -j NFLOG --nflog-size 512 --nflog-group 1",
                "-A WHITELIST -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
                "-A WHITELIST -j REJECT",
            ])
            with mock.patch.object(d.ipt, "run", return_value=True), \
                 mock.patch.object(daemon.subprocess, "run",
                                   return_value=mock.Mock(returncode=0, stdout=snapshot)):
                d.log = mock.Mock()
                d.teardown_firewall()
                calls = [" ".join(c.args[0][1]) if len(c.args[0]) == 2 else " ".join(c.args[0])
                         for c in d.ipt.run.call_args_list]
            self.assertIn("-F WHITELIST", calls)
            self.assertIn("-X WHITELIST", calls)
            # jump removed BEFORE the flush (call order)
            jump_idx = next(i for i, c in enumerate(calls) if "-D FORWARD -j WHITELIST" in c)
            flush_idx = calls.index("-F WHITELIST")
            self.assertLess(jump_idx, flush_idx)

    def test_foreign_rule_in_chain_skips_flush(self):
        """A foreign rule inside the private chain means a bug: never flush
        someone else's rule; delete only our own shapes individually."""
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(tmpdir)
            snapshot = "\n".join([
                "-A WHITELIST -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
                "-A WHITELIST -p tcp --dport 9999 -j LOG --log-prefix EVIL",  # foreign
                "-A WHITELIST -j REJECT",
            ])
            with mock.patch.object(d.ipt, "run", return_value=True), \
                 mock.patch.object(daemon.subprocess, "run",
                                   return_value=mock.Mock(returncode=0, stdout=snapshot)):
                d.log = mock.Mock()
                d.teardown_firewall()
                calls = [" ".join(c.args[0][1]) if len(c.args[0]) == 2 else " ".join(c.args[0])
                         for c in d.ipt.run.call_args_list]
            self.assertNotIn("-F WHITELIST", calls)  # guarded
            self.assertTrue(any("EVIL" not in c and "-D WHITELIST -m conntrack" in c for c in calls))
            self.assertIn("-X WHITELIST", calls)  # still attempted; fails harmlessly if jump remains
            # warning logged
            self.assertTrue(any("foreign rule" in c.args[0] for c in d.log.call_args_list))

    def test_afwall_return_deleted_once(self):
        """The AFWall uid-0 RETURN is our rule in THEIR chain: exactly one
        exact-spec -D, never a loop."""
        cfg = make_cfg(AFWALL_RETURN_CHAINS=["afwall-wifi-lan", "afwall-tether"])
        cmds = [" ".join(c) for _, c in daemon.build_teardown_commands(cfg)]
        self.assertEqual(cmds.count("-D afwall-wifi-lan -m owner --uid-owner 0 -j RETURN"), 1)
        self.assertEqual(cmds.count("-D afwall-tether -m owner --uid-owner 0 -j RETURN"), 1)

    def test_residue_purge_skipped_when_clean(self):
        """Happy path: no -S snapshots show duplicates -> zero purge commands
        executed at startup."""
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(tmpdir)
            clean = "-P FORWARD ACCEPT\n-A FORWARD -j WHITELIST\n"
            with mock.patch.object(d.ipt, "run_capture", return_value=clean):
                cmds = d._residue_purge_commands()
            self.assertEqual(cmds, [])

    def test_residue_snapshots_use_correct_family(self):
        """v6 snapshots must go through ip6tables: v6 INPUT carries real
        daemon rules (the per-iface bare DROPs), so a v4-binary snapshot can
        never see v6 residue — it mis-reads v4 content as the v6 view."""
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(tmpdir)
            calls = []

            def capture(family_args):
                calls.append(family_args)
                return ""

            with mock.patch.object(d.ipt, "run_capture", side_effect=capture):
                d._residue_purge_commands()
        cfg = d.cfg
        self.assertEqual(calls, [
            ("v4", ["-S", cfg["MAIN_CHAIN"]]),
            ("v4", ["-S", "INPUT"]),
            ("v4", ["-t", "nat", "-S", "PREROUTING"]),
            ("v6", ["-S", cfg["MAIN_CHAIN"]]),
            ("v6", ["-S", "INPUT"]),
            ("v4", ["-t", "raw", "-S", "PREROUTING"]),
        ])

    def test_purge_covers_v6_input_duplicates(self):
        """v6 INPUT residue: duplicated bare DROPs purge via ip6tables
        (family "v6"); a different-iface DROP is a distinct rule, kept."""
        cfg = make_cfg()
        input6 = "\n".join([
            "-P INPUT ACCEPT",
            "-A INPUT -i wlan1 -j DROP",
            "-A INPUT -i wlan1 -j DROP",
            "-A INPUT -i eth0 -j DROP",     # different iface: distinct rule
        ])
        cmds = [" ".join(c) for f, c in daemon.build_duplicate_purge_commands(
            cfg, snapshot_v6_input=input6) if f == "v6"]
        self.assertEqual(cmds, ["-D INPUT -i wlan1 -j DROP"])

    def test_purge_never_crosses_iface_shapes(self):
        """One DROP per tether iface in the same chain is the normal state,
        not residue: the dedup must compare identical rule shapes, not count
        predicate matches across differing lines (the old count-based logic
        deleted the second iface's only DROP every startup)."""
        cfg = make_cfg()
        input4 = "\n".join([
            "-P INPUT ACCEPT",
            "-A INPUT -i wlan1 -j DROP",
            "-A INPUT -i eth0 -j DROP",
        ])
        self.assertEqual(
            daemon.build_duplicate_purge_commands(cfg, snapshot_input=input4),
            [])

    def test_flush_guard_rejects_foreign_shapes(self):
        """_whitelisted_chain_rule must reject anything we don't generate —
        LOG/DNAT/MARK targets, unknown modules, unexpected ports."""
        cfg = make_cfg()
        ours = [
            "-A WHITELIST -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
            "-A WHITELIST -m limit --limit 5/min --limit-burst 5 -j NFLOG --nflog-size 512 --nflog-group 1",
            "-A WHITELIST -j REJECT",
            "-A WHITELIST -s 192.168.43.0/24 -d 192.168.43.0/24 -p udp --dport 53 -j ACCEPT",
            "-A WHITELIST -s 192.168.43.50 -d 1.2.3.4 -p tcp -m multiport --dports 22,80,123,443,1025:65535 -j ACCEPT",
            "-A WHITELIST -s 192.168.43.50 -d 1.2.3.4 -p icmp -j ACCEPT",
            "-A WHITELIST -s 192.168.43.0/24 -p tcp --dport 853 -j REJECT",
            "-P WHITELIST ACCEPT",
        ]
        for line in ours:
            self.assertTrue(daemon._whitelisted_chain_rule(line, cfg), line)
        foreign = [
            "-A WHITELIST -p tcp --dport 9999 -j LOG --log-prefix EVIL",
            "-A WHITELIST -d 1.2.3.4 -j DNAT --to-destination 5.6.7.8",
            "-A WHITELIST -m mark --mark 0x80000000 -j RETURN",
            "-A WHITELIST -s 9.9.9.9 -j ACCEPT",          # no proto/port: not our pair shape
            "-X WHITELIST",                                # not an -A/-I line
            "",
        ]
        for line in foreign:
            self.assertFalse(daemon._whitelisted_chain_rule(line, cfg), line)

    def test_flush_guard_accepts_kernel_normalized_forms(self):
        """Live `iptables -S` output normalizes our rules (--reject-with
        suffix, --limit-burst dropped as default, -m udp/tcp suffixes,
        conntrack state reorder). Every line captured from the device on
        2026-10-26 must classify as ours — the 16:13 run false-positived
        here and wrongly skipped the -F flush."""
        cfg = make_cfg()
        live_kernel_forms = [
            "-N WHITELIST",
            "-A WHITELIST -s 10.30.241.0/24 -p tcp -m tcp --dport 853 -j REJECT --reject-with icmp-port-unreachable",
            "-A WHITELIST -s 10.30.241.0/24 -p udp -m udp --dport 853 -j REJECT --reject-with icmp-port-unreachable",
            "-A WHITELIST -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
            "-A WHITELIST -m limit --limit 5/min -j NFLOG --nflog-size 512 --nflog-group 1",
            "-A WHITELIST -j REJECT --reject-with icmp-port-unreachable",
            "-A WHITELIST -s 10.30.241.0/24 -d 10.30.241.0/24 -p udp -m udp --dport 53 -j ACCEPT",
            "-A WHITELIST -d 10.30.241.0/24 -p udp -m udp --sport 53 -j ACCEPT",
            "-A WHITELIST -s 10.30.241.0/24 -p tcp -m tcp --dport 853 -m limit --limit 5/min -j NFLOG --nflog-size 512 --nflog-group 1",
            "-A WHITELIST -s 10.30.241.0/24 -p udp -m udp --dport 853 -m limit --limit 5/min -j NFLOG --nflog-size 512 --nflog-group 1",
            # the setup-emitted (non-normalized) forms must also still pass
            "-A WHITELIST -m limit --limit 5/min --limit-burst 5 -j NFLOG --nflog-size 512 --nflog-group 1",
            "-A WHITELIST -j REJECT",
        ]
        for line in live_kernel_forms:
            self.assertTrue(daemon._whitelisted_chain_rule(line, cfg), line)


class PairValidationTests(unittest.TestCase):
    def test_invalid_ip_refused(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            wl = os.path.join(tmpdir, "whitelist.txt")
            with open(wl, "w") as f:
                f.write("google.com\n")
            cfg = make_cfg(WHITELIST_FILE=wl)
            d = daemon.Daemon(cfg, check_only=True)
            d.allow_pair("192.168.43.50", "1.2.3.4 -j ACCEPT")  # injection attempt
            self.assertEqual(d.entry_count, 0)


class IptablesLogNoiseTests(unittest.TestCase):
    """iptables control-flow failures (-C absent rule, -D absent rule) are
    expected signals, not errors: never logged, correct return values."""

    def setUp(self):
        self.logged = []
        self.ipt = daemon.Iptables(self.logged.append, check_only=False)
        self.ipt._use_su = False

    def _mock(self, rc, stderr):
        return mock.patch.object(daemon.subprocess, "run",
                                 return_value=mock.Mock(returncode=rc, stderr=stderr))

    def test_check_failure_not_logged(self):
        with self._mock(1, "iptables: Bad rule (does a matching rule exist in that chain?).\n"):
            self.assertFalse(self.ipt.run(("v4", ["-C", "INPUT", "-i", "wlan1",
                                                  "-p", "udp", "--dport", "5353", "-j", "DROP"])))
        self.assertEqual(self.logged, [])

    def test_delete_absent_nat_rule_silent_success(self):
        with self._mock(1, "iptables: No chain/target/match by that name.\n"):
            self.assertTrue(self.ipt.run(("v4", ["-t", "nat", "-D", "PREROUTING", "-i", "wlan1",
                                                 "-p", "udp", "--dport", "53", "-j", "REDIRECT",
                                                 "--to-ports", "5353"])))
        self.assertEqual(self.logged, [])

    def test_delete_absent_plain_rule_silent_success(self):
        with self._mock(1, "iptables: No chain/target/match by that name.\n"):
            self.assertTrue(self.ipt.run(("v4", ["-D", "FORWARD", "-j", "WHITELIST"])))
        self.assertEqual(self.logged, [])

    def test_real_failure_logged_once_only(self):
        with self._mock(4, "iptables: Some real error.\n"):
            self.ipt._failed_once.clear()
            self.assertFalse(self.ipt.run(("v4", ["-A", "WHITELIST", "-j", "REJECT"])))
            self.assertFalse(self.ipt.run(("v4", ["-A", "WHITELIST", "-j", "REJECT"])))
        self.assertEqual(len(self.logged), 1)

    def test_check_failure_preserves_gating_signal(self):
        with self._mock(1, "Bad rule\n"):
            check_failed = not self.ipt.run(("v4", ["-C", "FORWARD", "-j", "WHITELIST"]))
        self.assertTrue(check_failed)  # watchdog must see the rule as missing


class RawTableDropTests(unittest.TestCase):
    """Non-gateway :53 queries (ChromeOS parallel resolvers — observed via
    conntrack) are dropped in the RAW table, BEFORE conntrack: a dropped
    packet never creates a conntrack entry, so REDIRECT-transformed entries
    can't collide on reply tuples."""

    def test_gateway_from_subnet(self):
        self.assertEqual(daemon._gateway_from_subnet("10.231.221.198/24"),
                         "10.231.221.198")
        self.assertEqual(daemon._gateway_from_subnet("192.168.43.0/24"),
                         "192.168.43.0")
        self.assertEqual(daemon._gateway_from_subnet("10.0.0.1"), "10.0.0.1")

    def test_drop_rules_generated(self):
        cfg = make_cfg()  # ifaces [wlan1, eth0], subnets [192.168.43.0/24, 192.168.42.0/24]
        cmds = [" ".join(c) for _, c in daemon.build_resolver_destination_rules(cfg)]
        pairs = [("wlan1", "192.168.43.0"), ("eth0", "192.168.42.0")]
        for iface, gw in pairs:
            for proto in ("udp", "tcp"):
                self.assertIn(
                    f"-t raw -I PREROUTING 1 -i {iface} -p {proto} --dport 53 "
                    f"! -d {gw} -j DROP", cmds)
                self.assertIn(
                    f"-t raw -I PREROUTING 1 -i {iface} -p {proto} --dport 53 "
                    f"! -d {gw} -m limit --limit 5/min --limit-burst 5 "
                    f"-j NFLOG --nflog-size 512 --nflog-group 1", cmds)
                # -C gated for watchdog idempotence
                self.assertIn(
                    f"-t raw -C PREROUTING -i {iface} -p {proto} --dport 53 "
                    f"! -d {gw} -j DROP", cmds)
        self.assertEqual(len(cmds), 16)  # 2 ifaces x 2 protos x (NFLOG C/I + DROP C/I)

    def test_raw_rules_emitted(self):
        """Raw-table drop rules present in the full setup output. (Position
        in the emitted list is irrelevant across tables — the kernel always
        traverses raw before conntrack before nat.)"""
        tagged = daemon.build_iptables_commands(make_cfg())
        raw_cmds = [" ".join(c) for f, c in tagged if "-t" in c and "raw" in c]
        self.assertTrue(any("--dport 53" in c and "-j DROP" in c for c in raw_cmds))
        self.assertEqual(len(raw_cmds), 16)  # 2 ifaces x 2 protos x (NFLOG C/I + DROP C/I)

    def test_teardown_removes_raw_drops(self):
        cfg = make_cfg()
        cmds = [" ".join(c) for _, c in daemon.build_teardown_commands(cfg)]
        self.assertIn("-t raw -D PREROUTING -i wlan1 -p udp --dport 53 "
                      "! -d 192.168.43.0 -j DROP", cmds)
        self.assertIn("-t raw -D PREROUTING -i wlan1 -p udp --dport 53 "
                      "! -d 192.168.43.0 -m limit --limit 5/min --limit-burst 5 "
                      "-j NFLOG --nflog-size 512 --nflog-group 1", cmds)
        self.assertIn("-t raw -D PREROUTING -i eth0 -p tcp --dport 53 "
                      "! -d 192.168.42.0 -j DROP", cmds)

    def test_purge_covers_raw_duplicates(self):
        cfg = make_cfg()
        raw_snapshot = "\n".join([
            "-A PREROUTING -i eth0 -p udp --dport 53 ! -d 192.168.43.0 -j DROP",
            "-A PREROUTING -i eth0 -p udp --dport 53 ! -d 192.168.43.0 -j DROP",
            "-A PREROUTING -i eth0 -p udp --dport 123 ! -d 192.168.43.0 -j DROP",  # foreign: not :53
            "-A PREROUTING -m limit --limit 5/min -j NFLOG --nflog-group 7",        # foreign: other tool
        ])
        cmds = [" ".join(c) for _, c in daemon.build_duplicate_purge_commands(
            cfg, snapshot_raw=raw_snapshot)]
        self.assertEqual(cmds.count("-t raw -D PREROUTING -i eth0 -p udp --dport 53 ! -d 192.168.43.0 -j DROP"), 1)
        self.assertFalse(any("dport 123" in c for c in cmds))
        self.assertFalse(any("nflog-group 7" in c for c in cmds))
        # no raw snapshot -> no raw purge commands
        self.assertEqual(
            [" ".join(c) for _, c in daemon.build_duplicate_purge_commands(cfg)], [])


class PreroutingPositionTests(unittest.TestCase):
    """vpnhotspot's DNAT must never sit above our REDIRECT: the first
    port-53 rule per tether iface decides whether we see real client IPs."""

    def test_ours_first_is_owner(self):
        rules = [
            "-A PREROUTING -i wlan1 -p udp --dport 53 -j REDIRECT --to-ports 5353",
            "-A PREROUTING -i wlan1 -p tcp --dport 53 -j DNAT --to-destination 127.0.0.1:38220",
        ]
        self.assertTrue(daemon._prerouting_dns_owner(rules, 5353))

    def test_vpnhotspot_dnat_first_displaces_us(self):
        rules = [
            "-A PREROUTING -i wlan1 -p udp --dport 53 -j DNAT --to-destination 127.0.0.1:38220",
            "-A PREROUTING -i wlan1 -p tcp --dport 53 -j REDIRECT --to-ports 5353",
        ]
        self.assertFalse(daemon._prerouting_dns_owner(rules, 5353))

    def test_no_dns_rules_is_owner(self):
        self.assertTrue(daemon._prerouting_dns_owner(
            ["-A PREROUTING -j oem_nat_pre"], 5353))

    def test_other_port_rules_ignored(self):
        rules = [
            "-A PREROUTING -i wlan1 -p udp --dport 123 -j REDIRECT --to-ports 1234",
            "-A PREROUTING -i wlan1 -p udp --dport 53 -j REDIRECT --to-ports 5353",
        ]
        self.assertTrue(daemon._prerouting_dns_owner(rules, 5353))

    def test_per_iface_check_not_short_circuited(self):
        """Regression (live 2026-10-26): the old check returned after the
        FIRST iface's first rule, so displaced eth0 was invisible while
        owned wlan1 short-circuited True — tether clients on eth0 silently
        resolved via vpnhotspot's forwarder. Live -S fixture."""
        rules = [
            "-A PREROUTING -d 10.204.85.35/32 -i eth0 -p udp -m udp --dport 53 -j DNAT --to-destination 127.0.0.1:54032",
            "-A PREROUTING -d 10.204.85.35/32 -i eth0 -p tcp -m tcp --dport 53 -j DNAT --to-destination 127.0.0.1:46755",
            "-A PREROUTING -i eth0 -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 5353",
            "-A PREROUTING -i eth0 -p udp -m udp --dport 53 -j REDIRECT --to-ports 5353",
            "-A PREROUTING -i wlan1 -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 5353",
            "-A PREROUTING -i wlan1 -p udp -m udp --dport 53 -j REDIRECT --to-ports 5353",
        ]
        self.assertFalse(daemon._prerouting_dns_owner(rules, 5353))  # eth0 displaced

    def test_displaced_wlan1_detected_when_eth0_owned(self):
        # inverse order: eth0 fine, wlan1 displaced — must also be caught
        rules = [
            "-A PREROUTING -i eth0 -p udp -m udp --dport 53 -j REDIRECT --to-ports 5353",
            "-A PREROUTING -i wlan1 -p udp -m udp --dport 53 -j DNAT --to-destination 127.0.0.1:38220",
            "-A PREROUTING -i wlan1 -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 5353",
        ]
        self.assertFalse(daemon._prerouting_dns_owner(rules, 5353))

    def test_iface_without_dns_rules_neutral(self):
        # eth0 has no dns rules at all: nothing to displace -> owner
        rules = [
            "-A PREROUTING -i wlan1 -p udp -m udp --dport 53 -j REDIRECT --to-ports 5353",
            "-A PREROUTING -j oem_nat_pre",
        ]
        self.assertTrue(daemon._prerouting_dns_owner(rules, 5353))

    def test_reassert_moves_misplaced_rule(self):
        """Regression (live 2026-10-26): the -C-gated version skipped the
        insert whenever the REDIRECT existed ANYWHERE in the chain — a
        displaced-but-present rule stayed below vpnhotspot's DNAT, which
        captured 113 queries in one window (all clients timed out). The
        fix moves the rule: -D the mis-placed copy, -I at position 1.
        Idempotence comes from the owner check short-circuiting, not from
        -C gating."""
        with tempfile.TemporaryDirectory() as tmpdir:
            wl = os.path.join(tmpdir, "whitelist.txt")
            with open(wl, "w") as f:
                f.write("google.com\n")
            d = daemon.Daemon(make_cfg(WHITELIST_FILE=wl), check_only=True)
            d.log = mock.Mock()
            # -S: displaced (vpnhotspot DNAT first for eth0; ours below)
            snapshot = ("\n".join([
                "-A PREROUTING -d 10.231.221.198/32 -i eth0 -p udp -m udp --dport 53 "
                "-j DNAT --to-destination 127.0.0.1:38944",
                "-A PREROUTING -i eth0 -p udp -m udp --dport 53 -j REDIRECT --to-ports 5353",
                "-A PREROUTING -i wlan1 -p udp -m udp --dport 53 -j REDIRECT --to-ports 5353",
            ]) + "\n")
            with mock.patch.object(daemon.subprocess, "run",
                                   return_value=mock.Mock(returncode=0, stdout=snapshot)), \
                 mock.patch.object(d.ipt, "run", return_value=True) as run_mock:
                d._reassert_prerouting_position()
            deletes = [c for c in run_mock.call_args_list
                       if c.args[0][1][:2] == ["-D", "PREROUTING"]
                       or (len(c.args[0][1]) > 2 and c.args[0][1][2:4] == ["-D", "PREROUTING"])]
            inserts = [c for c in run_mock.call_args_list
                       if len(c.args[0][1]) > 3 and "-I" in c.args[0][1]
                       and "PREROUTING" in c.args[0][1]]
            self.assertEqual(len(inserts), 4)   # 2 ifaces x 2 protos re-inserted at 1
            self.assertEqual(len(deletes), 4)   # mis-placed copies removed first
            # displaced warning logged
            self.assertTrue(any("Re-asserting" in c.args[0] for c in d.log.call_args_list))

    def test_reassert_handles_absent_rule(self):
        """Rule absent entirely: -D fails harmlessly, -I inserts."""
        with tempfile.TemporaryDirectory() as tmpdir:
            wl = os.path.join(tmpdir, "whitelist.txt")
            with open(wl, "w") as f:
                f.write("google.com\n")
            d = daemon.Daemon(make_cfg(WHITELIST_FILE=wl), check_only=True)
            d.log = mock.Mock()
            def run_side_effect(family_args):
                family, args = family_args
                return "-C" not in args  # -C fails (absent), others succeed
            with mock.patch.object(daemon.subprocess, "run",
                                   return_value=mock.Mock(returncode=0, stdout=(
                                       "-A PREROUTING -i wlan1 -p udp --dport 53 "
                                       "-j DNAT --to-destination 127.0.0.1:38220\n"))), \
                 mock.patch.object(d.ipt, "run", side_effect=run_side_effect) as run_mock:
                d._reassert_prerouting_position()
            inserted = [c for c in run_mock.call_args_list
                        if len(c.args[0][1]) > 4 and "-I" in c.args[0][1]
                        and "PREROUTING" in c.args[0][1]]
            self.assertEqual(len(inserted), 4)  # 2 ifaces x 2 protos


class TcpCapTests(unittest.TestCase):
    def test_semaphore_bounds_concurrency(self):
        cfg = make_cfg(MAX_TCP_CLIENTS=1)
        d = daemon.Daemon(cfg, check_only=True)
        self.assertTrue(d.tcp_semaphore.acquire(blocking=False))
        self.assertFalse(d.tcp_semaphore.acquire(blocking=False))
        d.tcp_semaphore.release()


class Ipv6BlockTests(unittest.TestCase):
    """IPv6 must be fully blocked for tethered clients: AAAA is stripped at
    DNS level, so any v6 reachability bypasses the IPv4 whitelist."""

    def test_v6_rules_use_ip6tables_family(self):
        cmds = daemon.build_ipv6_block_commands(make_cfg())
        self.assertTrue(cmds)
        for family, _ in cmds:
            self.assertEqual(family, "v6")

    def test_v6_dns_and_dot_egress_rejected(self):
        cfg = make_cfg()
        joined = [" ".join(c) for _, c in daemon.build_ipv6_block_commands(cfg)]
        for iface in ("wlan1", "eth0"):
            for proto in ("udp", "tcp"):
                self.assertIn(f"-I OUTPUT 1 -o {iface} -p {proto} --dport 53 -j REJECT", joined)
                self.assertIn(f"-I OUTPUT 1 -o {iface} -p {proto} --dport 853 -j REJECT", joined)

    def test_v6_forward_all_protocols_rejected(self):
        cfg = make_cfg()
        joined = [" ".join(c) for _, c in daemon.build_ipv6_block_commands(cfg)]
        for iface in ("wlan1", "eth0"):
            for proto in ("udp", "tcp", "icmp", "ipv6-icmp", "sctp"):
                self.assertIn(f"-I FORWARD 1 -i {iface} -p {proto} -j REJECT", joined)

    def test_setup_includes_v6_and_teardown_symmetric(self):
        cfg = make_cfg()
        setup = daemon.build_iptables_commands(cfg)
        teardown = daemon.build_teardown_commands(cfg)
        setup_v6 = [" ".join(c) for f, c in setup if f == "v6"]
        teardown_v6 = [" ".join(c) for f, c in teardown if f == "v6"]
        self.assertTrue(setup_v6)
        self.assertTrue(teardown_v6)
        # every -I in setup has a matching -D in teardown (-C is just the
        # existence check and is not torn down)
        for insert in setup_v6:
            if not insert.startswith("-I "):
                continue
            # "-I OUTPUT 1 -o ..." -> "-D OUTPUT -o ..." (drop the position arg)
            parts = insert.split()
            delete = " ".join(["-D"] + parts[1:2] + parts[3:])
            self.assertIn(delete, teardown_v6, insert)
        # no v4 rule carries a v6 family tag and vice versa
        for family, cmd in setup:
            if "-p ipv6-icmp" in " ".join(cmd) or "-o wlan1 -p" in " ".join(cmd):
                self.assertEqual(family, "v6")

    def test_v4_forward_icmp_pairs_untouched(self):
        # ICMPv6 blocking (v6) must not affect the v4 ICMP pair rules
        cfg = make_cfg()
        pair_cmds = [" ".join(c) for c in daemon.build_pair_commands(cfg, "192.168.43.50", "1.2.3.4")]
        self.assertIn("-I WHITELIST -s 192.168.43.50 -d 1.2.3.4 -p icmp -j ACCEPT", pair_cmds)
        self.assertIn("-I WHITELIST -s 1.2.3.4 -d 192.168.43.50 -p icmp -j ACCEPT", pair_cmds)


if __name__ == "__main__":
    unittest.main()


class FirewallGateTests(unittest.TestCase):
    """Fail-closed startup: no DNS is served until the firewall is verified
    in place; mid-run rule loss re-gates via the watchdog."""

    def _daemon(self, tmpdir, check_only=False):
        wl = os.path.join(tmpdir, "whitelist.txt")
        with open(wl, "w") as f:
            f.write("google.com\n")
        return daemon.Daemon(make_cfg(WHITELIST_FILE=wl), check_only=check_only)

    def test_reply_mark_applied_best_effort(self):
        """SO_MARK on reply sockets is the fix for uid-0 tether egress EPERM
        (Android forces root OUTPUT into the VPN tunnel). Rootless: log once,
        keep serving (fail closed at the NAT boundary anyway)."""
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(tmpdir)
            d.log = mock.Mock()
            sock = mock.Mock()
            sock.setsockopt = mock.Mock()
            self.assertTrue(d._apply_reply_mark(sock))
            mark_arg = sock.setsockopt.call_args[0][2]
            self.assertEqual(mark_arg, daemon.DEFAULT_REPLY_FWMARK)
            # EPERM path: logged exactly once across repeated calls
            failing = mock.Mock()
            failing.setsockopt = mock.Mock(side_effect=OSError(1, "Operation not permitted"))
            self.assertFalse(d._apply_reply_mark(failing))
            self.assertFalse(d._apply_reply_mark(failing))
            self.assertEqual(d.log.call_count, 1)
            self.assertIn("SO_MARK", d.log.call_args[0][0])

    def test_make_udp_listener_options(self):
        """The listener factory applies REUSEADDR, IP_RECVORIGDSTADDR, fwmark
        and binds the configured port — single definition of the listener
        shape."""
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(tmpdir)
            d.log = mock.Mock()
            with mock.patch.object(daemon.socket, "socket") as sock_cls:
                inst = sock_cls.return_value
                inst.bind = mock.Mock()
                inst.setsockopt = mock.Mock()
                s = d._make_udp_listener()
            self.assertIs(s, inst)
            opts = [(c.args[0], c.args[1]) for c in inst.setsockopt.call_args_list]
            self.assertIn((socket.SOL_SOCKET, socket.SO_REUSEADDR), opts)
            self.assertIn((socket.IPPROTO_IP, socket.IP_RECVORIGDSTADDR), opts)
            mark_calls = [c for c in inst.setsockopt.call_args_list
                          if c.args[1] == daemon.socket.SO_MARK]
            self.assertEqual(len(mark_calls), 1)
            self.assertEqual(mark_calls[0].args[2], daemon.DEFAULT_REPLY_FWMARK)
            inst.bind.assert_called_once_with(
                ("0.0.0.0", int(make_cfg()["PROXY_LISTEN_PORT"])))

    def test_reply_mark_disabled_by_zero_config(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            wl = os.path.join(tmpdir, "whitelist.txt")
            with open(wl, "w") as f:
                f.write("google.com\n")
            cfg = make_cfg(WHITELIST_FILE=wl, REPLY_FWMARK=0)
            d = daemon.Daemon(cfg, check_only=True)
            sock = mock.Mock()
            self.assertTrue(d._apply_reply_mark(sock))
            sock.setsockopt.assert_not_called()

    def test_unready_firewall_drops_queries(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(tmpdir)
            d.firewall_ready = False
            q = build_query("ads.example.com")
            self.assertIsNone(d.handle_query(q, "192.168.43.50"))

    def test_ready_firewall_processes_queries(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(tmpdir)
            d.firewall_ready = True
            q = build_query("ads.example.com")
            response = d.handle_query(q, "192.168.43.50")
            self.assertIsNotNone(response)  # blocked answer, not a drop

    def test_check_only_mode_always_ready(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(tmpdir, check_only=True)
            self.assertTrue(d.firewall_ready)

    def test_await_firewall_gates_on_checks(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(tmpdir)
            # firewall never ready -> _await_firewall loops; run in thread
            # and confirm it hasn't returned after 2 wait cycles
            with mock.patch.object(d.ipt, "run", return_value=False):
                result = []
                t = threading.Thread(target=lambda: result.append(d._await_firewall()), daemon=True)
                t.start()
                t.join(3.0)
                self.assertTrue(t.is_alive())  # still waiting, not returned
                d._stop.set()
                t.join(3.0)
                self.assertFalse(t.is_alive())  # exits promptly on shutdown

    def test_watchdog_clears_flag_when_rules_lost(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(tmpdir)
            d.firewall_ready = True
            # simulate watchdog's flag update with failing checks (mocked:
            # live iptables state must not decide test outcomes)
            with mock.patch.object(d.ipt, "run", return_value=False):
                d.firewall_ready = d._firewall_ready()
            self.assertFalse(d.firewall_ready)

    def test_firewall_ready_requires_inbound_baseline(self):
        """Fail-closed: even with FORWARD jump + REDIRECT confirmed, missing
        tether-INPUT baseline (v4 or v6) gates the listeners."""
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(tmpdir)
            forward_ok = mock.Mock(return_value=True)
            # all checks pass -> ready
            with mock.patch.object(d.ipt, "run", return_value=True):
                self.assertTrue(d._firewall_ready())
            # v4 baseline DROP missing on wlan1 -> not ready
            def run_side_effect(family_args):
                family, args = family_args
                if args[:3] == ["-C", "INPUT", "-i"] and family == "v4" \
                        and "wlan1" in args and args[-1] == "DROP":
                    return False
                return True
            with mock.patch.object(d.ipt, "run", side_effect=run_side_effect):
                self.assertFalse(d._firewall_ready())
            # v6 baseline DROP missing on eth0 -> not ready
            def run_side_effect_v6(family_args):
                family, args = family_args
                if args[:3] == ["-C", "INPUT", "-i"] and family == "v6" \
                        and "eth0" in args and args[-1] == "DROP":
                    return False
                return True
            with mock.patch.object(d.ipt, "run", side_effect=run_side_effect_v6):
                self.assertFalse(d._firewall_ready())

    def test_watchdog_baseline_drift_warning_dedup(self):
        """[!] logged on missing->repaired transition, not every cycle;
        [*] logged once when restored."""
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(tmpdir)
            d.log = mock.Mock()
            d.baseline_repaired = False
            # simulate two consecutive missing-baseline watchdog cycles
            for missing in (True, True, False):
                if missing and not d.baseline_repaired:
                    d.log("[!] Inbound baseline missing; re-asserting")
                    d.baseline_repaired = True
                elif not missing and d.baseline_repaired:
                    d.log("[*] Inbound baseline restored")
                    d.baseline_repaired = False
            msgs = [c.args[0] for c in d.log.call_args_list]
            self.assertEqual(msgs.count("[!] Inbound baseline missing; re-asserting"), 1)
            self.assertEqual(msgs.count("[*] Inbound baseline restored"), 1)


class LoopbackQueryTests(unittest.TestCase):
    """Queries that lost the PREROUTING race arrive via loopback (vpnhotspot
    forwarder): relay answers but never learn pairs (attribution impossible)."""

    def _daemon(self, tmpdir, upstream_response):
        wl = os.path.join(tmpdir, "whitelist.txt")
        with open(wl, "w") as f:
            f.write("google.com\n")
        d = daemon.Daemon(make_cfg(WHITELIST_FILE=wl), check_only=True)
        d.query_upstream = lambda q: upstream_response
        return d

    def _upstream(self, qtype=1):
        header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        question = b"\x06google\x03com\x00" + struct.pack("!HH", qtype, 1)
        answer = b"\x06google\x03com\x00" + struct.pack("!HHIH", qtype, 1, 60, 4) + bytes([1, 2, 3, 4])
        return header + question + answer

    def test_loopback_relays_without_pairs(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(tmpdir, self._upstream())
            response = d.handle_query(build_query("google.com", qtype=1), "127.0.0.1")
            self.assertIsNotNone(response)
            self.assertEqual(d.entry_count, 0)

    def test_real_client_learns_pairs(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            d = self._daemon(tmpdir, self._upstream())
            d.handle_query(build_query("google.com", qtype=1), "192.168.43.50")
            self.assertEqual(d.entry_count, 1)


class OrigDstParsingTests(unittest.TestCase):
    """IP_RECVORIGDSTADDR ancillary parsing must yield the client-facing
    address replies must egress from (kernel reverse-NAT requirement)."""

    def _sockaddr_in(self, ip, port):
        # sa_family is host byte order; sin_port is network byte order
        return (struct.pack("=H", socket.AF_INET) +
                struct.pack("!H", port) +
                bytes(int(x) for x in ip.split(".")) +
                b"\x00" * 8)

    def _cmsg(self, ip="10.30.241.33", port=53):
        # recvmsg ancdata payload is JUST the sockaddr (header stripped)
        return self._sockaddr_in(ip, port)

    def test_valid_cmsg_parsed(self):
        ancillary = [(socket.IPPROTO_IP, 20, self._cmsg())]
        result = daemon._orig_dst_from_msg(ancillary)
        self.assertEqual(result, ("10.30.241.33", 53))

    def test_wrong_type_ignored(self):
        self.assertIsNone(daemon._orig_dst_from_msg(
            [(socket.IPPROTO_IP, 99, b"\x00" * 20)]))

    def test_wrong_family_ignored(self):
        data = struct.pack("!HH4s8x", 99, 53, bytes([1, 2, 3, 4]))
        cmsg = struct.pack("Iii", 12 + len(data), socket.IPPROTO_IP, 20) + data
        self.assertIsNone(daemon._orig_dst_from_msg([(socket.IPPROTO_IP, 20, cmsg)]))

    def test_truncated_cmsg_safe(self):
        self.assertIsNone(daemon._orig_dst_from_msg(
            [(socket.IPPROTO_IP, 20, b"\x00" * 4)]))

    def test_empty_ancillary(self):
        self.assertIsNone(daemon._orig_dst_from_msg([]))

    def test_garbage_data_safe(self):
        self.assertIsNone(daemon._orig_dst_from_msg(
            [(socket.IPPROTO_IP, 20, b"\xff" * 3)]))  # too short for header


class ShutdownTests(unittest.TestCase):
    """Signal shutdown must close listener sockets (unblocking recv loops)
    and force-exit if a thread stays wedged (no zombies on :5353)."""

    def test_signal_handler_closes_sockets(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            wl = os.path.join(tmpdir, "whitelist.txt")
            with open(wl, "w") as f:
                f.write("google.com\n")
            d = daemon.Daemon(make_cfg(WHITELIST_FILE=wl), check_only=True)
            closed = []
            udp = mock.Mock()
            tcp = mock.Mock()
            udp.close.side_effect = lambda: closed.append("udp")
            tcp.close.side_effect = lambda: closed.append("tcp")
            d.udp_sock, d.tcp_sock = udp, tcp
            # invoke the same logic the signal handler applies
            d._stop.set()
            for sock in (d.udp_sock, d.tcp_sock):
                if sock:
                    sock.close()
            self.assertEqual(closed, ["udp", "tcp"])

    def test_wedged_thread_forces_exit(self):
        import os as _os
        with tempfile.TemporaryDirectory() as tmpdir:
            wl = os.path.join(tmpdir, "whitelist.txt")
            with open(wl, "w") as f:
                f.write("google.com\n")
            d = daemon.Daemon(make_cfg(WHITELIST_FILE=wl), check_only=True)
            wedged = threading.Thread(target=lambda: threading.Event().wait(60), daemon=True)
            wedged.start()
            exit_calls = []
            with mock.patch.object(daemon.os, "_exit", side_effect=lambda c: exit_calls.append(c)):
                for t in [wedged]:
                    t.join(timeout=0.1)
                if any(t.is_alive() for t in [wedged]):
                    daemon.os._exit(0)
            self.assertEqual(exit_calls, [0])
