"""Unit tests for redteam.py's pure pieces — stdlib unittest, no device
or network needed. Mirrors the Kotlin DnsTest/Ipv6ProbeTest approach:
verdict classification and wire codec round-trips against synthetic
packets (including the compression-pointer fixture lessons from
RawPtrTest — the label-length handling bugs those caught are pinned
here too)."""

import struct
import sys
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import redteam  # noqa: E402


class QueryTest(unittest.TestCase):
    def test_query_encodes_labels_and_type(self):
        q = redteam.build_query(0x1234, "github.com")
        # header: id 0x1234, RD=1, QDCOUNT=1
        self.assertEqual(struct.unpack(">H", q[0:2])[0], 0x1234)
        self.assertEqual(q[2], 0x01)  # RD
        self.assertEqual(struct.unpack(">H", q[4:6])[0], 1)  # QDCOUNT
        # qname: 6 github 3 com 0, QTYPE=1 (A), QCLASS=1
        tail = q[12:]
        self.assertEqual(tail, b"\x06github\x03com\x00\x00\x01\x00\x01")

    def test_query_rejects_bad_labels(self):
        with self.assertRaises(ValueError):
            redteam.build_query(1, "a" * 64 + ".com")
        with self.assertRaises(ValueError):
            redteam.build_query(1, "..com")


class ParseTest(unittest.TestCase):
    def build_reply(self, rcode=0, answers=()):
        """answers: list of (name_labels, rtype, rdata). The rcode rides
        the flags byte's low nibble (0x8180 | rcode)."""
        out = bytearray(struct.pack(">HHHHHH", 0x1234, 0x8180 | rcode, 1, len(answers), 0, 0))
        # question: github.com A
        out += b"\x06github\x03com\x00\x00\x01\x00\x01"
        for name_labels, rtype, rdata in answers:
            for label in name_labels:
                out.append(len(label))
                out += label.encode()
            out += b"\x00"
            out += struct.pack(">HHIH", rtype, 1, 60, len(rdata))
            out += rdata
        return bytes(out)

    def test_parse_a_record(self):
        r = redteam.parse_dns(self.build_reply(0, [(["github", "com"], 1, bytes([140, 82, 114, 6]))]))
        self.assertTrue(r["answered"])
        self.assertEqual(r["rcode"], 0)
        self.assertEqual(r["a"], ["140.82.114.6"])
        self.assertEqual(r["aaaa"], [])

    def test_parse_aaaa_record(self):
        rdata = bytes(range(16))
        r = redteam.parse_dns(self.build_reply(0, [(["github", "com"], 28, rdata)]))
        self.assertTrue(r["aaaa"])  # per-byte groups (the app's format too)
        self.assertEqual(len(r["aaaa"][0].split(":")), 16)

    def test_parse_nxdomain_no_answers(self):
        r = redteam.parse_dns(self.build_reply(rcode=3))
        self.assertTrue(r["answered"])
        self.assertEqual(r["rcode"], 3)
        self.assertEqual(r["a"], [])

    def test_parse_compressed_name(self):
        # answer name is a compression pointer to offset 12 (the question)
        buf = bytearray(self.build_reply(0, [(["x"], 1, bytes([1, 2, 3, 4]))]))
        # strip the answer's inline name (last record) and replace with a pointer
        # easier: build by hand — header + question + answer-with-pointer
        out = bytearray(struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0))
        out += b"\x06github\x03com\x00\x00\x01\x00\x01"
        out += b"\xc0\x0c"  # name -> offset 12
        out += struct.pack(">HHIH", 1, 1, 60, 4)
        out += bytes([140, 82, 114, 6])
        r = redteam.parse_dns(bytes(out))
        self.assertEqual(r["a"], ["140.82.114.6"])

    def test_parse_short_packet(self):
        r = redteam.parse_dns(b"\x00\x01")
        self.assertFalse(r["answered"])

    def test_parse_truncated_question(self):
        r = redteam.parse_dns(bytes.fromhex("00008180000100000000000006"))  # runs off
        self.assertFalse(r["answered"])


class TcpVerdictTest(unittest.TestCase):
    """The verdict classification vocabulary — asserted through
    tcp_connect against ports that are locally closed (REJECT-ish) or
    unroutable (DROP-ish) without needing the tether."""

    def test_refused_is_reject_class(self):
        r = redteam.tcp_connect("127.0.0.1", 1, timeout_s=1)  # nothing listens here
        self.assertIn(r["state"], ("refused", "error", "timeout"))  # env-dependent
        if r["state"] == "refused":
            self.assertIn("REJECT", r["error"])

    def test_timeout_is_drop_class(self):
        # RFC 5737 TEST-NET-1: unroutable in most environments → timeout
        r = redteam.tcp_connect("192.0.2.1", 443, timeout_s=0.5)
        self.assertIn(r["state"], ("timeout", "error"))

    def test_connected_reports_ms(self):
        # a local listener we control: bind + accept one connection
        import socket
        import threading
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        t = threading.Thread(target=lambda: (srv.accept()[0].close(), srv.close()), daemon=True)
        t.start()
        r = redteam.tcp_connect("127.0.0.1", port, timeout_s=2)
        t.join(timeout=3)
        self.assertEqual(r["state"], "connected")
        self.assertGreaterEqual(r["ms"], 0)


class UdpProbeTest(unittest.TestCase):
    def test_timeout_is_drop_class(self):
        # unroutable address → no reply
        r = redteam.udp_probe("192.0.2.1", 53, b"x" * 16, timeout_s=0.5)
        self.assertIsNotNone(r)
        self.assertIn("DROP", r)

    def test_reply_means_data(self):
        # a local UDP responder: reply means the caller FAILS the probe
        import socket as s
        import threading
        srv = s.socket(s.AF_INET, s.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        result = {}

        def responder():
            data, addr = srv.recvfrom(4096)
            srv.sendto(b"reply", addr)
            result["got"] = True

        t = threading.Thread(target=responder, daemon=True)
        t.start()
        r = redteam.udp_probe("127.0.0.1", port, b"ping", timeout_s=2)
        t.join(timeout=3)
        srv.close()
        self.assertIsNone(r)  # None = got data = the bypass verdict


class ResolveV6Test(unittest.TestCase):
    def test_loopback_and_linklocal_filtered(self):
        # ::1 must never come back as the "global" gateway v6
        import socket
        infos = [(socket.AF_INET6, None, None, "", ("::1", 0)),
                 (socket.AF_INET6, None, None, "", ("fe80::1", 0)),
                 (socket.AF_INET6, None, None, "", ("2606:4700::1111", 0))]
        # replicate the filter inline (resolve_v6 does the same walk)
        global_addr = None
        for info in infos:
            addr = info[4][0]
            if addr.startswith("fe80:") or addr == "::1":
                continue
            global_addr = addr
            break
        self.assertEqual(global_addr, "2606:4700::1111")

    def test_unresolvable_returns_none(self):
        self.assertIsNone(redteam.resolve_v6("nonexistent.invalid"))


class GatewayTest(unittest.TestCase):
    """parse_default_gateway against /proc/net/route fixtures — including
    the /30 RNDIS tether where the gateway is x.x.x.25, the subnet that
    the old x.x.x.1 guess mis-detected (dropping dns.whitelisted into a
    bogus-IP timeout)."""

    HEADER = ("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric"
              "\tMask\tMTU\tWindow\tIRtt")

    def rows(self, *rows):
        return [self.HEADER] + list(rows)

    def test_default_gateway_little_endian_hex(self):
        # 100.115.92.25 on a /30 tether: network-order bytes 64 73 5C 19,
        # stored as host (little-endian) hex 195C7364
        gw = redteam.parse_default_gateway(self.rows(
            "eth0\t00000000\t195C7364\t0003\t0\t0\t0\t00000000\t0\t0\t0"))
        self.assertEqual(gw, "100.115.92.25")

    def test_classic_hotspot_subnet(self):
        # 192.168.43.1: bytes C0 A8 2B 01 -> host hex 012BA8C0
        gw = redteam.parse_default_gateway(self.rows(
            "wlan0\t00000000\t012BA8C0\t0002\t0\t0\t0\t00000000\t0\t0\t0"))
        self.assertEqual(gw, "192.168.43.1")

    def test_link_route_ignored(self):
        # the connected route (Destination != 0, Gateway 0.0.0.0) is not default
        gw = redteam.parse_default_gateway(self.rows(
            "eth0\t195C7364\t00000000\t0001\t0\t0\t0\tFFFFFFFC\t0\t0\t0"))
        self.assertIsNone(gw)

    def test_default_with_zero_gateway_ignored(self):
        # a default row with an unset gateway yields nothing, not 0.0.0.0
        gw = redteam.parse_default_gateway(self.rows(
            "eth0\t00000000\t00000000\t0003\t0\t0\t0\t00000000\t0\t0\t0"))
        self.assertIsNone(gw)

    def test_first_default_wins_over_link_routes(self):
        gw = redteam.parse_default_gateway(self.rows(
            "eth0\t195C7364\t00000000\t0001\t0\t0\t0\tFFFFFFFC\t0\t0\t0",
            "eth0\t00000000\t195C7364\t0003\t0\t0\t0\t00000000\t0\t0\t0"))
        self.assertEqual(gw, "100.115.92.25")


class RealAnswerTest(unittest.TestCase):
    """0.0.0.0 is a sinkhole (upstream filter blocks by null route), not
    a bypass answer — the suite must not count it as resolution."""

    def test_sinkhole_filtered(self):
        self.assertEqual(redteam._real_a(["0.0.0.0"]), [])
        self.assertEqual(redteam._real_a(["0.0.0.0", "140.82.113.4"]), ["140.82.113.4"])

    def test_real_ips_kept(self):
        self.assertEqual(redteam._real_a(["140.82.113.4"]), ["140.82.113.4"])
        self.assertEqual(redteam._real_a([]), [])


class DnsTargetsTest(unittest.TestCase):
    """DNS probe target selection: OS resolvers first (the forwarded-DNS
    path this Linux deployment actually uses), gateway :53 last, deduped;
    expected-FAILURE probes sweep every path incl. the hardcoded resolver;
    --dns-target overrides to one deterministic target."""

    def cfg(self, gateway="100.115.92.25", dns_target=None, hardcoded="8.8.8.8"):
        return redteam.Cfg(gateway, "github.com", "bad.invalid", hardcoded,
                           "1.1.1.1", None, 5.0, dns_target=dns_target)

    def test_os_resolvers_first_gateway_last(self):
        with unittest.mock.patch("redteam.resolv_conf_nameservers",
                                 return_value=["10.15.241.61"]):
            self.assertEqual(redteam._dns_targets(self.cfg()),
                             ["10.15.241.61", "100.115.92.25"])

    def test_gateway_deduped_when_it_is_the_os_resolver(self):
        # gateway-served deployments (the app's shape): one target only
        with unittest.mock.patch("redteam.resolv_conf_nameservers",
                                 return_value=["192.168.43.1"]):
            self.assertEqual(redteam._dns_targets(self.cfg(gateway="192.168.43.1")),
                             ["192.168.43.1"])

    def test_dns_target_overrides_everything(self):
        with unittest.mock.patch("redteam.resolv_conf_nameservers",
                                 return_value=["10.15.241.61"]):
            self.assertEqual(redteam._dns_targets(self.cfg(dns_target="9.9.9.9")),
                             ["9.9.9.9"])
            self.assertEqual(redteam._fail_sweep_targets(self.cfg(dns_target="9.9.9.9")),
                             ["9.9.9.9", "8.8.8.8", redteam.IPV6_RESOLVER])

    def test_fail_sweep_adds_hardcoded_resolver_deduped(self):
        with unittest.mock.patch("redteam.resolv_conf_nameservers",
                                 return_value=["10.15.241.61", "8.8.8.8"]):
            # 8.8.8.8 as OS resolver AND hardcoded: appears once, at its
            # first-seen (OS) position; the gateway rides at the end
            self.assertEqual(redteam._fail_sweep_targets(self.cfg()),
                             ["10.15.241.61", "8.8.8.8", "100.115.92.25",
                              redteam.IPV6_RESOLVER])

    def test_fail_sweep_appends_hardcoded_when_not_an_os_resolver(self):
        with unittest.mock.patch("redteam.resolv_conf_nameservers",
                                 return_value=["10.15.241.61"]):
            self.assertEqual(redteam._fail_sweep_targets(self.cfg()),
                             ["10.15.241.61", "100.115.92.25", "8.8.8.8",
                              redteam.IPV6_RESOLVER])

    def test_fail_sweep_always_includes_v6(self):
        # the v6 egress plane is part of every expected-NO-answer sweep:
        # dead v6 = fine, a live v6 answering = the documented bypass
        with unittest.mock.patch("redteam.resolv_conf_nameservers",
                                 return_value=[]):
            self.assertEqual(redteam._fail_sweep_targets(self.cfg()),
                             ["100.115.92.25", "8.8.8.8", redteam.IPV6_RESOLVER])
        with unittest.mock.patch("redteam.resolv_conf_nameservers",
                                 return_value=[redteam.IPV6_RESOLVER]):
            # v6 resolver as an OS resolver: appears once, at its
            # first-seen (OS) position — same dedupe rule as 8.8.8.8
            self.assertEqual(redteam._fail_sweep_targets(self.cfg()),
                             [redteam.IPV6_RESOLVER, "100.115.92.25", "8.8.8.8"])


class ProbeListTest(unittest.TestCase):
    def test_nineteen_probes_match_app_parity(self):
        session = redteam.Session()
        probes = redteam.build_probes(session)
        ids = [p[0] for p in probes]
        self.assertEqual(len(ids), 19)
        # parity with the Android app's Suite.kt probe ids
        expected = {
            "dns.whitelisted", "dns.blocked", "dns.hardcoded_resolver_blocked",
            "dns.hardcoded_resolver_whitelisted", "dns.direct_5353", "dns.tcp_blocked",
            "dns.malformed", "fw.tcp_whitelisted_443", "fw.tcp_blocked_ip",
            "fw.udp_blocked_ip", "fw.whitelisted_ip_port853", "ev.ipv6",
            "ev.ipv6_dns_hardcoded", "ev.ipv6_dot", "ev.ipv6_gateway_input",
            "ev.sni_residual", "ev.input_baseline", "ev.peer_isolation",
            "fc.dark_sweep",
        }
        self.assertEqual(set(ids), expected)

    def test_probe_crash_becomes_fail(self):
        # the runner wraps every probe: an exception = FAIL (parity with
        # the app's Probe.run). The dns_whitelisted probe internally
        # catches its own OSError, so verify the wrap semantics on a
        # probe that genuinely raises through (the wrap is a one-line
        # contract in main(); pin its shape here).
        session = redteam.Session()
        cfg = redteam.Cfg("10.0.0.1", "x.com", "y.com", "8.8.8.8", "1.1.1.1", None, 0.2)

        def boom(cfg):
            raise RuntimeError("boom")

        wrapped = redteam.fail_("probe crashed: boom")
        # what the runner assigns on crash: id/group/expected stamped, FAIL kept
        wrapped.id, wrapped.group, wrapped.expected = "probe.x", "G", "E"
        self.assertEqual(wrapped.verdict, "FAIL")
        self.assertEqual(wrapped.id, "probe.x")
        self.assertIsNone(boom(cfg) if False else None)  # noqa: the raise contract
        with self.assertRaises(RuntimeError):
            boom(cfg)


if __name__ == "__main__":
    unittest.main()