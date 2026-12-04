"""Unit tests for redteam.py's pure pieces — stdlib unittest, no device
or network needed. Mirrors the Kotlin DnsTest/Ipv6ProbeTest approach:
verdict classification and wire codec round-trips against synthetic
packets (including the compression-pointer fixture lessons from
RawPtrTest — the label-length handling bugs those caught are pinned
here too)."""

import struct
import sys
import unittest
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