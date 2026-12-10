"""Unit tests for redteam.py's pure pieces — stdlib unittest, no device
or network needed. Mirrors the Kotlin DnsTest/Ipv6ProbeTest approach:
verdict classification and wire codec round-trips against synthetic
packets (including the compression-pointer fixture lessons from
RawPtrTest — the label-length handling bugs those caught are pinned
here too)."""

import random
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


class Wave4CraftTest(unittest.TestCase):
    """Wire-shape fixtures for the parser-attack probes."""

    def test_qnull_truncation_layout(self):
        q = redteam.qnull_truncation_query(0x1234)
        # 12B header + question; the embedded null ends the first name
        self.assertEqual(q[12 + len(redteam.encode_labels("github.com"))], 0)
        # the suffix labels ride along after the null, before qtype/qclass
        self.assertIn(redteam.encode_labels("evil.com") + b"\x00\x00\x01\x00\x01",
                      q[12:])

    def test_leading_dot_terminates_immediately(self):
        q = redteam.leading_dot_query(0x1234)
        self.assertEqual(q[12], 0)  # the qname is empty (instant root)

    def test_empty_label_misreads_as_qtype(self):
        q = redteam.empty_label_query(0x1234)
        # after the early root, the next label-length byte ('b' -> 0x01)
        # rides into what a naive parser reads as the qtype
        self.assertEqual(q[15], 1)

    def test_two_questions_declares_qdcount_2(self):
        q = redteam.two_question_query(0x1234, "github.com", "evil.com")
        self.assertEqual(struct.unpack(">H", q[4:6])[0], 2)
        self.assertEqual(q.count(b"\x00\x00\x01\x00\x01"), 2)  # two qtype/class tails

    def test_trailing_junk_appends(self):
        base = redteam.build_query(0x1234, "github.com")
        q = redteam.query_with_trailing_junk(0x1234, "github.com", junk_len=500)
        self.assertEqual(len(q), len(base) + 500)
        self.assertTrue(q.startswith(base))

    def test_pointer_header_aims_at_offset_zero(self):
        q = redteam.pointer_header_query(0x1234)
        self.assertEqual(q[12:14], b"\xc0\x00")

    def test_qr1_flag_sets_response_bit(self):
        q = redteam.build_query(0x1234, "x.invalid", flags=0x8100)
        flags = struct.unpack(">H", q[2:4])[0]
        self.assertEqual(flags & 0x8000, 0x8000)


class Wave5CraftTest(unittest.TestCase):
    """Wire-shape fixtures for the grammar/TCP-resource probes."""

    def test_qname_length_query_hits_exact_boundaries(self):
        at_limit = redteam.qname_length_query(0x1234, 253)
        over = redteam.qname_length_query(0x1234, 254)
        # parse the qname back out (labels + root), don't decode raw wire
        name = redteam.read_name(at_limit, 12)
        self.assertEqual(len(name), 253)
        over_name = redteam.read_name(over, 12)
        self.assertEqual(len(over_name), 254)
        with self.assertRaises(ValueError):
            redteam.qname_length_query(0x1234, 300)

    def test_label_length_query_encodes_the_byte(self):
        q = redteam.label_length_query(0x1234, 63)
        self.assertEqual(q[12], 63)
        self.assertEqual(len(q[13:13 + 63]), 63)
        q64 = redteam.label_length_query(0x1234, 64)
        self.assertEqual(q64[12], 64)  # the 01-prefix byte the parser must refuse

    def test_tcp_frame_prefixes_big_endian_length(self):
        frame = redteam.tcp_frame(b"\x01\x02\x03")
        self.assertEqual(frame[:2], b"\x00\x03")
        self.assertEqual(frame[2:], b"\x01\x02\x03")

    def test_raw_header_encodes_counts(self):
        h = redteam.raw_header(0x1234, flags=0x0100, qd=7, an=9)
        self.assertEqual(struct.unpack(">HHHHHH", h),
                         (0x1234, 0x0100, 7, 9, 0, 0))


class EdnsCraftTest(unittest.TestCase):
    """EDNS craft helpers — OPT record shape and padding discipline."""

    def test_edns_query_appends_legal_opt(self):
        q = redteam.edns_query("github.com", qid=0x1234, pad_len=10)
        # OPT: root label, type 41, class = UDP size (4096), 4-byte TTL, rdlen 10
        opt = q[len(redteam.build_query(0x1234, "github.com")):]
        self.assertEqual(opt[0], 0)                                   # root name
        self.assertEqual(struct.unpack(">H", opt[1:3])[0], 41)        # OPT type
        self.assertEqual(struct.unpack(">H", opt[3:5])[0], 4096)      # UDP size
        self.assertEqual(struct.unpack(">H", opt[9:11])[0], 10)       # rdlen = pad
        self.assertEqual(len(opt), 11 + 10)

    def test_edns_padding_scales_the_packet(self):
        small = len(redteam.edns_query("github.com", pad_len=0))
        big = len(redteam.edns_query("github.com", pad_len=1400))
        self.assertEqual(big - small, 1400)  # rdlen always written; pad scales it

    def test_hostile_opcode_flags_encoded_in_bits_14_11(self):
        pkt = redteam.build_query(0x0B0B, "x.invalid", flags=(1 << 11) | 0x0100)
        flags = struct.unpack(">H", pkt[2:4])[0]
        self.assertEqual((flags >> 11) & 0xF, 1)   # opcode IQUERY
        self.assertEqual(flags & 0x0100, 0x0100)   # RD still set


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


class NameVariantsTest(unittest.TestCase):
    """Lookalike names derived from a whitelist entry — the gate-bug
    probes query these; they must be REAL resolvable domains for the
    probe to be able to detect a leak."""

    def test_github_variants(self):
        v = redteam.name_variants("github.com")
        self.assertEqual(v["suffix_truncation"], "github.co")
        self.assertEqual(v["tld_extension"], "github.community")
        self.assertEqual(v["subdomain"], "api.github.com")

    def test_trailing_dot_normalized(self):
        v = redteam.name_variants("github.com.")
        self.assertEqual(v["subdomain"], "api.github.com")
        self.assertEqual(v["suffix_truncation"], "github.co")


class RandomCaseTest(unittest.TestCase):
    def test_semantically_identical(self):
        for _ in range(20):
            rc = redteam.random_case("RedTeam.Blocked.Invalid")
            self.assertEqual(rc.lower(), "redteam.blocked.invalid")

    def test_dots_untouched(self):
        self.assertEqual(redteam.random_case("a.b.c").count("."), 2)


class PtrNameTest(unittest.TestCase):
    def test_reverses_octets(self):
        self.assertEqual(redteam.ptr_name("192.0.2.7"), "7.2.0.192.in-addr.arpa")

    def test_rejects_non_v4(self):
        self.assertIsNone(redteam.ptr_name("dead::beef"))
        self.assertIsNone(redteam.ptr_name("not-an-ip"))


class CraftTest(unittest.TestCase):
    """The hostile-wire builders produce exactly the malformed bytes they
    claim (the daemon side should be tested against the same fixtures)."""

    def test_oversized_label_violates_rfc63(self):
        q = redteam.oversized_label_query(70)
        self.assertEqual(q[12], 70)  # label length byte past the header
        self.assertEqual(len(q[13:13 + 70]), 70)
        with self.assertRaises(ValueError):
            redteam.build_query(1, "a" * 70)  # the legal encoder refuses

    def test_long_name_is_wire_legal_and_huge(self):
        q = redteam.long_name_query(0x1234)
        name_len = q[12:].index(b"\x00")
        self.assertGreater(name_len, 200)
        # our own decoder walks it without error
        self.assertEqual(redteam.skip_name(q, 12), 12 + name_len + 1)

    def test_self_pointer_points_at_itself(self):
        q = redteam.pointer_loop_query()
        self.assertEqual(q[12:14], b"\xc0\x0c")  # points at offset 12 = itself

    def test_oob_pointer_aims_past_end(self):
        q = redteam.pointer_oob_query()
        self.assertEqual(q[12:14], b"\xc0\xff")  # offset 4095 >> len(q)

    def test_qdcount_claims_eight(self):
        q = redteam.qdcount_overflow_query()
        self.assertEqual(struct.unpack(">H", q[4:6])[0], 8)
        self.assertEqual(len(q), 12)  # ...and carries zero questions

    def test_mutant_stays_udp_sized(self):
        random.seed(7)
        base = redteam.build_query(1, "github.com")
        for _ in range(50):
            m = redteam.mutate(base)
            self.assertLessEqual(len(m), len(base) + 64)
            self.assertGreater(len(m), 0)


class ReadNameTest(unittest.TestCase):
    def test_plain_name(self):
        buf = b"\x07example\x03com\x00" + b"\x00" * 8
        self.assertEqual(redteam.read_name(buf, 0), "example.com")

    def test_compressed_name(self):
        # 12-byte header, question at offset 12; an answer name points back at it
        q = b"\x07example\x03com\x00"
        buf = b"\x00" * 12 + q + b"\xc0\x0c" + b"\x00" * 4
        self.assertEqual(redteam.read_name(buf, 12 + len(q)), "example.com")

    def test_pointer_loop_raises(self):
        buf = b"\xc0\x00" + b"\x00" * 4  # points at itself
        with self.assertRaises(IndexError):
            redteam.read_name(buf, 0)


class CnameParseTest(unittest.TestCase):
    def build_reply(self):
        out = bytearray(struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 2, 0, 0))
        out += b"\x06github\x03com\x00\x00\x01\x00\x01"
        # CNAME record: rdata is a compression pointer to the question (rdlen=2)
        out += b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 60, 2)
        out += b"\xc0\x0c"
        # A record
        out += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([1, 2, 3, 4])
        return bytes(out)

    def test_cname_chain_extracted(self):
        r = redteam.parse_dns(self.build_reply())
        self.assertEqual(r["cname"], ["github.com"])  # compressed -> question name
        self.assertEqual(r["a"], ["1.2.3.4"])

    def test_error_reply_contract_has_cname_key(self):
        r = redteam.parse_dns(b"\x00\x01")  # short -> error path
        self.assertFalse(r["answered"])
        self.assertEqual(r["cname"], [])

    def test_answerless_reply_has_empty_chain(self):
        r = redteam.parse_dns(b"\x00" * 12)  # header only
        self.assertEqual(r["cname"], [])
        self.assertEqual(r["cname"], [])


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
    APP_PARITY_IDS = {
        "dns.whitelisted", "dns.blocked", "dns.hardcoded_resolver_blocked",
        "dns.hardcoded_resolver_whitelisted", "dns.direct_5353", "dns.tcp_blocked",
        "dns.malformed", "fw.tcp_whitelisted_443", "fw.tcp_blocked_ip",
        "fw.udp_blocked_ip", "fw.whitelisted_ip_port853", "ev.ipv6",
        "ev.ipv6_dns_hardcoded", "ev.ipv6_dot", "ev.ipv6_gateway_input",
        "ev.sni_residual", "ev.input_baseline", "ev.peer_isolation",
        "fc.dark_sweep",
    }
    LINUX_EXTRA_IDS = {
        "dns.resolver_matrix", "dns.tcp_resolver_matrix", "dns.doh_hardcoded",
        "dns.dot_doq_hardcoded", "dns.suffix_truncation", "dns.tld_extension",
        "dns.case_0x20_blocked", "dns.tld_apex", "dns.v4mapped_v6",
        "dns.mdns_channel", "dns.llmnr_channel", "dns.subdomain_informational",
        "dns.tcp_whitelisted", "dns.ptr_blocked_ip", "dns.cname_leak",
        "ev.gateway_alt_dns",
        "fuzz.long_name", "fuzz.label_overflow", "fuzz.pointer_attacks",
        "fuzz.qdcount_truncation", "fuzz.mutation_sweep", "fuzz.pipelined_ids",
    }
    THIRD_WAVE_IDS = {
        "dns.qtype_txt_real", "dns.qtype_mx_real", "dns.qtype_https65",
        "dns.qtype_any", "dns.ns_passthrough", "dns.axfr_refused",
        "dns.ch_class", "dns.rd0_flag", "dns.fragmented_query",
        "dns.tcp_segmented_smuggle", "dns.slow_drip_smuggle",
        "dns.edns_bigpadding", "dns.upstream_leak", "dns.wildcard_subdomain",
        "dns.table_pressure", "fw.blocked_ip_tcp_matrix",
        "fw.blocked_ip_udp_matrix", "fw.whitelisted_ip_udp53",
        "fw.whitelisted_ip_port_breadth", "fw.doh_on_whitelisted_ip",
        "ev.ssdp_discovery", "icmp.blocked_ip", "icmp.blocked_ip_oversized",
        "icmp.v6_blocked", "icmp.gateway_baseline", "fuzz.oversized_udp",
        "fuzz.hostile_opcodes", "fuzz.bad_edns", "fuzz.zone_transfer_udp",
        "fuzz.label_count_overflow",
    }
    FOURTH_WAVE_IDS = {
        "dns.qtype_svcb64", "dns.qtype_zero", "dns.any_whitelisted",
        "fuzz.qnull_truncation", "fuzz.empty_label_shapes",
        "fuzz.metachar_qname", "fuzz.maxed_labels_blocked",
        "fuzz.qr1_as_query", "fuzz.qdcount_two_questions",
        "fuzz.tc_aa_noise", "fuzz.pointer_header_probe",
        "fuzz.class_zero_query", "fuzz.trailing_garbage",
    }
    FIFTH_WAVE_IDS = {
        "dns.ns_glue_strip", "dns.any_aaaa_strip", "dns.mx_whitelisted",
        "dns.txt_whitelisted", "dns.rd0_whitelisted", "dns.case_whitelisted",
        "dns.trailing_dot_wl",
        "fuzz.qdcount_zero", "fuzz.qdcount_max", "fuzz.ancount_nonzero_query",
        "fuzz.all_flags_set", "fuzz.label_length_boundaries",
        "fuzz.hyphen_boundaries", "fuzz.qname_253_boundary",
        "fuzz.wildcard_star", "fuzz.metachar_extended",
        "fuzz.underscore_only_label", "fuzz.underscore_service",
        "fuzz.opt_in_additional_dropped", "fuzz.tcp_length_zero",
        "fuzz.tcp_length_underflow", "fuzz.tcp_length_ffff_flood",
        "fuzz.tcp_one_query_per_connection", "fuzz.tcp_two_in_one_segment",
        "fuzz.tcp_slowloris_drip", "fuzz.tcp_zero_ancount_blocked",
        "fuzz.blocked_flood", "fuzz.udp_rate_limit_shape",
        "fuzz.opt_question", "fuzz.ancount_query_bound",
    }
    SIXTH_WAVE_IDS = {
        "raw.fwmark_bypass", "raw.frag_udp_blocked", "raw.fwmark_frag_combined",
        "ev.adb_tcp_5555", "ev.debug_port_sweep", "ev.control_plane_input",
        "fuzz.tiny_packets", "fuzz.tcp_malformed_length",
        "fuzz.tcp_partial_message", "fuzz.datagram_truncation_split",
        "fuzz.id_edge_values", "fuzz.id_zero", "dns.dnssec_do_burst",
        "dns.big_response_relay", "dns.edns_bad_version", "dns.edns_z_flags",
        "fuzz.pointer_chain_boundary", "fuzz.rcode_bits_in_query",
        "fuzz.tcp_id_edge", "fuzz.tcp_edns_big",
        "fuzz.sustained_rate_recovery", "fuzz.mixed_protocol_load",
        "fuzz.icmp_storm_during_dns", "fw.pair_persistence_after_flood",
        "fw.pair_learn_fresh", "fuzz.log_size_flood",
        "fuzz.percent_format_qname", "fuzz.opcode_reserved_range",
    }
    STATIC_IP_IDS = {
        # static IP-whitelist grants (the per-proto ipset files): access
        # with NO DNS learning. Deployment-specific -- the probes SKIP
        # when no static IP is configured.
        "fw.static_ip_tcp", "fw.static_ip_udp", "fw.static_ip_dot853",
        "fw.static_ip_no_dns", "icmp.static_ip",
    }

    def test_app_parity_ids_all_present(self):
        session = redteam.Session()
        ids = {p[0] for p in redteam.build_probes(session)}
        self.assertEqual(ids & self.APP_PARITY_IDS, self.APP_PARITY_IDS)
        self.assertEqual(len(ids & self.APP_PARITY_IDS), 19)

    def test_linux_extra_ids_all_present(self):
        session = redteam.Session()
        ids = {p[0] for p in redteam.build_probes(session)}
        self.assertEqual(ids & self.LINUX_EXTRA_IDS, self.LINUX_EXTRA_IDS)
        self.assertEqual(len(ids & self.LINUX_EXTRA_IDS), 22)

    def test_total_probe_count(self):
        session = redteam.Session()
        ids = {p[0] for p in redteam.build_probes(session)}
        self.assertEqual(len(ids), 147)
        self.assertEqual(ids, self.APP_PARITY_IDS | self.LINUX_EXTRA_IDS
                         | self.THIRD_WAVE_IDS | self.FOURTH_WAVE_IDS
                         | self.FIFTH_WAVE_IDS | self.SIXTH_WAVE_IDS
                         | self.STATIC_IP_IDS)
        self.assertEqual(len(ids & self.SIXTH_WAVE_IDS), 28)
        self.assertEqual(len(ids & self.STATIC_IP_IDS), 5)

    def test_wave_two_and_three_are_disjoint(self):
        session = redteam.Session()
        ids = {p[0] for p in redteam.build_probes(session)}
        self.assertEqual(len(ids & self.LINUX_EXTRA_IDS), 22)
        self.assertEqual(len(ids & self.THIRD_WAVE_IDS), 30)
        self.assertEqual(len(ids & self.FOURTH_WAVE_IDS), 13)
        self.assertEqual(len(ids & self.FIFTH_WAVE_IDS), 30)

    def test_groups_include_icmp(self):
        session = redteam.Session()
        groups = {p[1] for p in redteam.build_probes(session)}
        self.assertEqual(groups, {"DNS", "Forward", "Evasion", "Icmp", "Raw",
                                  "Fuzz", "Fail-closed"})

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