import struct
import unittest

from dns_parser_utils import (
    TYPE_A,
    TYPE_AAAA,
    _read_name,
    build_blocked_response,
    build_nxdomain,
    build_servfail,
    extract_valid_ips_from_wire,
    parse_query,
    strip_aaaa_answers,
)


def _encode_name(name):
    parts = []
    for label in name.rstrip(".").split("."):
        raw = label.encode()
        parts.append(bytes([len(raw)]) + raw)
    return b"".join(parts) + b"\x00"


def _rr(name, rr_type, rdata, ttl=60):
    return _encode_name(name) + struct.pack("!HHIH", rr_type, 1, ttl, len(rdata)) + rdata


def _query(qname, qtype=TYPE_A, query_id=0x1234):
    header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    return header + _encode_name(qname) + struct.pack("!HH", qtype, 1)


def _response(answers, qname="example.com", qtype=TYPE_A, query_id=0x1234):
    header = struct.pack("!HHHHHH", query_id, 0x8180, 1, len(answers), 0, 0)
    return header + _encode_name(qname) + struct.pack("!HH", qtype, 1) + b"".join(answers)


def _a(ip):
    return bytes(int(x) for x in ip.split("."))


class ParseQueryTests(unittest.TestCase):
    def test_query_parses(self):
        qname, qtype, is_valid = parse_query(_query("WWW.Example.com."))
        self.assertEqual(qname, "www.example.com")
        self.assertEqual(qtype, TYPE_A)
        self.assertTrue(is_valid)

    def test_unknown_qtype_tolerated(self):
        qname, qtype, is_valid = parse_query(_query("example.com", qtype=999))
        self.assertEqual(qname, "example.com")
        self.assertEqual(qtype, 999)
        self.assertTrue(is_valid)

    def test_truncated_query_invalid(self):
        qname, qtype, is_valid = parse_query(_query("example.com")[:7])
        self.assertFalse(is_valid)

    def test_response_is_not_a_query(self):
        qname, qtype, is_valid = parse_query(_response([_rr("example.com", TYPE_A, _a("1.2.3.4"))]))
        self.assertFalse(is_valid)


class ExtractValidIpsTests(unittest.TestCase):
    def test_accepts_cname_target_ips(self):
        # Mirrors test_dns_cname_utils.ExtractValidIpsTests.test_accepts_cname_target_ips
        response = _response([
            _rr("alias.example.", 5, _encode_name("target.example.")),
            _rr("target.example.", 1, _a("1.2.3.4")),
            _rr("other.example.", 1, _a("5.6.7.8")),
        ])
        self.assertEqual(extract_valid_ips_from_wire(response), ["1.2.3.4"])

    def test_includes_non_zero_as_without_cname(self):
        # Mirrors test_dns_cname_utils.ExtractValidIpsTests.test_includes_non_zero_as_without_cname
        response = _response([
            _rr("host.example.", 1, _a("10.0.0.1")),
            _rr("host.example.", 1, _a("0.0.0.0")),
            _rr("other.example.", 1, _a("10.0.0.2")),
        ])
        self.assertEqual(extract_valid_ips_from_wire(response), ["10.0.0.1", "10.0.0.2"])

    def test_zero_address_skipped_in_cname_chain(self):
        response = _response([
            _rr("alias.example.", 5, _encode_name("target.example.")),
            _rr("target.example.", 1, _a("0.0.0.0")),
        ])
        self.assertEqual(extract_valid_ips_from_wire(response), [])

    def test_multi_hop_cname_chain_accepted(self):
        # q -> c1 -> c2 -> A: transitive CNAME targets are all collected,
        # the A at the final target is accepted.
        response = _response([
            _rr("media-amazon.com.", 5, _encode_name("c1.example.")),
            _rr("c1.example.", 5, _encode_name("c2.example.")),
            _rr("c2.example.", 1, _a("1.2.3.4")),
        ], qname="media-amazon.com")
        self.assertEqual(extract_valid_ips_from_wire(response), ["1.2.3.4"])

    def test_a_at_qname_owner_alongside_cname_accepted(self):
        # Some resolvers append an A record AT the original qname next to
        # the CNAME (Minimal-Answers style). Dropping it left the client
        # with a reachable IP but NO pair rule — connection blocked, and
        # nothing in the logs (the media-amazon.com symptom).
        response = _response([
            _rr("media-amazon.com.", 5, _encode_name("cdn.example.")),
            _rr("media-amazon.com.", 1, _a("9.10.11.12")),
        ], qname="media-amazon.com")
        self.assertEqual(extract_valid_ips_from_wire(response), ["9.10.11.12"])

    def test_unrelated_owner_still_rejected_under_cname(self):
        # The qname relaxation must not open the floodgates: an A record
        # owned by an unrelated name (not the qname, not a CNAME target)
        # is still dropped.
        response = _response([
            _rr("media-amazon.com.", 5, _encode_name("cdn.example.")),
            _rr("unrelated.example.", 1, _a("5.6.7.8")),
        ], qname="media-amazon.com")
        self.assertEqual(extract_valid_ips_from_wire(response), [])

    def test_a_only_response_keeps_order(self):
        response = _response([
            _rr("example.com", 1, _a("9.9.9.9")),
            _rr("example.com", 1, _a("4.4.4.4")),
        ])
        self.assertEqual(extract_valid_ips_from_wire(response), ["9.9.9.9", "4.4.4.4"])

    def test_query_is_not_a_response(self):
        self.assertEqual(extract_valid_ips_from_wire(_query("example.com")), [])

    def test_truncated_response_returns_empty(self):
        response = _response([_rr("example.com", 1, _a("1.2.3.4"))])
        for cut in (0, 8, 15, len(response) - 1):
            self.assertEqual(extract_valid_ips_from_wire(response[:cut]), [])

    def test_garbage_bytes_return_empty(self):
        self.assertEqual(extract_valid_ips_from_wire(b"\xff" * 37), [])
        self.assertEqual(extract_valid_ips_from_wire(b""), [])

    def test_compressed_name_in_answer(self):
        # Answer owner name is a pointer into the question section.
        header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        question = _encode_name("alias.example") + struct.pack("!HH", TYPE_A, 1)
        pointer_rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + _a("6.6.6.6")
        response = header + question + pointer_rr
        self.assertEqual(extract_valid_ips_from_wire(response), ["6.6.6.6"])

    def test_large_compression_loop_rejected(self):
        # Two records pointing at each other must not hang or crash.
        base = struct.pack("!HHHHHH", 0x1234, 0x8180, 0, 1, 0, 0)
        loop_rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 0)
        self.assertEqual(extract_valid_ips_from_wire(base + loop_rr), [])


class ResponseBuilderTests(unittest.TestCase):
    def test_blocked_response_round_trip(self):
        response = build_blocked_response(0x1234, "blocked.example", TYPE_A)
        # The answer must be exactly A 0.0.0.0; extract_valid_ips_from_wire
        # intentionally excludes 0.0.0.0, so it returns [].
        self.assertEqual(extract_valid_ips_from_wire(response), [])
        name, offset = _read_name(response, 12)
        self.assertEqual(name, "blocked.example")
        self.assertEqual(struct.unpack_from("!H", response, 6)[0], 1)

    def test_blocked_response_echoes_query_id(self):
        response = build_blocked_response(0xBEEF, "blocked.example", TYPE_A)
        self.assertEqual(struct.unpack_from("!H", response, 0)[0], 0xBEEF)

    def test_blocked_response_invalid_name(self):
        self.assertIsNone(build_blocked_response(1, "a" * 64 + ".example", TYPE_A))

    def test_blocked_response_aaaa_question_is_nodata(self):
        response = build_blocked_response(0x1234, "blocked.example", TYPE_AAAA)
        # NODATA contract: no injected record of any type — the client
        # gets NOERROR with an empty answer section (matches the deployed
        # daemon; no AAAA :: sinkhole record)
        self.assertEqual(struct.unpack_from("!H", response, 6)[0], 0)  # ancount 0
        self.assertEqual(struct.unpack_from("!H", response, 2)[0] & 0xF, 0)  # NOERROR
        self.assertEqual(extract_valid_ips_from_wire(response), [])

    def test_blocked_response_non_address_question_is_nodata(self):
        for qtype in (16, 15, 255):  # TXT, MX, ANY
            response = build_blocked_response(0x1234, "blocked.example", qtype)
            self.assertEqual(struct.unpack_from("!H", response, 6)[0], 0)  # ancount 0
            self.assertEqual(struct.unpack_from("!H", response, 2)[0] & 0xF, 0)  # NOERROR
            # the question is echoed with the original qtype
            qtype_off = 12 + len(_encode_name("blocked.example"))
            self.assertEqual(struct.unpack_from("!H", response, qtype_off)[0], qtype)

    def test_servfail_has_no_answers_and_rcode_2(self):
        response = build_servfail(0x1234, "down.example", TYPE_A)
        self.assertEqual(extract_valid_ips_from_wire(response), [])
        self.assertEqual(struct.unpack_from("!H", response, 2)[0] & 0xF, 2)

    def test_nxdomain_rcode_3(self):
        response = build_nxdomain(0x1234, "missing.example", TYPE_A)
        self.assertEqual(struct.unpack_from("!H", response, 2)[0] & 0xF, 3)


class StripAaaaTests(unittest.TestCase):
    def test_aaaa_removed_a_kept(self):
        response = _response([
            _rr("example.com", TYPE_A, _a("1.2.3.4")),
            _rr("example.com", TYPE_AAAA, b"\x20\x01" + b"\x00" * 14),
        ])
        stripped = strip_aaaa_answers(response)
        self.assertEqual(extract_valid_ips_from_wire(stripped), ["1.2.3.4"])
        self.assertEqual(struct.unpack_from("!H", stripped, 6)[0], 1)

    def test_all_aaaa_leaves_zero_answers(self):
        response = _response([
            _rr("example.com", TYPE_AAAA, b"\x20\x01" + b"\x00" * 14),
        ])
        stripped = strip_aaaa_answers(response)
        self.assertEqual(struct.unpack_from("!H", stripped, 6)[0], 0)
        self.assertEqual(extract_valid_ips_from_wire(stripped), [])

    def test_query_passthrough(self):
        query = _query("example.com")
        self.assertEqual(strip_aaaa_answers(query), query)

    def test_garbage_passthrough(self):
        self.assertEqual(strip_aaaa_answers(b"\xff" * 20), b"\xff" * 20)

    def test_stripped_response_still_relatable_to_query(self):
        response = _response([
            _rr("example.com", TYPE_AAAA, b"\x20\x01" + b"\x00" * 14),
            _rr("example.com", TYPE_A, _a("8.8.4.4")),
        ], query_id=0xABCD)
        stripped = strip_aaaa_answers(response)
        self.assertEqual(struct.unpack_from("!H", stripped, 0)[0], 0xABCD)


if __name__ == "__main__":
    unittest.main()
