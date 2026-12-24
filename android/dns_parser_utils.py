"""Pure-stdlib DNS wire-format helpers for the Android whitelist daemon.

Replaces scapy on Android. Implements the same answer-selection semantics as
dns_cname_utils.extract_valid_ips: CNAME targets are collected, A records are
accepted when their owner name matches a CNAME target (or when no CNAMEs are
present), and 0.0.0.0 answers are skipped.
"""

import struct

TYPE_A = 1
TYPE_CNAME = 5
TYPE_AAAA = 28

QR_RESPONSE = 1
RCODE_NXDOMAIN = 3
RCODE_SERVFAIL = 2

FLAG_RESPONSE = 0x8000
FLAG_RD = 0x0100
FLAG_RA = 0x0080


def _read_name(data, offset):
    """Decode a possibly-compressed domain name. Returns (name, next_offset)."""
    labels = []
    jumps = 0
    offset = offset
    end = None
    while True:
        if offset >= len(data):
            return None, None
        length = data[offset]
        if length == 0:
            if end is None:
                end = offset + 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                return None, None
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if end is None:
                end = offset + 2
            jumps += 1
            if jumps > 64 or pointer >= len(data):
                return None, None
            offset = pointer
            continue
        if length & 0xC0:
            return None, None
        if offset + 1 + length > len(data):
            return None, None
        labels.append(data[offset + 1: offset + 1 + length].decode("latin-1"))
        offset += 1 + length
    return ".".join(labels), end


def _skip_question(data, offset):
    name, offset = _read_name(data, offset)
    if name is None or offset + 4 > len(data):
        return None
    return offset + 4


def parse_query(data):
    """Parse a DNS query. Returns (qname, qtype, is_valid)."""
    if len(data) < 12:
        return "", 0, False
    flags = struct.unpack_from("!H", data, 2)[0]
    if flags & FLAG_RESPONSE:
        return "", 0, False
    qdcount = struct.unpack_from("!H", data, 4)[0]
    if qdcount != 1:
        return "", 0, False
    name, offset = _read_name(data, 12)
    if name is None or offset + 2 > len(data):
        return "", 0, False
    qtype = struct.unpack_from("!H", data, offset)[0]
    return name.rstrip(".").lower(), qtype, True


def _header(query_id, flags, qdcount=1, ancount=0, nscount=0, arcount=0):
    return struct.pack("!HHHHHH", query_id, flags, qdcount, ancount, nscount, arcount)


def _encode_name(name):
    parts = []
    for label in name.rstrip(".").split("."):
        encoded = label.encode("latin-1")
        if not 0 < len(encoded) < 64:
            return None
        parts.append(bytes([len(encoded)]) + encoded)
    return b"".join(parts) + b"\x00"


def _rr(name, rr_type, ttl, rdata):
    encoded = _encode_name(name)
    if encoded is None:
        return None
    return encoded + struct.pack("!HHIH", rr_type, 1, ttl, len(rdata)) + rdata


def extract_valid_ips_from_wire(data):
    """Return A-record IPs from a DNS response, honoring CNAME chains."""
    try:
        if len(data) < 12:
            return []
        flags = struct.unpack_from("!H", data, 2)[0]
        if not flags & FLAG_RESPONSE:
            return []
        qdcount, ancount = struct.unpack_from("!HH", data, 4)
        offset = 12
        for _ in range(qdcount):
            offset = _skip_question(data, offset)
            if offset is None:
                return []
        cname_targets = set()
        qname_owner = None
        # The QUESTION section's name is the queried owner: resolvers that
        # append an A record AT the qname next to the CNAME (Minimal-Answers
        # style) would otherwise have that A dropped — the client gets a
        # working IP with no pair rule (connection blocked, nothing logged).
        qname_read, _ = _read_name(data, 12)
        if qname_read is not None:
            qname_owner = qname_read.rstrip(".").lower()
        records = []
        for _ in range(ancount):
            name, offset = _read_name(data, offset)
            if name is None or offset + 10 > len(data):
                return []
            rr_type, _, ttl, rdlength = struct.unpack_from("!HHIH", data, offset)
            offset += 10
            if offset + rdlength > len(data):
                return []
            rdata = data[offset: offset + rdlength]
            if rr_type == TYPE_CNAME:
                target, _ = _read_name(data, offset)
                if target:
                    cname_targets.add(target.rstrip(".").lower())
            elif rr_type == TYPE_A and rdlength == 4:
                records.append((name.rstrip(".").lower(), rdata))
            offset += rdlength
        ips = []
        for owner, rdata in records:
            ip = ".".join(str(b) for b in rdata)
            if ip == "0.0.0.0":
                continue
            if cname_targets and not (
                owner in cname_targets or owner == qname_owner
            ):
                continue
            ips.append(ip)
        return ips
    except (struct.error, IndexError):
        return []


def build_blocked_response(query_id, qname, qtype=TYPE_A):
    """Build a reply for a BLOCKED domain. The block shape follows the
    queried type (redteam sinkhole-vs-nodata contract): qtype == A gets
    the classic sinkhole (one A 0.0.0.0 answer, TTL 60 — a later
    whitelisting recovers on the client without a purge); any other
    qtype gets NODATA (NOERROR, empty answer section) — answering a
    TXT question with an A record is wire-inconsistent and breaks
    strict clients.
    Rust parity: dns_wire::build_blocked_response."""
    encoded = _encode_name(qname)
    if encoded is None:
        return None
    if qtype != TYPE_A:
        return _header(query_id, FLAG_RESPONSE | FLAG_RD | FLAG_RA, ancount=0) + \
            encoded + struct.pack("!HH", qtype, 1)
    answer = _rr(qname, TYPE_A, 60, bytes([0, 0, 0, 0]))
    return _header(query_id, FLAG_RESPONSE | FLAG_RD | FLAG_RA, ancount=1) + \
        encoded + struct.pack("!HH", qtype, 1) + answer


def build_servfail(query_id, qname, qtype=TYPE_A):
    """Build a SERVFAIL reply (upstream failure; never a policy block)."""
    encoded = _encode_name(qname)
    if encoded is None:
        return None
    return _header(query_id, FLAG_RESPONSE | FLAG_RD | FLAG_RA | RCODE_SERVFAIL) + \
        encoded + struct.pack("!HH", qtype, 1)


def build_nxdomain(query_id, qname, qtype=TYPE_A):
    """Build an authoritative NXDOMAIN reply."""
    encoded = _encode_name(qname)
    if encoded is None:
        return None
    return _header(query_id, FLAG_RESPONSE | FLAG_RD | FLAG_RA | RCODE_NXDOMAIN) + \
        encoded + struct.pack("!HH", qtype, 1)


def _rewrite_header_counts(data, ancount, rcode=None):
    flags = struct.unpack_from("!H", data, 2)[0]
    if rcode is not None:
        flags = (flags & 0xFFF0) | rcode
    counts = struct.unpack_from("!HH", data, 4)
    return struct.pack("!HHHHHH", struct.unpack_from("!H", data, 0)[0], flags,
                       counts[0], ancount, 0, 0) + data[12:]


def strip_aaaa_answers(data):
    """Remove AAAA records from a response so clients cannot leak past the
    IPv4-only firewall. Returns the response with only A records (or empty
    answers when none remain)."""
    try:
        if len(data) < 12:
            return data
        flags = struct.unpack_from("!H", data, 2)[0]
        if not flags & FLAG_RESPONSE:
            return data
        qdcount, ancount = struct.unpack_from("!HH", data, 4)
        offset = 12
        for _ in range(qdcount):
            offset = _skip_question(data, offset)
            if offset is None:
                return data
        question = data[12:offset]
        kept = b""
        kept_count = 0
        cursor = offset
        for _ in range(ancount):
            name, after_name = _read_name(data, cursor)
            if name is None or after_name + 10 > len(data):
                return data
            rr_type, rr_class, ttl, rdlength = struct.unpack_from("!HHIH", data, after_name)
            rr_end = after_name + 10 + rdlength
            if rr_end > len(data):
                return data
            if rr_type != TYPE_AAAA:
                kept += data[cursor:rr_end]
                kept_count += 1
            cursor = rr_end
        return _rewrite_header_counts(data[:offset] + kept, kept_count)
    except (struct.error, IndexError):
        return data
