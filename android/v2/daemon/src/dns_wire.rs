//! DNS wire-format helpers — Rust port of android/dns_parser_utils.py.
//!
//! Byte-for-byte parity with the Python implementation (the 227-test
//! python suite is the spec; parity tests live in tests/dns_wire.rs).
//! Answer-selection semantics: CNAME targets collected, A records
//! accepted when the owner matches a CNAME target OR the queried name
//! (some resolvers append an A at the original qname alongside the
//! CNAME — dropping it left the client with a reachable IP but no
//! pair rule), 0.0.0.0 skipped.

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_AAAA: u16 = 28;

pub const RCODE_SERVFAIL: u16 = 2;
pub const RCODE_NXDOMAIN: u16 = 3;

pub const FLAG_RESPONSE: u16 = 0x8000;
pub const FLAG_RD: u16 = 0x0100;
pub const FLAG_RA: u16 = 0x0080;

/// Decode a possibly-compressed domain name. Returns (name, next_offset).
/// Parity with `_read_name`: labels decoded as latin-1 (bytes kept as
/// chars), jump loop bounded at 64, out-of-range returns None.
fn read_name(data: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut jumps = 0usize;
    let mut offset = start;
    let mut end: Option<usize> = None;
    loop {
        if offset >= data.len() {
            return None;
        }
        let length = data[offset];
        if length == 0 {
            if end.is_none() {
                end = Some(offset + 1);
            }
            break;
        }
        if length & 0xC0 == 0xC0 {
            if offset + 1 >= data.len() {
                return None;
            }
            let pointer = (((length & 0x3F) as usize) << 8) | data[offset + 1] as usize;
            if end.is_none() {
                end = Some(offset + 2);
            }
            jumps += 1;
            if jumps > 64 || pointer >= data.len() {
                return None;
            }
            offset = pointer;
            continue;
        }
        if length & 0xC0 != 0 {
            return None;
        }
        if offset + 1 + length as usize > data.len() {
            return None;
        }
        let label: String = data[offset + 1..offset + 1 + length as usize]
            .iter()
            .map(|&b| b as char)
            .collect();
        labels.push(label);
        offset += 1 + length as usize;
    }
    Some((labels.join("."), end?))
}

fn skip_question(data: &[u8], offset: usize) -> Option<usize> {
    let (_, after) = read_name(data, offset)?;
    if after + 4 > data.len() {
        return None;
    }
    Some(after + 4)
}

pub struct ParsedQuery {
    pub qname: String,
    pub qtype: u16,
}

/// Parse a DNS query. None = invalid (parity: ("", 0, False)).
pub fn parse_query(data: &[u8]) -> Option<ParsedQuery> {
    if data.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    if flags & FLAG_RESPONSE != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([data[4], data[5]]);
    if qdcount != 1 {
        return None;
    }
    let (name, offset) = read_name(data, 12)?;
    if offset + 2 > data.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([data[offset], data[offset + 1]]);
    Some(ParsedQuery {
        qname: name.trim_end_matches('.').to_lowercase(),
        qtype,
    })
}

/// Encode a domain name into wire labels. None = invalid label length.
/// Parity with `_encode_name` (latin-1 bytes: chars <= 0xFF).
pub fn encode_name(name: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        let mut encoded = Vec::with_capacity(label.len());
        for ch in label.chars() {
            let b = ch as u32;
            if b > 0xFF {
                return None;
            }
            encoded.push(b as u8);
        }
        if encoded.is_empty() || encoded.len() >= 64 {
            return None;
        }
        out.push(encoded.len() as u8);
        out.extend_from_slice(&encoded);
    }
    out.push(0);
    Some(out)
}

fn header(query_id: u16, flags: u16, qd: u16, an: u16, ns: u16, ar: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&query_id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&qd.to_be_bytes());
    out.extend_from_slice(&an.to_be_bytes());
    out.extend_from_slice(&ns.to_be_bytes());
    out.extend_from_slice(&ar.to_be_bytes());
    out
}

/// The shared answer-record walk behind the A and AAAA extractors:
/// header/question validation, then the ANSWER section walked
/// record-by-record (CNAME chains collected, the qname owner
/// remembered). Returns (owner, rdata) pairs of EXACTLY `want_type`
/// records with EXACTLY `want_len` rdata bytes, filtered to the CNAME
/// chain's membership (or everything when the answer carries no CNAME —
/// the plain-A case). Malformed input → None (the callers return empty
/// — never panic). Parity with the original inline A walk, byte for
/// byte.
fn answer_records_of_type(
    data: &[u8],
    want_type: u16,
    want_len: usize,
) -> Option<Vec<(String, Vec<u8>)>> {
    if data.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    if flags & FLAG_RESPONSE == 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([data[4], data[5]]) as usize;
    let ancount = u16::from_be_bytes([data[6], data[7]]) as usize;
    let mut offset = 12usize;
    for _ in 0..qdcount {
        match skip_question(data, offset) {
            Some(next) => offset = next,
            None => return None,
        }
    }
    let mut cname_targets: std::collections::HashSet<String> = Default::default();
    let mut qname_owner: Option<String> = None;
    // The QUESTION section's name is the queried owner: resolvers that
    // append an A record AT the qname next to the CNAME (Minimal-Answers
    // style) would otherwise have that A dropped — the client gets a
    // working IP with no pair rule (connection blocked, nothing logged).
    if let Some((qname, _)) = read_name(data, 12) {
        qname_owner = Some(qname.trim_end_matches('.').to_lowercase());
    }
    let mut records: Vec<(String, Vec<u8>)> = Vec::new();
    for _ in 0..ancount {
        let (name, after_name) = match read_name(data, offset) {
            Some(v) => v,
            None => return None,
        };
        if after_name + 10 > data.len() {
            return None;
        }
        let rr_type = u16::from_be_bytes([data[after_name], data[after_name + 1]]);
        let rdlength = u16::from_be_bytes([data[after_name + 8], data[after_name + 9]]) as usize;
        let rdata_off = after_name + 10;
        if rdata_off + rdlength > data.len() {
            return None;
        }
        if rr_type == TYPE_CNAME {
            if let Some((target, _)) = read_name(data, rdata_off) {
                cname_targets.insert(target.trim_end_matches('.').to_lowercase());
            }
        } else if rr_type == want_type && rdlength == want_len {
            records.push((
                name.trim_end_matches('.').to_lowercase(),
                data[rdata_off..rdata_off + want_len].to_vec(),
            ));
        }
        offset = rdata_off + rdlength;
    }
    let filtered: Vec<(String, Vec<u8>)> = records
        .into_iter()
        .filter(|(owner, _)| {
            cname_targets.is_empty()
                || cname_targets.contains(owner)
                || qname_owner.as_deref() == Some(owner.as_str())
        })
        .collect();
    Some(filtered)
}

/// Return A-record IPs from a DNS response, honoring CNAME chains.
/// Parity with the original inline walk (never panics).
/// The minimum TTL across an answer's records of `want_type` — the
/// A-answer cache lives exactly within the ANSWER'S OWN TTL (the
/// caller caps it). None = no such records, or an unparseable shape.
pub fn min_answer_ttl_of_type(data: &[u8], want_type: u16) -> Option<u32> {
    if data.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    if flags & FLAG_RESPONSE == 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([data[4], data[5]]) as usize;
    let ancount = u16::from_be_bytes([data[6], data[7]]) as usize;
    let mut offset = 12usize;
    for _ in 0..qdcount {
        offset = skip_question(data, offset)?;
    }
    let mut min_ttl: Option<u32> = None;
    for _ in 0..ancount {
        let (_, after_name) = read_name(data, offset)?;
        if after_name + 10 > data.len() {
            return None;
        }
        let rr_type = u16::from_be_bytes([data[after_name], data[after_name + 1]]);
        let ttl = u32::from_be_bytes([
            data[after_name + 4],
            data[after_name + 5],
            data[after_name + 6],
            data[after_name + 7],
        ]);
        let rdlength = u16::from_be_bytes([data[after_name + 8], data[after_name + 9]]) as usize;
        let rdata_off = after_name + 10;
        if rdata_off + rdlength > data.len() {
            return None;
        }
        if rr_type == want_type {
            min_ttl = Some(min_ttl.map_or(ttl, |m| m.min(ttl)));
        }
        offset = rdata_off + rdlength;
    }
    min_ttl
}

pub fn extract_valid_ips_from_wire(data: &[u8]) -> Vec<String> {    match answer_records_of_type(data, TYPE_A, 4) {
        None => vec![],
        Some(records) => records
            .into_iter()
            .filter_map(|(_owner, rdata)| {
                let ip = format!("{}.{}.{}.{}", rdata[0], rdata[1], rdata[2], rdata[3]);
                (ip != "0.0.0.0").then_some(ip)
            })
            .collect(),
    }
}

/// Return AAAA-record IPv6 addresses from a DNS response, honoring
/// CNAME chains — the v6 plane's pair-learning feed (stage 2: unwired;
/// stage 3 wires it into the v6 pair learn behind the capability
/// ladder). The unspecified address (::) is skipped — the v6 cousin of
/// the 0.0.0.0 sinkhole. Parity with `extract_valid_ips_from_wire`
/// (never panics; canonical lowercase compressed form).
pub fn extract_valid_ipv6s_from_wire(data: &[u8]) -> Vec<String> {
    match answer_records_of_type(data, TYPE_AAAA, 16) {
        None => vec![],
        Some(records) => records
            .into_iter()
            .filter_map(|(_owner, rdata)| {
                let octets: [u8; 16] = rdata.as_slice().try_into().ok()?;
                let ip = std::net::Ipv6Addr::from(octets).to_string();
                (ip != "::").then_some(ip)
            })
            .collect(),
    }
}

/// Build a reply for a BLOCKED domain: the 0.0.0.0 sinkhole for A,
/// NOERROR-empty (NODATA) for every other qtype — AAAA/HTTPS fall
/// back to A and land in the sinkhole either way.
///
/// HISTORY (four live iterations, 2026-12-22/23):
///   - v1: the classic 0.0.0.0 sinkhole for A — but iputils ping
///     NORMALIZES 0.0.0.0 to loopback, so `ping google.com` on a
///     tether client PINGS THE CLIENT'S OWN LOOPBACK and succeeds:
///     the block looks like connectivity.
///   - v2: NODATA (NOERROR, empty answer) for everything — an empty
///     NOERROR is not terminal for resolvers: search-domain walks
///     continue, other-server retries fire, and the log fills with
///     retry spam (observed live).
///   - v3: NXDOMAIN for everything — definitive, but FAST is the
///     problem: apps treat NXDOMAIN as "gone" and hammer retries
///     immediately (the log filled with spam again — the shape asked
///     for it).
///   - v4 (current): the 0.0.0.0 sinkhole for A, NODATA for the rest.
///     A NOERROR answer is terminal for the stub (no search-domain
///     walk, no other-server retry), the connection to 0.0.0.0 fails
///     locally and silently, and the client backs off on its own —
///     slower, quieter client behavior, far less log spam. The ping
///     lie is accepted DELIBERATELY (v1's objection stands, and was
///     weighed: quiet resolver > honest ping).
pub fn build_blocked_response(query_id: u16, qname: &str, qtype: u16) -> Option<Vec<u8>> {
    let encoded = encode_name(qname)?;
    let sinkhole = qtype == TYPE_A;
    let mut out = header(
        query_id,
        FLAG_RESPONSE | FLAG_RD | FLAG_RA,
        1,
        u16::from(sinkhole),
        0,
        0,
    );
    out.extend_from_slice(&encoded);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    if sinkhole {
        // one A record: 0.0.0.0, short TTL so a later whitelisting
        // recovers on the client without a cache purge
        out.extend_from_slice(&encoded); // owner: the queried name
        out.extend_from_slice(&TYPE_A.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // IN
        out.extend_from_slice(&60u32.to_be_bytes()); // TTL
        out.extend_from_slice(&4u16.to_be_bytes()); // rdlength
        out.extend_from_slice(&[0, 0, 0, 0]); // 0.0.0.0
    }
    Some(out)
}

/// Build a SERVFAIL reply (upstream failure; never a policy block).
pub fn build_servfail(query_id: u16, qname: &str, qtype: u16) -> Option<Vec<u8>> {
    let encoded = encode_name(qname)?;
    let mut out = header(
        query_id,
        FLAG_RESPONSE | FLAG_RD | FLAG_RA | RCODE_SERVFAIL,
        1,
        0,
        0,
        0,
    );
    out.extend_from_slice(&encoded);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    Some(out)
}

/// Build an authoritative NXDOMAIN reply.
pub fn build_nxdomain(query_id: u16, qname: &str, qtype: u16) -> Option<Vec<u8>> {
    let encoded = encode_name(qname)?;
    let mut out = header(
        query_id,
        FLAG_RESPONSE | FLAG_RD | FLAG_RA | RCODE_NXDOMAIN,
        1,
        0,
        0,
        0,
    );
    out.extend_from_slice(&encoded);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    Some(out)
}

/// THE V6 AAAA POLICY, as one pure decision (extracted from the serve
/// loop so the four quadrants are testable): AAAA answers are served
/// only to v6-transport queries (the client's v6 source is the pair's
/// client leg) while the capability ladder enabled the plane — everyone
/// else gets the IPv4-only firewall (AAAA stripped; the fail-closed
/// default). A records live in both shapes, so the A extraction reads
/// the same body either way. Malformed input follows
/// `strip_aaaa_answers` (returned unchanged) in every stripping
/// quadrant.
pub fn aaaa_policy_response(
    upstream_response: &[u8],
    v6_transport: bool,
    v6_plane_active: bool,
) -> Vec<u8> {
    if v6_transport && v6_plane_active {
        upstream_response.to_vec()
    } else {
        strip_aaaa_answers(upstream_response)
    }
}

/// Remove AAAA records from a response so clients cannot leak past the
/// IPv4-only firewall. Parity with `strip_aaaa_answers`: malformed input
/// returns the input unchanged.
pub fn strip_aaaa_answers(data: &[u8]) -> Vec<u8> {
    if data.len() < 12 {
        return data.to_vec();
    }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    if flags & FLAG_RESPONSE == 0 {
        return data.to_vec();
    }
    let qdcount = u16::from_be_bytes([data[4], data[5]]) as usize;
    let ancount = u16::from_be_bytes([data[6], data[7]]) as usize;
    let mut offset = 12usize;
    for _ in 0..qdcount {
        match skip_question(data, offset) {
            Some(next) => offset = next,
            None => return data.to_vec(),
        }
    }
    let mut kept: Vec<u8> = Vec::new();
    let mut kept_count: u16 = 0;
    let mut cursor = offset;
    for _ in 0..ancount {
        let (_, after_name) = match read_name(data, cursor) {
            Some(v) => v,
            None => return data.to_vec(),
        };
        if after_name + 10 > data.len() {
            return data.to_vec();
        }
        let rr_type = u16::from_be_bytes([data[after_name], data[after_name + 1]]);
        let rdlength = u16::from_be_bytes([data[after_name + 8], data[after_name + 9]]) as usize;
        let rr_end = after_name + 10 + rdlength;
        if rr_end > data.len() {
            return data.to_vec();
        }
        if rr_type != TYPE_AAAA {
            kept.extend_from_slice(&data[cursor..rr_end]);
            kept_count += 1;
        }
        cursor = rr_end;
    }
    let mut out = rewrite_header_counts(&data[..offset], kept_count, None);
    out.extend_from_slice(&kept);
    out
}

fn rewrite_header_counts(head: &[u8], ancount: u16, rcode: Option<u16>) -> Vec<u8> {
    let mut flags = u16::from_be_bytes([head[2], head[3]]);
    if let Some(rc) = rcode {
        flags = (flags & 0xFFF0) | rc;
    }
    let qdcount = u16::from_be_bytes([head[4], head[5]]);
    let mut out = header(
        u16::from_be_bytes([head[0], head[1]]),
        flags,
        qdcount,
        ancount,
        0,
        0,
    );
    out.extend_from_slice(&head[12..]);
    out
}

/// Response must echo the query ID and the question section verbatim.
/// Parity with `response_matches_query`.
pub fn response_matches_query(response: &[u8], query_id: u16, query: &[u8]) -> bool {
    if response.len() < 12 {
        return false;
    }
    let rid = u16::from_be_bytes([response[0], response[1]]);
    if rid != query_id {
        return false;
    }
    let rflags = u16::from_be_bytes([response[2], response[3]]);
    if rflags & 0x8000 == 0 {
        return false; // not a response
    }
    let qdcount = u16::from_be_bytes([response[4], response[5]]);
    if qdcount != 1 {
        return false;
    }
    // locate end of question in the query
    let mut offset = 12usize;
    loop {
        if offset >= query.len() {
            return false;
        }
        let l = query[offset] as usize;
        if l == 0 {
            break;
        }
        offset += l + 1;
    }
    let query_question_end = offset + 5;
    if query_question_end > query.len() {
        return false;
    }
    // locate end of question in the response (compressed names allowed)
    let (_, resp_q_end) = match read_name(response, 12) {
        Some(v) => v,
        None => return false,
    };
    if resp_q_end + 4 > response.len() {
        return false;
    }
    response[12..resp_q_end + 4] == query[12..query_question_end]
}
