//! Parity tests for dns_wire — transcribed from android/test_dns_parser_utils.py
//! (the python suite is the spec; test IDs map to the python test names).

use dns_whitelist_daemon::dns_wire::*;

// --- helpers mirroring the python test builders ---

fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn rr(name: &str, rr_type: u16, rdata: &[u8]) -> Vec<u8> {
    let mut out = encode_name(name);
    out.extend_from_slice(&rr_type.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&60u32.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
    out
}

fn query(qname: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x1234u16.to_be_bytes()); // query_id
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    out.extend_from_slice(&1u16.to_be_bytes()); // qd
    out.extend_from_slice(&0u16.to_be_bytes()); // an
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&encode_name(qname));
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // class IN
    out
}

fn response(answers: &[Vec<u8>], qname: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x1234u16.to_be_bytes());
    out.extend_from_slice(&0x8180u16.to_be_bytes()); // QR|RD|RA
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&encode_name(qname));
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    for a in answers {
        out.extend_from_slice(a);
    }
    out
}

fn a(ip: &str) -> Vec<u8> {
    ip.split('.').map(|p| p.parse::<u8>().unwrap()).collect()
}

fn be16_at(data: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([data[off], data[off + 1]])
}

// --- ParseQueryTests ---

#[test]
fn test_query_parses() {
    let parsed = parse_query(&query("WWW.Example.com.", TYPE_A)).unwrap();
    assert_eq!(parsed.qname, "www.example.com");
    assert_eq!(parsed.qtype, TYPE_A);
}

#[test]
fn test_unknown_qtype_tolerated() {
    let parsed = parse_query(&query("example.com", 999)).unwrap();
    assert_eq!(parsed.qname, "example.com");
    assert_eq!(parsed.qtype, 999);
}

#[test]
fn test_truncated_query_invalid() {
    assert!(parse_query(&query("example.com", TYPE_A)[..7]).is_none());
}

#[test]
fn test_response_is_not_a_query() {
    let resp = response(
        &[rr("example.com", TYPE_A, &a("1.2.3.4"))],
        "example.com",
        TYPE_A,
    );
    assert!(parse_query(&resp).is_none());
}

// --- ExtractValidIpsTests ---

#[test]
fn test_accepts_cname_target_ips() {
    let response = response(
        &[
            rr(
                "alias.example.",
                TYPE_CNAME,
                &encode_name("target.example."),
            ),
            rr("target.example.", TYPE_A, &a("1.2.3.4")),
            rr("other.example.", TYPE_A, &a("5.6.7.8")),
        ],
        "example.com",
        TYPE_A,
    );
    assert_eq!(extract_valid_ips_from_wire(&response), vec!["1.2.3.4"]);
}

#[test]
fn test_includes_non_zero_as_without_cname() {
    let response = response(
        &[
            rr("host.example.", TYPE_A, &a("10.0.0.1")),
            rr("host.example.", TYPE_A, &a("0.0.0.0")),
            rr("other.example.", TYPE_A, &a("10.0.0.2")),
        ],
        "example.com",
        TYPE_A,
    );
    assert_eq!(
        extract_valid_ips_from_wire(&response),
        vec!["10.0.0.1", "10.0.0.2"]
    );
}

#[test]
fn test_zero_address_skipped_in_cname_chain() {
    let response = response(
        &[
            rr(
                "alias.example.",
                TYPE_CNAME,
                &encode_name("target.example."),
            ),
            rr("target.example.", TYPE_A, &a("0.0.0.0")),
        ],
        "example.com",
        TYPE_A,
    );
    assert!(extract_valid_ips_from_wire(&response).is_empty());
}

#[test]
fn test_multi_hop_cname_chain_accepted() {
    // q -> c1 -> c2 -> A: transitive CNAME targets are all collected,
    // the A at the final target is accepted.
    let response = response(
        &[
            rr("media-amazon.com.", TYPE_CNAME, &encode_name("c1.example.")),
            rr("c1.example.", TYPE_CNAME, &encode_name("c2.example.")),
            rr("c2.example.", TYPE_A, &a("1.2.3.4")),
        ],
        "media-amazon.com",
        TYPE_A,
    );
    assert_eq!(extract_valid_ips_from_wire(&response), vec!["1.2.3.4"]);
}

#[test]
fn test_a_at_qname_owner_alongside_cname_accepted() {
    // Some resolvers append an A record AT the original qname next to
    // the CNAME (Minimal-Answers style). Dropping it left the client
    // with a reachable IP but NO pair rule — connection blocked, and
    // nothing in the logs (the media-amazon.com symptom).
    let response = response(
        &[
            rr(
                "media-amazon.com.",
                TYPE_CNAME,
                &encode_name("cdn.example."),
            ),
            rr("media-amazon.com.", TYPE_A, &a("9.10.11.12")),
        ],
        "media-amazon.com",
        TYPE_A,
    );
    assert_eq!(extract_valid_ips_from_wire(&response), vec!["9.10.11.12"]);
}

#[test]
fn test_unrelated_owner_still_rejected_under_cname() {
    // The qname relaxation must not open the floodgates: an A record
    // owned by an unrelated name (not the qname, not a CNAME target)
    // is still dropped.
    let response = response(
        &[
            rr(
                "media-amazon.com.",
                TYPE_CNAME,
                &encode_name("cdn.example."),
            ),
            rr("unrelated.example.", TYPE_A, &a("5.6.7.8")),
        ],
        "media-amazon.com",
        TYPE_A,
    );
    assert!(extract_valid_ips_from_wire(&response).is_empty());
}

#[test]
fn test_a_only_response_keeps_order() {
    let response = response(
        &[
            rr("example.com", TYPE_A, &a("9.9.9.9")),
            rr("example.com", TYPE_A, &a("4.4.4.4")),
        ],
        "example.com",
        TYPE_A,
    );
    assert_eq!(
        extract_valid_ips_from_wire(&response),
        vec!["9.9.9.9", "4.4.4.4"]
    );
}

#[test]
fn test_query_is_not_a_response() {
    assert!(extract_valid_ips_from_wire(&query("example.com", TYPE_A)).is_empty());
}

#[test]
fn test_truncated_response_returns_empty() {
    let resp = response(
        &[rr("example.com", TYPE_A, &a("1.2.3.4"))],
        "example.com",
        TYPE_A,
    );
    for cut in [0usize, 8, 15, resp.len() - 1] {
        assert!(extract_valid_ips_from_wire(&resp[..cut]).is_empty());
    }
}

#[test]
fn test_garbage_bytes_return_empty() {
    assert!(extract_valid_ips_from_wire(&vec![0xffu8; 37]).is_empty());
    assert!(extract_valid_ips_from_wire(&[]).is_empty());
}

#[test]
fn test_compressed_name_in_answer() {
    // Answer owner name is a pointer into the question section.
    let mut resp = Vec::new();
    resp.extend_from_slice(&0x1234u16.to_be_bytes());
    resp.extend_from_slice(&0x8180u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // qd
    resp.extend_from_slice(&1u16.to_be_bytes()); // an
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&encode_name("alias.example"));
    resp.extend_from_slice(&TYPE_A.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    // pointer RR: c0 0c -> offset 12 (question name)
    resp.extend_from_slice(&[0xc0, 0x0c]);
    resp.extend_from_slice(&TYPE_A.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&60u32.to_be_bytes());
    resp.extend_from_slice(&4u16.to_be_bytes());
    resp.extend_from_slice(&a("6.6.6.6"));
    assert_eq!(extract_valid_ips_from_wire(&resp), vec!["6.6.6.6"]);
}

#[test]
fn test_large_compression_loop_rejected() {
    let mut data = Vec::new();
    data.extend_from_slice(&0x1234u16.to_be_bytes());
    data.extend_from_slice(&0x8180u16.to_be_bytes());
    data.extend_from_slice(&0u16.to_be_bytes()); // qd = 0
    data.extend_from_slice(&1u16.to_be_bytes()); // an = 1
    data.extend_from_slice(&0u16.to_be_bytes());
    data.extend_from_slice(&0u16.to_be_bytes());
    data.extend_from_slice(&[0xc0, 0x0c]); // self-referencing pointer
    data.extend_from_slice(&TYPE_A.to_be_bytes());
    data.extend_from_slice(&1u16.to_be_bytes());
    data.extend_from_slice(&60u32.to_be_bytes());
    data.extend_from_slice(&0u16.to_be_bytes());
    assert!(extract_valid_ips_from_wire(&data).is_empty());
}

// --- ResponseBuilderTests ---

#[test]
fn test_blocked_response_round_trip() {
    let response = build_blocked_response(0x1234, "blocked.example", TYPE_A).unwrap();
    // v4: the 0.0.0.0 sinkhole for A — NOERROR, one A record whose
    // rdata is 0.0.0.0 (which extract_valid_ips skips, so the
    // sinkhole can never be learned as a pair)
    assert_eq!(be16_at(&response, 2) & 0xF, 0, "rcode NOERROR");
    assert_eq!(be16_at(&response, 6), 1, "ancount 1 (the sinkhole A)");
    assert_eq!(be16_at(&response, 10), 0, "arcount 0");
    // the A rdata is the last 4 bytes: 0.0.0.0
    assert_eq!(&response[response.len() - 4..], &[0, 0, 0, 0], "the sinkhole IP");
    // the pair learner never sees it
    assert!(extract_valid_ips_from_wire(&response).is_empty());
}

#[test]
fn test_blocked_response_echoes_query_id() {
    let response = build_blocked_response(0xBEEF, "blocked.example", TYPE_A).unwrap();
    assert_eq!(be16_at(&response, 0), 0xBEEF);
}

#[test]
fn test_blocked_response_invalid_name() {
    assert!(build_blocked_response(1, &format!("{}.example", "a".repeat(64)), TYPE_A).is_none());
}

/// Blocked query for a NON-A qtype → NOERROR, an=0 (NODATA) with the
/// question echoed — the client falls back to A and lands in the
/// sinkhole. NODATA alone was v2 (retry spam) for A queries; for
/// non-A it's the correct terminal: the fallback-to-A is what makes
/// it quiet.
#[test]
fn test_blocked_response_nodata_for_non_a() {
    let response = build_blocked_response(0x1234, "blocked.example", 16).unwrap(); // TXT
    assert_eq!(be16_at(&response, 2) & 0xF, 0, "rcode NOERROR");
    assert_eq!(be16_at(&response, 6), 0, "ancount must be 0 (NODATA)");
    // question section still echoes the queried qtype
    assert_eq!(be16_at(&response, response.len() - 4), 16);
    assert!(extract_valid_ips_from_wire(&response).is_empty());
}

#[test]
fn test_blocked_response_nodata_for_aaaa() {
    let response = build_blocked_response(0x1234, "blocked.example", TYPE_AAAA).unwrap();
    // v4: NOERROR, an=0 — AAAA blocked is NODATA; the client falls
    // back to A and lands in the sinkhole
    assert_eq!(be16_at(&response, 2) & 0xF, 0, "rcode NOERROR");
    assert_eq!(be16_at(&response, 6), 0, "ancount 0 (NODATA)");
    assert_eq!(be16_at(&response, response.len() - 4), TYPE_AAAA);
}

#[test]
fn test_blocked_response_non_address_question_is_nodata() {
    for qtype in [16u16, 15, 255] {
        // TXT, MX, ANY
        let response = build_blocked_response(0x1234, "blocked.example", qtype).unwrap();
        assert_eq!(be16_at(&response, 6), 0); // ancount 0
        assert_eq!(be16_at(&response, 2) & 0xF, 0); // NOERROR (NODATA)
                                                    // the question echoes the original qtype
        let qtype_off = 12 + (1 + 7 + 1 + 7 + 1);
        assert_eq!(be16_at(&response, qtype_off), qtype);
    }
}

#[test]
fn test_servfail_has_no_answers_and_rcode_2() {
    let response = build_servfail(0x1234, "down.example", TYPE_A).unwrap();
    assert!(extract_valid_ips_from_wire(&response).is_empty());
    assert_eq!(be16_at(&response, 2) & 0xF, 2);
}

#[test]
fn test_nxdomain_rcode_3() {
    let response = build_nxdomain(0x1234, "missing.example", TYPE_A).unwrap();
    assert_eq!(be16_at(&response, 2) & 0xF, 3);
}

// --- StripAaaaTests ---

#[test]
fn test_aaaa_removed_a_kept() {
    let resp = response(
        &[
            rr("example.com", TYPE_A, &a("1.2.3.4")),
            rr(
                "example.com",
                TYPE_AAAA,
                &vec![0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ),
        ],
        "example.com",
        TYPE_A,
    );
    let stripped = strip_aaaa_answers(&resp);
    assert_eq!(extract_valid_ips_from_wire(&stripped), vec!["1.2.3.4"]);
    assert_eq!(be16_at(&stripped, 6), 1);
}

#[test]
fn test_all_aaaa_leaves_zero_answers() {
    let resp = response(
        &[rr(
            "example.com",
            TYPE_AAAA,
            &vec![0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        )],
        "example.com",
        TYPE_A,
    );
    let stripped = strip_aaaa_answers(&resp);
    assert_eq!(be16_at(&stripped, 6), 0);
    assert!(extract_valid_ips_from_wire(&stripped).is_empty());
}

#[test]
fn test_query_passthrough() {
    let q = query("example.com", TYPE_A);
    assert_eq!(strip_aaaa_answers(&q), q);
}

#[test]
fn test_garbage_passthrough() {
    let g = vec![0xffu8; 20];
    assert_eq!(strip_aaaa_answers(&g), g);
}

#[test]
fn test_stripped_response_still_relatable_to_query() {
    let resp = response(
        &[
            rr(
                "example.com",
                TYPE_AAAA,
                &vec![0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ),
            rr("example.com", TYPE_A, &a("8.8.4.4")),
        ],
        "example.com",
        TYPE_A,
    );
    let stripped = strip_aaaa_answers(&resp);
    assert_eq!(be16_at(&stripped, 0), 0x1234);
}

// --- response_matches_query (python: SideChannelTests / ResponseMatchTests) ---

#[test]
fn test_response_matches_query_positive() {
    let q = query("example.com", TYPE_A);
    let mut r = response(
        &[rr("example.com", TYPE_A, &a("1.2.3.4"))],
        "example.com",
        TYPE_A,
    );
    r[0] = q[0];
    r[1] = q[1];
    assert!(response_matches_query(&r, 0x1234, &q));
}

#[test]
fn test_response_matches_query_wrong_id() {
    let q = query("example.com", TYPE_A);
    let r = response(
        &[rr("example.com", TYPE_A, &a("1.2.3.4"))],
        "example.com",
        TYPE_A,
    );
    assert!(!response_matches_query(&r, 0x9999, &q));
}

#[test]
fn test_response_matches_query_wrong_question() {
    let q = query("example.com", TYPE_A);
    let r = response(
        &[rr("other.example", TYPE_A, &a("1.2.3.4"))],
        "other.example",
        TYPE_A,
    );
    let mut r2 = r;
    r2[0] = 0x12;
    r2[1] = 0x34;
    assert!(!response_matches_query(&r2, 0x1234, &q));
}

// === the AAAA extractor (the IPv6 spec's stage 2) ===

fn aaaa_bytes(s: &str) -> Vec<u8> {
    use std::net::Ipv6Addr;
    s.parse::<Ipv6Addr>().unwrap().octets().to_vec()
}

#[test]
fn extract_valid_ipv6s_reads_aaaa_records() {
    let response = response(
        &[
            rr("example.com.", TYPE_AAAA, &aaaa_bytes("2001:db8::1")),
            rr(
                "example.com.",
                TYPE_AAAA,
                &aaaa_bytes("2606:4700::6810:85e5"),
            ),
        ],
        "example.com",
        TYPE_AAAA,
    );
    assert_eq!(
        extract_valid_ipv6s_from_wire(&response),
        vec!["2001:db8::1", "2606:4700::6810:85e5"]
    );
}

#[test]
fn extract_valid_ipv6s_skips_the_unspecified_address() {
    // the v6 cousin of the 0.0.0.0 sinkhole
    let response = response(
        &[
            rr("example.com.", TYPE_AAAA, &aaaa_bytes("::")),
            rr("example.com.", TYPE_AAAA, &aaaa_bytes("2001:db8::2")),
        ],
        "example.com",
        TYPE_AAAA,
    );
    assert_eq!(
        extract_valid_ipv6s_from_wire(&response),
        vec!["2001:db8::2"]
    );
}

#[test]
fn extract_valid_ipv6s_honors_the_cname_chain() {
    // the CNAME target's AAAA passes
    let response = response(
        &[
            rr(
                "example.com.",
                TYPE_CNAME,
                &encode_name("target.example.com."),
            ),
            rr("target.example.com.", TYPE_AAAA, &aaaa_bytes("2001:db8::9")),
        ],
        "example.com",
        TYPE_AAAA,
    );
    assert_eq!(
        extract_valid_ipv6s_from_wire(&response),
        vec!["2001:db8::9"]
    );
}

#[test]
fn extract_valid_ipv6s_drops_unrelated_owners_under_cname() {
    // the qname relaxation must not open the floodgates (v4 parity)
    let response = response(
        &[
            rr(
                "example.com.",
                TYPE_CNAME,
                &encode_name("target.example.com."),
            ),
            rr("unrelated.example.", TYPE_AAAA, &aaaa_bytes("2001:db8::9")),
        ],
        "example.com",
        TYPE_AAAA,
    );
    assert!(extract_valid_ipv6s_from_wire(&response).is_empty());
}

#[test]
fn extract_valid_ipv6s_never_panics_on_garbage() {
    // rdlength != 16 is skipped by the walk; truncated rdata kills the
    // walk safely; empty input is empty
    let bad_rdlen = response(
        &[rr("example.com.", TYPE_AAAA, &[0u8; 4])],
        "example.com",
        TYPE_AAAA,
    );
    assert!(extract_valid_ipv6s_from_wire(&bad_rdlen).is_empty());
    let mut truncated = response(
        &[rr("example.com.", TYPE_AAAA, &aaaa_bytes("2001:db8::1"))],
        "example.com",
        TYPE_AAAA,
    );
    truncated.truncate(truncated.len() - 2);
    assert!(extract_valid_ipv6s_from_wire(&truncated).is_empty());
    assert!(extract_valid_ipv6s_from_wire(&[]).is_empty());
}

// === THE V6 AAAA POLICY (the serve loop's strip-or-not decision, as
// one pure four-quadrant table — see aaaa_policy_response) ===

fn aaaa_policy_fixture() -> Vec<u8> {
    // one A + one AAAA answer for the same owner (the mixed CDN shape)
    response(
        &[
            rr("example.com.", TYPE_A, &a("1.2.3.4")),
            rr("example.com.", TYPE_AAAA, &aaaa_bytes("2001:db8::1")),
        ],
        "example.com",
        TYPE_A,
    )
}

#[test]
fn aaaa_policy_v6_client_plane_on_serves_aaaa() {
    let out = aaaa_policy_response(&aaaa_policy_fixture(), true, true);
    assert_eq!(
        extract_valid_ipv6s_from_wire(&out),
        vec!["2001:db8::1"],
        "the v6 client on an armed plane gets the full answer"
    );
    assert_eq!(extract_valid_ips_from_wire(&out), vec!["1.2.3.4"]);
}

#[test]
fn aaaa_policy_v6_client_plane_off_strips() {
    // fail-closed default: the plane never armed (or was demoted) —
    // even a v6-transport client gets the IPv4-only firewall
    let out = aaaa_policy_response(&aaaa_policy_fixture(), true, false);
    assert!(extract_valid_ipv6s_from_wire(&out).is_empty());
    assert_eq!(extract_valid_ips_from_wire(&out), vec!["1.2.3.4"]);
}

#[test]
fn aaaa_policy_v4_client_strips_even_with_plane_on() {
    // a v4-transport client has no v6 source to pair — AAAA is stripped
    // regardless of the plane (the tunnel-bound v4 answer must never
    // leak a v6 destination)
    for plane in [true, false] {
        let out = aaaa_policy_response(&aaaa_policy_fixture(), false, plane);
        assert!(
            extract_valid_ipv6s_from_wire(&out).is_empty(),
            "plane {plane}"
        );
        assert_eq!(extract_valid_ips_from_wire(&out), vec!["1.2.3.4"]);
    }
}

#[test]
fn aaaa_policy_a_records_survive_every_quadrant() {
    // the A extraction reads the same body either way — a mixed answer
    // keeps its A records in all four quadrants
    for transport in [true, false] {
        for plane in [true, false] {
            let out = aaaa_policy_response(&aaaa_policy_fixture(), transport, plane);
            assert_eq!(
                extract_valid_ips_from_wire(&out),
                vec!["1.2.3.4"],
                "transport {transport} plane {plane}"
            );
        }
    }
}

#[test]
fn aaaa_policy_garbage_follows_strip_semantics() {
    // malformed input passes through unchanged in every stripping
    // quadrant (strip_aaaa_answers's contract); the serving quadrant
    // returns it verbatim too
    let g = vec![0xffu8; 20];
    for transport in [true, false] {
        for plane in [true, false] {
            assert_eq!(aaaa_policy_response(&g, transport, plane), g);
        }
    }
}
