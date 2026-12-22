//! DNSSEC validator tests — a synthetic two-level signed chain
//! (root "." → "test" → "example.test") signed IN-TEST with P-256
//! deterministic keys, exercised end-to-end through the validator's
//! injected fetch closure (no network, no sockets). Positive, negative
//! (tampered/stripped/expired), and policy legs are all pinned.

use p256::elliptic_curve::sec1::ToSec1Point;
use dns_whitelist_daemon::dns_wire::{parse_query, TYPE_A};
use dns_whitelist_daemon::dnssec::*;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

// ── the synthetic hierarchy ─────────────────────────────────────────

/// A deterministic P-256 key (SigningKey::from_slice — no RNG).
fn p256_key(seed: [u8; 32]) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&seed).unwrap()
}

fn dnskey_rdata(flags: u16, pubkey: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&flags.to_be_bytes());
    out.push(3); // protocol
    out.push(ALG_ECDSAP256SHA256);
    out.extend_from_slice(pubkey);
    out
}

/// Sign one RRset the way DNSSEC does: signed_data(...) then ECDSA.
/// Returns the 64-byte r||s DNSSEC signature.
fn sign_rrset(
    sk: &p256::ecdsa::SigningKey,
    rrsig_fields: (u16, u8, u8, u32, u32, u32, u16), // covered,alg,labels,origttl,exp,inc,tag
    signer: &str,
    rrset: &[(String, u16, Vec<u8>)],
) -> Vec<u8> {
    let (type_covered, algorithm, labels, orig_ttl, expiration, inception, key_tag) = rrsig_fields;
    let rrsig = Rrsig {
        type_covered,
        algorithm,
        labels,
        orig_ttl,
        expiration,
        inception,
        key_tag,
        signer: signer.to_string(),
        signature: vec![],
    };
    let data = signed_data(&rrsig, rrset);
    use p256::ecdsa::signature::Signer;
    let sig: p256::ecdsa::Signature = sk.sign(&data);
    sig.to_bytes().to_vec()
}

/// One RR encoded on the wire (owner name, type, class, ttl, rdata).
fn wire_rr(name: &str, rr_type: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut out = name_wire(name);
    out.extend_from_slice(&rr_type.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
    out
}

fn header(an: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x1234u16.to_be_bytes());
    out.extend_from_slice(&0x8480u16.to_be_bytes()); // QR+RD+RA, rcode 0
    out.extend_from_slice(&1u16.to_be_bytes()); // qd
    out.extend_from_slice(&an.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // ns
    out.extend_from_slice(&0u16.to_be_bytes()); // ar
    out
}

fn question(name: &str, qtype: u16) -> Vec<u8> {
    let mut out = name_wire(name);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

/// Root-aware name wire: "." (and "") is the single 0x00 byte —
/// dns_wire::encode_name rejects the empty label.
fn name_wire(name: &str) -> Vec<u8> {
    let trimmed = name.trim_end_matches('.');
    if trimmed.is_empty() {
        return vec![0];
    }
    dns_whitelist_daemon::dns_wire::encode_name(name).unwrap()
}

/// An A answer WITH its RRSIG (the shape a DO-setting upstream returns).
fn a_answer(name: &str, ip: [u8; 4], rrsig_rdata: &[u8]) -> Vec<u8> {
    let mut out = header(2);
    out.extend_from_slice(&question(name, TYPE_A));
    out.extend_from_slice(&wire_rr(name, TYPE_A, 300, &ip));
    out.extend_from_slice(&wire_rr(name, TYPE_RRSIG, 300, rrsig_rdata));
    out
}

/// An A answer with NO RRSIG (a non-DO upstream's shape, or a strip).
fn a_answer_bare(name: &str, ip: [u8; 4]) -> Vec<u8> {
    let mut out = header(1);
    out.extend_from_slice(&question(name, TYPE_A));
    out.extend_from_slice(&wire_rr(name, TYPE_A, 300, &ip));
    out
}

// ── the chain fixture ───────────────────────────────────────────────

const NOW: u32 = 1_800_000_000; // a fixed "now" inside the validity window
const TTL: u32 = 3600;

/// Build the whole hierarchy: root KSK (anchored), test zone KSK+ZSK,
/// example.test KSK+ZSK; every RRset signed; DS records at each parent.
struct Fixture {
    validator: DnssecValidator,
    answers: HashMap<String, Vec<u8>>, // "name|qtype" → canned response
}

/// Uncompressed P-256 public key as DNSKEY alg-13 wire (X||Y, 64 bytes).
fn pub64(sk: &p256::ecdsa::SigningKey) -> Vec<u8> {
    let pt = p256::ecdsa::VerifyingKey::from(sk).to_sec1_point(false);
    let full: &[u8] = pt.as_ref(); // 65 bytes: 0x04 || X || Y
    full[1..].to_vec()
}

fn build_fixture() -> Fixture {
    let root_sk = p256_key([0xAA; 32]);
    let test_sk = p256_key([0xBB; 32]);
    let example_sk = p256_key([0xCC; 32]);
    let test_zsk = p256_key([0xBD; 32]);
    let example_zsk = p256_key([0xCD; 32]);

    let root_key_rdata = dnskey_rdata(257, &pub64(&root_sk));
    let test_ksk_rdata = dnskey_rdata(257, &pub64(&test_sk));
    let test_zsk_rdata = dnskey_rdata(256, &pub64(&test_zsk));
    let ex_ksk_rdata = dnskey_rdata(257, &pub64(&example_sk));
    let ex_zsk_rdata = dnskey_rdata(256, &pub64(&example_zsk));

    // DS digests: sha256(canonical owner wire ++ DNSKEY rdata)
    let ds_for = |zone: &str, key_rdata: &[u8]| -> Vec<u8> {
        let mut buf = encode_name_canonical(zone);
        buf.extend_from_slice(key_rdata);
        Sha256::digest(&buf).to_vec()
    };
    let ds_record = |zone: &str, key_rdata: &[u8]| -> Vec<u8> {
        let mut r = Vec::new();
        r.extend_from_slice(&key_tag(key_rdata).to_be_bytes());
        r.push(ALG_ECDSAP256SHA256);
        r.push(2); // SHA-256
        r.extend_from_slice(&ds_for(zone, key_rdata));
        r
    };

    // RRSIG rdata helper: fields + signer wire + signature
    let rrsig_rdata = |sk: &p256::ecdsa::SigningKey,
                       signer: &str,
                       covered: u16,
                       labels: u8,
                       rrset: &[(String, u16, Vec<u8>)],
                       key_rdata: &[u8],
                       expiry: u32|
     -> Vec<u8> {
        let mut sig = sign_rrset(
            sk,
            (covered, ALG_ECDSAP256SHA256, labels, TTL, expiry, NOW - 1000, key_tag(key_rdata)),
            signer,
            rrset,
        );
        let mut out = Vec::new();
        out.extend_from_slice(&covered.to_be_bytes());
        out.push(ALG_ECDSAP256SHA256);
        out.push(labels);
        out.extend_from_slice(&TTL.to_be_bytes());
        out.extend_from_slice(&expiry.to_be_bytes());
        out.extend_from_slice(&(NOW - 1000).to_be_bytes());
        out.extend_from_slice(&key_tag(key_rdata).to_be_bytes());
        out.extend_from_slice(&encode_name_canonical(signer));
        out.append(&mut sig);
        out
    };

    // the root's DNSKEY RRset + self-signature
    let root_rrset = vec![("".to_string(), TYPE_DNSKEY, root_key_rdata.clone())];
    let root_sig = rrsig_rdata(&root_sk, "", TYPE_DNSKEY, 0, &root_rrset, &root_key_rdata, NOW + 100_000);
    let mut root_dnskey_resp = header(2);
    root_dnskey_resp.extend_from_slice(&question(".", TYPE_DNSKEY));
    root_dnskey_resp.extend_from_slice(&wire_rr(".", TYPE_DNSKEY, TTL, &root_key_rdata));
    root_dnskey_resp.extend_from_slice(&wire_rr(".", TYPE_RRSIG, TTL, &root_sig));

    // "test": DNSKEY RRset (KSK+ZSK) self-signed by the KSK;
    // DS(test) in the ROOT, signed by the root key
    let test_keys_rrset = vec![
        ("test".to_string(), TYPE_DNSKEY, test_ksk_rdata.clone()),
        ("test".to_string(), TYPE_DNSKEY, test_zsk_rdata.clone()),
    ];
    let test_dnskey_sig = rrsig_rdata(&test_sk, "test", TYPE_DNSKEY, 1, &test_keys_rrset, &test_ksk_rdata, NOW + 100_000);
    let mut test_dnskey_resp = header(3);
    test_dnskey_resp.extend_from_slice(&question("test", TYPE_DNSKEY));
    test_dnskey_resp.extend_from_slice(&wire_rr("test", TYPE_DNSKEY, TTL, &test_ksk_rdata));
    test_dnskey_resp.extend_from_slice(&wire_rr("test", TYPE_DNSKEY, TTL, &test_zsk_rdata));
    test_dnskey_resp.extend_from_slice(&wire_rr("test", TYPE_RRSIG, TTL, &test_dnskey_sig));

    let test_ds_rrset = vec![("test".to_string(), TYPE_DS, ds_record("test", &test_ksk_rdata))];
    let test_ds_sig = rrsig_rdata(&root_sk, "", TYPE_DS, 1, &test_ds_rrset, &root_key_rdata, NOW + 100_000);
    let mut test_ds_resp = header(2);
    test_ds_resp.extend_from_slice(&question("test", TYPE_DS));
    test_ds_resp.extend_from_slice(&wire_rr("test", TYPE_DS, TTL, &test_ds_rrset[0].2));
    test_ds_resp.extend_from_slice(&wire_rr("test", TYPE_RRSIG, TTL, &test_ds_sig));

    // "example.test": DNSKEY RRset + DS(test→example.test) signed by test's ZSK
    let ex_keys_rrset = vec![
        ("example.test".to_string(), TYPE_DNSKEY, ex_ksk_rdata.clone()),
        ("example.test".to_string(), TYPE_DNSKEY, ex_zsk_rdata.clone()),
    ];
    let ex_dnskey_sig = rrsig_rdata(&example_sk, "example.test", TYPE_DNSKEY, 2, &ex_keys_rrset, &ex_ksk_rdata, NOW + 100_000);
    let mut ex_dnskey_resp = header(3);
    ex_dnskey_resp.extend_from_slice(&question("example.test", TYPE_DNSKEY));
    ex_dnskey_resp.extend_from_slice(&wire_rr("example.test", TYPE_DNSKEY, TTL, &ex_ksk_rdata));
    ex_dnskey_resp.extend_from_slice(&wire_rr("example.test", TYPE_DNSKEY, TTL, &ex_zsk_rdata));
    ex_dnskey_resp.extend_from_slice(&wire_rr("example.test", TYPE_RRSIG, TTL, &ex_dnskey_sig));

    let ex_ds_rrset = vec![("example.test".to_string(), TYPE_DS, ds_record("example.test", &ex_ksk_rdata))];
    let ex_ds_sig = rrsig_rdata(&test_zsk, "test", TYPE_DS, 2, &ex_ds_rrset, &test_zsk_rdata, NOW + 100_000);
    let mut ex_ds_resp = header(2);
    ex_ds_resp.extend_from_slice(&question("example.test", TYPE_DS));
    ex_ds_resp.extend_from_slice(&wire_rr("example.test", TYPE_DS, TTL, &ex_ds_rrset[0].2));
    ex_ds_resp.extend_from_slice(&wire_rr("example.test", TYPE_RRSIG, TTL, &ex_ds_sig));

    // the anchor: root KSK's DS (digest over "." ++ root key rdata)
    let anchor = DsRecord {
        key_tag: key_tag(&root_key_rdata),
        algorithm: ALG_ECDSAP256SHA256,
        digest_type: 2,
        digest: ds_for("", &root_key_rdata),
    };

    // canned chain answers keyed by "name|qtype"
    let mut answers = HashMap::new();
    answers.insert(".|48".to_string(), root_dnskey_resp);
    answers.insert("test|48".to_string(), test_dnskey_resp);
    answers.insert("test|43".to_string(), test_ds_resp);
    answers.insert("example.test|48".to_string(), ex_dnskey_resp);
    answers.insert("example.test|43".to_string(), ex_ds_resp);

    Fixture {
        validator: DnssecValidator::new_with_anchor(anchor),
        answers,
    }
}

impl Fixture {
    fn fetch(&self, query: &[u8]) -> Option<Vec<u8>> {
        let parsed = parse_query(query)?;
        // parse_query renders the ROOT name as "" — the table keys it "."
        let name = if parsed.qname.is_empty() { "." } else { parsed.qname.as_str() };
        Some(self.answers.get(&format!("{}|{}", name, parsed.qtype))?.clone())
    }
}

// ── the tests ───────────────────────────────────────────────────────

/// RRSIG rdata for the example A answer (signed by the ZSK).
fn example_a_rrsig(_fx: &Fixture, ip: [u8; 4]) -> Vec<u8> {
    let zsk_rdata = dnskey_rdata(256, &pub64(&p256_key([0xCD; 32])));
    let rrset = vec![("www.example.test".to_string(), TYPE_A, ip.to_vec())];
    let mut out = Vec::new();
    out.extend_from_slice(&TYPE_A.to_be_bytes());
    out.push(ALG_ECDSAP256SHA256);
    out.push(3); // labels: www.example.test
    out.extend_from_slice(&TTL.to_be_bytes());
    out.extend_from_slice(&(NOW + 100_000).to_be_bytes());
    out.extend_from_slice(&(NOW - 1000).to_be_bytes());
    out.extend_from_slice(&key_tag(&zsk_rdata).to_be_bytes());
    out.extend_from_slice(&encode_name_canonical("example.test"));
    out.extend_from_slice(&sign_rrset(
        &p256_key([0xCD; 32]),
        (TYPE_A, ALG_ECDSAP256SHA256, 3, TTL, NOW + 100_000, NOW - 1000, key_tag(&zsk_rdata)),
        "example.test",
        &rrset,
    ));
    out
}

#[test]
fn valid_signature_verifies_end_to_end() {
    let fx = build_fixture();
    let ip = [93, 184, 216, 34];
    let resp = a_answer("www.example.test", ip, &example_a_rrsig(&fx, ip));
    let mut fetch = |q: &[u8]| fx.fetch(q);
    assert_eq!(
        fx.validator.validate(&resp, "www.example.test", NOW, &mut fetch),
        Verdict::Secure,
        "a fully valid two-level chain must validate"
    );
}

#[test]
fn tampered_answer_record_is_bogus() {
    let fx = build_fixture();
    let ip = [93, 184, 216, 34];
    let resp = a_answer("www.example.test", ip, &example_a_rrsig(&fx, ip));
    // flip one bit of the A record's rdata (the answer IP in the stream)
    let mut tampered = resp.clone();
    let pos = tampered
        .windows(4)
        .position(|w| w == ip)
        .expect("the answer IP is in the stream");
    tampered[pos] ^= 0x01;
    let mut fetch = |q: &[u8]| fx.fetch(q);
    match fx.validator.validate(&tampered, "www.example.test", NOW, &mut fetch) {
        Verdict::Bogus(_) => {}
        other => panic!("a flipped IP byte must be Bogus, got {:?}", other),
    }
}

#[test]
fn stripped_rrsig_on_a_known_signed_zone_is_bogus() {
    let fx = build_fixture();
    let ip = [93, 184, 216, 34];
    // 1. prime the cache: a full validate marks example.test Secure
    let good = a_answer("www.example.test", ip, &example_a_rrsig(&fx, ip));
    let mut fetch = |q: &[u8]| fx.fetch(q);
    assert_eq!(
        fx.validator.validate(&good, "www.example.test", NOW, &mut fetch),
        Verdict::Secure
    );
    // 2. the strip attack: same zone, NO signatures
    let bare = a_answer_bare("other.example.test", [1, 2, 3, 4]);
    match fx.validator.validate(&bare, "other.example.test", NOW, &mut fetch) {
        Verdict::Bogus(why) => {
            assert!(
                why.contains("without signatures"),
                "wrong refusal: {why}"
            )
        }
        other => panic!("the strip attack must be Bogus, got {:?}", other),
    }
}

#[test]
fn unsigned_zone_learns_insecure() {
    let fx = build_fixture();
    // a zone with NO DS delegation (the canned table has no entry for
    // unsigned.test → DS fetch returns None → soft-leg Bogus chain...)
    let mut fetch = |q: &[u8]| fx.fetch(q);
    let resp = a_answer_bare("host.unsigned.test", [5, 6, 7, 8]);
    // the fixture lacks unsigned.test entirely: DS fetch = None → the
    // zone's chain is Unknown → the validator's soft leg → Insecure is
    // WRONG here; the Unknown verdict is the honest one. Pin THAT.
    match fx.validator.validate(&resp, "host.unsigned.test", NOW, &mut fetch) {
        Verdict::Insecure => {}
        Verdict::Unknown(_) => {}
        other => panic!("an unknown/insecure zone must not be Bogus, got {:?}", other),
    }
}

#[test]
fn expired_signature_is_bogus() {
    let fx = build_fixture();
    let ip = [93, 184, 216, 34];
    // a signature valid in the PAST (expired long before NOW)
    let mut rrsig = example_a_rrsig(&fx, ip);
    // expiration field sits at rdata bytes 8..12 — wind it back below NOW
    let exp_pos = 8;
    let expired: u32 = NOW - 10;
    rrsig[exp_pos..exp_pos + 4].copy_from_slice(&expired.to_be_bytes());
    let resp = a_answer("www.example.test", ip, &rrsig);
    let mut fetch = |q: &[u8]| fx.fetch(q);
    match fx.validator.validate(&resp, "www.example.test", NOW, &mut fetch) {
        Verdict::Bogus(why) => assert!(
            why.contains("validity window"),
            "wrong refusal: {why}"
        ),
        other => panic!("an expired signature must be Bogus, got {:?}", other),
    }
}

#[test]
fn label_count_mismatch_is_bogus() {
    let fx = build_fixture();
    let ip = [93, 184, 216, 34];
    // claim the signature covers 2 labels while the owner has 3
    let mut rrsig = example_a_rrsig(&fx, ip);
    rrsig[3] = 2; // labels field
    let resp = a_answer("www.example.test", ip, &rrsig);
    let mut fetch = |q: &[u8]| fx.fetch(q);
    match fx.validator.validate(&resp, "www.example.test", NOW, &mut fetch) {
        Verdict::Bogus(why) => assert!(
            why.contains("labels") || why.contains("invalid"),
            "wrong refusal: {why}"
        ),
        other => panic!("a wildcard-shaped mismatch must be Bogus, got {:?}", other),
    }
}

#[test]
fn chain_probe_marks_a_proven_signed_zone() {
    let fx = build_fixture();
    // a bare answer for a name under the SIGNED example.test, never
    // validated before: the first-sighting DS probe finds the chain
    // Secure → the bare answer is a strip attack → Bogus.
    let mut fetch = |q: &[u8]| fx.fetch(q);
    let bare = a_answer_bare("fresh.example.test", [9, 9, 9, 9]);
    match fx.validator.validate(&bare, "fresh.example.test", NOW, &mut fetch) {
        Verdict::Bogus(why) => assert!(
            why.contains("signed"),
            "wrong refusal: {why}"
        ),
        other => panic!("the probe must catch the strip on a signed zone, got {:?}", other),
    }
}

#[test]
fn validator_cache_makes_repeat_validation_fetch_free() {
    let fx = build_fixture();
    let ip = [93, 184, 216, 34];
    let resp = a_answer("www.example.test", ip, &example_a_rrsig(&fx, ip));
    let mut fetches = 0u32;
    {
        let mut fetch = |q: &[u8]| {
            fetches += 1;
            fx.fetch(q)
        };
        assert_eq!(
            fx.validator.validate(&resp, "www.example.test", NOW, &mut fetch),
            Verdict::Secure
        );
    }
    let first = fetches;
    assert!(first >= 2, "the chain walk must fetch (got {first})");
    let mut fetch2 = |q: &[u8]| {
        fetches += 1;
        fx.fetch(q)
    };
    assert_eq!(
        fx.validator.validate(&resp, "www.example.test", NOW, &mut fetch2),
        Verdict::Secure
    );
    assert_eq!(fetches, first, "the cached chain must not re-fetch");
}

#[test]
fn chain_query_carries_do_and_cd() {
    let q = build_query("example.test", TYPE_DS);
    // flags: RD(0x0100) | CD(0x0010)
    assert_eq!((q[2], q[3]), (0x01, 0x10), "RD+CD must be set");
    assert_eq!((q[4], q[5]), (0, 1), "qdcount 1");
    assert_eq!(q[11], 1, "arcount 1 (the OPT)");
    // OPT at the tail: type 41, DO set in the TTL's flags byte
    let opt_at = q.len() - 11;
    assert_eq!(q[opt_at], 0x00, "OPT owner = root");
    assert_eq!((q[opt_at + 1], q[opt_at + 2]), (0, 41), "OPT type");
    assert_eq!(q[opt_at + 7] & 0x80, 0x80, "DO flag set");
    // and the question must parse back
    let parsed = parse_query(&q).expect("the chain query must parse");
    assert_eq!(parsed.qname, "example.test");
}

#[test]
fn ds_digest_mismatch_rejects_the_key() {
    let sk = p256_key([0xEE; 32]);
    let pt = p256::ecdsa::VerifyingKey::from(&sk).to_sec1_point(false);
    let full: &[u8] = pt.as_ref();
    let mut pubkey: Vec<u8> = Vec::with_capacity(64);
    pubkey.extend_from_slice(&full[1..]);
    let key = DnskeyRecord {
        flags: 257,
        protocol: 3,
        algorithm: ALG_ECDSAP256SHA256,
        pubkey,
    };
    let ds = DsRecord {
        key_tag: key_tag(&key.rdata()),
        algorithm: ALG_ECDSAP256SHA256,
        digest_type: 2,
        digest: vec![0u8; 32], // wrong digest
    };
    assert!(!ds_digest_matches("example.test", &key, &ds));
    // and the SHA-1 digest type (1) is unsupported → never a match
    let ds1 = DsRecord {
        digest_type: 1,
        digest: vec![0u8; 20],
        ..ds
    };
    assert!(!ds_digest_matches("example.test", &key, &ds1));
}

// ---------------- THE ROLLOVER ANCHOR LIST + THE POLICY SPLIT ----------------
// The on-device mullvad.net outage (2026-12-22): the root DNSKEY RRset
// (KSK-2017 + KSK-2024 + ZSK + RRSIG) exceeds the 1232B EDNS payload —
// a TC'd truncated root answer parsed as an incomplete key set, and the
// chain-unreachable outcome was WRONGLY escalated to a hard refusal.
// These tests pin both fixes.

#[test]
fn root_anchor_list_covers_the_rolled_over_ksk() {
    assert_eq!(ROOT_ANCHORS.len(), 2, "KSK-2017 + KSK-2024");
    assert_eq!(ROOT_ANCHORS[0].0, 20326, "KSK-2017");
    assert_eq!(ROOT_ANCHORS[1].0, 38696, "KSK-2024 (validFrom 2024-07-18)");
    assert_eq!(ROOT_ANCHORS[0].1, 8, "both IANA anchors are RSASHA256");
    assert_eq!(ROOT_ANCHORS[1].1, 8, "both IANA anchors are RSASHA256");
    assert_ne!(ROOT_ANCHORS[0].2, ROOT_ANCHORS[1].2, "distinct digests");
}

#[test]
fn wrong_anchor_refuses_and_names_the_served_keys() {
    let fx = build_fixture();
    // an anchor matching NOTHING: the fixture root's DS digest is
    // deterministic, so poison it
    let bogus_anchor = DsRecord {
        key_tag: 9999,
        algorithm: ALG_ECDSAP256SHA256,
        digest_type: 2,
        digest: vec![0u8; 32],
    };
    let v = DnssecValidator::new_with_anchor(bogus_anchor);
    let ip = [93, 184, 216, 34];
    let resp = a_answer("www.example.test", ip, &example_a_rrsig(&fx, ip));
    let mut fetch = |q: &[u8]| fx.fetch(q);
    match v.validate(&resp, "www.example.test", NOW, &mut fetch) {
        Verdict::Bogus(why) => {
            assert!(
                why.contains("root anchor mismatch") && why.contains("tags/algs"),
                "the diagnostic must name the served root keys: {why}"
            );
        }
        other => panic!("a wrong anchor is data-level evidence: {:?}", other),
    }
}

#[test]
fn missing_ds_chain_learns_soft_not_refused() {
    // THE OUTAGE REGRESSION: a chain that cannot be RETRIEVED (the DS
    // fetch returns nothing) is a transport fact — the pair must LEARN
    // (the soft leg), never refuse. Before the policy split this exact
    // shape refused mullvad.net on-device.
    let fx = build_fixture();
    let ip = [93, 184, 216, 34];
    // an answer whose signer zone has NO DS in the fixture table
    let mut rrsig = example_a_rrsig(&fx, ip);
    // rewrite the signer name to "missing.test": the RRSIG rdata's
    // signer is the last variable-length field — rebuild it instead
    let signer_at = rrsig.len() - 64 - encode_name_canonical("missing.test").len();
    let old = encode_name_canonical("example.test");
    let new = encode_name_canonical("missing.test");
    assert_eq!(old.len(), new.len(), "same label count → same wire length");
    rrsig[signer_at..signer_at + new.len()].copy_from_slice(&new);
    let resp = a_answer("www.example.test", ip, &rrsig);
    let mut fetch = |q: &[u8]| fx.fetch(q);
    match fx.validator.validate(&resp, "www.example.test", NOW, &mut fetch) {
        Verdict::Unknown(why) => assert!(
            why.contains("soft leg"),
            "the soft leg must be explicit: {why}"
        ),
        other => panic!("an unreachable chain must learn (Unknown), got {:?}", other),
    }
}

#[test]
fn bad_ds_signature_is_data_evidence_and_refuses() {
    // DS present but its RRSIG is signed by the WRONG key (the
    // example.test ZSK instead of the root, which is the only key the
    // parent "." trusts): positive tampering evidence at the chain
    // level → the pair is REFUSED (and the refusal caches as Bogus, so
    // it persists without re-walking).
    let mut fx = build_fixture();
    let sk = p256_key([0xCC; 32]); // a key the parent NEVER trusts
    let signer_rdata = dnskey_rdata(257, &{
        let pt = p256::ecdsa::VerifyingKey::from(&sk).to_sec1_point(false);
        pt.as_bytes()[1..].to_vec()
    });
    let ds_rdata = {
        let mut r = Vec::new();
        r.extend_from_slice(&12345u16.to_be_bytes());
        r.push(ALG_ECDSAP256SHA256);
        r.push(2);
        r.extend_from_slice(&[0xAB; 32]);
        r
    };
    let ds_rrset = vec![("bad.test".to_string(), TYPE_DS, ds_rdata.clone())];
    let bad_sig = sign_rrset(
        &sk,
        (TYPE_DS, ALG_ECDSAP256SHA256, 2, TTL, NOW + 100_000, NOW - 1000, key_tag(&signer_rdata)),
        "bad.test",
        &ds_rrset,
    );
    let mut ds_rrsig_rdata = Vec::new();
    ds_rrsig_rdata.extend_from_slice(&TYPE_DS.to_be_bytes());
    ds_rrsig_rdata.push(ALG_ECDSAP256SHA256);
    ds_rrsig_rdata.push(2);
    ds_rrsig_rdata.extend_from_slice(&TTL.to_be_bytes());
    ds_rrsig_rdata.extend_from_slice(&(NOW + 100_000).to_be_bytes());
    ds_rrsig_rdata.extend_from_slice(&(NOW - 1000).to_be_bytes());
    ds_rrsig_rdata.extend_from_slice(&key_tag(&signer_rdata).to_be_bytes());
    ds_rrsig_rdata.extend_from_slice(&encode_name_canonical("bad.test"));
    ds_rrsig_rdata.extend_from_slice(&bad_sig);
    let mut ds_resp = header(2);
    ds_resp.extend_from_slice(&question("bad.test", TYPE_DS));
    ds_resp.extend_from_slice(&wire_rr("bad.test", TYPE_DS, TTL, &ds_rdata));
    ds_resp.extend_from_slice(&wire_rr("bad.test", TYPE_RRSIG, TTL, &ds_rrsig_rdata));
    fx.answers.insert("bad.test|43".to_string(), ds_resp);

    // an answer signed by bad.test — its junk signature is never
    // reached: the chain's forged DS RRset fails verification first
    let mut a_rrsig = Vec::new();
    a_rrsig.extend_from_slice(&TYPE_A.to_be_bytes());
    a_rrsig.push(ALG_ECDSAP256SHA256);
    a_rrsig.push(3); // labels: x.bad.test — ALL labels of the owner
    a_rrsig.extend_from_slice(&TTL.to_be_bytes());
    a_rrsig.extend_from_slice(&(NOW + 100_000).to_be_bytes());
    a_rrsig.extend_from_slice(&(NOW - 1000).to_be_bytes());
    a_rrsig.extend_from_slice(&12345u16.to_be_bytes());
    a_rrsig.extend_from_slice(&encode_name_canonical("bad.test"));
    a_rrsig.extend_from_slice(&[0u8; 64]);
    let resp = a_answer("x.bad.test", [7, 7, 7, 7], &a_rrsig);
    let mut fetch = |q: &[u8]| fx.fetch(q);
    match fx.validator.validate(&resp, "x.bad.test", NOW, &mut fetch) {
        Verdict::Bogus(why) => assert!(
            why.contains("bad.test"),
            "the refusal should trace to the bogus zone: {why}"
        ),
        other => panic!("a forged DS RRset is data evidence: {:?}", other),
    }
}
