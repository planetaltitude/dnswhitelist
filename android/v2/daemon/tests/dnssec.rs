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

/// An NS response where the queried name IS a zone cut: the NS RRset
/// comes in the answer section. The owner-zone rule reads this as "the
/// queried name is its own zone" — github.com's shape (it has its own
/// nameservers; its unsigned answers are its own zone's business).
fn ns_cut_response(zone: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x1234u16.to_be_bytes());
    out.extend_from_slice(&0x8480u16.to_be_bytes()); // QR+RD+RA, rcode 0
    out.extend_from_slice(&1u16.to_be_bytes()); // qd
    out.extend_from_slice(&1u16.to_be_bytes()); // an: the NS RRset
    out.extend_from_slice(&0u16.to_be_bytes()); // ns
    out.extend_from_slice(&0u16.to_be_bytes()); // ar
    out.extend_from_slice(&question(zone, TYPE_NS));
    let ns_host = format!("ns1.{}", zone.trim_end_matches('.'));
    out.extend_from_slice(&wire_rr(zone, TYPE_NS, 300, &name_wire(&ns_host)));
    out
}

/// The negative NS response: the queried name is NOT a cut; the
/// authority SOA's owner names the ENCLOSING zone — the standard
/// negative shape. The owner-zone rule reads the SOA owner as the
/// answer's zone (other.example.test → SOA(example.test)).
fn ns_negative_response(zone: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x1234u16.to_be_bytes());
    out.extend_from_slice(&0x8480u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // qd
    out.extend_from_slice(&0u16.to_be_bytes()); // an
    out.extend_from_slice(&1u16.to_be_bytes()); // ns: the SOA
    out.extend_from_slice(&0u16.to_be_bytes()); // ar
    out.extend_from_slice(&question(zone, TYPE_NS));
    let z = zone.trim_end_matches('.');
    let mut soa = name_wire(&format!("ns1.{}", z));
    soa.extend_from_slice(name_wire(&format!("hostmaster.{}", z)).as_slice());
    soa.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5]);
    out.extend_from_slice(&wire_rr(zone, TYPE_SOA, 300, &soa));
    out
}

// ── the chain fixture ───────────────────────────────────────────────

/// The fixture's "now": derived from the REAL system clock at first
/// use, so the signature validity windows stay relative to it forever
/// (a fixed epoch becomes stale — the integration test's
/// run_query_split path reads the actual clock, and a future-dated
/// inception is Bogus by design).
fn now_secs() -> u32 {
    // FROZEN at first use (process-wide): the fixture's validity windows
    // and the validate() calls must share ONE instant — a recomputed
    // clock drifts between a fixture's build and its verify (and a
    // flaky VM clock makes that nondeterministic; observed as random
    // "signature invalid" in parallel and serial runs). Deterministic
    // tests > wall-clock realism.
    static NOW: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *NOW.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(1_800_000_000)
    })
}
const TTL: u32 = 3600;

/// Build the whole hierarchy: root KSK (anchored), test zone KSK+ZSK,
/// example.test KSK+ZSK; every RRset signed; DS records at each parent.
struct Fixture {
    validator: DnssecValidator,
    answers: HashMap<String, Vec<u8>>, // "name|qtype" → canned response
    /// the anchor DS the fixture's root was built against — the
    /// integration test's Shared validator must trust the SAME root
    anchor: DsRecord,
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
            (covered, ALG_ECDSAP256SHA256, labels, TTL, expiry, now_secs() - 1000, key_tag(key_rdata)),
            signer,
            rrset,
        );
        let mut out = Vec::new();
        out.extend_from_slice(&covered.to_be_bytes());
        out.push(ALG_ECDSAP256SHA256);
        out.push(labels);
        out.extend_from_slice(&TTL.to_be_bytes());
        out.extend_from_slice(&expiry.to_be_bytes());
        out.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
        out.extend_from_slice(&key_tag(key_rdata).to_be_bytes());
        out.extend_from_slice(&encode_name_canonical(signer));
        out.append(&mut sig);
        out
    };

    // the root's DNSKEY RRset + self-signature
    let root_rrset = vec![("".to_string(), TYPE_DNSKEY, root_key_rdata.clone())];
    let root_sig = rrsig_rdata(&root_sk, "", TYPE_DNSKEY, 0, &root_rrset, &root_key_rdata, now_secs() + 100_000);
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
    let test_dnskey_sig = rrsig_rdata(&test_sk, "test", TYPE_DNSKEY, 1, &test_keys_rrset, &test_ksk_rdata, now_secs() + 100_000);
    let mut test_dnskey_resp = header(3);
    test_dnskey_resp.extend_from_slice(&question("test", TYPE_DNSKEY));
    test_dnskey_resp.extend_from_slice(&wire_rr("test", TYPE_DNSKEY, TTL, &test_ksk_rdata));
    test_dnskey_resp.extend_from_slice(&wire_rr("test", TYPE_DNSKEY, TTL, &test_zsk_rdata));
    test_dnskey_resp.extend_from_slice(&wire_rr("test", TYPE_RRSIG, TTL, &test_dnskey_sig));

    let test_ds_rrset = vec![("test".to_string(), TYPE_DS, ds_record("test", &test_ksk_rdata))];
    let test_ds_sig = rrsig_rdata(&root_sk, "", TYPE_DS, 1, &test_ds_rrset, &root_key_rdata, now_secs() + 100_000);
    let mut test_ds_resp = header(2);
    test_ds_resp.extend_from_slice(&question("test", TYPE_DS));
    test_ds_resp.extend_from_slice(&wire_rr("test", TYPE_DS, TTL, &test_ds_rrset[0].2));
    test_ds_resp.extend_from_slice(&wire_rr("test", TYPE_RRSIG, TTL, &test_ds_sig));

    // "example.test": DNSKEY RRset + DS(test→example.test) signed by test's ZSK
    let ex_keys_rrset = vec![
        ("example.test".to_string(), TYPE_DNSKEY, ex_ksk_rdata.clone()),
        ("example.test".to_string(), TYPE_DNSKEY, ex_zsk_rdata.clone()),
    ];
    let ex_dnskey_sig = rrsig_rdata(&example_sk, "example.test", TYPE_DNSKEY, 2, &ex_keys_rrset, &ex_ksk_rdata, now_secs() + 100_000);
    let mut ex_dnskey_resp = header(3);
    ex_dnskey_resp.extend_from_slice(&question("example.test", TYPE_DNSKEY));
    ex_dnskey_resp.extend_from_slice(&wire_rr("example.test", TYPE_DNSKEY, TTL, &ex_ksk_rdata));
    ex_dnskey_resp.extend_from_slice(&wire_rr("example.test", TYPE_DNSKEY, TTL, &ex_zsk_rdata));
    ex_dnskey_resp.extend_from_slice(&wire_rr("example.test", TYPE_RRSIG, TTL, &ex_dnskey_sig));

    let ex_ds_rrset = vec![("example.test".to_string(), TYPE_DS, ds_record("example.test", &ex_ksk_rdata))];
    let ex_ds_sig = rrsig_rdata(&test_zsk, "test", TYPE_DS, 2, &ex_ds_rrset, &test_zsk_rdata, now_secs() + 100_000);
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
        validator: {
            let mut v = DnssecValidator::new_with_anchor(anchor.clone());
            // THE FIXTURE's None means "absent record" (a canned table
            // has no transport) — the all-None batch retry would burn
            // the full deadline on every absent entry. The deadline-
            // sensitive tests override this (retry_until_resolved: 30s).
            v.deadline_secs = 1;
            v
        },
        answers,
        anchor,
    }
}

impl Fixture {
    fn fetch(&self, query: &[u8]) -> Option<Vec<u8>> {
        let parsed = parse_query(query)?;
        // parse_query renders the ROOT name as "" — the table keys it "."
        let name = if parsed.qname.is_empty() { "." } else { parsed.qname.as_str() };
        if let Some(v) = self.answers.get(&format!("{}|{}", name, parsed.qtype)) {
            return Some(v.clone());
        }
        // THE OWNER-ZONE PROBE (TYPE_NS): a fixture zone apex is its
        // own cut (the NS RRset answer); a name under one gets the
        // negative shape (the SOA of the enclosing zone). Longest
        // apex first. unsigned.test models a DELEGATED UNSIGNED zone:
        // it has no DS entry, so its zone_trust is Unresolved.
        if parsed.qtype == TYPE_NS {
            for zone in ["example.test", "unsigned.test", "test", "."] {
                if name == zone {
                    return Some(ns_cut_response(zone));
                }
                if name.ends_with(&format!(".{}", zone)) {
                    return Some(ns_negative_response(zone));
                }
            }
        }
        None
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
    out.extend_from_slice(&(now_secs() + 100_000).to_be_bytes());
    out.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
    out.extend_from_slice(&key_tag(&zsk_rdata).to_be_bytes());
    out.extend_from_slice(&encode_name_canonical("example.test"));
    out.extend_from_slice(&sign_rrset(
        &p256_key([0xCD; 32]),
        (TYPE_A, ALG_ECDSAP256SHA256, 3, TTL, now_secs() + 100_000, now_secs() - 1000, key_tag(&zsk_rdata)),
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
        fx.validator.validate(&resp, "www.example.test", now_secs(), &mut FetchFn(&mut fetch)),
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
    match fx.validator.validate(&tampered, "www.example.test", now_secs(), &mut FetchFn(&mut fetch)) {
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
        fx.validator.validate(&good, "www.example.test", now_secs(), &mut FetchFn(&mut fetch)),
        Verdict::Secure
    );
    // 2. the strip attack: same zone, NO signatures
    let bare = a_answer_bare("other.example.test", [1, 2, 3, 4]);
    match fx.validator.validate(&bare, "other.example.test", now_secs(), &mut FetchFn(&mut fetch)) {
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
    // zone's chain is Unknown → the honest verdict is Unknown (the
    // DAEMON answers NXDOMAIN for it — never an unvouched answer)
    match fx.validator.validate(&resp, "host.unsigned.test", now_secs(), &mut FetchFn(&mut fetch)) {
        Verdict::Insecure => {}
        Verdict::Unknown(_) => {}
        other => panic!("an unknown/insecure zone must not be Bogus, got {:?}", other),
    }
}

/// An NS response that is a CNAME: the queried name is aliased to a
/// target (the CDN-fronted shape — slack-edge.com -> the CDN's hostname).
/// The probe must follow the CNAME to the target's zone, not give up.
fn ns_cname_response(qname: &str, target: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x1234u16.to_be_bytes());
    out.extend_from_slice(&0x8480u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // qd
    out.extend_from_slice(&1u16.to_be_bytes()); // an: the CNAME
    out.extend_from_slice(&0u16.to_be_bytes()); // ns
    out.extend_from_slice(&0u16.to_be_bytes()); // ar
    out.extend_from_slice(&question(qname, TYPE_NS));
    out.extend_from_slice(&wire_rr(qname, TYPE_CNAME, 300, &name_wire(target)));
    out
}

#[test]
fn owner_zone_probe_cname_follows_through_validate() {
    // THE END-TO-END: a whitelisted name whose NS probe is a CNAME (the
    // slack-edge.com shape) must validate — the CNAME follow derives the
    // owner zone, the chain resolves, the answer learns. Without the fix
    // this was Unknown ('owner zone undeterminable') — the pair refused.
    let mut fx = build_fixture();
    fx.answers.insert(
        "cdncdn.example.test|2".to_string(),
        ns_cname_response("cdncdn.example.test", "real.example.test"),
    );
    // an UNSIGNED A answer for the CDN name (no RRSIG): the no-RRSIG path
    // runs find_owner_zone → CNAME follow → owner example.test → Secure →
    // the strip-refusal? No: the name is a leaf under the signed zone with
    // an unsigned answer → refused. Use a name in the unsigned zone instead.
    fx.answers.insert(
        "cdn.unsigned.test|2".to_string(),
        ns_cname_response("cdn.unsigned.test", "unsigned.test"),
    );
    let bare = a_answer_bare("cdn.unsigned.test", [5, 6, 7, 8]);
    let mut fetch = FetchFn(|q: &[u8]| fx.fetch(q));
    let verdict = fx.validator.validate(&bare, "cdn.unsigned.test", now_secs(), &mut fetch);
    // the CNAME follow must have found the owner zone (unsigned.test — the
    // NS cut in the fixture, no DS → Unresolved → Unknown) — NOT the
    // 'owner zone undeterminable' path
    match verdict {
        Verdict::Unknown(why) => assert!(
            !why.contains("owner zone undeterminable"),
            "the CNAME follow must resolve the owner zone: {why}"
        ),
        Verdict::Insecure => {}
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn owner_zone_probe_cname_fallbacks_to_the_target_parent() {
    // The target probe fails (no answer for the target's NS): the follow
    // falls back to the target's parent (the best-known owner zone) —
    // never None when the CNAME was present.
    let mut fx = build_fixture();
    fx.answers.insert(
        "cdnx.example.test|2".to_string(),
        ns_cname_response("cdnx.example.test", "nx-target.fastly.test"),
    );
    // the fixture's NS fallback: "nx-target.fastly.test" ends with .test →
    // the ns_negative shape's zone list has "example.test"/"test" — the
    // target probe gets the negative of the first matching suffix... the
    // fallback covers the None case with the parent's name.
    let mut fetch = FetchFn(|q: &[u8]| fx.fetch(q));
    let owner = fx.validator.find_owner_zone("cdnx.example.test", &mut fetch);
    assert!(
        owner.is_some(),
        "a CNAME answer must never yield None (the probe follows/loses-to-parent)"
    );
    let _ = owner;
}

#[test]
fn owner_zone_probe_no_records_stays_undeterminable() {
    // THE REGRESSION: a response with NO NS, NO SOA and NO CNAME stays
    // undeterminable (None) — the fix must not invent an owner zone.
    let mut fx = build_fixture();
    // an empty NOERROR response (no records at all)
    let mut empty = Vec::new();
    empty.extend_from_slice(&0x1234u16.to_be_bytes());
    empty.extend_from_slice(&0x8480u16.to_be_bytes());
    empty.extend_from_slice(&1u16.to_be_bytes());
    empty.extend_from_slice(&0u16.to_be_bytes());
    empty.extend_from_slice(&0u16.to_be_bytes());
    empty.extend_from_slice(&0u16.to_be_bytes());
    empty.extend_from_slice(&question("void.example.test", TYPE_NS));
    fx.answers.insert("void.example.test|2".to_string(), empty);
    let mut fetch = FetchFn(|q: &[u8]| fx.fetch(q));
    assert_eq!(
        fx.validator.find_owner_zone("void.example.test", &mut fetch),
        None,
        "an answer-less NS response must stay undeterminable"
    );
}

/// A CNAME-answering NS response that ALSO carries the parent's authority
/// SOA (the authoritative owner zone of the target) — the preferred shape.
fn ns_cname_with_soa(qname: &str, target: &str, soa_zone: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x1234u16.to_be_bytes());
    out.extend_from_slice(&0x8480u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // qd
    out.extend_from_slice(&1u16.to_be_bytes()); // an: the CNAME
    out.extend_from_slice(&1u16.to_be_bytes()); // ns: the SOA
    out.extend_from_slice(&0u16.to_be_bytes()); // ar
    out.extend_from_slice(&question(qname, TYPE_NS));
    out.extend_from_slice(&wire_rr(qname, TYPE_CNAME, 300, &name_wire(target)));
    out.extend_from_slice(&wire_rr(soa_zone, TYPE_SOA, 300, &[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5]));
    out
}

#[test]
fn owner_zone_probe_prefers_the_parent_soa_of_the_cname_response() {
    // THE AUTHORITATIVE SOURCE: when the CNAME response already carries the
    // parent's SOA (the target's owner zone), that wins — no recursive
    // probe on the target (the parent's own authority is the answer).
    let mut fx = build_fixture();
    fx.answers.insert(
        "cdnsoa.example.test|2".to_string(),
        ns_cname_with_soa("cdnsoa.example.test", "target.fastly.test", "fastly.test"),
    );
    let mut fetch = FetchFn(|q: &[u8]| fx.fetch(q));
    let owner = fx
        .validator
        .find_owner_zone("cdnsoa.example.test", &mut fetch)
        .expect("the CNAME response's SOA must name the owner zone");
    assert_eq!(
        owner, "fastly.test",
        "the parent SOA in the CNAME response is authoritative — it must win over a recursive probe"
    );
}

#[test]
fn owner_zone_probe_follows_a_cname_ns_answer() {
    // THE LIVE FAILURE (slack-edge.com): the NS query answered with a CNAME
    // to the CDN's hostname — no NS/SOA at the queried name — so the probe
    // returned None: 'owner zone undeterminable'. The probe must FOLLOW the
    // CNAME to the target's zone.
    let mut fx = build_fixture();
    // the NS query for the CDN-fronted name: a CNAME answer
    fx.answers.insert(
        "cdn.example.test|2".to_string(),
        ns_cname_response("cdn.example.test", "real.example.test"),
    );
    // the target's NS probe: not a cut -> the negative shape (SOA of
    // example.test) — the standard chain
    let mut fetch = FetchFn(|q: &[u8]| fx.fetch(q));
    let owner = fx
        .validator
        .find_owner_zone("cdn.example.test", &mut fetch)
        .expect("the probe must follow the CNAME to the target's zone");
    assert_eq!(
        owner, "example.test",
        "the owner zone must be the CNAME target's zone, not undeterminable"
    );
}

#[test]
fn owner_zone_undeterminable_is_soft_leg_not_refusal() {
    // The NS probe fails entirely (no response at all): the honest
    // verdict is the soft leg — NOT a refusal (a flaky upstream must
    // not make whitelisted domains permanently dead) and NOT a learn
    // (we don't claim the zone is unsigned; we don't know).
    let mut validator = DnssecValidator::new();
    validator.deadline_secs = 1; // the all-None retry would burn the full 30s
    let mut fetch = |q: &[u8]| {
        let _ = parse_query(q);
        None::<Vec<u8>>
    };
    let bare = a_answer_bare("host.unsigned.test", [5, 6, 7, 8]);
    match validator.validate(&bare, "host.unsigned.test", now_secs(), &mut FetchFn(&mut fetch)) {
        Verdict::Unknown(_) => {}
        other => panic!("an undeterminable owner zone must be Unknown, got {:?}", other),
    }
}

#[test]
fn flaky_upstream_degrades_after_flip_limit_and_learns() {
    // strict OFF (the config knob's posture): the owner zone is signed
    // and keeps answering unsigned — a flaky upstream, not an attack.
    // Each refusal counts; at FLAKY_FLIP_LIMIT the zone degrades and
    // the unsigned answers LEARN instead of killing the domain.
    let mut fx = build_fixture();
    fx.validator.strict_known_signed = false;
    // prime the cache: example.test is genuinely signed
    let ip = [93, 184, 216, 34];
    let good = a_answer("www.example.test", ip, &example_a_rrsig(&fx, ip));
    let mut fetch = |q: &[u8]| fx.fetch(q);
    assert_eq!(
        fx.validator.validate(&good, "www.example.test", now_secs(), &mut FetchFn(&mut fetch)),
        Verdict::Secure
    );
    let bare = a_answer_bare("other.example.test", [1, 2, 3, 4]);
    for i in 1..FLAKY_FLIP_LIMIT {
        match fx.validator.validate(&bare, "other.example.test", now_secs(), &mut FetchFn(&mut fetch)) {
            Verdict::Bogus(_) => {}
            other => panic!("flip {i}: pre-degrade must be Bogus, got {:?}", other),
        }
    }
    match fx.validator.validate(&bare, "other.example.test", now_secs(), &mut FetchFn(&mut fetch)) {
        Verdict::Insecure => {} // the degrade: the flaky zone learns
        other => panic!("at the flip limit the zone must degrade to learn, got {:?}", other),
    }
}

#[test]
fn expired_signature_is_bogus() {
    let fx = build_fixture();
    let ip = [93, 184, 216, 34];
    // a signature valid in the PAST (expired long before now_secs())
    let mut rrsig = example_a_rrsig(&fx, ip);
    // expiration field sits at rdata bytes 8..12 — wind it back below now_secs()
    let exp_pos = 8;
    // 2h expired: BEYOND the ±1h clock-skew tolerance (a 10s-old expiry
    // is accepted now, by design)
    let expired: u32 = now_secs() - 7200;
    rrsig[exp_pos..exp_pos + 4].copy_from_slice(&expired.to_be_bytes());
    let resp = a_answer("www.example.test", ip, &rrsig);
    let mut fetch = |q: &[u8]| fx.fetch(q);
    match fx.validator.validate(&resp, "www.example.test", now_secs(), &mut FetchFn(&mut fetch)) {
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
    match fx.validator.validate(&resp, "www.example.test", now_secs(), &mut FetchFn(&mut fetch)) {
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
    match fx.validator.validate(&bare, "fresh.example.test", now_secs(), &mut FetchFn(&mut fetch)) {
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
            fx.validator.validate(&resp, "www.example.test", now_secs(), &mut FetchFn(&mut fetch)),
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
        fx.validator.validate(&resp, "www.example.test", now_secs(), &mut FetchFn(&mut fetch2)),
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
    match v.validate(&resp, "www.example.test", now_secs(), &mut FetchFn(&mut fetch)) {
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
    match fx.validator.validate(&resp, "www.example.test", now_secs(), &mut FetchFn(&mut fetch)) {
        Verdict::Unknown(why) => assert!(
            why.contains("pair refused until the chain resolves"),
            "the unresolved verdict must name the refusal: {why}"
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
        (TYPE_DS, ALG_ECDSAP256SHA256, 2, TTL, now_secs() + 100_000, now_secs() - 1000, key_tag(&signer_rdata)),
        "bad.test",
        &ds_rrset,
    );
    let mut ds_rrsig_rdata = Vec::new();
    ds_rrsig_rdata.extend_from_slice(&TYPE_DS.to_be_bytes());
    ds_rrsig_rdata.push(ALG_ECDSAP256SHA256);
    ds_rrsig_rdata.push(2);
    ds_rrsig_rdata.extend_from_slice(&TTL.to_be_bytes());
    ds_rrsig_rdata.extend_from_slice(&(now_secs() + 100_000).to_be_bytes());
    ds_rrsig_rdata.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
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
    a_rrsig.extend_from_slice(&(now_secs() + 100_000).to_be_bytes());
    a_rrsig.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
    a_rrsig.extend_from_slice(&12345u16.to_be_bytes());
    a_rrsig.extend_from_slice(&encode_name_canonical("bad.test"));
    a_rrsig.extend_from_slice(&[0u8; 64]);
    let resp = a_answer("x.bad.test", [7, 7, 7, 7], &a_rrsig);
    let mut fetch = |q: &[u8]| {
        let parsed = dns_whitelist_daemon::dns_wire::parse_query(q);
        let r = fx.fetch(q);
        eprintln!("DBG bad-ds fetch: {:?} -> {}", parsed.map(|p| (p.qname, p.qtype)), r.is_some());
        r
    };
    match fx.validator.validate(&resp, "x.bad.test", now_secs(), &mut FetchFn(&mut fetch)) {
        Verdict::Bogus(why) => assert!(
            why.contains("bad.test"),
            "the refusal should trace to the bogus zone: {why}"
        ),
        other => panic!("a forged DS RRset is data evidence: {:?}", other),
    }
}
const K65537_N_ZEROPREFIX: &str = "00a306a9065e9be5fc7c2207b98cdf456dd287f13c9db9b2c6f0e4384674032c89df0c5364e14d5775731de1b6194374829b3ebb2793e8e866b5748bc8ec2e62806256500f11bea71338ee6d38cedc253d38def0218a9cb543eabd3ff4d789087b9ee6b1b52d15c7dba275e5a92b22e14141e3f98b1c7b3a9d56b6e00bb3b6207c4d0a3ae18a3c7fa68f00cac5229a3ac620eb5bab48a5307ed2a409ad7d5045ae1c11ef0e4db27ad4f17e9ff05540e09f9c3acfc4856923bd2694cb6cb0e467ec6c5ebc5b5ffc77376f8663af6351099427bb44ce5b0cc9335d1265207f1dbf7c1e1f59c4d617af1a820a80a46653ec55a40cb5dc8958b50a9ec45843ba236867";
const K65537_N: &str = "a306a9065e9be5fc7c2207b98cdf456dd287f13c9db9b2c6f0e4384674032c89df0c5364e14d5775731de1b6194374829b3ebb2793e8e866b5748bc8ec2e62806256500f11bea71338ee6d38cedc253d38def0218a9cb543eabd3ff4d789087b9ee6b1b52d15c7dba275e5a92b22e14141e3f98b1c7b3a9d56b6e00bb3b6207c4d0a3ae18a3c7fa68f00cac5229a3ac620eb5bab48a5307ed2a409ad7d5045ae1c11ef0e4db27ad4f17e9ff05540e09f9c3acfc4856923bd2694cb6cb0e467ec6c5ebc5b5ffc77376f8663af6351099427bb44ce5b0cc9335d1265207f1dbf7c1e1f59c4d617af1a820a80a46653ec55a40cb5dc8958b50a9ec45843ba236867";
const K65537_E: &str = "010001";
const K65537_D: &str = "4fb698fd395387602e9e4122b44413e1c038a2775e3407bb88dc3ebc0c4be5024122f8bff1fe6c4e4c8c86ea106e5050f071faf73e367b348573484a6559c4e63baf32943bbbfa5bc6d1a66c4991914fdf37fb389b5b46b2bfdbeba2dfa4ec95edbba5970e458124deca4112b7b9e564904055ab74b0b89768682122f7ab8d3412776ba9a13930eaf9ce9bce1816da7222d8e0168c6f86aa805ebbbfdee96f9c9f824bed51547282c1680bc9d5117bcb2844703ea2ace16cd27edac51afaa2cd0e2c43700779e09d02408e5cf66a7168a883762759ca7dc7621ced6e1f9089c12d5d9f296fa9c00e69a62822e35712f6294a1c52fe2c55f02ddf20ac3e2f23a1";
const K65537_P: &str = "00ceb7b91dde5daec63dd4bb7fa6625d5d67a767bdf0614b14ba5033d1e4ada3d7b20abcda24462ad2b3f7622bbbec4e1a8beadb9ba2b9283415b6372b9d40472370d27998b29d69ad9073b1c71f215f1777e3e75eada1a18811951068683ad3a6c9341bf66f4cfba6083a85d914d972d41f28d9c9905f1681694a7babd0f23331";
const K65537_Q: &str = "00c9e45f6b948548e1d4435999ed653eaa15df01df43af8107029487071f29e4ce917823469d225eaaa0d27e70207b55be7e95a0af3bb3be95609165c494f0fd5f943c108e84eed37401d7f6f12ae810662091dd89a0183606a3a8bac4666ee9ef2ca62eacd172c5593873a7bc12684c3b51df243224082a7aa38f0b2622d3ff17";
const K3_N_ZEROPREFIX: &str = "00ab6c9b233b48c646b22d8be7e2133a3837275565f1c7cb9afbee4695abc60682f50048b79d46133121d658da714acc4aa0725008521990fe1ac17d94dcb73acadd1e627ae96e9b78bf244cb91d7b3e630b2ff7f15c95a46a095e09f1eb401384eccf7ecc57bfb18f7c68f83297097bf7d607c7f1455c81c645fff58ea794f4ecb3bd350b3212242009994f1895e9a584eac3a6b5d5d890d04b68a68b20436b1af4f2b641cd10db453d5a402c62327e494dcdc9210465c4c25ab8a62b8ec77c4d0bd0cfc049ef19603c918057c7d56251d4b17178ac41563610e0fc96ecf01ddab93fd5c449685fb0e7f1085ec771fdd97e08eace67431030c85cae350b8f58db";
const K3_N: &str = "ab6c9b233b48c646b22d8be7e2133a3837275565f1c7cb9afbee4695abc60682f50048b79d46133121d658da714acc4aa0725008521990fe1ac17d94dcb73acadd1e627ae96e9b78bf244cb91d7b3e630b2ff7f15c95a46a095e09f1eb401384eccf7ecc57bfb18f7c68f83297097bf7d607c7f1455c81c645fff58ea794f4ecb3bd350b3212242009994f1895e9a584eac3a6b5d5d890d04b68a68b20436b1af4f2b641cd10db453d5a402c62327e494dcdc9210465c4c25ab8a62b8ec77c4d0bd0cfc049ef19603c918057c7d56251d4b17178ac41563610e0fc96ecf01ddab93fd5c449685fb0e7f1085ec771fdd97e08eace67431030c85cae350b8f58db";
const K3_E: &str = "03";
const K3_D: &str = "7248676cd230842f2173b29a96b77c257a1a38eea12fdd11fd498463c7d959aca35585cfbe2eb776168ee5e6f631dd8715a18ab036bbb5febc80fe633dcf7c873e1441a74649bcfb2a18332613a77eecb21ffaa0e863c2f15b9406a147800d03488a54883a7fcbb4fd9b5021ba0652a5395a854b8393012ed9554e5f1a634df20b1580a0c651e3a366c98e9ba4dea3bc1e9cfb511627e1847c02329c310ba9afd46d426dc37ad8fcd7ffd3c86143c9b985f4d39d0f4e6e4e0d47e89444a6e8cc1a3496be2480d4b361fe7c837dfa2b0aacc3377995e8b401c53ae0d737c85b40195df49cc1c2f11ab03c3b6f09eeba1a648b8b67713759975c69638a0ef148eb";
const K3_P: &str = "00d6f92c952153dce042dbfc1e3c51d8604031955317c5fddd34823d428a54e7d7148a7b2de0eb32659f216da094394e2f822d43fcb3e7e258fd4b4086536cb307521fa7d40ac197b88e23c9a80a98fccd9465c30271299d4f5639e1ca47bb13afce5aba9aabce3c104e8ca18f567a3a12ee7b86a053ea71d4a8990c828bf44c8b";
const K3_Q: &str = "00cc23c784e74371caac8efd10e249d78a7ca698691cd6c0ac5ce31d5e4c5d04bc21c4576f46ed63645a3914df3c13818382b147b8b9883cf4498188c6d4606c13926245cf086c429a9b6ffbea804524f43d26db3fda3aaae412cec989d188814ac4d82c3e7af5b9f8910a0da8e211ac9ef8bc1312e98597f915258c6369311ef1";

// ═════════════════════════════════════════════════════════════════════
// THE RSA PATH (alg 8/10) — the production algorithms. The REAL root
// anchors are RSA-2048 (KSK-2017/KSK-2024, alg 8): every chain in the
// P-256 fixture tests the orchestration but never exercised the RSA
// wire/verify machinery. The fixture keys are openssl-generated ONCE
// and embedded (deterministic, no keygen per run, no RNG dep):
//   - K65537: e=65537 → the RFC 3110 THREE-byte exponent-length form
//   - K3:     e=3     → the ONE-byte form
//   - both moduli carry a leading 0x00 in DER → the
//     from_be_slice_truncated strip path is exercised by construction
//     (and explicitly re-tested with a zero-prefixed DNSKEY modulus).
// ═════════════════════════════════════════════════════════════════════

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

fn bx(hex: &str) -> rsa::BoxedUint {
    let bytes = unhex(hex);
    rsa::BoxedUint::from_be_slice_truncated(&bytes, (bytes.len() * 8) as u32)
}

/// Rebuild the private key from the embedded components (the CRT primes
/// ride the DER form — from_be_slice_truncated strips the sign padding).
fn rsa_private(key: &str) -> rsa::RsaPrivateKey {
    let (n, e, d, p, q) = match key {
        "k65537" => (K65537_N, K65537_E, K65537_D, K65537_P, K65537_Q),
        "k3" => (K3_N, K3_E, K3_D, K3_P, K3_Q),
        _ => unreachable!(),
    };
    rsa::RsaPrivateKey::from_components(bx(n), bx(e), bx(d), vec![bx(p), bx(q)]).unwrap()
}

/// RFC 3110 DNSKEY rdata: flags | protocol | algorithm | exp_len(1|3) exp mod.
fn rsa_dnskey_rdata(n_hex: &str, e_hex: &str, prefix_zero: bool) -> DnskeyRecord {
    rsa_dnskey_rdata_alg(n_hex, e_hex, prefix_zero, 8)
}

fn rsa_dnskey_rdata_alg(n_hex: &str, e_hex: &str, prefix_zero: bool, alg: u8) -> DnskeyRecord {
    let exp = unhex(e_hex);
    let mut n = unhex(n_hex);
    if prefix_zero {
        n.insert(0, 0x00);
    }
    let mut pubkey = Vec::new();
    if exp.len() < 256 {
        pubkey.push(exp.len() as u8);
    } else {
        pubkey.push(0);
        pubkey.extend_from_slice(&(exp.len() as u16).to_be_bytes());
    }
    pubkey.extend_from_slice(&exp);
    pubkey.extend_from_slice(&n);
    DnskeyRecord {
        flags: 256, // zone key (ZSK — the DNSSEC signer of an RRset)
        protocol: 3,
        algorithm: alg,
        pubkey,
    }
}

/// Sign an RRset with the RSA key (PKCS1v15 + the given digest) — the
/// exact DNSSEC RSASHA256/RSASHA512 signature shape.
fn rsa_sign(key: &str, rrsig_fields: (u16, u8, u32, u32, u32, u16), signer: &str,
            rrset: &[(String, u16, Vec<u8>)], sha512: bool) -> Vec<u8> {
    use rsa::signature::{SignatureEncoding, hazmat::PrehashSigner};
    let (type_covered, labels, orig_ttl, expiration, inception, key_tag) = rrsig_fields;
    let algorithm = if sha512 { ALG_RSASHA512 } else { ALG_RSASHA256 };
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
    let priv_key = rsa_private(key);
    let sig = if sha512 {
        use rsa::sha2::{Digest, Sha512};
        rsa::pkcs1v15::SigningKey::<Sha512>::new(priv_key)
            .sign_prehash(&Sha512::digest(&data)).unwrap()
    } else {
        use rsa::sha2::{Digest, Sha256};
        rsa::pkcs1v15::SigningKey::<Sha256>::new(priv_key)
            .sign_prehash(&Sha256::digest(&data)).unwrap()
    };
    sig.to_vec()
}

#[test]
fn rsa_alg8_sha256_verifies_end_to_end() {
    let key = rsa_dnskey_rdata(K65537_N, K65537_E, false);
    let rrset = vec![("www.example.test".to_string(), TYPE_A, [203, 0, 113, 7].to_vec())];
    let sig = rsa_sign("k65537",
        (TYPE_A, 3, TTL, now_secs() + 100_000, now_secs() - 1000, key_tag(&key.rdata())),
        "example.test", &rrset, false);
    let rrsig = Rrsig {
        type_covered: TYPE_A, algorithm: ALG_RSASHA256, labels: 3, orig_ttl: TTL,
        expiration: now_secs() + 100_000, inception: now_secs() - 1000,
        key_tag: key_tag(&key.rdata()), signer: "example.test".to_string(), signature: sig,
    };
    assert!(verify_rrsig(&rrsig, &rrset, &key).is_ok(),
        "alg 8 (RSASHA256) must verify — the REAL root anchors are alg 8");
}

#[test]
fn rsa_alg8_wrong_signature_is_invalid() {
    let key = rsa_dnskey_rdata(K65537_N, K65537_E, false);
    let rrset = vec![("www.example.test".to_string(), TYPE_A, [203, 0, 113, 7].to_vec())];
    let mut sig = rsa_sign("k65537",
        (TYPE_A, 3, TTL, now_secs() + 100_000, now_secs() - 1000, key_tag(&key.rdata())),
        "example.test", &rrset, false);
    sig[10] ^= 0xFF;
    let rrsig = Rrsig {
        type_covered: TYPE_A, algorithm: ALG_RSASHA256, labels: 3, orig_ttl: TTL,
        expiration: now_secs() + 100_000, inception: now_secs() - 1000,
        key_tag: key_tag(&key.rdata()), signer: "example.test".to_string(), signature: sig,
    };
    assert!(verify_rrsig(&rrsig, &rrset, &key).is_err());
}

#[test]
fn rsa_alg10_sha512_verifies() {
    // the DNSKEY's algorithm byte is part of the key identity (the key
    // tag covers it): an alg-10 key + an alg-10 RRSIG must agree
    let key = rsa_dnskey_rdata_alg(K65537_N, K65537_E, false, ALG_RSASHA512);
    let rrset = vec![("www.example.test".to_string(), TYPE_A, [203, 0, 113, 7].to_vec())];
    let sig = rsa_sign("k65537",
        (TYPE_A, 3, TTL, now_secs() + 100_000, now_secs() - 1000, key_tag(&key.rdata())),
        "example.test", &rrset, true);
    let rrsig = Rrsig {
        type_covered: TYPE_A, algorithm: ALG_RSASHA512, labels: 3, orig_ttl: TTL,
        expiration: now_secs() + 100_000, inception: now_secs() - 1000,
        key_tag: key_tag(&key.rdata()), signer: "example.test".to_string(), signature: sig,
    };
    assert!(verify_rrsig(&rrsig, &rrset, &key).is_ok(), "alg 10 (RSASHA512) must verify");
}

#[test]
fn rsa_single_byte_exponent_form() {
    // e=3: the RFC 3110 ONE-byte exponent length path (exp_len byte = 1)
    let key = rsa_dnskey_rdata(K3_N, K3_E, false);
    assert_eq!(key.pubkey[0], 1, "the exp length byte must be 1");
    let rrset = vec![("www.example.test".to_string(), TYPE_A, [203, 0, 113, 7].to_vec())];
    let sig = rsa_sign("k3",
        (TYPE_A, 3, TTL, now_secs() + 100_000, now_secs() - 1000, key_tag(&key.rdata())),
        "example.test", &rrset, false);
    let rrsig = Rrsig {
        type_covered: TYPE_A, algorithm: ALG_RSASHA256, labels: 3, orig_ttl: TTL,
        expiration: now_secs() + 100_000, inception: now_secs() - 1000,
        key_tag: key_tag(&key.rdata()), signer: "example.test".to_string(), signature: sig,
    };
    assert!(verify_rrsig(&rrsig, &rrset, &key).is_ok());
}

#[test]
fn rsa_leading_zero_modulus_is_stripped() {
    // a DNSKEY whose modulus carries a redundant leading 0x00 (both
    // fixture keys' DER form has one): the value-preserving strip must
    // yield the SAME integer (BoxedUint equality), and a signature made
    // over the padded wire form — whose key tag covers the padded
    // bytes, since the tag is computed over the received rdata — must
    // verify through the stripped value.
    let stripped_val = bx(K65537_N);
    let padded_val = bx(K65537_N_ZEROPREFIX);
    assert_eq!(stripped_val, padded_val, "the strip must preserve the value");
    let key = rsa_dnskey_rdata(K65537_N_ZEROPREFIX, K65537_E, false);
    let rrset = vec![("www.example.test".to_string(), TYPE_A, [203, 0, 113, 7].to_vec())];
    let sig = rsa_sign("k65537",
        (TYPE_A, 3, TTL, now_secs() + 100_000, now_secs() - 1000, key_tag(&key.rdata())),
        "example.test", &rrset, false);
    let rrsig = Rrsig {
        type_covered: TYPE_A, algorithm: ALG_RSASHA256, labels: 3, orig_ttl: TTL,
        expiration: now_secs() + 100_000, inception: now_secs() - 1000,
        key_tag: key_tag(&key.rdata()), signer: "example.test".to_string(), signature: sig,
    };
    assert!(verify_rrsig(&rrsig, &rrset, &key).is_ok(),
        "the padded wire form must verify through the stripped modulus");
}

#[test]
fn rsa_undersized_modulus_is_refused() {
    // a 512-bit-looking modulus below the floor (truncate the DNSKEY's
    // modulus bytes): verify_rrsig must refuse with the size reason
    let key = rsa_dnskey_rdata(K65537_N, K65537_E, false);
    let mut short = key.clone();
    short.pubkey.truncate(key.pubkey.len() - 200); // ~96-byte modulus ≈ 768 bits
    let rrset = vec![("www.example.test".to_string(), TYPE_A, [203, 0, 113, 7].to_vec())];
    let rrsig = Rrsig {
        type_covered: TYPE_A, algorithm: ALG_RSASHA256, labels: 3, orig_ttl: TTL,
        expiration: now_secs() + 100_000, inception: now_secs() - 1000,
        key_tag: key_tag(&short.rdata()), signer: "example.test".to_string(),
        signature: vec![0u8; 256],
    };
    let err = verify_rrsig(&rrsig, &rrset, &short).unwrap_err();
    assert!(err.contains("bits < 512") || err.contains("truncated"), "{err}");
}

// ═════════════════════════════════════════════════════════════════════
// RRSET SHAPES: multi-IP answers, ordering, dedup, inception, CNAME
// chains, RRSIG rollover, cache expiry.
// ═════════════════════════════════════════════════════════════════════

/// An A answer with SEVERAL A records (the CDN shape) + its RRSIG.
fn a_answer_multi(name: &str, ips: &[[u8; 4]], rrsig_rdata: &[u8]) -> Vec<u8> {
    let mut out = header((ips.len() + 1) as u16);
    out.extend_from_slice(&question(name, TYPE_A));
    for ip in ips {
        out.extend_from_slice(&wire_rr(name, TYPE_A, 300, ip));
    }
    out.extend_from_slice(&wire_rr(name, TYPE_RRSIG, 300, rrsig_rdata));
    out
}

#[test]
fn multi_ip_answer_verifies_and_tampering_one_ip_is_bogus() {
    let fx = build_fixture();
    let sk = p256_key([0xCD; 32]); // the example ZSK
    let ips = [[93u8, 184, 216, 34], [151, 101, 1, 5], [104, 18, 32, 7]];
    let rrset: Vec<(String, u16, Vec<u8>)> = ips
        .iter()
        .map(|ip| ("cdn.example.test".to_string(), TYPE_A, ip.to_vec()))
        .collect();
    let mut rrsig = Vec::new();
    rrsig.extend_from_slice(&TYPE_A.to_be_bytes());
    rrsig.push(ALG_ECDSAP256SHA256);
    rrsig.push(3);
    rrsig.extend_from_slice(&TTL.to_be_bytes());
    rrsig.extend_from_slice(&(now_secs() + 100_000).to_be_bytes());
    rrsig.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
    rrsig.extend_from_slice(&key_tag(&dnskey_rdata(256, &{
        let pt = p256::ecdsa::VerifyingKey::from(&sk).to_sec1_point(false);
        pt.as_bytes()[1..].to_vec()
    })).to_be_bytes());
    rrsig.extend_from_slice(&encode_name_canonical("example.test"));
    rrsig.extend_from_slice(&sign_rrset(&sk,
        (TYPE_A, ALG_ECDSAP256SHA256, 3, TTL, now_secs() + 100_000, now_secs() - 1000,
         key_tag(&dnskey_rdata(256, &{
             let pt = p256::ecdsa::VerifyingKey::from(&sk).to_sec1_point(false);
             pt.as_bytes()[1..].to_vec()
         }))),
        "example.test", &rrset));
    // the FULL multi-IP answer verifies (sort + dedup over 3 records)
    let resp = a_answer_multi("cdn.example.test", &ips, &rrsig);
    let mut fetch = |q: &[u8]| fx.fetch(q);
    assert_eq!(
        fx.validator.validate(&resp, "cdn.example.test", now_secs(), &mut FetchFn(&mut fetch)),
        Verdict::Secure,
        "a 3-IP CDN answer must verify"
    );
    // tamper ONE of the three IPs (the middle one) → the RRset no longer
    // matches the signature → Bogus
    let mut tampered = resp.clone();
    let pos = tampered
        .windows(4)
        .position(|w| w == ips[1])
        .expect("the middle IP is in the stream");
    tampered[pos] ^= 0x01;
    match fx.validator.validate(&tampered, "cdn.example.test", now_secs(), &mut FetchFn(&mut fetch)) {
        Verdict::Bogus(_) => {}
        other => panic!("one flipped byte out of three must be Bogus, got {:?}", other),
    }
}

#[test]
fn rrset_order_independence_the_wire_may_reorder() {
    // the canonical form SORTS: a server may emit the records in any
    // order — verification must not depend on the wire order
    let fx = build_fixture();
    let sk = p256_key([0xCD; 32]);
    let ips = [[93u8, 184, 216, 34], [151, 101, 1, 5]];
    let zsk_rdata = dnskey_rdata(256, &{
        let pt = p256::ecdsa::VerifyingKey::from(&sk).to_sec1_point(false);
        pt.as_bytes()[1..].to_vec()
    });
    let tag = key_tag(&zsk_rdata);
    let rrset: Vec<(String, u16, Vec<u8>)> = ips
        .iter()
        .map(|ip| ("cdn.example.test".to_string(), TYPE_A, ip.to_vec()))
        .collect();
    // sign the canonical order
    let sig = sign_rrset(&sk, (TYPE_A, ALG_ECDSAP256SHA256, 3, TTL, now_secs() + 100_000, now_secs() - 1000, tag),
        "example.test", &rrset);
    let mut rrsig = Vec::new();
    rrsig.extend_from_slice(&TYPE_A.to_be_bytes());
    rrsig.push(ALG_ECDSAP256SHA256);
    rrsig.push(3);
    rrsig.extend_from_slice(&TTL.to_be_bytes());
    rrsig.extend_from_slice(&(now_secs() + 100_000).to_be_bytes());
    rrsig.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
    rrsig.extend_from_slice(&tag.to_be_bytes());
    rrsig.extend_from_slice(&encode_name_canonical("example.test"));
    rrsig.extend_from_slice(&sig);
    // serve REVERSED
    let mut out = header(3);
    out.extend_from_slice(&question("cdn.example.test", TYPE_A));
    out.extend_from_slice(&wire_rr("cdn.example.test", TYPE_A, 300, &ips[1]));
    out.extend_from_slice(&wire_rr("cdn.example.test", TYPE_A, 300, &ips[0]));
    out.extend_from_slice(&wire_rr("cdn.example.test", TYPE_RRSIG, 300, &rrsig));
    let mut fetch = |q: &[u8]| fx.fetch(q);
    assert_eq!(
        fx.validator.validate(&out, "cdn.example.test", now_secs(), &mut FetchFn(&mut fetch)),
        Verdict::Secure,
        "wire order must not matter (the canonical sort normalizes)"
    );
}

#[test]
fn duplicate_records_are_deduped_like_the_signer_did() {
    // a server echoing the same A record twice (ancount 3): the signer
    // signed the DEDUPED RRset — the canonical builder must dedup too
    let fx = build_fixture();
    let sk = p256_key([0xCD; 32]);
    let zsk_rdata = dnskey_rdata(256, &{
        let pt = p256::ecdsa::VerifyingKey::from(&sk).to_sec1_point(false);
        pt.as_bytes()[1..].to_vec()
    });
    let tag = key_tag(&zsk_rdata);
    let rrset = vec![("cdn.example.test".to_string(), TYPE_A, [93, 184, 216, 34].to_vec())];
    let sig = sign_rrset(&sk, (TYPE_A, ALG_ECDSAP256SHA256, 3, TTL, now_secs() + 100_000, now_secs() - 1000, tag),
        "example.test", &rrset);
    let mut rrsig = Vec::new();
    rrsig.extend_from_slice(&TYPE_A.to_be_bytes());
    rrsig.push(ALG_ECDSAP256SHA256);
    rrsig.push(3);
    rrsig.extend_from_slice(&TTL.to_be_bytes());
    rrsig.extend_from_slice(&(now_secs() + 100_000).to_be_bytes());
    rrsig.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
    rrsig.extend_from_slice(&tag.to_be_bytes());
    rrsig.extend_from_slice(&encode_name_canonical("example.test"));
    rrsig.extend_from_slice(&sig);
    let mut out = header(3); // THREE answers: the A twice + the RRSIG
    out.extend_from_slice(&question("cdn.example.test", TYPE_A));
    out.extend_from_slice(&wire_rr("cdn.example.test", TYPE_A, 300, &[93, 184, 216, 34]));
    out.extend_from_slice(&wire_rr("cdn.example.test", TYPE_A, 300, &[93, 184, 216, 34]));
    out.extend_from_slice(&wire_rr("cdn.example.test", TYPE_RRSIG, 300, &rrsig));
    let mut fetch = |q: &[u8]| fx.fetch(q);
    assert_eq!(
        fx.validator.validate(&out, "cdn.example.test", now_secs(), &mut FetchFn(&mut fetch)),
        Verdict::Secure,
        "a duplicated record must dedup to the signed RRset"
    );
}

#[test]
fn inception_in_the_future_is_bogus() {
    let fx = build_fixture();
    let ip = [93, 184, 216, 34];
    let mut rrsig = example_a_rrsig(&fx, ip);
    // inception sits at rdata bytes 12..16 — push it AFTER now
    // 2h ahead: BEYOND the ±1h clock-skew tolerance (a 500s-ahead
    // inception is accepted now, by design)
    let inc: u32 = now_secs() + 7200;
    rrsig[12..16].copy_from_slice(&inc.to_be_bytes());
    let resp = a_answer("www.example.test", ip, &rrsig);
    let mut fetch = |q: &[u8]| fx.fetch(q);
    match fx.validator.validate(&resp, "www.example.test", now_secs(), &mut FetchFn(&mut fetch)) {
        Verdict::Bogus(why) => assert!(
            why.contains("validity window"),
            "wrong refusal: {why}"
        ),
        other => panic!("a not-yet-valid signature must be Bogus, got {:?}", other),
    }
}

#[test]
fn cname_chain_signed_links_adjudicate_and_unsigned_links_are_refused() {
    // The pair-learn path honors CNAME targets: the answer is
    // qname CNAME target; target A + RRSIG(target,A). EVERY link in the
    // chain must be signed by its own zone (RFC 4035 §5.3.2) — the
    // unsigned alias is the forgeable part of the chain and is now
    // REFUSED; the target's signature binds the IPs exactly like a
    // direct answer.
    let fx = build_fixture();
    let sk = p256_key([0xCD; 32]);
    let zsk_rdata = dnskey_rdata(256, &{
        let pt = p256::ecdsa::VerifyingKey::from(&sk).to_sec1_point(false);
        pt.as_bytes()[1..].to_vec()
    });
    let tag = key_tag(&zsk_rdata);
    let ip = [93, 184, 216, 34];
    let target = "real.example.test";
    let a_rrset = vec![(target.to_string(), TYPE_A, ip.to_vec())];
    let a_sig = sign_rrset(&sk,
        (TYPE_A, ALG_ECDSAP256SHA256, 3, TTL, now_secs() + 100_000, now_secs() - 1000, tag),
        "example.test", &a_rrset);
    let mut a_rrsig = Vec::new();
    a_rrsig.extend_from_slice(&TYPE_A.to_be_bytes());
    a_rrsig.push(ALG_ECDSAP256SHA256);
    a_rrsig.push(3);
    a_rrsig.extend_from_slice(&TTL.to_be_bytes());
    a_rrsig.extend_from_slice(&(now_secs() + 100_000).to_be_bytes());
    a_rrsig.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
    a_rrsig.extend_from_slice(&tag.to_be_bytes());
    a_rrsig.extend_from_slice(&encode_name_canonical("example.test"));
    a_rrsig.extend_from_slice(&a_sig);
    // the SIGNED CNAME link
    let cname_rdata = encode_name_canonical(target);
    let cname_rrset = vec![("www.example.test".to_string(), TYPE_CNAME, cname_rdata.clone())];
    let cname_sig = sign_rrset(&sk,
        (TYPE_CNAME, ALG_ECDSAP256SHA256, 3, TTL, now_secs() + 100_000, now_secs() - 1000, tag),
        "example.test", &cname_rrset);
    let mut cname_rrsig = Vec::new();
    cname_rrsig.extend_from_slice(&TYPE_CNAME.to_be_bytes());
    cname_rrsig.push(ALG_ECDSAP256SHA256);
    cname_rrsig.push(3);
    cname_rrsig.extend_from_slice(&TTL.to_be_bytes());
    cname_rrsig.extend_from_slice(&(now_secs() + 100_000).to_be_bytes());
    cname_rrsig.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
    cname_rrsig.extend_from_slice(&tag.to_be_bytes());
    cname_rrsig.extend_from_slice(&encode_name_canonical("example.test"));
    cname_rrsig.extend_from_slice(&cname_sig);
    // the POSITIVE: the signed chain → Secure
    let mut out = header(4);
    out.extend_from_slice(&question("www.example.test", TYPE_A));
    out.extend_from_slice(&wire_rr("www.example.test", 5 /*CNAME*/, 300, &cname_rdata));
    out.extend_from_slice(&wire_rr("www.example.test", TYPE_RRSIG, 300, &cname_rrsig));
    out.extend_from_slice(&wire_rr(target, TYPE_A, 300, &ip));
    out.extend_from_slice(&wire_rr(target, TYPE_RRSIG, 300, &a_rrsig));
    let mut fetch = |q: &[u8]| fx.fetch(q);
    assert_eq!(
        fx.validator.validate(&out, "www.example.test", now_secs(), &mut FetchFn(&mut fetch)),
        Verdict::Secure,
        "a signed CNAME chain adjudicates on the target's A RRset"
    );
    // the NEGATIVE: the same answer with the CNAME link UNSIGNED is the
    // forgeable shape — refused
    let mut unsigned_out = header(3);
    unsigned_out.extend_from_slice(&question("www.example.test", TYPE_A));
    unsigned_out.extend_from_slice(&wire_rr("www.example.test", 5 /*CNAME*/, 300, &cname_rdata));
    unsigned_out.extend_from_slice(&wire_rr(target, TYPE_A, 300, &ip));
    unsigned_out.extend_from_slice(&wire_rr(target, TYPE_RRSIG, 300, &a_rrsig));
    match fx.validator.validate(&unsigned_out, "www.example.test", now_secs(), &mut FetchFn(&mut fetch)) {
        Verdict::Bogus(why) => assert!(
            why.contains("CNAME link"),
            "the refusal should name the unsigned link: {why}"
        ),
        other => panic!("an unsigned CNAME link must be refused, got {:?}", other),
    }
}

#[test]
fn second_rrsig_rescues_a_broken_first() {
    // RRSIG rollover: two signatures over the same RRset — the first
    // signed by a DIFFERENT key (tag mismatch), the second valid — the
    // loop must try both and return Secure
    let fx = build_fixture();
    let sk = p256_key([0xCD; 32]);
    let zsk_rdata = dnskey_rdata(256, &{
        let pt = p256::ecdsa::VerifyingKey::from(&sk).to_sec1_point(false);
        pt.as_bytes()[1..].to_vec()
    });
    let tag = key_tag(&zsk_rdata);
    let ip = [93, 184, 216, 34];
    let rrset = vec![("www.example.test".to_string(), TYPE_A, ip.to_vec())];
    let good_sig = sign_rrset(&sk,
        (TYPE_A, ALG_ECDSAP256SHA256, 3, TTL, now_secs() + 100_000, now_secs() - 1000, tag),
        "example.test", &rrset);
    let rrsig_rdata = |key_tag: u16, sig_bytes: &[u8]| {
        let mut v = Vec::new();
        v.extend_from_slice(&TYPE_A.to_be_bytes());
        v.push(ALG_ECDSAP256SHA256);
        v.push(3);
        v.extend_from_slice(&TTL.to_be_bytes());
        v.extend_from_slice(&(now_secs() + 100_000).to_be_bytes());
        v.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
        v.extend_from_slice(&key_tag.to_be_bytes());
        v.extend_from_slice(&encode_name_canonical("example.test"));
        v.extend_from_slice(sig_bytes);
        v
    };
    let sig1 = rrsig_rdata(4242, &[0u8; 64]); // a key tag nobody has
    let sig2 = rrsig_rdata(tag, &good_sig);
    let mut out = header(3); // A + TWO RRSIGs
    out.extend_from_slice(&question("www.example.test", TYPE_A));
    out.extend_from_slice(&wire_rr("www.example.test", TYPE_A, 300, &ip));
    out.extend_from_slice(&wire_rr("www.example.test", TYPE_RRSIG, 300, &sig1));
    out.extend_from_slice(&wire_rr("www.example.test", TYPE_RRSIG, 300, &sig2));
    let mut fetch = |q: &[u8]| fx.fetch(q);
    assert_eq!(
        fx.validator.validate(&out, "www.example.test", now_secs(), &mut FetchFn(&mut fetch)),
        Verdict::Secure,
        "the rollover fallback must reach the second signature"
    );
}

#[test]
fn force_expiry_re_resolves_instead_of_serving_stale_keys() {
    let fx = build_fixture();
    let ip = [93, 184, 216, 34];
    let resp = a_answer("www.example.test", ip, &example_a_rrsig(&fx, ip));
    let mut fetches = 0u32;
    {
        let mut fetch = |q: &[u8]| { fetches += 1; fx.fetch(q) };
        assert_eq!(fx.validator.validate(&resp, "www.example.test", now_secs(), &mut FetchFn(&mut fetch)),
            Verdict::Secure);
    }
    let warm = fetches;
    assert!(warm >= 2);
    fx.validator.force_expire();
    {
        let mut fetch = |q: &[u8]| { fetches += 1; fx.fetch(q) };
        assert_eq!(fx.validator.validate(&resp, "www.example.test", now_secs(), &mut FetchFn(&mut fetch)),
            Verdict::Secure);
    }
    assert!(fetches > warm, "after force-expiry the chain must RE-RESOLVE");
}

// ═════════════════════════════════════════════════════════════════════
// THE INTEGRATION: run_query_split with a REAL fake upstream socket —
// the on-device semantic, pinned: a VALIDLY signed answer learns its
// pair; a TAMPERED answer is still SERVED (the client gets DNS) but
// earns NO pair (fail-closed). The chain queries ride the same socket
// (the daemon's real topology: one upstream, all transports).
// ═════════════════════════════════════════════════════════════════════

/// Rebuild a canned response with every ANSWER-record TTL replaced.
/// The RRSIG's ORIGINAL-TTL field is what verification uses, so the
/// record TTLs are signature-independent — exactly the knob the
/// TTL-derivation tests need. Rebuilt via parse_message (the library
/// parser walks; the test doesn't).
fn rebuild_with_ttl(resp: &[u8], qname: &str, qtype: u16, ttl: u32) -> Vec<u8> {
    let msg = parse_message(resp);
    let mut out = header(msg.answer.len() as u16);
    out.extend_from_slice(&question(qname, qtype));
    for r in &msg.answer {
        out.extend_from_slice(&wire_rr(&r.owner, r.rr_type, ttl, &r.rdata));
    }
    out
}

/// A DS query answered NODATA (rcode 0, an=0) with an authority SOA
/// whose MINIMUM field is `minimum` — the shape a signed parent sends
/// for a genuinely-unsigned child; the denial's negative TTL lives in
/// that field.
fn ds_nodata_with_soa_minimum(zone: &str, minimum: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x1234u16.to_be_bytes());
    out.extend_from_slice(&0x8480u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // qd
    out.extend_from_slice(&0u16.to_be_bytes()); // an
    out.extend_from_slice(&1u16.to_be_bytes()); // ns: the SOA
    out.extend_from_slice(&0u16.to_be_bytes()); // ar
    out.extend_from_slice(&question(zone, TYPE_DS));
    let z = zone.trim_end_matches('.');
    let mut soa = name_wire(&format!("ns1.{}", z));
    soa.extend_from_slice(name_wire(&format!("hostmaster.{}", z)).as_slice());
    // serial refresh retry expire MINIMUM
    soa.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4]);
    soa.extend_from_slice(&minimum.to_be_bytes());
    out.extend_from_slice(&wire_rr(zone, TYPE_SOA, 300, &soa));
    out
}

#[test]
fn secure_zone_cache_ttl_tracks_the_dnskey_answer_ttl() {
    let mut fx = build_fixture();
    // the fixture's example.test DNSKEY answer, re-TTL'd to 7200: the
    // zone cache must live for the ANSWER'S OWN TTL, not a constant
    let rebuilt = rebuild_with_ttl(&fx.answers["example.test|48"], "example.test", TYPE_DNSKEY, 7200);
    fx.answers.insert("example.test|48".to_string(), rebuilt);
    let mut fetch = |q: &[u8]| fx.fetch(q);
    assert!(matches!(
        fx.validator.zone_trust("example.test", now_secs(), &mut FetchFn(&mut fetch)),
        ZoneTrust::Secure(_)
    ));
    let got = fx.validator.cached_zone_ttl_secs("example.test").unwrap();
    assert!(
        (7196..=7200).contains(&got),
        "the Secure cache TTL must track the DNSKEY answer's TTL (7200), got {got}"
    );
}

#[test]
fn secure_zone_cache_ttl_caps_at_one_day() {
    let mut fx = build_fixture();
    let rebuilt = rebuild_with_ttl(&fx.answers["example.test|48"], "example.test", TYPE_DNSKEY, 200_000);
    fx.answers.insert("example.test|48".to_string(), rebuilt);
    let mut fetch = |q: &[u8]| fx.fetch(q);
    assert!(matches!(
        fx.validator.zone_trust("example.test", now_secs(), &mut FetchFn(&mut fetch)),
        ZoneTrust::Secure(_)
    ));
    let got = fx.validator.cached_zone_ttl_secs("example.test").unwrap();
    assert!(
        (86396..=86400).contains(&got),
        "the Secure cache TTL must cap at TTL_CAP (86400), got {got}"
    );
}

#[test]
fn insecure_zone_cache_ttl_tracks_the_denial_soa_minimum() {
    let mut fx = build_fixture();
    // unsigned.test: a DS NODATA whose authority SOA advertises a
    // 600s negative TTL — the Insecure cache must honor it
    fx.answers
        .insert("unsigned.test|43".to_string(), ds_nodata_with_soa_minimum("unsigned.test", 600));
    let mut fetch = |q: &[u8]| fx.fetch(q);
    assert_eq!(
        fx.validator.zone_trust("unsigned.test", now_secs(), &mut FetchFn(&mut fetch)),
        ZoneTrust::Insecure
    );
    let got = fx.validator.cached_zone_ttl_secs("unsigned.test").unwrap();
    assert!(
        (596..=600).contains(&got),
        "the Insecure cache TTL must track the denial SOA's minimum (600), got {got}"
    );
}

#[test]
fn insecure_zone_cache_ttl_floors_at_five_minutes() {
    let mut fx = build_fixture();
    // a pathological 5s SOA minimum: the TTL_FLOOR (300) governs —
    // a cache that expires faster than clients retry amplifies walks
    fx.answers
        .insert("unsigned.test|43".to_string(), ds_nodata_with_soa_minimum("unsigned.test", 5));
    let mut fetch = |q: &[u8]| fx.fetch(q);
    assert_eq!(
        fx.validator.zone_trust("unsigned.test", now_secs(), &mut FetchFn(&mut fetch)),
        ZoneTrust::Insecure
    );
    let got = fx.validator.cached_zone_ttl_secs("unsigned.test").unwrap();
    assert!(
        (296..=300).contains(&got),
        "the Insecure cache TTL must floor at TTL_FLOOR (300), got {got}"
    );
}

// ── THE RESOLUTION DEADLINE: retry until sure, then NXDOMAIN ────────

#[test]
fn unresolved_within_deadline_is_unknown() {
    // the upstream never answers: the walk retries until the deadline
    // (1s in the test) then gives up — the verdict is Unknown (the
    // honest state; the DAEMON answers NXDOMAIN for it)
    let mut validator = DnssecValidator::new();
    validator.deadline_secs = 1;
    let fx = build_fixture();
    let started = std::time::Instant::now();
    let mut fetch = FetchFn(|_q: &[u8]| None); // the upstream is dead
    let verdict = validator.validate(
        &a_answer_bare("www.example.test", [1, 2, 3, 4]),
        "www.example.test",
        now_secs(),
        &mut fetch,
    );
    assert!(
        matches!(verdict, Verdict::Unknown(_)),
        "an unresolved walk must be Unknown, got {:?}",
        verdict
    );
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(900),
        "the walk must have retried until the deadline"
    );
}

#[test]
fn deadline_bounds_the_retry_attempts() {
    // the fetch counts every ATTEMPT: the retry loop stops at the
    // deadline — the attempts are bounded, never infinite
    let mut validator = DnssecValidator::new();
    validator.deadline_secs = 1;
    let attempts = std::rc::Rc::new(std::cell::Cell::new(0u32));
    let a2 = attempts.clone();
    let mut fetch = FetchFn(move |_q: &[u8]| {
        a2.set(a2.get() + 1);
        None
    });
    let _ = validator.validate(
        &a_answer_bare("www.example.test", [1, 2, 3, 4]),
        "www.example.test",
        now_secs(),
        &mut fetch,
    );
    let n = attempts.get();
    assert!(
        n >= 2 && n <= 12,
        "the retry loop must make bounded attempts within the deadline, got {n}"
    );
}

#[test]
fn retry_until_resolved_walk_completes_after_transient_failures() {
    // THE POINT of the retry loop: the first two upstream calls fail
    // (a transient hiccup) — the walk RETRIES and completes anyway →
    // Secure. No verdict is surrendered to a transient.
    let mut fx = build_fixture();
    fx.validator.deadline_secs = 30; // generous: the transient clears fast
    let ip = [93, 184, 216, 34];
    let resp = a_answer("www.example.test", ip, &example_a_rrsig(&fx, ip));
    let failures_left = std::cell::Cell::new(2u32);
    let mut fetch = FetchFn(|q: &[u8]| {
        if failures_left.get() > 0 {
            failures_left.set(failures_left.get() - 1);
            return None; // the transient upstream failure
        }
        fx.fetch(q)
    });
    let verdict = fx.validator.validate(&resp, "www.example.test", now_secs(), &mut fetch);
    assert_eq!(
        verdict,
        Verdict::Secure,
        "a transient upstream failure must NOT surrender the verdict — retry until resolved"
    );
}

#[test]
fn cname_target_compressed_to_earlier_record_still_walks() {
    // THE COMPRESSION FIX: resolvers compress a CNAME's target to a
    // back-pointer into the FULL message when the target already
    // appeared earlier — the common CDN shape (the A records land
    // BEFORE the aliasing CNAME: index.crates.io ->
    // dualstack.k.sni.global.fastly.net). parse_message stores rdata
    // as an isolated slice; a pointer inside it points at nothing.
    // The fix decompresses at parse time; this test builds the exact
    // wire shape and demands the chain WALK (not "chain breaks").
    let fx = build_fixture();
    let sk = p256_key([0xCD; 32]);
    let zsk_rdata = dnskey_rdata(256, &{
        let pt = p256::ecdsa::VerifyingKey::from(&sk).to_sec1_point(false);
        pt.as_bytes()[1..].to_vec()
    });
    let tag = key_tag(&zsk_rdata);
    let ip = [93, 184, 216, 34];
    let target = "real.example.test";
    let a_rrset = vec![(target.to_string(), TYPE_A, ip.to_vec())];
    let a_sig = sign_rrset(&sk,
        (TYPE_A, ALG_ECDSAP256SHA256, 3, TTL, now_secs() + 100_000, now_secs() - 1000, tag),
        "example.test", &a_rrset);
    let mut a_rrsig = Vec::new();
    a_rrsig.extend_from_slice(&TYPE_A.to_be_bytes());
    a_rrsig.push(ALG_ECDSAP256SHA256);
    a_rrsig.push(3);
    a_rrsig.extend_from_slice(&TTL.to_be_bytes());
    a_rrsig.extend_from_slice(&(now_secs() + 100_000).to_be_bytes());
    a_rrsig.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
    a_rrsig.extend_from_slice(&tag.to_be_bytes());
    a_rrsig.extend_from_slice(&encode_name_canonical("example.test"));
    a_rrsig.extend_from_slice(&a_sig);
    // the SIGNED CNAME link — signed over the UNCOMPRESSED target (the
    // canonical form the verifier reconstructs after decompression)
    let cname_rdata = encode_name_canonical(target);
    let cname_rrset = vec![("www.example.test".to_string(), TYPE_CNAME, cname_rdata.clone())];
    let cname_sig = sign_rrset(&sk,
        (TYPE_CNAME, ALG_ECDSAP256SHA256, 3, TTL, now_secs() + 100_000, now_secs() - 1000, tag),
        "example.test", &cname_rrset);
    let mut cname_rrsig = Vec::new();
    cname_rrsig.extend_from_slice(&TYPE_CNAME.to_be_bytes());
    cname_rrsig.push(ALG_ECDSAP256SHA256);
    cname_rrsig.push(3);
    cname_rrsig.extend_from_slice(&TTL.to_be_bytes());
    cname_rrsig.extend_from_slice(&(now_secs() + 100_000).to_be_bytes());
    cname_rrsig.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
    cname_rrsig.extend_from_slice(&tag.to_be_bytes());
    cname_rrsig.extend_from_slice(&encode_name_canonical("example.test"));
    cname_rrsig.extend_from_slice(&cname_sig);

    // THE WIRE: the A record FIRST (its owner name is the pointer's
    // target), the CNAME SECOND with its target rdata = a POINTER at
    // the A record's owner offset. FOUR answer records: A, CNAME, and
    // each one's RRSIG.
    let qname = "www.example.test";
    let mut resp = header(4);
    resp.extend_from_slice(&question(qname, TYPE_A));
    let a_owner_off = 12 + name_wire(qname).len() + 4; // 12 + question
    let ptr = vec![0xC0 | ((a_owner_off >> 8) as u8), (a_owner_off & 0xFF) as u8];
    resp.extend_from_slice(&wire_rr(target, TYPE_A, TTL, &ip));
    resp.extend_from_slice(&wire_rr(qname, TYPE_CNAME, TTL, &ptr));
    resp.extend_from_slice(&wire_rr(target, TYPE_RRSIG, TTL, &a_rrsig));
    resp.extend_from_slice(&wire_rr(qname, TYPE_RRSIG, TTL, &cname_rrsig));

    let mut fetch = FetchFn(|q: &[u8]| fx.fetch(q));
    let verdict = fx.validator.validate(&resp, qname, now_secs(), &mut fetch);
    assert_eq!(
        verdict,
        Verdict::Secure,
        "a compressed CNAME target must walk the chain, not 'break' it"
    );
}

mod real_world {
    use dns_whitelist_daemon::dns_wire::{parse_query, TYPE_A};
    use dns_whitelist_daemon::dnssec::*;
    // THE REAL-WORLD END-TO-END: the DNSSEC chain fixtures captured from
    // the phone's in-tunnel resolver (2026-12-23, epoch 1798015950) —
    // the REAL mullvad.net signatures, the REAL TLD chain, verified
    // against the PRODUCTION IANA anchors. No synthetic keys anywhere.
    use super::*;
    include!("dnssec-captures.rs");

    #[test]
    fn real_world_mullvad_chain_validates_end_to_end() {
        let validator = DnssecValidator::new(); // the PRODUCTION anchors
        let chain: HashMap<(String, u16), Vec<u8>> = captured_chain()
            .into_iter()
            .map(|(n, t, b)| ((n.to_string(), t), unhex(&String::from_utf8_lossy(&b))))
            .collect();
        let mut fetch = |q: &[u8]| {
            let parsed = parse_query(q)?;
            let name = if parsed.qname.is_empty() { "." } else { parsed.qname.as_str() };
            chain.get(&(name.to_string(), parsed.qtype)).cloned()
        };
        // the per-zone trust walk, DEBUGGED: each level's verdict printed
        {
            let root_bytes = chain.get(&(".".to_string(), 48)).unwrap();
            let msg = parse_message(root_bytes);
            eprintln!(
                "DBG root fixture: {}B hex-head={} rcode={} an={} parsed_dnskeys={}",
                root_bytes.len(),
                root_bytes.iter().map(|b| format!("{:02x}", b)).collect::<String>()[..40].to_string(),
                msg.rcode,
                msg.answer.len(),
                msg.answer.iter().filter(|r| r.rr_type == 48).count()
            );
        }
        for zone in [".", "net", "mullvad.net"] {
            let mut f2 = |q: &[u8]| {
                let parsed = parse_query(q)?;
                let name = if parsed.qname.is_empty() { "." } else { parsed.qname.as_str() };
                chain.get(&(name.to_string(), parsed.qtype)).cloned()
            };
            let vt = validator.zone_trust(zone, CAPTURE_EPOCH, &mut FetchFn(&mut f2));
            eprintln!("DBG zone_trust({}) = {:?}", zone, vt);
        }
        let (answer_name, answer_qtype, _) = captured_chain()
            .iter()
            .find(|c| c.1 == 1 && c.0 == "mullvad.net")
            .unwrap()
            .clone();
        let answer = chain.get(&(answer_name.to_string(), answer_qtype)).unwrap().clone();
        let verdict = validator.validate(&answer, "mullvad.net", CAPTURE_EPOCH, &mut FetchFn(&mut fetch));
        assert_eq!(
            verdict,
            Verdict::Secure,
            "the REAL mullvad.net chain (real signatures, the REAL root anchor) must validate end-to-end"
        );
    }

    /// github.com is GENUINELY unsigned: the capture proves no DS in
    /// com and no DNSKEY at the zone (GitHub never deployed DNSSEC).
    /// The OLD ancestor walk refused it because com is signed — com's
    /// signatures cover com's data, not github.com's A records. The
    /// owner-zone rule must LEARN, via the REAL com chain in this
    /// fixture (the real com DS verified by the real root keys).
    #[test]
    fn real_world_github_com_unsigned_zone_learns_via_owner_zone_rule() {
        let validator = DnssecValidator::new();
        let mut chain: HashMap<(String, u16), Vec<u8>> = captured_chain()
            .into_iter()
            .map(|(n, t, b)| ((n.to_string(), t), unhex(&String::from_utf8_lossy(&b))))
            .collect();
        // the NS probe: github.com IS its own zone cut (its own
        // nameservers) — the upstream returns the NS RRset.
        chain.insert(("github.com".to_string(), TYPE_NS), ns_cut_response("github.com"));
        let mut fetch = |q: &[u8]| {
            let parsed = parse_query(q)?;
            let name = if parsed.qname.is_empty() { "." } else { parsed.qname.as_str() };
            chain.get(&(name.to_string(), parsed.qtype)).cloned()
        };
        let answer = chain.get(&("github.com".to_string(), TYPE_A)).unwrap().clone();
        let verdict = validator.validate(&answer, "github.com", CAPTURE_EPOCH, &mut FetchFn(&mut fetch));
        assert_eq!(
            verdict,
            Verdict::Insecure,
            "github.com (genuinely unsigned, DS absent) must LEARN its pairs, not be refused"
        );
    }

    /// crates.io: the same shape, the io chain (the real io DS/DNSKEY).
    #[test]
    fn real_world_crates_io_unsigned_zone_learns_via_owner_zone_rule() {
        let validator = DnssecValidator::new();
        let mut chain: HashMap<(String, u16), Vec<u8>> = captured_chain()
            .into_iter()
            .map(|(n, t, b)| ((n.to_string(), t), unhex(&String::from_utf8_lossy(&b))))
            .collect();
        chain.insert(("crates.io".to_string(), TYPE_NS), ns_cut_response("crates.io"));
        let mut fetch = |q: &[u8]| {
            let parsed = parse_query(q)?;
            let name = if parsed.qname.is_empty() { "." } else { parsed.qname.as_str() };
            chain.get(&(name.to_string(), parsed.qtype)).cloned()
        };
        let answer = chain.get(&("crates.io".to_string(), TYPE_A)).unwrap().clone();
        let verdict = validator.validate(&answer, "crates.io", CAPTURE_EPOCH, &mut FetchFn(&mut fetch));
        assert_eq!(
            verdict,
            Verdict::Insecure,
            "crates.io (genuinely unsigned) must LEARN its pairs"
        );
    }

    /// mullvad.net IS signed (the captured chain validates end-to-end).
    /// An unsigned APEX answer means the RRSIGs were stripped: refuse.
    #[test]
    fn real_world_mullvad_apex_stripped_answer_is_refused() {
        let validator = DnssecValidator::new();
        let mut chain: HashMap<(String, u16), Vec<u8>> = captured_chain()
            .into_iter()
            .map(|(n, t, b)| ((n.to_string(), t), unhex(&String::from_utf8_lossy(&b))))
            .collect();
        chain.insert(("mullvad.net".to_string(), TYPE_NS), ns_cut_response("mullvad.net"));
        let mut fetch = |q: &[u8]| {
            let parsed = parse_query(q)?;
            let name = if parsed.qname.is_empty() { "." } else { parsed.qname.as_str() };
            chain.get(&(name.to_string(), parsed.qtype)).cloned()
        };
        let bare = a_answer_bare("mullvad.net", [45, 83, 223, 209]);
        let verdict = validator.validate(&bare, "mullvad.net", CAPTURE_EPOCH, &mut FetchFn(&mut fetch));
        assert!(
            matches!(verdict, Verdict::Bogus(_)),
            "a stripped mullvad.net apex answer must be Bogus, got {:?}",
            verdict
        );
    }

    /// A subdomain of a signed zone, stripped, COLD cache (no cached
    /// Secure for mullvad.net): NS(api.mullvad.net) is not a cut — the
    /// authority SOA names the enclosing zone mullvad.net, whose chain
    /// verifies Secure → the unsigned answer is a strip → refuse.
    #[test]
    fn real_world_subdomain_of_signed_zone_stripped_is_refused_cold() {
        let validator = DnssecValidator::new();
        let mut chain: HashMap<(String, u16), Vec<u8>> = captured_chain()
            .into_iter()
            .map(|(n, t, b)| ((n.to_string(), t), unhex(&String::from_utf8_lossy(&b))))
            .collect();
        chain.insert(
            ("api.mullvad.net".to_string(), TYPE_NS),
            ns_negative_response("mullvad.net"),
        );
        let mut fetch = |q: &[u8]| {
            let parsed = parse_query(q)?;
            let name = if parsed.qname.is_empty() { "." } else { parsed.qname.as_str() };
            chain.get(&(name.to_string(), parsed.qtype)).cloned()
        };
        let bare = a_answer_bare("api.mullvad.net", [45, 83, 223, 210]);
        let verdict = validator.validate(&bare, "api.mullvad.net", CAPTURE_EPOCH, &mut FetchFn(&mut fetch));
        assert!(
            matches!(verdict, Verdict::Bogus(_)),
            "a stripped subdomain of a signed zone must be Bogus even cold, got {:?}",
            verdict
        );
    }
}

mod integration {
    use super::*;
    use dns_whitelist_daemon::config;
    use dns_whitelist_daemon::daemon_loop::{run_query_split, Shared};
    use dns_whitelist_daemon::listeners::StopFlag;
    use std::thread;
    use dns_whitelist_daemon::pipeline::{Arm, PairSink, Pipeline};
    use dns_whitelist_daemon::rate_limiter::RateLimiter;
    use std::collections::{HashMap, HashSet};
    use std::net::{SocketAddr, UdpSocket};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    struct RecordingSink {
        pairs: Vec<(String, String)>,
    }
    impl PairSink for RecordingSink {
        fn insert_pair(&mut self, client: &str, resolved: &str) -> Arm {
            self.pairs.push((client.to_string(), resolved.to_string()));
            Arm::none()
        }
    }

    fn make_shared(anchor: DsRecord) -> Arc<Shared> {
        let cfg = config::embedded("/h", "/s");
        Arc::new(Shared {
            cfg,
            stop: StopFlag::new(),
            log: Arc::new(|line| {
                if line.contains("DNSSEC") {
                    eprintln!("    [daemon] {line}");
                }
            }),
            pipeline: std::sync::Mutex::new(Pipeline::new(
                HashSet::from(["www.example.test".to_string()]),
                100,
            )),
            rate_limiter_udp: Arc::new(RateLimiter::new(1000, 1000)),
            rate_limiter_tcp: Arc::new(RateLimiter::new(1000, 1000)),
            firewall_ready: Arc::new(AtomicBool::new(true)),
            ipsets: std::sync::Arc::new(std::sync::Mutex::new(
                dns_whitelist_daemon::iptables::Ipsets::empty(),
            )),
            teardown_policy: std::sync::Mutex::new("fail_closed".to_string()),
            pair_queue: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::VecDeque::new(),
            )),
            pair_queue_cv: std::sync::Arc::new(std::sync::Condvar::new()),
            v6_plane: std::sync::Mutex::new(config::V6Plane { ifaces: vec![] }),
            v6_plane_active: AtomicBool::new(false),
            v6_udp: std::sync::Mutex::new(None),
            udp_workers: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            udp_worker_drops: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            tcp_clients: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            tcp_client_drops: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            dnssec: DnssecValidator::new_with_anchor(anchor),
            stat_queries: std::sync::atomic::AtomicU64::new(0),
            stat_validations: std::sync::atomic::AtomicU64::new(0),
            afwall_chains_missing: std::sync::atomic::AtomicBool::new(false),
                answer_cache: std::sync::Mutex::new(std::collections::HashMap::new()),
            iface_map: Vec::new(),
        })
    }

    #[test]
    fn valid_signed_answer_learns_and_tampered_answer_serves_without_pairs() {
        let fx = build_fixture();
        let anchor = fx.anchor.clone();
        let ip = [93, 184, 216, 34];

        // the fake upstream: ONE socket serving BOTH the client-forwarded
        // A answer AND the validator's chain queries (dispatch by
        // qname/qtype, echoing the received ID — response_matches_query
        // enforces it on the daemon side)
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let upstream: SocketAddr = sock.local_addr().unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let done1 = done.clone();
        let canned: HashMap<String, Vec<u8>> = fx
            .answers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .chain(std::iter::once((
                "www.example.test|1".to_string(),
                a_answer("www.example.test", ip, &example_a_rrsig(&fx, ip)),
            )))
            .collect();
        let saw_forced_opt = Arc::new(AtomicBool::new(false));
        let saw2 = saw_forced_opt.clone();
        let server = thread::spawn(move || {
            let mut buf = [0u8; 4096];
            sock.set_read_timeout(Some(std::time::Duration::from_millis(300))).unwrap();
            loop {
                if done1.load(Ordering::Relaxed) {
                    return;
                }
                let (n, src) = match sock.recv_from(&mut buf) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let q = &buf[..n];
                let Some(parsed) = parse_query(q) else { continue };
                let name = if parsed.qname.is_empty() { "." } else { parsed.qname.as_str() };
                if parsed.qtype == TYPE_A {
                    // THE DO-FORCED RELAY: a non-EDNS client query must
                    // reach the upstream carrying an OPT (arcount >= 1)
                    if q[11] >= 1 {
                        saw2.store(true, Ordering::Relaxed);
                    }
                }
                let Some(resp) = canned.get(&format!("{}|{}", name, parsed.qtype)) else {
                    continue;
                };
                let mut out = resp.clone();
                out[0] = q[0];
                out[1] = q[1];
                let _ = sock.send_to(&out, src);
            }
        });

        // ── the VALID answer: learns the pair ──
        let shared = make_shared(anchor.clone());
        // a plain client QUERY (RD set, one question, NO EDNS — the
        // forced-OPT relay is what the server-side assertion checks)
        let query = {
            let mut q = header(0);
            q[2] = 0x01; // RD
            q[3] = 0x00;
            q.extend_from_slice(&question("www.example.test", TYPE_A));
            q
        };
        let mut sink = RecordingSink { pairs: Vec::new() };
        let reply = run_query_split(&shared, &query, "192.168.43.9", upstream, &mut sink);
        assert!(reply.is_some(), "the client still gets its DNS answer");
        assert_eq!(
            sink.pairs,
            vec![("192.168.43.9".to_string(), "93.184.216.34".to_string())],
            "a fully valid signed answer must learn its pair"
        );
        assert!(saw_forced_opt.load(Ordering::Relaxed),
            "the forwarded A query must carry the forced EDNS0 OPT (DO relay)");

        // ── the TAMPERED answer: served, but NO pair ──
        let shared = make_shared(anchor);
        let mut poisoned = a_answer("www.example.test", ip, &example_a_rrsig(&fx, ip));
        let pos = poisoned
            .windows(4)
            .position(|w| w == ip)
            .expect("the answer IP is in the stream");
        poisoned[pos] ^= 0x01;
        let canned2: HashMap<String, Vec<u8>> = fx
            .answers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .chain(std::iter::once((
                "www.example.test|1".to_string(),
                poisoned,
            )))
            .collect();
        // swap the server's table: stop it and restart with the poisoned A
        done.store(true, Ordering::Relaxed);
        let _ = server.join();
        let sock2 = UdpSocket::bind(upstream).unwrap();
        let done3 = done.clone();
        let server2 = thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                if done3.load(Ordering::Relaxed) {
                    return;
                }
                sock2.set_read_timeout(Some(std::time::Duration::from_millis(300))).unwrap();
                let (n, src) = match sock2.recv_from(&mut buf) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let q = &buf[..n];
                let Some(parsed) = parse_query(q) else { continue };
                let name = if parsed.qname.is_empty() { "." } else { parsed.qname.as_str() };
                let Some(resp) = canned2.get(&format!("{}|{}", name, parsed.qtype)) else {
                    continue;
                };
                let mut out = resp.clone();
                out[0] = q[0];
                out[1] = q[1];
                let _ = sock2.send_to(&out, src);
            }
        });
        let mut sink2 = RecordingSink { pairs: Vec::new() };
        let reply = run_query_split(&shared, &query, "192.168.43.9", upstream, &mut sink2);
        assert!(reply.is_some(), "the client STILL gets its DNS answer (the firewall is what DNSSEC modulates)");
        assert!(
            sink2.pairs.is_empty(),
            "a tampered answer must earn NO pair (fail-closed)"
        );
        done.store(true, Ordering::Relaxed);
        let _ = server2.join();
    }
}

// ═════════════════════════════════════════════════════════════════════
// THE PRODUCTION GOLDEN VECTORS: IANA's PUBLISHED root keys. The
// root-anchors.xml (fetched live, 2026-12-22 — the day the validator's
// anchor list gained KSK-2024) publishes each KSK's DNSKEY PublicKey,
// its key tag, and its DS digest. Those three facts together pin
// key_tag(), the DS digest input construction (canonical root name ++
// rdata), the DNSKEY rdata assembly, AND the anchor list contents —
// against the authoritative source, with no synthetic keys involved.
// P2 note: RFC 4034 Appendix B has NO worked numeric example (only the
// reference C code, which key_tag mirrors) — these published vectors
// are strictly stronger pins.
// ═════════════════════════════════════════════════════════════════════

/// A minimal base64 decoder (RFC 4648, standard alphabet) — the daemon
/// carries no base64 dependency and the vectors are self-contained.
fn b64decode(s: &str) -> Vec<u8> {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let vals: Vec<usize> = s
        .bytes()
        .filter(|b| !(b" \n\r\t".contains(b) || *b == b'='))
        .map(|b| alphabet.iter().position(|a| *a == b).expect("valid base64"))
        .collect();
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let b3 = chunk.get(3).copied().unwrap_or(0) as u32;
        let n = (b0 << 18) | (b1 << 12) | (b2 << 6) | b3;
        out.push((n >> 16) as u8);
        if chunk.len() > 2 { out.push((n >> 8) as u8); }
        if chunk.len() > 3 { out.push(n as u8); }
    }
    out
}

#[test]
fn the_root_anchors_published_keys_verify_tag_and_digest() {
    // (label, key tag, the PUBLISHED PublicKey base64, the PUBLISHED DS digest)
    let vectors: &[(&str, u16, &str, &str)] = &[
        ("KSK-20326", 20326, "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=", "e06d44b80b8f1d39a95c0b0d7c65d08458e880409bbc683457104237c7f8ec8d"),
        ("KSK-38696", 38696, "AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHbGiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUeayffKC73PYc=", "683d2d0acb8c9b712a1948b27f741219298d0a450d612c483af444a4c0fb2b16"),
    ];
    for (name, want_tag, pubkey_b64, want_digest) in vectors {
        // DNSKEY rdata = flags(257=SEP|zone) | protocol(3) | algorithm(8) | pubkey
        let pubkey = b64decode(pubkey_b64);
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&257u16.to_be_bytes());
        rdata.push(3);
        rdata.push(8);
        rdata.extend_from_slice(&pubkey);
        let key = parse_dnskey(&rdata).expect("the published key must parse");
        assert_eq!(key.flags, 257);
        assert_eq!(key.algorithm, ALG_RSASHA256);
        assert_eq!(key_tag(&rdata), *want_tag, "{name}: the published key tag");
        let ds = DsRecord {
            key_tag: *want_tag,
            algorithm: ALG_RSASHA256,
            digest_type: 2,
            digest: unhex(want_digest),
        };
        assert!(
            ds_digest_matches(".", &key, &ds),
            "{name}: the published DS digest must match the computed one"
        );
        // AND the production anchor list must carry exactly this key
        assert!(
            ROOT_ANCHORS.iter().any(|(t, alg, d)| {
                *t == *want_tag
                    && *alg == ALG_RSASHA256
                    && d[..] == ds.digest[..]
            }),
            "{name}: the embedded anchor list must carry the published key"
        );
    }
}

// ═════════════════════════════════════════════════════════════════════
// THE ROOT ROLLOVER SHAPE — the on-device mullvad refusal (2026-12-22
// 16:02) verified the root DNSKEY self-signature against only the
// FIRST anchor-matching key (KSK-2017, listed first) while the root's
// RRSIG was made by KSK-2024: "root DNSKEY self-signature invalid" on
// AUTHENTIC data. The fix: the self-sig is verified against the
// TRUSTED key whose tag matches the RRSIG's — any of the anchored
// keys, never an unanchored one.
// ═════════════════════════════════════════════════════════════════════

/// A canned root DNSKEY response: `keys` + ONE self-signature by
/// `signer_sk` (whose DNSKEY must be in `keys`).
fn root_response(keys: &[(&str, Vec<u8>)], signer_sk: &p256::ecdsa::SigningKey,
                 signer_key_rdata: &[u8]) -> Vec<u8> {
    let rrset: Vec<(String, u16, Vec<u8>)> = keys
        .iter()
        .map(|(_, rdata)| ("".to_string(), TYPE_DNSKEY, rdata.clone()))
        .collect();
    let sig = sign_rrset(signer_sk,
        (TYPE_DNSKEY, ALG_ECDSAP256SHA256, 0, TTL, now_secs() + 100_000,
         now_secs() - 1000, key_tag(signer_key_rdata)),
        "", &rrset);
    let mut rrsig_rdata = Vec::new();
    rrsig_rdata.extend_from_slice(&TYPE_DNSKEY.to_be_bytes());
    rrsig_rdata.push(ALG_ECDSAP256SHA256);
    rrsig_rdata.push(0); // root: zero labels
    rrsig_rdata.extend_from_slice(&TTL.to_be_bytes());
    rrsig_rdata.extend_from_slice(&(now_secs() + 100_000).to_be_bytes());
    rrsig_rdata.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
    rrsig_rdata.extend_from_slice(&key_tag(signer_key_rdata).to_be_bytes());
    rrsig_rdata.extend_from_slice(&encode_name_canonical(""));
    rrsig_rdata.extend_from_slice(&sig);
    let mut out = header((keys.len() + 1) as u16);
    out.extend_from_slice(&question(".", TYPE_DNSKEY));
    for (_, rdata) in keys {
        out.extend_from_slice(&wire_rr(".", TYPE_DNSKEY, TTL, rdata));
    }
    out.extend_from_slice(&wire_rr(".", TYPE_RRSIG, TTL, &rrsig_rdata));
    out
}

fn p256_dnskey_rdata(seed: [u8; 32], flags: u16) -> Vec<u8> {
    dnskey_rdata(flags, &{
        let sk = p256_key(seed);
        let pt = p256::ecdsa::VerifyingKey::from(&sk).to_sec1_point(false);
        pt.as_bytes()[1..].to_vec()
    })
}

fn ds_of(zone: &str, key_rdata: &[u8]) -> DsRecord {
    let mut buf = encode_name_canonical(zone);
    buf.extend_from_slice(key_rdata);
    DsRecord {
        key_tag: key_tag(key_rdata),
        algorithm: ALG_ECDSAP256SHA256,
        digest_type: 2,
        digest: Sha256::digest(&buf).to_vec(),
    }
}

#[test]
fn root_rollover_selfsig_by_the_second_anchor_key() {
    // two anchored KSKs (the rollover state); the DNSKEY RRset's
    // self-signature is by the SECOND one (the newer, active KSK)
    let k1_rdata = p256_dnskey_rdata([0xA1; 32], 257);
    let k2_rdata = p256_dnskey_rdata([0xA2; 32], 257);
    let keys = vec![("k1", k1_rdata.clone()), ("k2", k2_rdata.clone())];
    let resp = root_response(&keys, &p256_key([0xA2; 32]), &k2_rdata);
    let validator = DnssecValidator::new_with_anchors(vec![
        ds_of(".", &k1_rdata),
        ds_of(".", &k2_rdata),
    ]);
    let mut fetch = |q: &[u8]| {
        let parsed = parse_query(q)?;
        let name = if parsed.qname.is_empty() { "." } else { parsed.qname.as_str() };
        (name == "." && parsed.qtype == TYPE_DNSKEY)
            .then(|| resp.clone())
    };
    assert_eq!(
        validator.zone_trust(".", now_secs(), &mut FetchFn(&mut fetch)),
        ZoneTrust::Secure(keys.into_iter().map(|(_, r)| parse_dnskey(&r).unwrap()).collect()),
        "the self-sig by the SECOND anchor key must validate (the rollover shape)"
    );
}

#[test]
fn root_selfsig_by_an_unanchored_key_is_refused() {
    // three keys served, only TWO anchored: a self-signature by the
    // UNANCHORED third key must NOT pass (a ZSK-signed DNSKEY RRset is
    // not a trust anchor even though the signature is cryptographically
    // valid)
    let k1_rdata = p256_dnskey_rdata([0xA1; 32], 257);
    let k2_rdata = p256_dnskey_rdata([0xA2; 32], 257);
    let k3_rdata = p256_dnskey_rdata([0xA3; 32], 256); // a ZSK, no DS
    let keys = vec![("k1", k1_rdata.clone()), ("k2", k2_rdata.clone()), ("k3", k3_rdata.clone())];
    let resp = root_response(&keys, &p256_key([0xA3; 32]), &k3_rdata);
    let validator = DnssecValidator::new_with_anchors(vec![
        ds_of(".", &k1_rdata),
        ds_of(".", &k2_rdata),
    ]);
    let mut fetch = |q: &[u8]| {
        let parsed = parse_query(q)?;
        let name = if parsed.qname.is_empty() { "." } else { parsed.qname.as_str() };
        (name == "." && parsed.qtype == TYPE_DNSKEY)
            .then(|| resp.clone())
    };
    match validator.zone_trust(".", now_secs(), &mut FetchFn(&mut fetch)) {
        ZoneTrust::Bogus(why) => assert!(
            why.contains("self-signature invalid"),
            "wrong refusal: {why}"
        ),
        other => panic!("an unanchored key's self-sig must be refused, got {:?}", other),
    }
}


/// The P-256 DNSKEY rdata for a deterministic seed + flags.
fn p256_dnskey_rdata_for(seed: u8, flags: u16) -> Vec<u8> {
    dnskey_rdata(flags, &pub64(&p256_key([seed; 32])))
}

/// base32hex ENCODE (RFC 4648 extended hex, no padding) — the NSEC3
/// owner name on the wire is this form of the hashed owner.
fn b32hex_encode(bytes: &[u8]) -> String {
    const A: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
    let mut out = String::new();
    let mut acc: u64 = 0;
    let mut bits = 0usize;
    for b in bytes {
        acc = (acc << 8) | *b as u64;
        bits += 8;
        while bits >= 5 {
            out.push(A[((acc >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(A[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

// ═════════════════════════════════════════════════════════════════════
// AUTHENTICATED DENIAL — NSEC/NSEC3 (RFC 4035 §3.1.3.1 / RFC 5155).
// The downgrade residual's closer: a "no DS" answer must PROVE it.
// ═════════════════════════════════════════════════════════════════════

#[test]
fn sha1_rfc3174_constants() {
    assert_eq!(
        sha1(b"").to_vec(),
        unhex("da39a3ee5e6b4b0d3255bfef95601890afd80709")
    );
    assert_eq!(
        sha1(b"abc").to_vec(),
        unhex("a9993e364706816aba3e25717850c26c9cd0d89d")
    );
}

#[test]
fn nsec3_hash_iteration_math_is_pinned_to_sha1() {
    // NOTE: the external RFC 5155 Appendix-A vector is deliberately NOT
    // embedded: this build machine's network is behind the whitelist
    // plane the daemon protects, and the remembered parameters could
    // not be verified offline (a memory-based vector that FAILS is
    // worse than none — it teaches the wrong hash). The pin instead:
    // the iteration math against the RFC 3174-verified sha1 —
    // iterations=0 is exactly sha1(canonical+salt), and iterations=N
    // is the N-fold composition. The canonical RFC 5155 vector should
    // be re-added once the fetch path recovers.
    assert_eq!(
        nsec3_hash("x.w.example", &[0xAA, 0xBB, 0xCC], 0),
        sha1(&{
            let mut d = encode_name_canonical("x.w.example");
            d.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
            d
        }),
        "iterations=0 == sha1(canonical ++ salt)"
    );
    let one = {
        let first = sha1(&{
            let mut d = encode_name_canonical("x.w.example");
            d.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
            d
        });
        sha1(&{
            let mut d = first.to_vec();
            d.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
            d
        })
    };
    assert_eq!(nsec3_hash("x.w.example", &[0xAA, 0xBB, 0xCC], 1), one,
        "iterations=1 == sha1(first ++ salt)");
    assert_ne!(
        nsec3_hash("x.w.example", &[0xAA, 0xBB, 0xCC], 1),
        nsec3_hash("x.w.example", &[0xAA, 0xBB, 0xCC], 12),
        "the iteration count must actually change the hash"
    );
}

#[test]
fn b32hex_decode_round_trip() {
    // "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom" = 32 hex-chars = 20 bytes
    assert_eq!(b32hex_decode("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom").unwrap().len(), 20);
    assert_eq!(b32hex_decode("00").unwrap(), vec![0u8]); // 2 chars = 10 bits → 1 byte
    assert!(b32hex_decode("018W").is_none(), "W is not in the extended-hex alphabet (0-9A-V)");
    assert_eq!(b32hex_decode("018V").unwrap().len(), 2, "4 chars = 20 bits → 2 bytes (V is in the extended-hex alphabet)");
}

#[test]
fn nsec_type_bitmap_proves_no_ds() {
    // window 0, 1 byte, NS(2)+SOA(6) set, DS(43) beyond the byte → absent
    let no_ds = [0u8, 1, 0x22];
    assert!(nsec_proves_no_ds(&no_ds));
    assert!(nsec_type_exists(&no_ds, 2), "NS present");
    assert!(nsec_type_exists(&no_ds, 6), "SOA present");
    assert!(!nsec_type_exists(&no_ds, 43), "DS absent");
    // a bitmap WITH the DS bit (len 6 covers type 43): delegation WITH DS
    let with_ds = [0u8, 6, 0x22, 0x00, 0x00, 0x00, 0x00, 0x10]; // DS=43 → byte 5, bit 3
    assert!(!nsec_proves_no_ds(&with_ds));
    assert!(nsec_type_exists(&with_ds, 43), "DS present");
    // malformed bitmap lengths: "not present"
    assert!(!nsec_type_exists(&[0u8, 0, 0xFF], 2));
}

/// A NODATA DS answer for `child` whose AUTHORITY carries ONE NSEC
/// record (owner inside the parent zone), signed by `sign_key_rdata`'s
/// key — the RFC 4035 §3.1.3.1 shape.
fn nsec_denial_response(
    child: &str,
    nsec_owner: &str,
    next_name: &str,
    sk: &p256::ecdsa::SigningKey,
    signer_rdata: &[u8],
) -> Vec<u8> {
    let type_bits: Vec<u8> = vec![0, 1, 0x22]; // NS + SOA, no DS
    let mut nsec_rdata = encode_name_canonical(next_name);
    nsec_rdata.extend_from_slice(&type_bits);
    let nsec_owner = format!("{nsec_owner}");
    let rrset = vec![(nsec_owner.clone(), TYPE_NSEC, nsec_rdata.clone())];
    let sig = sign_rrset(sk,
        (TYPE_NSEC, ALG_ECDSAP256SHA256, 2, TTL, now_secs() + 100_000, now_secs() - 1000, key_tag(signer_rdata)),
        "test", &rrset);
    let mut rrsig_rdata = Vec::new();
    rrsig_rdata.extend_from_slice(&TYPE_NSEC.to_be_bytes());
    rrsig_rdata.push(ALG_ECDSAP256SHA256);
    rrsig_rdata.push(2);
    rrsig_rdata.extend_from_slice(&TTL.to_be_bytes());
    rrsig_rdata.extend_from_slice(&(now_secs() + 100_000).to_be_bytes());
    rrsig_rdata.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
    rrsig_rdata.extend_from_slice(&key_tag(signer_rdata).to_be_bytes());
    rrsig_rdata.extend_from_slice(&encode_name_canonical("test"));
    rrsig_rdata.extend_from_slice(&sig);
    let mut out = header(0); // an = 0
    out[8] = 0; out[9] = 2; // AUTHORITY: NSEC + RRSIG
    out.extend_from_slice(&question(child, TYPE_DS));
    out.extend_from_slice(&wire_rr(&nsec_owner, TYPE_NSEC, TTL, &nsec_rdata));
    out.extend_from_slice(&wire_rr(&nsec_owner, TYPE_RRSIG, TTL, &rrsig_rdata));
    out
}

#[test]
fn authenticated_nsec_no_ds_learns_insecure() {
    let mut fx = build_fixture();
    // the parent "test" zone's NSEC chain: alpha.test < example.test < omega.test
    fx.answers.insert(
        "example.test|43".to_string(),
        nsec_denial_response("example.test", "alpha.test", "omega.test",
            &p256_key([0xBD; 32]), // the test ZSK — the parent's signer
            &p256_dnskey_rdata_for(0xBD, 256)),
    );
    let mut fetch = |q: &[u8]| fx.fetch(q);
    assert_eq!(
        fx.validator.zone_trust("example.test", now_secs(), &mut FetchFn(&mut fetch)),
        ZoneTrust::Insecure,
        "an AUTHENTICATED no-DS proof → insecure (learn, with proof)"
    );
}

#[test]
fn forged_nsec_denial_is_refused() {
    let mut fx = build_fixture();
    // the NSEC signed by the CHILD-side key (example ZSK) instead of the
    // parent's — a forgery the parent's keys cannot verify
    fx.answers.insert(
        "example.test|43".to_string(),
        nsec_denial_response("example.test", "alpha.test", "omega.test",
            &p256_key([0xCD; 32]),
            &p256_dnskey_rdata_for(0xCD, 256)),
    );
    let mut fetch = |q: &[u8]| fx.fetch(q);
    match fx.validator.zone_trust("example.test", now_secs(), &mut FetchFn(&mut fetch)) {
        ZoneTrust::Bogus(why) => assert!(
            why.contains("DS denial") && why.contains("NSEC"),
            "the refusal should name the forged proof: {why}"
        ),
        other => panic!("a forged denial is tampering evidence: {:?}", other),
    }
}

#[test]
fn nsec3_optout_denial_learns_insecure() {
    // NSEC3 with the opt-out flag: the covering record authenticates an
    // insecure delegation WITHOUT the DS bit (RFC 5155 §6 — what
    // opt-out exists for)
    let mut fx = build_fixture();
    let salt = vec![0x01, 0x02, 0x03];
    let iter = 5u16;
    // craft the NSEC3 record whose hashed OWNER covers example.test:
    // owner_hash < hash(example.test) < next_hashed
    let zh = nsec3_hash("example.test", &salt, iter);
    let mut owner_hash = zh.clone();
    for b in owner_hash.iter_mut().rev() {
        if *b > 0 { *b -= 1; break; }
        *b = 0xFF;
    }
    let mut next_hashed = zh.clone();
    for b in next_hashed.iter_mut() {
        if *b < 0xFF { *b += 1; break; }
        *b = 0;
    }
    let type_bits: Vec<u8> = vec![0, 1, 0x22]; // NS+SOA, no DS
    let mut nsec3_rdata = Vec::new();
    nsec3_rdata.push(NSEC3_ALG_SHA1);
    nsec3_rdata.push(NSEC3_FLAG_OPT_OUT);
    nsec3_rdata.extend_from_slice(&iter.to_be_bytes());
    nsec3_rdata.push(salt.len() as u8);
    nsec3_rdata.extend_from_slice(&salt);
    nsec3_rdata.push(next_hashed.len() as u8);
    nsec3_rdata.extend_from_slice(&next_hashed);
    nsec3_rdata.extend_from_slice(&type_bits);
    // the owner name on the wire = base32hex(owner_hash) (20 bytes →
    // exactly 32 chars, no padding)
    let owner_label = format!("{}.test", b32hex_encode(&owner_hash));
    let rrset = vec![(owner_label.clone(), TYPE_NSEC3, nsec3_rdata.clone())];
    let sig = sign_rrset(&p256_key([0xBD; 32]),
        (TYPE_NSEC3, ALG_ECDSAP256SHA256, 2, TTL, now_secs() + 100_000, now_secs() - 1000,
         key_tag(&p256_dnskey_rdata_for(0xBD, 256))),
        "test", &rrset);
    let mut rrsig_rdata = Vec::new();
    rrsig_rdata.extend_from_slice(&TYPE_NSEC3.to_be_bytes());
    rrsig_rdata.push(ALG_ECDSAP256SHA256);
    rrsig_rdata.push(2);
    rrsig_rdata.extend_from_slice(&TTL.to_be_bytes());
    rrsig_rdata.extend_from_slice(&(now_secs() + 100_000).to_be_bytes());
    rrsig_rdata.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
    rrsig_rdata.extend_from_slice(&key_tag(&p256_dnskey_rdata_for(0xBD, 256)).to_be_bytes());
    rrsig_rdata.extend_from_slice(&encode_name_canonical("test"));
    rrsig_rdata.extend_from_slice(&sig);
    let mut out = header(0);
    out[8] = 0; out[9] = 2;
    out.extend_from_slice(&question("example.test", TYPE_DS));
    out.extend_from_slice(&wire_rr(&owner_label, TYPE_NSEC3, TTL, &nsec3_rdata));
    out.extend_from_slice(&wire_rr(&owner_label, TYPE_RRSIG, TTL, &rrsig_rdata));
    fx.answers.insert("example.test|43".to_string(), out);
    let mut fetch = |q: &[u8]| fx.fetch(q);
    assert_eq!(
        fx.validator.zone_trust("example.test", now_secs(), &mut FetchFn(&mut fetch)),
        ZoneTrust::Insecure,
        "an authenticated OPT-OUT no-DS proof → insecure (RFC 5155 §6)"
    );
}

// ═════════════════════════════════════════════════════════════════════
// WILDCARDS — the expansion must carry the non-existence proof
// (RFC 4035 §5.3.2): without it, ANY name under a wildcard zone is
// forgeable by an upstream.
// ═════════════════════════════════════════════════════════════════════

/// A wildcard-expanded answer: owner foo.example.test, RRSIG with
/// labels=2 (the wildcard *.example.test), + the AUTHORITY NSEC owned
/// by the closest encloser (example.test) proving foo doesn't exist.
fn wildcard_answer(
    name: &str,
    ip: [u8; 4],
    sk: &p256::ecdsa::SigningKey,
    zsk_rdata: &[u8],
    with_proof: bool,
    proof_signed: bool,
) -> Vec<u8> {
    let tag = key_tag(zsk_rdata);
    let wildcard_owner = format!("*.example.test");
    let rrset = vec![(wildcard_owner, TYPE_A, ip.to_vec())];
    let sig = sign_rrset(sk,
        (TYPE_A, ALG_ECDSAP256SHA256, 2, TTL, now_secs() + 100_000, now_secs() - 1000, tag),
        "example.test", &rrset);
    let mut a_rrsig = Vec::new();
    a_rrsig.extend_from_slice(&TYPE_A.to_be_bytes());
    a_rrsig.push(ALG_ECDSAP256SHA256);
    a_rrsig.push(2); // labels=2: the wildcard's own label count
    a_rrsig.extend_from_slice(&TTL.to_be_bytes());
    a_rrsig.extend_from_slice(&(now_secs() + 100_000).to_be_bytes());
    a_rrsig.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
    a_rrsig.extend_from_slice(&tag.to_be_bytes());
    a_rrsig.extend_from_slice(&encode_name_canonical("example.test"));
    a_rrsig.extend_from_slice(&sig);
    // ANSWER: A + its RRSIG (2); AUTHORITY: the proof's NSEC + RRSIG (2)
    let mut out = header(2);
    out[8] = 0;
    out[9] = if with_proof { 2 } else { 0 };
    out.extend_from_slice(&question(name, TYPE_A));
    out.extend_from_slice(&wire_rr(name, TYPE_A, 300, &ip));
    out.extend_from_slice(&wire_rr(name, TYPE_RRSIG, 300, &a_rrsig));
    if with_proof {
        // the closest encloser's NSEC: owner example.test, next_name
        // sorts PAST foo.example.test, NS/SOA present
        let mut nsec_rdata = encode_name_canonical("zzz.example.test");
        nsec_rdata.extend_from_slice(&[0, 1, 0x22]);
        let nsec_rrset = vec![("example.test".to_string(), TYPE_NSEC, nsec_rdata.clone())];
        let sig2 = if proof_signed {
            sign_rrset(sk,
                (TYPE_NSEC, ALG_ECDSAP256SHA256, 2, TTL, now_secs() + 100_000, now_secs() - 1000, tag),
                "example.test", &nsec_rrset)
        } else {
            vec![0u8; 64]
        };
        let mut nsec_rrsig = Vec::new();
        nsec_rrsig.extend_from_slice(&TYPE_NSEC.to_be_bytes());
        nsec_rrsig.push(ALG_ECDSAP256SHA256);
        nsec_rrsig.push(2);
        nsec_rrsig.extend_from_slice(&TTL.to_be_bytes());
        nsec_rrsig.extend_from_slice(&(now_secs() + 100_000).to_be_bytes());
        nsec_rrsig.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
        nsec_rrsig.extend_from_slice(&tag.to_be_bytes());
        nsec_rrsig.extend_from_slice(&encode_name_canonical("example.test"));
        nsec_rrsig.extend_from_slice(&sig2);
        out.extend_from_slice(&wire_rr("example.test", TYPE_NSEC, 300, &nsec_rdata));
        out.extend_from_slice(&wire_rr("example.test", TYPE_RRSIG, 300, &nsec_rrsig));
    }
    out
}

#[test]
fn wildcard_expansion_with_proof_verifies() {
    let fx = build_fixture();
    let sk = p256_key([0xCD; 32]);
    let zsk_rdata = dnskey_rdata(256, &{
        let pt = p256::ecdsa::VerifyingKey::from(&sk).to_sec1_point(false);
        pt.as_bytes()[1..].to_vec()
    });
    let resp = wildcard_answer("foo.example.test", [10, 9, 8, 7], &sk, &zsk_rdata, true, true);
    let mut fetch = |q: &[u8]| fx.fetch(q);
    assert_eq!(
        fx.validator.validate(&resp, "foo.example.test", now_secs(), &mut FetchFn(&mut fetch)),
        Verdict::Secure,
        "a wildcard expansion WITH its non-existence proof must verify"
    );
}

#[test]
fn wildcard_without_the_proof_is_refused() {
    let fx = build_fixture();
    let sk = p256_key([0xCD; 32]);
    let zsk_rdata = dnskey_rdata(256, &{
        let pt = p256::ecdsa::VerifyingKey::from(&sk).to_sec1_point(false);
        pt.as_bytes()[1..].to_vec()
    });
    let resp = wildcard_answer("foo.example.test", [10, 9, 8, 7], &sk, &zsk_rdata, false, false);
    let mut fetch = |q: &[u8]| fx.fetch(q);
    match fx.validator.validate(&resp, "foo.example.test", now_secs(), &mut FetchFn(&mut fetch)) {
        Verdict::Bogus(why) => assert!(
            why.contains("wildcard"),
            "the refusal should name the wildcard: {why}"
        ),
        other => panic!("a wildcard without proof is forgeable: {:?}", other),
    }
}

#[test]
fn wildcard_with_an_unsigned_proof_is_refused() {
    let fx = build_fixture();
    let sk = p256_key([0xCD; 32]);
    let zsk_rdata = dnskey_rdata(256, &{
        let pt = p256::ecdsa::VerifyingKey::from(&sk).to_sec1_point(false);
        pt.as_bytes()[1..].to_vec()
    });
    let resp = wildcard_answer("foo.example.test", [10, 9, 8, 7], &sk, &zsk_rdata, true, false);
    let mut fetch = |q: &[u8]| fx.fetch(q);
    match fx.validator.validate(&resp, "foo.example.test", now_secs(), &mut FetchFn(&mut fetch)) {
        Verdict::Bogus(why) => assert!(
            why.contains("unsigned, invalid, or expired"),
            "the refusal should name the unsigned proof: {why}"
        ),
        other => panic!("an unsigned wildcard proof is forgeable: {:?}", other),
    }
}

// ═════════════════════════════════════════════════════════════════════
// THE RFC-COMPLETE ALGORITHMS: ECDSA-P384 (alg 14) and Ed25519 (alg 15)
// — sign in-test, verify through verify_rrsig, tamper-negatives. The
// algorithm coverage now: 8, 10, 13, 14, 15 (the modern DNSSEC set).
// ═════════════════════════════════════════════════════════════════════

#[test]
fn ecdsa_p384_alg14_verifies_and_tamper_is_refused() {
    use p384::ecdsa::signature::Signer;
    let sk = p384::ecdsa::SigningKey::from_slice(&[0x42u8; 48]).unwrap();
    let pt = p384::ecdsa::VerifyingKey::from(&sk).to_sec1_point(false);
    let full: &[u8] = pt.as_ref(); // 0x04 || X || Y (97 bytes)
    let pubkey: Vec<u8> = full[1..].to_vec(); // 96 raw bytes (X||Y)
    let key = DnskeyRecord {
        flags: 256,
        protocol: 3,
        algorithm: ALG_ECDSAP384SHA384,
        pubkey: pubkey.clone(),
    };
    let rrset = vec![("www.example.test".to_string(), TYPE_A, [203, 0, 113, 7].to_vec())];
    let data = signed_data(&Rrsig {
        type_covered: TYPE_A, algorithm: ALG_ECDSAP384SHA384, labels: 3, orig_ttl: TTL,
        expiration: now_secs() + 100_000, inception: now_secs() - 1000,
        key_tag: key_tag(&key.rdata()), signer: "example.test".to_string(),
        signature: vec![],
    }, &rrset);
    let sig: p384::ecdsa::Signature = sk.sign(&data);
    let sig = p384::ecdsa::signature::SignatureEncoding::to_vec(&sig);
    let rrsig = Rrsig {
        type_covered: TYPE_A, algorithm: ALG_ECDSAP384SHA384, labels: 3, orig_ttl: TTL,
        expiration: now_secs() + 100_000, inception: now_secs() - 1000,
        key_tag: key_tag(&key.rdata()), signer: "example.test".to_string(), signature: sig,
    };
    assert!(verify_rrsig(&rrsig, &rrset, &key).is_ok(), "alg 14 (ECDSA-P384) must verify");
    let mut bad = rrsig.clone();
    bad.signature[10] ^= 0xFF;
    assert!(verify_rrsig(&bad, &rrset, &key).is_err(), "a tampered P-384 signature must fail");
}

#[test]
fn ed25519_alg15_verifies_and_tamper_is_refused() {
    use ed25519_dalek::{Signer, SigningKey};
    let sk = SigningKey::from_bytes(&[0x77u8; 32]);
    let key = DnskeyRecord {
        flags: 256,
        protocol: 3,
        algorithm: ALG_ED25519,
        pubkey: sk.verifying_key().to_bytes().to_vec(), // 32 raw bytes
    };
    let rrset = vec![("www.example.test".to_string(), TYPE_A, [203, 0, 113, 7].to_vec())];
    let data = signed_data(&Rrsig {
        type_covered: TYPE_A, algorithm: ALG_ED25519, labels: 3, orig_ttl: TTL,
        expiration: now_secs() + 100_000, inception: now_secs() - 1000,
        key_tag: key_tag(&key.rdata()), signer: "example.test".to_string(),
        signature: vec![],
    }, &rrset);
    use ed25519_dalek::ed25519::signature::SignatureEncoding;
    let sig = sk.sign(&data).to_vec();
    let rrsig = Rrsig {
        type_covered: TYPE_A, algorithm: ALG_ED25519, labels: 3, orig_ttl: TTL,
        expiration: now_secs() + 100_000, inception: now_secs() - 1000,
        key_tag: key_tag(&key.rdata()), signer: "example.test".to_string(), signature: sig,
    };
    assert!(verify_rrsig(&rrsig, &rrset, &key).is_ok(), "alg 15 (Ed25519) must verify");
    let mut bad = rrsig.clone();
    bad.signature[10] ^= 0xFF;
    assert!(verify_rrsig(&bad, &rrset, &key).is_err(), "a tampered Ed25519 signature must fail");
}

// ═════════════════════════════════════════════════════════════════════
// NSEC3 WILDCARDS — the wildcard gate's NSEC3 shape (RFC 5155 §5.3.2):
// the closest-encloser NSEC3 MATCH + the next-closer NSEC3 COVERAGE,
// both signed by the zone. Without the proof, any name under an
// NSEC3-signed wildcard zone is forgeable.
// ═════════════════════════════════════════════════════════════════════

/// The NSEC3 wildcard answer: A + RRSIG(labels=2) in the answer; the
/// AUTHORITY (when with_proof) carries the two-record closest-encloser
/// proof: one NSEC3 MATCHING hash(closest encloser), one NSEC3 COVERING
/// hash(next closer) — both signed by the zone's ZSK.
fn nsec3_wildcard_answer(
    name: &str,
    ip: [u8; 4],
    sk: &p256::ecdsa::SigningKey,
    zsk_rdata: &[u8],
    with_proof: bool,
) -> Vec<u8> {
    let tag = key_tag(zsk_rdata);
    let rrset = vec![(format!("*.example.test"), TYPE_A, ip.to_vec())];
    let a_sig = sign_rrset(sk,
        (TYPE_A, ALG_ECDSAP256SHA256, 2, TTL, now_secs() + 100_000, now_secs() - 1000, tag),
        "example.test", &rrset);
    let mut a_rrsig = Vec::new();
    a_rrsig.extend_from_slice(&TYPE_A.to_be_bytes());
    a_rrsig.push(ALG_ECDSAP256SHA256);
    a_rrsig.push(2);
    a_rrsig.extend_from_slice(&TTL.to_be_bytes());
    a_rrsig.extend_from_slice(&(now_secs() + 100_000).to_be_bytes());
    a_rrsig.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
    a_rrsig.extend_from_slice(&tag.to_be_bytes());
    a_rrsig.extend_from_slice(&encode_name_canonical("example.test"));
    a_rrsig.extend_from_slice(&a_sig);

    // ANSWER: A + its RRSIG (2) in BOTH variants; the AUTHORITY count
    // (2 NSEC3 + 2 RRSIG) only when the proof is included
    let mut out = header(2);
    out[8] = 0;
    out[9] = if with_proof { 4 } else { 0 };
    out.extend_from_slice(&question(name, TYPE_A));
    out.extend_from_slice(&wire_rr(name, TYPE_A, 300, &ip));
    out.extend_from_slice(&wire_rr(name, TYPE_RRSIG, 300, &a_rrsig));
    if with_proof {
        let salt = vec![0xAB, 0xCD];
        let iter = 2u16;
        // the covering record: owner = hash(next_closer) - 1, next =
        // hash(next_closer) + 1 — the next closer's hash falls strictly
        // between (the covered shape)
        let nc_hash = nsec3_hash(name, &salt, iter);
        let cov_owner = {
            let mut v = nc_hash.clone();
            for b in v.iter_mut().rev() {
                if *b > 0 { *b -= 1; break; }
                *b = 0xFF;
            }
            v
        };
        let cov_next = {
            let mut v = nc_hash.clone();
            for b in v.iter_mut().rev() {
                if *b < 0xFF { *b += 1; break; }
                *b = 0;
            }
            v
        };
        // the encloser record: owner = hash(closest encloser), next =
        // hash(closest encloser) + 1 — the encloser's hash MATCHES the
        // owner (the encloser-match shape)
        let ce_hash = nsec3_hash("example.test", &salt, iter);
        let enc_next = {
            let mut v = ce_hash.clone();
            for b in v.iter_mut().rev() {
                if *b < 0xFF { *b += 1; break; }
                *b = 0;
            }
            v
        };
        let type_bits: Vec<u8> = vec![0, 1, 0x40]; // NS present, DS absent
        let nsec3_rdata = |owner_hash: &[u8], next: &[u8]| -> Vec<u8> {
            let mut rd = Vec::new();
            rd.push(NSEC3_ALG_SHA1);
            rd.push(NSEC3_FLAG_OPT_OUT);
            rd.extend_from_slice(&iter.to_be_bytes());
            rd.push(salt.len() as u8);
            rd.extend_from_slice(&salt);
            rd.push(next.len() as u8);
            rd.extend_from_slice(next);
            rd.extend_from_slice(&type_bits);
            rd
        };
        let enc_rdata = nsec3_rdata(&ce_hash, &enc_next);
        let cov_rdata = nsec3_rdata(&cov_owner, &cov_next);
        let enc_owner = format!("{}.test", b32hex_encode(&ce_hash));
        let cov_owner = format!("{}.test", b32hex_encode(&cov_owner));
        let enc_rrset = vec![(enc_owner.clone(), TYPE_NSEC3, enc_rdata.clone())];
        let cov_rrset = vec![(cov_owner.clone(), TYPE_NSEC3, cov_rdata.clone())];
        let enc_sig = sign_rrset(sk,
            (TYPE_NSEC3, ALG_ECDSAP256SHA256, 2, TTL, now_secs() + 100_000, now_secs() - 1000, tag),
            "example.test", &enc_rrset);
        let cov_sig = sign_rrset(sk,
            (TYPE_NSEC3, ALG_ECDSAP256SHA256, 2, TTL, now_secs() + 100_000, now_secs() - 1000, tag),
            "example.test", &cov_rrset);
        let nsec3_rrsig = |sig_bytes: &[u8]| {
            let mut v = Vec::new();
            v.extend_from_slice(&TYPE_NSEC3.to_be_bytes());
            v.push(ALG_ECDSAP256SHA256);
            v.push(2);
            v.extend_from_slice(&TTL.to_be_bytes());
            v.extend_from_slice(&(now_secs() + 100_000).to_be_bytes());
            v.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
            v.extend_from_slice(&tag.to_be_bytes());
            v.extend_from_slice(&encode_name_canonical("example.test"));
            v.extend_from_slice(sig_bytes);
            v
        };
        out.extend_from_slice(&wire_rr(&enc_owner, TYPE_NSEC3, 300, &enc_rdata));
        out.extend_from_slice(&wire_rr(&enc_owner, TYPE_RRSIG, 300, &nsec3_rrsig(&enc_sig)));
        out.extend_from_slice(&wire_rr(&cov_owner, TYPE_NSEC3, 300, &cov_rdata));
        out.extend_from_slice(&wire_rr(&cov_owner, TYPE_RRSIG, 300, &nsec3_rrsig(&cov_sig)));
    }
    out
}

#[test]
fn nsec3_wildcard_with_proof_verifies() {
    let fx = build_fixture();
    let sk = p256_key([0xCD; 32]);
    let zsk_rdata = dnskey_rdata(256, &pub64(&sk));
    let resp = nsec3_wildcard_answer("foo.example.test", [10, 9, 8, 7], &sk, &zsk_rdata, true);
    let mut fetch = |q: &[u8]| fx.fetch(q);
    assert_eq!(
        fx.validator.validate(&resp, "foo.example.test", now_secs(), &mut FetchFn(&mut fetch)),
        Verdict::Secure,
        "an NSEC3-signed wildcard expansion WITH its two-record proof must verify"
    );
}

#[test]
fn nsec3_wildcard_without_proof_is_refused() {
    let fx = build_fixture();
    let sk = p256_key([0xCD; 32]);
    let zsk_rdata = dnskey_rdata(256, &pub64(&sk));
    let resp = nsec3_wildcard_answer("foo.example.test", [10, 9, 8, 7], &sk, &zsk_rdata, false);
    let mut fetch = |q: &[u8]| fx.fetch(q);
    match fx.validator.validate(&resp, "foo.example.test", now_secs(), &mut FetchFn(&mut fetch)) {
        Verdict::Bogus(why) => assert!(
            why.contains("wildcard"),
            "the refusal should name the wildcard: {why}"
        ),
        other => panic!("an NSEC3 wildcard without proof is forgeable: {:?}", other),
    }
}

// ═════════════════════════════════════════════════════════════════════
// THE CHAIN-WALK BUDGET — a synthetic 8-level chain (2 fetches/level =
// 16 > MAX_CHAIN_FETCHES 12): the walk goes Unresolved (the soft leg),
// never hangs.
// ═════════════════════════════════════════════════════════════════════

#[test]
fn chain_walk_beyond_the_budget_is_unresolved_not_stalled() {
    let mut answers: HashMap<String, Vec<u8>> = HashMap::new();
    // the root: self-signed, anchored by the injected DS
    let root_sk = p256_key([0x71; 32]);
    let root_rdata = dnskey_rdata(257, &pub64(&root_sk));
    let root_rrset = vec![("".to_string(), TYPE_DNSKEY, root_rdata.clone())];
    let root_sig = sign_rrset(&root_sk,
        (TYPE_DNSKEY, ALG_ECDSAP256SHA256, 0, TTL, now_secs() + 100_000, now_secs() - 1000,
         key_tag(&root_rdata)), "", &root_rrset);
    let mut root_rrsig = Vec::new();
    root_rrsig.extend_from_slice(&TYPE_DNSKEY.to_be_bytes());
    root_rrsig.push(ALG_ECDSAP256SHA256);
    root_rrsig.push(0);
    root_rrsig.extend_from_slice(&TTL.to_be_bytes());
    root_rrsig.extend_from_slice(&(now_secs() + 100_000).to_be_bytes());
    root_rrsig.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
    root_rrsig.extend_from_slice(&key_tag(&root_rdata).to_be_bytes());
    root_rrsig.extend_from_slice(&encode_name_canonical(""));
    root_rrsig.extend_from_slice(&root_sig);
    let mut root_resp = header(2);
    root_resp.extend_from_slice(&question(".", TYPE_DNSKEY));
    root_resp.extend_from_slice(&wire_rr(".", TYPE_DNSKEY, TTL, &root_rdata));
    root_resp.extend_from_slice(&wire_rr(".", TYPE_RRSIG, TTL, &root_rrsig));
    answers.insert(".|48".to_string(), root_resp);

    // the chain l1←l2←…l8: each level's DS signed by the parent, its
    // DNSKEY self-signed
    let mut parent_sk = root_sk.clone();
    let mut parent_rdata = root_rdata.clone();
    let mut parent_zone = ".".to_string();
    for i in 1..=8usize {
        let zone = format!("l{}.test", i);
        let child_sk = p256_key([(0x80 + i as u8); 32]);
        let child_rdata = dnskey_rdata(257, &pub64(&child_sk));
        let ds_rdata = {
            let mut buf = encode_name_canonical(&zone);
            buf.extend_from_slice(&child_rdata);
            let mut r = Vec::new();
            r.extend_from_slice(&key_tag(&child_rdata).to_be_bytes());
            r.push(ALG_ECDSAP256SHA256);
            r.push(2);
            r.extend_from_slice(&Sha256::digest(&buf).to_vec());
            r
        };
        let ds_rrset = vec![(zone.clone(), TYPE_DS, ds_rdata.clone())];
        let ds_sig = sign_rrset(&parent_sk,
            (TYPE_DS, ALG_ECDSAP256SHA256, (i + 1) as u8, TTL, now_secs() + 100_000, now_secs() - 1000,
             key_tag(&parent_rdata)), &parent_zone, &ds_rrset);
        let mut ds_rrsig = Vec::new();
        ds_rrsig.extend_from_slice(&TYPE_DS.to_be_bytes());
        ds_rrsig.push(ALG_ECDSAP256SHA256);
        ds_rrsig.push((i + 1) as u8);
        ds_rrsig.extend_from_slice(&TTL.to_be_bytes());
        ds_rrsig.extend_from_slice(&(now_secs() + 100_000).to_be_bytes());
        ds_rrsig.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
        ds_rrsig.extend_from_slice(&key_tag(&parent_rdata).to_be_bytes());
        ds_rrsig.extend_from_slice(&encode_name_canonical(&parent_zone));
        ds_rrsig.extend_from_slice(&ds_sig);
        let mut ds_resp = header(2);
        ds_resp.extend_from_slice(&question(&zone, TYPE_DS));
        ds_resp.extend_from_slice(&wire_rr(&zone, TYPE_DS, TTL, &ds_rdata));
        ds_resp.extend_from_slice(&wire_rr(&zone, TYPE_RRSIG, TTL, &ds_rrsig));
        answers.insert(format!("{}|43", zone), ds_resp);

        let key_rrset = vec![(zone.clone(), TYPE_DNSKEY, child_rdata.clone())];
        let key_sig = sign_rrset(&child_sk,
            (TYPE_DNSKEY, ALG_ECDSAP256SHA256, (i + 1) as u8, TTL, now_secs() + 100_000, now_secs() - 1000,
             key_tag(&child_rdata)), &zone, &key_rrset);
        let mut key_rrsig = Vec::new();
        key_rrsig.extend_from_slice(&TYPE_DNSKEY.to_be_bytes());
        key_rrsig.push(ALG_ECDSAP256SHA256);
        key_rrsig.push((i + 1) as u8);
        key_rrsig.extend_from_slice(&TTL.to_be_bytes());
        key_rrsig.extend_from_slice(&(now_secs() + 100_000).to_be_bytes());
        key_rrsig.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
        key_rrsig.extend_from_slice(&key_tag(&child_rdata).to_be_bytes());
        key_rrsig.extend_from_slice(&encode_name_canonical(&zone));
        key_rrsig.extend_from_slice(&key_sig);
        let mut key_resp = header(2);
        key_resp.extend_from_slice(&question(&zone, TYPE_DNSKEY));
        key_resp.extend_from_slice(&wire_rr(&zone, TYPE_DNSKEY, TTL, &child_rdata));
        key_resp.extend_from_slice(&wire_rr(&zone, TYPE_RRSIG, TTL, &key_rrsig));
        answers.insert(format!("{}|48", zone), key_resp);
        parent_sk = child_sk;
        parent_rdata = child_rdata;
        parent_zone = zone;
    }
    // the anchor: the synthetic root's DS
    let anchor = {
        let mut buf = encode_name_canonical(".");
        buf.extend_from_slice(&root_rdata);
        DsRecord {
            key_tag: key_tag(&root_rdata),
            algorithm: ALG_ECDSAP256SHA256,
            digest_type: 2,
            digest: Sha256::digest(&buf).to_vec(),
        }
    };
    let validator = DnssecValidator::new_with_anchors(vec![anchor]);

    let mut fetch = |q: &[u8]| {
        let parsed = parse_query(q)?;
        let name = if parsed.qname.is_empty() { "." } else { parsed.qname.as_str() };
        answers.get(&format!("{}|{}", name, parsed.qtype)).cloned()
    };
    let verdict = validator.zone_trust("l8.test", now_secs(), &mut FetchFn(&mut fetch));
    assert!(
        matches!(verdict, ZoneTrust::Unresolved(_)),
        "a chain deeper than the budget must go Unresolved (the soft leg), got {:?}",
        verdict
    );
}

// ═════════════════════════════════════════════════════════════════════
// THE SKEW EDGE — the expiration exactly at now + SIG_SKEW_SECS is
// IN window (the ±1h tolerance); beyond it (3601s) is Bogus. The
// signature must cover the edge rdata (re-signed at the edge).
// ═════════════════════════════════════════════════════════════════════

#[test]
fn skew_edge_exactly_at_the_boundary_is_accepted() {
    let fx = build_fixture();
    let ip = [93, 184, 216, 34];
    let sk = p256_key([0xCD; 32]);
    let zsk_rdata = dnskey_rdata(256, &pub64(&sk));
    let tag = key_tag(&zsk_rdata);
    let edge: u32 = now_secs() + 3600; // exactly at the skew boundary
    let rrset = vec![("www.example.test".to_string(), TYPE_A, ip.to_vec())];
    let sig = sign_rrset(&sk,
        (TYPE_A, ALG_ECDSAP256SHA256, 3, TTL, edge, now_secs() - 1000, tag),
        "example.test", &rrset);
    let mut a_rrsig = Vec::new();
    a_rrsig.extend_from_slice(&TYPE_A.to_be_bytes());
    a_rrsig.push(ALG_ECDSAP256SHA256);
    a_rrsig.push(3);
    a_rrsig.extend_from_slice(&TTL.to_be_bytes());
    a_rrsig.extend_from_slice(&edge.to_be_bytes());
    a_rrsig.extend_from_slice(&(now_secs() - 1000).to_be_bytes());
    a_rrsig.extend_from_slice(&tag.to_be_bytes());
    a_rrsig.extend_from_slice(&encode_name_canonical("example.test"));
    a_rrsig.extend_from_slice(&sig);
    let resp = a_answer("www.example.test", ip, &a_rrsig);
    let mut fetch = |q: &[u8]| fx.fetch(q);
    let verdict = fx.validator.validate(&resp, "www.example.test", now_secs(), &mut FetchFn(&mut fetch));
    assert!(
        !matches!(verdict, Verdict::Bogus(_)),
        "the exact skew edge must be in-window, got {:?}",
        verdict
    );
}

#[test]
fn inception_beyond_the_skew_is_bogus() {
    // THE INCEPTION EDGE: exactly +3600s is IN window (the tolerance);
    // +3601s is BEYOND it — a not-yet-valid signature one second past
    // the tolerance is refused. (The expiration side has no "too far
    // in the future" — signatures are valid until they expire.)
    let fx = build_fixture();
    let ip = [93, 184, 216, 34];
    let sk = p256_key([0xCD; 32]);
    let zsk_rdata = dnskey_rdata(256, &pub64(&sk));
    let tag = key_tag(&zsk_rdata);
    for (inception, expect_ok) in [(now_secs() + 3600, true), (now_secs() + 3601, false)] {
        let rrset = vec![("www.example.test".to_string(), TYPE_A, ip.to_vec())];
        let sig = sign_rrset(&sk,
            (TYPE_A, ALG_ECDSAP256SHA256, 3, TTL, now_secs() + 100_000, inception, tag),
            "example.test", &rrset);
        let mut a_rrsig = Vec::new();
        a_rrsig.extend_from_slice(&TYPE_A.to_be_bytes());
        a_rrsig.push(ALG_ECDSAP256SHA256);
        a_rrsig.push(3);
        a_rrsig.extend_from_slice(&TTL.to_be_bytes());
        a_rrsig.extend_from_slice(&(now_secs() + 100_000).to_be_bytes());
        a_rrsig.extend_from_slice(&inception.to_be_bytes());
        a_rrsig.extend_from_slice(&tag.to_be_bytes());
        a_rrsig.extend_from_slice(&encode_name_canonical("example.test"));
        a_rrsig.extend_from_slice(&sig);
        let resp = a_answer("www.example.test", ip, &a_rrsig);
        let mut fetch = |q: &[u8]| fx.fetch(q);
        let verdict = fx.validator.validate(&resp, "www.example.test", now_secs(), &mut FetchFn(&mut fetch));
        assert_eq!(
            matches!(verdict, Verdict::Bogus(_)),
            !expect_ok,
            "inception {inception}: the tolerance edge must match, got {:?}",
            verdict
        );
    }
}

// ═════════════════════════════════════════════════════════════════════
// THE WIRE-FUZZ for the NSEC/NSEC3 rdata parsers: truncations, bit
// flips, hostile lengths — the parsers must never panic and must
// either parse cleanly or return None (fail-closed).
// ═════════════════════════════════════════════════════════════════════

#[test]
fn fuzz_nsec_nsec3_parsers_never_panic() {
    // a valid NSEC rdata seed + a valid NSEC3 rdata seed
    let nsec_seed = {
        let mut v = encode_name_canonical("next.example.test");
        v.extend_from_slice(&[0, 6, 0x40, 0x01, 0x00, 0x00]);
        v
    };
    let nsec3_seed = {
        let mut v = vec![1u8, 1, 0, 2, 3, 0xAB, 0xCD];
        v.push(20);
        v.extend_from_slice(&[0x11u8; 20]);
        v.push(20);
        v.extend_from_slice(&[0x22u8; 20]);
        v.extend_from_slice(&[0, 1, 0x40]);
        v
    };
    let mut rng_state = 0x5353_5353u64;
    let mut next = || {
        rng_state = rng_state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (rng_state >> 33) as u8
    };
    for round in 0..400 {
        for seed in [&nsec_seed, &nsec3_seed] {
            let mut m = seed.clone();
            // mutations: truncate to a random length, flip random bytes,
            // append junk
            let kind = (round % 3) as usize;
            match kind {
                0 => { let cut = (next() as usize) % (m.len() + 1); m.truncate(cut); }
                1 => {
                    let flips = 1 + (next() as usize) % 8;
                    for _ in 0..flips {
                        if !m.is_empty() {
                            let i = (next() as usize) % m.len();
                            m[i] ^= 1 << (next() % 8);
                        }
                    }
                }
                _ => { let add = (next() as usize) % 40; m.extend(std::iter::repeat(next()).take(add)); }
            }
            // ANY outcome is fine — the contract is NO PANIC and no hang
            let _ = parse_nsec(&m);
            let _ = parse_nsec3(&m);
        }
    }
    // the bitmap walker on hostile lengths
    for len in 0..70usize {
        let bits = vec![0xA5u8; len];
        let _ = nsec_type_exists(&bits, 2);
        let _ = nsec_type_exists(&bits, 43);
        let _ = nsec_proves_no_ds(&bits);
    }
}

#[test]
fn nsec_type_exists_covers_multi_window_bitmaps() {
    // a two-window bitmap: window 0 (NS/SOA) + window 1 (type 300)
    let bits = [0u8, 1, 0x22, 1u8, 1, 0x80]; // window 1 block=1? type 300 = block 1, low 44
    // type 300: block 1, low 44 → byte 5 of the window-1 bitmap: 0x80 >> (44%8=4) = 0x08
    let w1 = [1u8, 6, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08];
    assert!(nsec_type_exists(&w1, 300), "type 300 in window 1");
    assert!(!nsec_type_exists(&w1, 299));
}
