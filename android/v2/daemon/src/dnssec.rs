//! DNSSEC validation for the pair-learn path — request, verify, and
//! modulate the FIREWALL (never the served answer: the client still
//! gets the upstream's response; the whitelist gate is what DNSSEC
//! modulates).
//!
//! POLICY (v1, honest about its edges):
//!   - An answer RRset carrying RRSIGs is cryptographically verified
//!     (ECDSA-P256 alg 13, RSA/SHA-256 alg 8, RSA/SHA-512 alg 10)
//!     against a DS→DNSKEY chain that terminates at the root trust
//!     anchors (KSK-2017 + KSK-2024 — ROOT_ANCHORS). Bogus ⇒ the pair
//!     is REFUSED (fail-closed).
//!   - A signed zone (one we have validated at least once, pinned in
//!     the cache) answering WITHOUT its RRSIGs ⇒ pair refused — the
//!     strip-the-signatures downgrade is caught for every zone the
//!     validator has ever seen.
//!   - An unknown zone without RRSIGs gets ONE cached DS-chain probe:
//!     if the chain proves the zone signed ⇒ pair refused; otherwise
//!     the zone is marked insecure (negative-cached) and pairs learn
//!     as before.
//!   - Chain-unreachable / fetch failures are SOFT (learn + log):
//!     a hostile upstream can starve the DS chain, and fail-closing
//!     on that would let a network outage silence the tether. The
//!     on-device mullvad.net outage (2026-12-22) was exactly the
//!     missing soft leg escalated by a transport bug — both fixed.
//!     The residual: a fully-hostile upstream that has NEVER let a
//!     chain through can downgrade unknown zones (needs authenticated
//!     denial — NSEC/NSEC3 — which is stage 2).
//!
//! TRANSPORT: the chain queries run through upstream::query_chain —
//! UDP first, TC-truncated replies retried over TCP (RFC 7766). The
//! root DNSKEY RRset (two KSKs + the ZSK + the signature) exceeds the
//! 1232-byte EDNS payload the chain queries declare; without the TCP
//! fallback the walk saw an incomplete root key set and failed the
//! anchor check against a set that was simply not all there.
//!
//! PERFORMANCE: steady-state cost is ZERO for cached zones (hash-map
//! hit with TTL). A first-seen zone costs 2-4 extra upstream queries
//! (DS + DNSKEY per level, cached per zone with TTL) plus one ECDSA
//! (~0.1ms) or RSA-2048 (~1ms) verify per RRset — only on pair-LEARN
//! events, which are rare. The 5s×2 upstream retry window already
//! dominates any first-seen validation.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

use sha2::{Digest, Sha256};

pub const TYPE_RRSIG: u16 = 46;
pub const TYPE_DS: u16 = 43;
pub const TYPE_DNSKEY: u16 = 48;
pub const TYPE_NSEC: u16 = 47;

pub const ALG_RSASHA256: u8 = 8;
pub const ALG_RSASHA512: u8 = 10;
pub const ALG_ECDSAP256SHA256: u8 = 13;

const DNSKEY_FLAG_ZONE: u16 = 0x0100;
const DNSKEY_PROTOCOL: u8 = 3;

const CLASS_IN: u16 = 1;

/// The root zone trust anchors (IANA root-anchors.xml — fetched and
/// verified 2026-12-22): KSK-2017 (tag 20326, validFrom 2017-02-02)
/// and KSK-2024 (tag 38696, validFrom 2024-07-18). KSK-2010 (19036)
/// expired 2019 and is deliberately EXCLUDED. A match against ANY
/// anchor trusts the root — the list form is the rollover contract:
/// a new KSK = add two lines (re-verify against IANA's published
/// file). A WRONG anchor degrades gracefully: chains never validate →
/// the soft legs keep serving and the log fills with diagnostics —
/// visible, not silent, and never worse than DNSSEC-off.
pub const ROOT_ANCHORS: &[(u16, u8, [u8; 32])] = &[
    // KSK-2017 (validFrom 2017-02-02) — generated from root-anchors.xml
    (
        20326,
        ALG_RSASHA256,
        [
            0xE0, 0x6D, 0x44, 0xB8, 0x0B, 0x8F, 0x1D, 0x39,
            0xA9, 0x5C, 0x0B, 0x0D, 0x7C, 0x65, 0xD0, 0x84,
            0x58, 0xE8, 0x80, 0x40, 0x9B, 0xBC, 0x68, 0x34,
            0x57, 0x10, 0x42, 0x37, 0xC7, 0xF8, 0xEC, 0x8D,
        ],
    ),
    // KSK-2024 (validFrom 2024-07-18) — generated from root-anchors.xml
    (
        38696,
        ALG_RSASHA256,
        [
            0x68, 0x3D, 0x2D, 0x0A, 0xCB, 0x8C, 0x9B, 0x71,
            0x2A, 0x19, 0x48, 0xB2, 0x7F, 0x74, 0x12, 0x19,
            0x29, 0x8D, 0x0A, 0x45, 0x0D, 0x61, 0x2C, 0x48,
            0x3A, 0xF4, 0x44, 0xA4, 0xC0, 0xFB, 0x2B, 0x16,
        ],
    ),
];

// ── parsed DNSSEC record shapes ─────────────────────────────────────

#[derive(Debug, Clone)]
pub struct Rrsig {
    pub type_covered: u16,
    pub algorithm: u8,
    pub labels: u8,
    pub orig_ttl: u32,
    pub expiration: u32,
    pub inception: u32,
    pub key_tag: u16,
    pub signer: String,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct DsRecord {
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnskeyRecord {
    pub flags: u16,
    pub protocol: u8,
    pub algorithm: u8,
    pub pubkey: Vec<u8>,
}

impl DnskeyRecord {
    pub fn rdata(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.pubkey.len());
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.push(self.protocol);
        out.push(self.algorithm);
        out.extend_from_slice(&self.pubkey);
        out
    }
}

/// (owner name, TTL, rdata) as parsed off the wire — the raw material
/// for RRset assembly.
#[derive(Debug, Clone)]
pub struct RawRecord {
    pub owner: String,
    pub ttl: u32,
    pub rr_type: u16,
    pub rdata: Vec<u8>,
}

/// One message parsed into its sections (the walk is shared by the
/// answer-path and the chain-fetch paths).
#[derive(Debug, Default)]
pub struct ParsedMessage {
    pub answer: Vec<RawRecord>,
    pub rcode: u16,
}

/// Parse a DNS message's answer section (+ rcode). Never panics;
/// malformed input yields whatever walked cleanly (or an empty parse).
pub fn parse_message(data: &[u8]) -> ParsedMessage {
    let mut out = ParsedMessage::default();
    if data.len() < 12 {
        return out;
    }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    out.rcode = flags & 0x000F;
    let qd = u16::from_be_bytes([data[4], data[5]]) as usize;
    let an = u16::from_be_bytes([data[6], data[7]]) as usize;
    let mut offset = 12usize;
    for _ in 0..qd {
        match skip_name(data, offset) {
            Some(next) => offset = next,
            None => return out,
        }
        offset += 4;
        if offset > data.len() {
            return out;
        }
    }
    for _ in 0..an {
        let (owner, after_name) = match read_name(data, offset) {
            Some(v) => v,
            None => return out,
        };
        offset = after_name;
        if offset + 10 > data.len() {
            return out;
        }
        let rr_type = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let ttl = u32::from_be_bytes([
            data[offset + 4],
            data[offset + 5],
            data[offset + 6],
            data[offset + 7],
        ]);
        let rdlength = u16::from_be_bytes([data[offset + 8], data[offset + 9]]) as usize;
        let rdata_off = offset + 10;
        if rdata_off + rdlength > data.len() {
            return out;
        }
        out.answer.push(RawRecord {
            owner: owner.trim_end_matches('.').to_lowercase(),
            ttl,
            rr_type,
            rdata: data[rdata_off..rdata_off + rdlength].to_vec(),
        });
        offset = rdata_off + rdlength;
    }
    out
}

/// Skip a wire name (labels or compression pointers, jump-guarded);
/// returns the offset PAST the name.
fn skip_name(data: &[u8], start: usize) -> Option<usize> {
    let mut offset = start;
    let mut jumps = 0usize;
    let mut lowest = start; // pointers must point strictly BACKWARD
    loop {
        if offset >= data.len() {
            return None;
        }
        let len = data[offset];
        if len & 0xC0 == 0xC0 {
            if offset + 2 > data.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | data[offset + 1] as usize;
            if ptr >= lowest || jumps > 32 {
                return None;
            }
            jumps += 1;
            offset = ptr;
        } else if len == 0 {
            return Some(offset + 1);
        } else {
            lowest = lowest.min(offset);
            offset += 1 + len as usize;
        }
    }
}

/// Read a wire name as (text, offset-PAST-the-name), pointer-aware:
/// the end is the position after the FIRST terminator in the ORIGINAL
/// stream (the 2-byte pointer itself for pointer-terminated names).
/// Labels are lowercased (canonical-form comparisons downstream).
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
        labels.push(
            String::from_utf8_lossy(&data[offset + 1..offset + 1 + length as usize])
                .to_lowercase(),
        );
        offset += 1 + length as usize;
    }
    Some((labels.join("."), end?))
}

// ── record rdata parsers (each returns None on shape violations) ────

pub fn parse_rrsig(rdata: &[u8]) -> Option<Rrsig> {
    // signer is a VARIABLE-length name: 18 fixed bytes then the name
    if rdata.len() < 19 {
        return None;
    }
    let type_covered = u16::from_be_bytes([rdata[0], rdata[1]]);
    let algorithm = rdata[2];
    let labels = rdata[3];
    let orig_ttl = u32::from_be_bytes([rdata[4], rdata[5], rdata[6], rdata[7]]);
    let expiration = u32::from_be_bytes([rdata[8], rdata[9], rdata[10], rdata[11]]);
    let inception = u32::from_be_bytes([rdata[12], rdata[13], rdata[14], rdata[15]]);
    let key_tag = u16::from_be_bytes([rdata[16], rdata[17]]);
    // signer name in rdata is UNCOMPRESSED (RFC 4034 §3.1.7) — plain labels
    let mut offset = 18usize;
    let mut labels_v: Vec<String> = Vec::new();
    loop {
        if offset >= rdata.len() {
            return None;
        }
        let len = rdata[offset] as usize;
        if len == 0 {
            offset += 1;
            break;
        }
        if len & 0xC0 != 0 {
            return None; // compression forbidden in RRSIG rdata
        }
        let end = offset + 1 + len;
        if end > rdata.len() {
            return None;
        }
        labels_v.push(String::from_utf8_lossy(&rdata[offset + 1..end]).to_lowercase());
        offset = end;
    }
    Some(Rrsig {
        type_covered,
        algorithm,
        labels,
        orig_ttl,
        expiration,
        inception,
        key_tag,
        signer: labels_v.join("."),
        signature: rdata[offset..].to_vec(),
    })
}

pub fn parse_ds(rdata: &[u8]) -> Option<DsRecord> {
    if rdata.len() < 4 {
        return None;
    }
    Some(DsRecord {
        key_tag: u16::from_be_bytes([rdata[0], rdata[1]]),
        algorithm: rdata[2],
        digest_type: rdata[3],
        digest: rdata[4..].to_vec(),
    })
}

pub fn parse_dnskey(rdata: &[u8]) -> Option<DnskeyRecord> {
    if rdata.len() < 4 {
        return None;
    }
    Some(DnskeyRecord {
        flags: u16::from_be_bytes([rdata[0], rdata[1]]),
        protocol: rdata[2],
        algorithm: rdata[3],
        pubkey: rdata[4..].to_vec(),
    })
}

/// Key tag per RFC 4034 Appendix B (over the full DNSKEY rdata) — the
/// reference C implementation's exact shape, including the masked
/// carry fold: `ac += (ac >> 16) & 0xFFFF`.
pub fn key_tag(rdata: &[u8]) -> u16 {
    let mut ac = 0u32;
    for (i, b) in rdata.iter().enumerate() {
        let add = if i % 2 == 0 {
            (*b as u32) << 8
        } else {
            *b as u32
        };
        ac = ac.wrapping_add(add);
    }
    ac = ac.wrapping_add((ac >> 16) & 0xFFFF);
    (ac & 0xFFFF) as u16
}

// ── canonical encoding (RFC 4034 §6) ────────────────────────────────

/// Canonical owner-name wire form: lowercase labels, no compression.
/// Names arriving here come from `read_name` (already lowercased) or
/// the whitelist gate; a label that would not round-trip (escapes,
/// dots) simply fails verification downstream — fail-closed.
pub fn encode_name_canonical(name: &str) -> Vec<u8> {
    let trimmed = name.trim_end_matches('.');
    let mut out = Vec::new();
    if !trimmed.is_empty() {
        for label in trimmed.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.to_lowercase().as_bytes());
        }
    }
    out.push(0);
    out
}

/// One canonical RR for the signed-data builder: canonical owner +
/// type + class + ORIGINAL TTL + rdata (names in rdata lowercased —
/// for A/AAAA rdata there are none, so rdata passes through).
fn canonical_rr(owner: &str, rr_type: u16, orig_ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut out = encode_name_canonical(owner);
    out.extend_from_slice(&rr_type.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out.extend_from_slice(&orig_ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
    out
}

/// Build the RRSIG signed-data blob (RFC 4034 §3.1.8.1): the RRSIG's
/// own rdata with the signature omitted, then the sorted deduped
/// canonical RRs of the covered RRset.
pub fn signed_data(
    rrsig: &Rrsig,
    rrset: &[(String, u16, Vec<u8>)], // (owner, rr_type, rdata)
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&rrsig.type_covered.to_be_bytes());
    out.push(rrsig.algorithm);
    out.push(rrsig.labels);
    out.extend_from_slice(&rrsig.orig_ttl.to_be_bytes());
    out.extend_from_slice(&rrsig.expiration.to_be_bytes());
    out.extend_from_slice(&rrsig.inception.to_be_bytes());
    out.extend_from_slice(&rrsig.key_tag.to_be_bytes());
    out.extend_from_slice(&encode_name_canonical(&rrsig.signer));
    let mut rrs: Vec<Vec<u8>> = rrset
        .iter()
        .map(|(owner, rr_type, rdata)| canonical_rr(owner, *rr_type, rrsig.orig_ttl, rdata))
        .collect();
    rrs.sort();
    rrs.dedup();
    for rr in rrs {
        out.extend_from_slice(&rr);
    }
    out
}

// ── cryptographic verification ──────────────────────────────────────

/// Verify one RRSIG over one RRset with one DNSKEY. Returns Err with a
/// short reason on any failure (fail-closed caller).
pub fn verify_rrsig(
    rrsig: &Rrsig,
    rrset: &[(String, u16, Vec<u8>)],
    key: &DnskeyRecord,
) -> Result<(), String> {
    if key.protocol != DNSKEY_PROTOCOL {
        return Err(format!("dnskey protocol {} != 3", key.protocol));
    }
    if key.flags & DNSKEY_FLAG_ZONE == 0 {
        return Err("dnskey lacks the zone-key flag".to_string());
    }
    if key_tag(&key.rdata()) != rrsig.key_tag {
        return Err("key tag mismatch".to_string());
    }
    if key.algorithm != rrsig.algorithm {
        return Err("key algorithm != rrsig algorithm".to_string());
    }
    let data = signed_data(rrsig, rrset);
    match rrsig.algorithm {
        ALG_ECDSAP256SHA256 => {
            if key.pubkey.len() != 64 {
                return Err(format!("p256 pubkey {} bytes != 64", key.pubkey.len()));
            }
            if rrsig.signature.len() != 64 {
                return Err(format!("p256 signature {} bytes != 64", rrsig.signature.len()));
            }
            // SEC1 uncompressed: 0x04 || X || Y — from_sec1_bytes takes
            // the tagged bytes directly (p256 0.14 / ecdsa 0.17).
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(&key.pubkey);
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                .map_err(|_| "p256 key rejected".to_string())?;
            let sig = p256::ecdsa::Signature::from_slice(&rrsig.signature)
                .map_err(|_| "p256 signature parse failed".to_string())?;
            use p256::ecdsa::signature::Verifier;
            vk.verify(&data, &sig)
                .map_err(|_| "p256 signature invalid".to_string())
        }
        ALG_RSASHA256 | ALG_RSASHA512 => {
            #[cfg(feature = "rsa4096")]
            {
                rsa_verify(rrsig, &data, key, rrsig.algorithm == ALG_RSASHA512)
            }
            #[cfg(not(feature = "rsa4096"))]
            {
                Err("RSA verification disabled in this build".to_string())
            }
        }
        other => Err(format!("unsupported DNSSEC algorithm {other}")),
    }
}

#[cfg(feature = "rsa4096")]
fn rsa_verify(rrsig: &Rrsig, data: &[u8], key: &DnskeyRecord, sha512: bool) -> Result<(), String> {
    use rsa::sha2::{Digest, Sha256, Sha512};
    use rsa::signature::hazmat::PrehashVerifier;
    // DNSKEY RSA pubkey wire (RFC 3110): [exp_len(1|3)] exp mod
    let off; // 3 for a 2-byte exp length, else 1
    let exp_len = if key.pubkey.is_empty() {
        return Err("empty rsa pubkey".to_string());
    } else if key.pubkey[0] == 0 {
        if key.pubkey.len() < 3 {
            return Err("rsa pubkey truncated (exp len)".to_string());
        }
        off = 3;
        ((key.pubkey[1] as usize) << 8) | key.pubkey[2] as usize
    } else {
        off = 1;
        key.pubkey[0] as usize
    };
    if key.pubkey.len() < off + exp_len {
        return Err("rsa pubkey truncated (exp)".to_string());
    }
    // rsa 0.10 built on crypto-bigint: BoxedUint instead of num-bigint's
    // BigUint; from_be_slice_truncated strips RFC-3110-permitted leading
    // zeros while fitting the byte length's precision.
    let e = rsa::BoxedUint::from_be_slice_truncated(
        &key.pubkey[off..off + exp_len],
        (exp_len * 8) as u32,
    );
    let n_bytes = &key.pubkey[off + exp_len..];
    let n = rsa::BoxedUint::from_be_slice_truncated(n_bytes, (n_bytes.len() * 8) as u32);
    // modulus size floor (manual bit count — no bigint trait needed)
    let nbits = match n_bytes.iter().position(|b| *b != 0) {
        Some(p) => (n_bytes.len() - p - 1) * 8 + (8 - n_bytes[p].leading_zeros() as usize),
        None => 0,
    };
    if nbits < 512 {
        return Err(format!("rsa modulus {nbits} bits < 512"));
    }
    let pub_key = rsa::PublicKey::new(n, e).map_err(|err| format!("rsa key rejected: {err}"))?;
    let sig = rsa::pkcs1v15::Signature::try_from(rrsig.signature.as_slice())
        .map_err(|_| "rsa signature parse failed".to_string())?;
    // rsa 0.10 dropped the auto-hashing Verifier — hash here, verify prehashed
    let verdict = if sha512 {
        rsa::pkcs1v15::VerifyingKey::<Sha512>::new(pub_key).verify_prehash(
            &Sha512::digest(data)[..],
            &sig,
        )
    } else {
        rsa::pkcs1v15::VerifyingKey::<Sha256>::new(pub_key).verify_prehash(
            &Sha256::digest(data)[..],
            &sig,
        )
    };
    verdict.map_err(|_| "rsa signature invalid".to_string())
}

/// DS digest check: SHA-256 over canonical owner wire ++ DNSKEY rdata.
pub fn ds_digest_matches(zone: &str, key: &DnskeyRecord, ds: &DsRecord) -> bool {
    if ds.digest_type != 2 {
        return false; // SHA-1 (type 1) and friends: unsupported → not a match
    }
    if ds.algorithm != key.algorithm {
        return false;
    }
    if ds.key_tag != key_tag(&key.rdata()) {
        return false;
    }
    let mut buf = encode_name_canonical(zone);
    buf.extend_from_slice(&key.rdata());
    let computed = Sha256::digest(&buf);
    ds.digest == computed.to_vec()
}

// ── the validator: chain resolution + caches ────────────────────────

#[derive(Debug, Clone, PartialEq)]
pub enum ZoneTrust {
    /// The zone's DNSKEY RRset verified against its DS chain. Carries
    /// the full key set (KSKs + ZSKs) for RRset verification.
    Secure(Vec<DnskeyRecord>),
    /// No DS observed (v1: unauthenticated NODATA — see the module
    /// header's residual note).
    Insecure,
    /// The chain could not be RETRIEVED (a fetch failed, the transport
    /// gave nothing) — a TRANSPORT fact, never tampering evidence.
    /// Callers treat this soft (learn + log); the cache bounds the
    /// re-probe cost.
    Unresolved(String),
    /// Positive DATA-LEVEL tampering evidence (a required signature is
    /// absent or invalid, no DNSKEY matches the DS, the root anchor
    /// mismatches a COMPLETE root key set). Fail-closed: refuse.
    Bogus(String),
}

#[derive(Clone)]
enum CachedZone {
    Secure { keys: Vec<DnskeyRecord>, until: Instant },
    Insecure { until: Instant },
    /// A chain that could not be RETRIEVED — cached SHORT (an outage
    /// or a hostile upstream must not turn every query into a re-probe:
    /// that would be an amplification DoS on our own resolver path).
    Unresolved { until: Instant },
    /// Positive tampering evidence — cached SHORT too: refusing
    /// continues without re-walking (no amplification), and a fix on
    /// the wire is picked up within the window.
    Bogus { until: Instant },
}

/// A validation verdict for one answer.
#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    /// Verified signatures — learn the pair.
    Secure,
    /// Unsigned/insecure zone — learn the pair (the pre-DNSSEC status quo).
    Insecure,
    /// Chain could not be resolved right now (fetch failure, unsupported
    /// algorithm in the chain) — learn the pair but do NOT pin the zone
    /// (soft leg: outages must not silence the tether; logged loudly).
    Unknown(String),
    /// Positive tampering evidence — REFUSE the pair.
    Bogus(String),
}

/// One upstream round trip, injected so tests can run the whole
/// validator against a fake socket server (the real daemon passes
/// `crate::upstream::query_upstream` — its verify/retry semantics).
pub type FetchFn<'a> = dyn Fn(&[u8]) -> Option<Vec<u8>> + 'a;

pub struct DnssecValidator {
    zones: Mutex<HashMap<String, CachedZone>>,
    /// The root trust anchors. Empty = the embedded IANA list
    /// (production). Tests inject synthetic anchors so a full
    /// DS→DNSKEY chain can be exercised without the real root.
    anchors_multi: Vec<DsRecord>,
}

const TTL_FLOOR: u32 = 300;
const TTL_CAP: u32 = 86_400;

impl Default for DnssecValidator {
    fn default() -> Self {
        Self::new()
    }
}

impl DnssecValidator {
    pub fn new() -> Self {
        DnssecValidator {
            zones: Mutex::new(HashMap::new()),
            anchors_multi: Vec::new(),
        }
    }

    /// Test/alternate-anchor injection: the root DNSKEY RRset is
    /// verified against THIS DS instead of the embedded IANA anchor.
    /// Not used in production (the daemon constructs `new()`).
    pub fn new_with_anchor(anchor: DsRecord) -> Self {
        Self::new_with_anchors(vec![anchor])
    }

    /// The multi-anchor form (the rollover shape: several trusted keys,
    /// the self-signature may be by ANY of them).
    pub fn new_with_anchors(anchors: Vec<DsRecord>) -> Self {
        DnssecValidator {
            zones: Mutex::new(HashMap::new()),
            anchors_multi: anchors,
        }
    }

    /// Flush every cached zone (config toggle, manual unpin).
    pub fn clear(&self) {
        self.zones.lock().unwrap().clear();
    }

    /// Shift every cached entry's expiry into the past WITHOUT dropping
    /// the entries: the next zone_trust re-resolves each zone from the
    /// wire (fresh keys, fresh verdicts). Public because the integration
    /// tests live outside this crate — and a legitimate admin escape
    /// hatch for "re-validate everything now".
    pub fn force_expire(&self) {
        let past = Instant::now() - std::time::Duration::from_secs(1);
        let mut map = self.zones.lock().unwrap();
        for cached in map.values_mut() {
            match cached {
                CachedZone::Secure { until, .. }
                | CachedZone::Insecure { until }
                | CachedZone::Unresolved { until }
                | CachedZone::Bogus { until } => *until = past,
            }
        }
    }

    fn cached(&self, zone: &str) -> Option<CachedZone> {
        let map = self.zones.lock().unwrap();
        match map.get(zone) {
            // expired entries read as absent — resolve_zone re-runs
            Some(c @ CachedZone::Secure { until, .. })
            | Some(c @ CachedZone::Insecure { until })
            | Some(c @ CachedZone::Unresolved { until })
            | Some(c @ CachedZone::Bogus { until })
                if *until > Instant::now() =>
            {
                Some(c.clone())
            }
            _ => None,
        }
    }

    fn store(&self, zone: &str, entry: CachedZone) {
        self.zones.lock().unwrap().insert(zone.to_string(), entry);
    }

    /// Validate one upstream response's A-answer for `qname`. The
    /// fetch closure performs the chain's extra upstream round trips.
    pub fn validate(
        &self,
        response: &[u8],
        qname: &str,
        now: u32,
        fetch: &mut dyn FnMut(&[u8]) -> Option<Vec<u8>>,
    ) -> Verdict {
        let msg = parse_message(response);
        if msg.rcode != 0 {
            return Verdict::Insecure; // NXDOMAIN/SERVFAIL carry no pairs anyway
        }
        let a_rrset: Vec<(String, u16, Vec<u8>)> = msg
            .answer
            .iter()
            .filter(|r| r.rr_type == crate::dns_wire::TYPE_A && r.rdata.len() == 4)
            .map(|r| (r.owner.clone(), r.rr_type, r.rdata.clone()))
            .collect();
        if a_rrset.is_empty() {
            return Verdict::Insecure; // nothing learnable
        }
        let rrsigs: Vec<Rrsig> = msg
            .answer
            .iter()
            .filter(|r| {
                r.rr_type == TYPE_RRSIG
                    && r.rdata.len() >= 2
                    && r.rdata[0..2] == crate::dns_wire::TYPE_A.to_be_bytes()
            })
            .filter_map(|r| parse_rrsig(&r.rdata))
            .collect();
        if !rrsigs.is_empty() {
            let mut last_err = String::from("no usable signature");
            for rrsig in &rrsigs {
                // time bounds: an expired or not-yet-valid signature is
                // tampering evidence (replay or clock games) — Bogus
                if now < rrsig.inception || now > rrsig.expiration {
                    return Verdict::Bogus(
                        "signature outside its validity window".to_string(),
                    );
                }
                // shape gate: the RRSIG's label count must match the
                // owner's (no wildcard support in v1)
                let owner = &a_rrset[0].0;
                let owner_labels = owner.split('.').filter(|l| !l.is_empty()).count();
                if rrsig.labels as usize != owner_labels {
                    last_err = format!(
                        "rrsig labels {} != owner labels {} (wildcards unsupported)",
                        rrsig.labels, owner_labels
                    );
                    continue;
                }
                match self.zone_trust(&rrsig.signer, now, fetch) {
                    ZoneTrust::Secure(keys) => {
                        let mut verified = false;
                        let mut why = String::from("no key matched");
                        for key in &keys {
                            match verify_rrsig(rrsig, &a_rrset, key) {
                                Ok(()) => {
                                    verified = true;
                                    break;
                                }
                                Err(e) => why = e,
                            }
                        }
                        if verified {
                            return Verdict::Secure;
                        }
                        last_err = format!("signature invalid: {why}");
                    }
                    ZoneTrust::Bogus(reason) => {
                        return Verdict::Bogus(format!("signer zone {}: {}", rrsig.signer, reason));
                    }
                    ZoneTrust::Unresolved(reason) => {
                        return Verdict::Unknown(format!(
                            "signer zone {}: {} — pair allowed (soft leg)",
                            rrsig.signer, reason
                        ));
                    }
                    ZoneTrust::Insecure => {
                        // the RRSIG's own zone resolved insecure — its
                        // signature means nothing; fall through to the
                        // unsigned path for the CLOSEST signed ancestor
                        last_err = "signer zone insecure".to_string();
                    }
                }
            }
            return Verdict::Bogus(last_err);
        }
        // NO RRSIG on the answer: is any ancestor a KNOWN signed zone?
        if let Some(zone) = self.known_signed_ancestor(qname) {
            return Verdict::Bogus(format!(
                "signed zone {zone} answered without signatures (stripped RRSIGs?)"
            ));
        }
        // First sighting: one cached DS-chain probe for the qname's
        // enclosing zones, shallowest-first until one resolves.
        let mut zone = qname.to_string();
        for _ in 0..4 {
            zone = match zone.split_once('.') {
                Some((_, rest)) if !rest.is_empty() => rest.to_string(),
                _ => break,
            };
            match self.zone_trust(&zone, now, fetch) {
                ZoneTrust::Secure(_) => {
                    return Verdict::Bogus(format!(
                        "zone {zone} is signed but the answer carries no signatures"
                    ));
                }
                ZoneTrust::Insecure => return Verdict::Insecure,
                ZoneTrust::Bogus(reason) => {
                    return Verdict::Bogus(format!(
                        "zone {zone}: {reason} — pair REFUSED (fail-closed)"
                    ));
                }
                ZoneTrust::Unresolved(reason) => {
                    return Verdict::Unknown(format!(
                        "chain for {zone}: {reason} — pair allowed (soft leg)"
                    ));
                }
            }
        }
        Verdict::Insecure
    }

    /// The longest cached ancestor of `name` that is known Secure.
    fn known_signed_ancestor(&self, name: &str) -> Option<String> {
        let map = self.zones.lock().unwrap();
        let mut zone = name;
        loop {
            zone = match zone.split_once('.') {
                Some((_, rest)) if !rest.is_empty() => rest,
                _ => return None,
            };
            if let Some(CachedZone::Secure { until, .. }) = map.get(zone) {
                if *until > Instant::now() {
                    return Some(zone.to_string());
                }
            }
        }
    }

    /// Resolve + verify the trust chain for `zone` (cached).
    pub fn zone_trust(
        &self,
        zone: &str,
        now: u32,
        fetch: &mut dyn FnMut(&[u8]) -> Option<Vec<u8>>,
    ) -> ZoneTrust {
        if let Some(cached) = self.cached(zone) {
            return match cached {
                CachedZone::Secure { keys, .. } => ZoneTrust::Secure(keys),
                CachedZone::Insecure { .. } => ZoneTrust::Insecure,
                CachedZone::Unresolved { .. } => {
                    ZoneTrust::Unresolved("chain unresolved (cached)".to_string())
                }
                CachedZone::Bogus { .. } => {
                    ZoneTrust::Bogus("chain bogus (cached)".to_string())
                }
            };
        }
        let verdict = self.resolve_zone(zone, now, fetch);
        match &verdict {
            ZoneTrust::Secure(keys) => {
                self.store(
                    zone,
                    CachedZone::Secure {
                        keys: keys.clone(),
                        until: Instant::now() + ttl_secs(3600),
                    },
                );
            }
            ZoneTrust::Insecure => {
                self.store(
                    zone,
                    CachedZone::Insecure {
                        until: Instant::now() + ttl_secs(TTL_FLOOR),
                    },
                );
            }
            // Transport failures cache as Unresolved (soft leg: the
            // caller learns, the log carries the reason).
            ZoneTrust::Unresolved(_) => {
                self.store(
                    zone,
                    CachedZone::Unresolved {
                        until: Instant::now() + ttl_secs(60),
                    },
                );
            }
            // Data-level tampering evidence caches as Bogus: refusing
            // continues without re-walk amplification.
            ZoneTrust::Bogus(_) => {
                self.store(
                    zone,
                    CachedZone::Bogus {
                        until: Instant::now() + ttl_secs(60),
                    },
                );
            }
        }
        verdict
    }

    fn resolve_zone(
        &self,
        zone: &str,
        now: u32,
        fetch: &mut dyn FnMut(&[u8]) -> Option<Vec<u8>>,
    ) -> ZoneTrust {
        if zone.is_empty() || zone == "." {
            // THE ROOT: anchor DS → DNSKEY(".") verified by digest, then
            // the root DNSKEY RRset's self-signature.
            let resp = match fetch(&build_query(".", TYPE_DNSKEY)) {
                Some(r) => r,
                None => return ZoneTrust::Unresolved("root DNSKEY fetch failed".to_string()),
            };
            let msg = parse_message(&resp);
            let keys: Vec<DnskeyRecord> = msg
                .answer
                .iter()
                .filter(|r| r.rr_type == TYPE_DNSKEY)
                .filter_map(|r| parse_dnskey(&r.rdata))
                .collect();
            // THE ANCHOR MATCH accepts ANY of the published anchors (the
            // rollover contract — see ROOT_ANCHORS); tests inject a
            // single synthetic anchor via new_with_anchor. On mismatch
            // the error names what the upstream actually SERVED (key
            // tags + algorithms): a truncated/incomplete set (a
            // transport bug), a rolled-over key (stale anchor), or a
            // hostile replacement are instantly distinguishable in the
            // log.
            let served: Vec<(u16, u8)> =
                keys.iter().map(|k| (key_tag(&k.rdata()), k.algorithm)).collect();
            let effective: Vec<(u16, u8, [u8; 32])> = if self.anchors_multi.is_empty() {
                ROOT_ANCHORS.to_vec()
            } else {
                self.anchors_multi
                    .iter()
                    .map(|ds| {
                        let mut d = [0u8; 32];
                        d.copy_from_slice(&ds.digest);
                        (ds.key_tag, ds.algorithm, d)
                    })
                    .collect()
            };
            // THE TRUSTED KEY SET — with the rollover the root carries
            // MULTIPLE anchor keys (KSK-2017 + KSK-2024) and the DNSKEY
            // RRset's self-signature may be by ANY of them. The on-device
            // mullvad refusal (2026-12-22 16:02) verified the self-sig
            // against only the FIRST anchor-matching key (KSK-2017,
            // listed first) while the root's RRSIG was made by KSK-2024:
            // "root DNSKEY self-signature invalid" on AUTHENTIC data.
            let trusted: Vec<&DnskeyRecord> = keys
                .iter()
                .filter(|k| {
                    let tag = key_tag(&k.rdata());
                    effective.iter().any(|(want_tag, want_alg, want_digest)| {
                        let ds = DsRecord {
                            key_tag: *want_tag,
                            algorithm: *want_alg,
                            digest_type: 2,
                            digest: want_digest.to_vec(),
                        };
                        k.algorithm == *want_alg
                            && tag == *want_tag
                            && ds_digest_matches(".", k, &ds)
                    })
                })
                .collect();
            if trusted.is_empty() {
                return ZoneTrust::Bogus(format!(
                    "root anchor mismatch (served root keys: tags/algs {:?})",
                    served
                ));
            }
            let rrsigs: Vec<Rrsig> = msg
                .answer
                .iter()
                .filter(|r| {
                    r.rr_type == TYPE_RRSIG
                        && r.rdata.len() >= 2
                        && r.rdata[0..2] == TYPE_DNSKEY.to_be_bytes()
                })
                .filter_map(|r| parse_rrsig(&r.rdata))
                .collect();
            let rrset: Vec<(String, u16, Vec<u8>)> = msg
                .answer
                .iter()
                .filter(|r| r.rr_type == TYPE_DNSKEY)
                .map(|r| (r.owner.clone(), r.rr_type, r.rdata.clone()))
                .collect();
            let mut last_err =
                String::from("no self-signature matched the root key set");
            for sig in &rrsigs {
                if !sig.signer.is_empty() {
                    continue;
                }
                // the signing key: the TRUSTED key whose tag matches the
                // RRSIG's (never an unanchored key — a ZSK-signed DNSKEY
                // RRset must not pass)
                for key in trusted.iter().filter(|k| key_tag(&k.rdata()) == sig.key_tag) {
                    match verify_rrsig(sig, &rrset, key) {
                        Ok(()) => return ZoneTrust::Secure(keys),
                        Err(why) => {
                            last_err = format!("key tag {}: {why}", sig.key_tag)
                        }
                    }
                }
            }
            return ZoneTrust::Bogus(format!(
                "root DNSKEY self-signature invalid ({last_err})"
            ));
        }
        // Non-root: DS for this zone (signed by the PARENT), the parent's
        // keys via recursion, then this zone's DNSKEY RRset.
        let ds_resp = match fetch(&build_query(zone, TYPE_DS)) {
            Some(r) => r,
            None => return ZoneTrust::Unresolved("DS fetch failed".to_string()),
        };
        let ds_msg = parse_message(&ds_resp);
        if ds_msg.rcode != 0 || ds_msg.answer.is_empty() {
            // no DS records → unsigned delegation (v1: unauthenticated)
            return ZoneTrust::Insecure;
        }
        let parent = match zone.split_once('.') {
            Some((_, rest)) if !rest.is_empty() => rest.to_string(),
            _ => ".".to_string(),
        };
        let parent_keys = match self.zone_trust(&parent, now, fetch) {
            ZoneTrust::Secure(k) => k,
            ZoneTrust::Insecure => return ZoneTrust::Insecure,
            ZoneTrust::Bogus(reason) => {
                return ZoneTrust::Bogus(format!("parent {parent}: {reason}"))
            }
            ZoneTrust::Unresolved(reason) => {
                return ZoneTrust::Unresolved(format!("parent {parent}: {reason}"))
            }
        };
        let ds_rrset: Vec<(String, u16, Vec<u8>)> = ds_msg
            .answer
            .iter()
            .filter(|r| r.rr_type == TYPE_DS)
            .map(|r| (r.owner.clone(), r.rr_type, r.rdata.clone()))
            .collect();
        let ds_sigs: Vec<Rrsig> = ds_msg
            .answer
            .iter()
            .filter(|r| {
                r.rr_type == TYPE_RRSIG
                    && r.rdata.len() >= 2
                    && r.rdata[0..2] == TYPE_DS.to_be_bytes()
            })
            .filter_map(|r| parse_rrsig(&r.rdata))
            .collect();
        let ds_verified = ds_sigs.iter().any(|sig| {
            ds_rrset
                .iter()
                .any(|(owner, _, _)| owner.as_str() == zone)
                && parent_keys.iter().any(|k| verify_rrsig(sig, &ds_rrset, k).is_ok())
        });        if !ds_verified {
            return ZoneTrust::Bogus("DS RRset signature invalid".to_string());
        }
        let ds_records: Vec<DsRecord> = ds_msg
            .answer
            .iter()
            .filter(|r| r.rr_type == TYPE_DS && r.owner == zone)
            .filter_map(|r| parse_ds(&r.rdata))
            .collect();
        // this zone's DNSKEY RRset + self-signature by a DS-matching KSK
        let key_resp = match fetch(&build_query(zone, TYPE_DNSKEY)) {
            Some(r) => r,
            None => return ZoneTrust::Unresolved("DNSKEY fetch failed".to_string()),
        };
        let key_msg = parse_message(&key_resp);
        let keys: Vec<DnskeyRecord> = key_msg
            .answer
            .iter()
            .filter(|r| r.rr_type == TYPE_DNSKEY && r.owner == zone)
            .filter_map(|r| parse_dnskey(&r.rdata))
            .collect();
        let ksks: Vec<&DnskeyRecord> = keys
            .iter()
            .filter(|k| ds_records.iter().any(|ds| ds_digest_matches(zone, k, ds)))
            .collect();
        if ksks.is_empty() {
            return ZoneTrust::Bogus("no DNSKEY matches the DS digest".to_string());
        }
        let key_rrset: Vec<(String, u16, Vec<u8>)> = keys
            .iter()
            .map(|k| (zone.to_string(), TYPE_DNSKEY, k.rdata()))
            .collect();
        let key_sigs: Vec<Rrsig> = key_msg
            .answer
            .iter()
            .filter(|r| {
                r.rr_type == TYPE_RRSIG
                    && r.rdata.len() >= 2
                    && r.rdata[0..2] == TYPE_DNSKEY.to_be_bytes()
                    && r.owner == zone
            })
            .filter_map(|r| parse_rrsig(&r.rdata))
            .collect();
        // time bounds: an expired or not-yet-valid signature is tampering
        for sig in &key_sigs {
            if now < sig.inception || now > sig.expiration {
                return ZoneTrust::Bogus("DNSKEY signature outside its validity window".to_string());
            }
            for ksk in &ksks {
                if verify_rrsig(sig, &key_rrset, ksk).is_ok() {
                    return ZoneTrust::Secure(keys);
                }
            }
        }
        ZoneTrust::Bogus("DNSKEY self-signature invalid".to_string())
    }
}

fn ttl_secs(secs: u32) -> std::time::Duration {
    std::time::Duration::from_secs(secs.min(TTL_CAP).max(TTL_FLOOR) as u64)
}

/// A chain query: RD set, one question, EDNS0 OPT with DO (and CD —
/// we do our OWN validation; a validating upstream's AD bit is the
/// thing being cross-checked, and CD guarantees the raw chain records
/// even where the upstream's own validation would fail).
pub fn build_query(zone: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x5353u16.to_be_bytes()); // id
    out.extend_from_slice(&0x0110u16.to_be_bytes()); // RD | CD (own validation)
    out.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    out.extend_from_slice(&0u16.to_be_bytes()); // an
    out.extend_from_slice(&0u16.to_be_bytes()); // ns
    out.extend_from_slice(&1u16.to_be_bytes()); // ar (the OPT)
    out.extend_from_slice(&crate::dns_wire::encode_name(zone).unwrap_or_else(|| vec![0]));
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    // OPT RR: root owner, type 41, class 1232 (payload), TTL flags DO
    out.extend_from_slice(&[0x00]);
    out.extend_from_slice(&41u16.to_be_bytes());
    out.extend_from_slice(&1232u16.to_be_bytes());
    out.extend_from_slice(&0x0000_8000u32.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out
}
