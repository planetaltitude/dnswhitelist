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
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Instant;

use sha2::{Digest, Sha256};

pub const TYPE_RRSIG: u16 = 46;
pub const TYPE_DS: u16 = 43;
pub const TYPE_DNSKEY: u16 = 48;
pub const TYPE_CNAME: u16 = crate::dns_wire::TYPE_CNAME;
pub const TYPE_NSEC: u16 = 47;
pub const TYPE_NS: u16 = 2;
pub const TYPE_SOA: u16 = 6;

pub const ALG_RSASHA256: u8 = 8;
pub const ALG_RSASHA512: u8 = 10;
pub const ALG_ECDSAP256SHA256: u8 = 13;
pub const ALG_ECDSAP384SHA384: u8 = 14;
pub const ALG_ED25519: u8 = 15;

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
    pub authority: Vec<RawRecord>,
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
    let ns = u16::from_be_bytes([data[8], data[9]]) as usize;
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
    let mut answer_or_authority = 0usize;
    for _ in 0..(an + ns) {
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
        // THE COMPRESSION FIX: a CNAME's rdata is a NAME, and resolvers
        // compress it to a back-pointer into the FULL message (the
        // target may already appear as an earlier record's owner — the
        // common CDN shape: the A records land before the aliasing
        // CNAME). The rdata is stored as an isolated slice, where the
        // pointer's message-relative offset points at nothing — the
        // chain walk would read a severed name, drop the record, and
        // declare a healthy CDN chain "broken". Decompress NOW, against
        // the full message, so the stored rdata is self-contained.
        let mut rdata = data[rdata_off..rdata_off + rdlength].to_vec();
        if rr_type == TYPE_CNAME {
            if let Some((target, _)) = read_name(data, rdata_off) {
                let mut rebuilt = Vec::with_capacity(target.len() + 1);
                for label in target.trim_end_matches('.').split('.') {
                    if label.is_empty() {
                        continue;
                    }
                    rebuilt.push(label.len() as u8);
                    rebuilt.extend_from_slice(label.to_lowercase().as_bytes());
                }
                rebuilt.push(0);
                rdata = rebuilt;
            }
        }
        let rec = RawRecord {
            owner: owner.trim_end_matches('.').to_lowercase(),
            ttl,
            rr_type,
            rdata,
        };
        if answer_or_authority < an {
            out.answer.push(rec);
        } else {
            out.authority.push(rec);
        }
        answer_or_authority += 1;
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
        ALG_ECDSAP384SHA384 => {
            // ECDSA-P384/SHA-384 (RFC 6605): pubkey = 96 raw bytes (X||Y),
            // signature = 96 bytes (r||s) — the p384 mirror of the P-256
            // branch (the same elliptic-curve stack, SHA-384 prehash
            // internal to VerifyingKey::verify)
            if key.pubkey.len() != 96 {
                return Err(format!("p384 pubkey {} bytes != 96", key.pubkey.len()));
            }
            if rrsig.signature.len() != 96 {
                return Err(format!("p384 signature {} bytes != 96", rrsig.signature.len()));
            }
            let mut sec1 = Vec::with_capacity(97);
            sec1.push(0x04);
            sec1.extend_from_slice(&key.pubkey);
            let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                .map_err(|_| "p384 key rejected".to_string())?;
            let sig = p384::ecdsa::Signature::from_slice(&rrsig.signature)
                .map_err(|_| "p384 signature parse failed".to_string())?;
            use p384::ecdsa::signature::Verifier;
            vk.verify(&data, &sig)
                .map_err(|_| "p384 signature invalid".to_string())
        }
        ALG_ED25519 => {
            // Ed25519 (RFC 8080): PureEdDSA — the signed data is hashed
            // by the algorithm itself (NO prehash); pubkey = 32 raw
            // bytes, signature = 64 bytes
            if key.pubkey.len() != 32 {
                return Err(format!("ed25519 pubkey {} bytes != 32", key.pubkey.len()));
            }
            if rrsig.signature.len() != 64 {
                return Err(format!("ed25519 signature {} bytes != 64", rrsig.signature.len()));
            }
            let key32: [u8; 32] = key.pubkey.clone().try_into().unwrap();
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&key32)
                .map_err(|_| "ed25519 key rejected".to_string())?;
            let sig = ed25519_dalek::Signature::from_slice(&rrsig.signature)
                .map_err(|_| "ed25519 signature parse failed".to_string())?;
            use ed25519_dalek::Verifier;
            vk.verify(&data, &sig)
                .map_err(|_| "ed25519 signature invalid".to_string())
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
    /// (the pair gate REFUSES on Unknown — the retry loop re-walks on
    /// each answer-cache expiry until the chain resolves; logged loudly).
    Unknown(String),
    /// Positive tampering evidence — REFUSE the pair.
    Bogus(String),
}

/// One upstream round trip, injected so tests can run the whole
/// validator against a fake socket server (the real daemon passes
/// THE CHAIN FETCH: the validator's upstream access. The serial
/// default works everywhere (the tests' canned tables); the daemon
/// overrides fetch_batch to exchange BOTH of a zone's chain queries
/// (DS + DNSKEY — independent questions, one round-trip) in a single
/// upstream exchange: the walk's serial dependency is parent→child,
/// never within a level.
pub trait ChainFetch {
    fn fetch(&mut self, q: &[u8]) -> Option<Vec<u8>>;
    fn fetch_batch(&mut self, qs: &[&[u8]]) -> Vec<Option<Vec<u8>>> {
        qs.iter().map(|q| self.fetch(q)).collect()
    }
}

/// The adapter: any FnMut closure becomes a ChainFetch — the tests'
/// canned-table closures stay plain closures; the call sites wrap
/// them with FetchFn(&mut closure) at the boundary.
pub struct FetchFn<F: FnMut(&[u8]) -> Option<Vec<u8>>>(pub F);
impl<F: FnMut(&[u8]) -> Option<Vec<u8>>> ChainFetch for FetchFn<F> {
    fn fetch(&mut self, q: &[u8]) -> Option<Vec<u8>> {
        (self.0)(q)
    }
}

/// The budget wrapper: every chain fetch (single or batched) consumes
/// from MAX_CHAIN_FETCHES; exhausted = None = Unresolved (the soft
/// leg). A batch consumes one slot PER QUERY — the same budget the
/// serial walk would have spent.
struct Budgeted<'a> {
    inner: &'a mut dyn ChainFetch,
    budget: u32,
    /// THE RETRY DEADLINE: a failed chain fetch is RETRIED against the
    /// upstream until this instant — "retry until sure one way or the
    /// other". Past it, None (the walk gives up; the caller answers
    /// NXDOMAIN). The budget stays the SHAPE bound (the fetch-CALL
    /// count — the hostile-chain backstop); the deadline is the TIME
    /// bound (the retry loop's).
    deadline: std::time::Instant,
}
impl ChainFetch for Budgeted<'_> {
    fn fetch(&mut self, q: &[u8]) -> Option<Vec<u8>> {
        if self.budget == 0 {
            return None;
        }
        self.budget -= 1;
        loop {
            if std::time::Instant::now() >= self.deadline {
                return None;
            }
            match self.inner.fetch(q) {
                Some(r) => return Some(r),
                None => {
                    if std::time::Instant::now() >= self.deadline {
                        return None;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
            }
        }
    }
    fn fetch_batch(&mut self, qs: &[&[u8]]) -> Vec<Option<Vec<u8>>> {
        let n = qs.len() as u32;
        if n > self.budget {
            return vec![None; qs.len()];
        }
        self.budget -= n;
        // THE RETRY RULE: an ALL-None batch is a transport failure —
        // retry until the deadline (the upstream may recover). A
        // STABLE PARTIAL result (the same Some/None pattern twice) is
        // the upstream being CONSISTENT — a genuinely absent RRset
        // (a DS-denied zone's speculative DNSKEY), not a hiccup:
        // retrying it would burn the whole deadline on a definitive
        // shape. Progress or flap → keep retrying.
        let mut prev: Option<Vec<bool>> = None;
        loop {
            if std::time::Instant::now() >= self.deadline {
                return vec![None; qs.len()];
            }
            let results = self.inner.fetch_batch(qs);
            if results.iter().all(|r| r.is_some()) {
                return results;
            }
            let pattern: Vec<bool> = results.iter().map(|r| r.is_some()).collect();
            if let Some(p) = &prev {
                if *p == pattern && !pattern.iter().all(|b| !*b) {
                    return results; // stable and not all-dead: definitive
                }
            }
            prev = Some(pattern);
            if std::time::Instant::now() >= self.deadline {
                return results;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    }
}

pub struct DnssecValidator {
    zones: Mutex<HashMap<String, CachedZone>>,
    /// The root trust anchors. Empty = the embedded IANA list
    /// (production). Tests inject synthetic anchors so a full
    /// DS→DNSKEY chain can be exercised without the real root.
    anchors_multi: Vec<DsRecord>,
    /// THE FLAKY-UPSTREAM TRACKING: per zone, how many times a
    /// KNOWN-SIGNED zone answered WITHOUT signatures (the flip). At
    /// FLAKY_FLIP_LIMIT the zone degrades to the soft posture (the
    /// unsigned answers learn, logged) — a flaky upstream (the pool
    /// inconsistently serving RRSIGs) must not make whitelisted domains
    /// permanently dead. The degrade is LOUD (the caller logs it).
    flips: Mutex<HashMap<String, u32>>,
    flaky_zones: Mutex<std::collections::HashSet<String>>,
    /// THE KNOWN-SIGNED POLICY: strict (default) = a KNOWN-SIGNED zone
    /// answering WITHOUT signatures is refused (fail-closed); soft = the
    /// unsigned answers learn (the availability posture — the strip
    /// attack on a known-signed zone would then learn the poisoned
    /// pairs). Set from the config's DNSSEC_KNOWN_SIGNED_POLICY.
    pub strict_known_signed: bool,
    /// THE RESOLUTION DEADLINE (seconds): the chain walk retries the
    /// upstream until this deadline; still unresolved → the caller
    /// sees Unknown → the daemon answers NXDOMAIN (never an answer we
    /// can't vouch for — the client can retry later, each retry
    /// re-walks fresh). 30s default.
    pub deadline_secs: u64,
    /// The degrade/flip log sink (the caller's log fn; a pure default
    /// for tests).
    pub log_flip: Arc<dyn Fn(String) + Send + Sync>,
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
            flips: Mutex::new(HashMap::new()),
            flaky_zones: Mutex::new(std::collections::HashSet::new()),
            strict_known_signed: true,
            deadline_secs: 30,
            log_flip: Arc::new(|_| {}),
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
            flips: Mutex::new(HashMap::new()),
            flaky_zones: Mutex::new(std::collections::HashSet::new()),
            strict_known_signed: true,
            deadline_secs: 30,
            log_flip: Arc::new(|_| {}),
            anchors_multi: anchors,
        }
    }

    /// Flush every cached zone (config toggle, manual unpin).
    pub fn clear(&self) {
        self.zones.lock().unwrap().clear();
    }

    /// The zone-cache occupancy (the stats sampler's table-pressure
    /// read: every VALIDATED zone is an entry — hostile clients cannot
    /// fabricate chains, so growth tracks real zones).
    pub fn zone_cache_len(&self) -> usize {
        self.zones.lock().unwrap().len()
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

    /// The chain-walk fetch budget: a full walk needs ~2 fetches per
    /// level × 4 levels; anything beyond this is a pathological (or
    /// hostile) chain — the walk gives up (the caller answers
    /// NXDOMAIN) instead of an unbounded hostile chain. The TIME bound
    /// is the resolution deadline; this is the SHAPE bound.
    pub const MAX_CHAIN_FETCHES: u32 = 12;

    /// Validate one upstream response's A-answer for `qname`. The
    /// fetch closure performs the chain's extra upstream round trips.
    pub fn validate(
        &self,
        response: &[u8],
        qname: &str,
        now: u32,
        fetch: &mut dyn ChainFetch,
    ) -> Verdict {
        // THE BUDGET: wrap the caller's fetch with the chain-walk cap —
        // every fetch (the recursion included, the closure is shared)
        // decrements it. The deadline bounds the TIME: failed fetches
        // are RETRIED until it, then None = Unresolved = the caller
        // answers NXDOMAIN. The whole validation is bounded regardless
        // of chain depth or hostile loops.
        let mut budgeted = Budgeted {
            inner: fetch,
            budget: Self::MAX_CHAIN_FETCHES,
            deadline: std::time::Instant::now()
                + std::time::Duration::from_secs(self.deadline_secs),
        };
        let fetch: &mut dyn ChainFetch = &mut budgeted;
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
        // THE CNAME CHAIN: a positive A answer that arrived via an alias
        // carries CNAME records — each link must be SIGNED by its own
        // zone and the chain must terminate at the answer's A records.
        // Unchecked, an upstream could inject "whitelisted.test CNAME
        // attacker.test" plus a properly-signed attacker.test A record
        // and the pair would learn the attacker's IP — the link is the
        // forged part. (RFC 4035 §5.3.2: every RRset in an alias chain
        // requires its own validation.)
        let cnames: Vec<(String, String)> = msg
            .answer
            .iter()
            .filter(|r| r.rr_type == TYPE_CNAME)
            .filter_map(|r| {
                read_name(&r.rdata, 0)
                    .map(|(target, _)| (r.owner.clone(), target))
            })
            .collect();
        if !cnames.is_empty() {
            let a_owner = &a_rrset[0].0;
            let mut cur = qname.to_string();
            let mut chain: Vec<(String, String)> = Vec::new();
            for _ in 0..cnames.len() {
                match cnames.iter().find(|(owner, _)| *owner == cur) {
                    Some(link) => {
                        cur = link.1.clone();
                        chain.push(link.clone());
                    }
                    None => break,
                }
            }
            if cur != *a_owner {
                return Verdict::Bogus(format!(
                    "CNAME chain breaks: {} is not the answer's owner {}",
                    cur, a_owner
                ));
            }
            // THE ZONE-BOUNDARY RULE (RFC 4035 §5.3): the chain is
            // validated while its zones are SECURE; the moment a link's
            // zone is PROVEN insecure (an authenticated no-DS denial for
            // the link's owner), everything from there on is
            // unsigned-by-design — CDN chains (github/crates ->
            // fastly.net) cross exactly such boundaries, and demanding
            // signatures inside the unsigned zone refuses AUTHENTIC
            // answers (observed live: github.com + crates.io).
            let mut insecure_crossing = false;
            for link in &chain {
                if insecure_crossing {
                    break; // beyond the boundary: unsigned by design
                }
                let link_sigs: Vec<Rrsig> = msg
                    .answer
                    .iter()
                    .filter(|r| {
                        r.rr_type == TYPE_RRSIG
                            && r.rdata.len() >= 2
                            && r.rdata[0..2] == TYPE_CNAME.to_be_bytes()
                            && r.owner == link.0
                    })
                    .filter_map(|r| parse_rrsig(&r.rdata))
                    .collect();
                if link_sigs.is_empty() {
                    // an UNSIGNED link: walk the owner's ancestor zones —
                    // the first SIGNED zone (its DS chain resolves
                    // Secure) makes the link a signed-zone member and
                    // the unsigned link a strip attack (refused); the
                    // first PROVEN-insecure zone is the boundary
                    // (everything beyond is unsigned by design); an
                    // unresolvable walk stays soft. (The naive DS probe
                    // of the link's owner cannot distinguish an in-zone
                    // name from an insecure delegation.)
                    let mut z = link.0.clone();
                    let mut walked = false;
                    loop {
                        let parent = match z.split_once('.') {
                            Some((_, rest)) if !rest.is_empty() => rest.to_string(),
                            _ => {
                                // signed space all the way up: the
                                // unsigned link is a strip attack
                                return Verdict::Bogus(format!(
                                    "CNAME link {}: unsigned in fully-signed space (strip attack?)",
                                    link.0
                                ));
                            }
                        };
                        match self.zone_trust(&parent, now, fetch) {
                            ZoneTrust::Secure(_) => {
                                return Verdict::Bogus(format!(
                                    "CNAME link {}: unsigned inside the signed zone {} (strip attack?)",
                                    link.0, parent
                                ));
                            }
                            ZoneTrust::Insecure => {
                                insecure_crossing = true;
                                break;
                            }
                            ZoneTrust::Bogus(reason) => {
                                return Verdict::Bogus(format!(
                                    "CNAME link {}: the zone {}: {}",
                                    link.0, parent, reason
                                ));
                            }
                            ZoneTrust::Unresolved(reason) => {
                                if walked {
                                    return Verdict::Unknown(format!(
                                        "CNAME link {}: {} — pair refused until the chain resolves",
                                        link.0, reason
                                    ));
                                }
                                // the FIRST ancestor unresolved: keep
                                // walking (the zone may be provable one
                                // level up)
                                z = parent;
                                walked = true;
                                continue;
                            }
                        }
                    }
                }
                let mut verified = false;
                let mut why = String::from("no signature");
                for sig in &link_sigs {
                    if !sig_in_window(sig, now) {
                        why = "signature outside its validity window".to_string();
                        continue;
                    }
                    match self.zone_trust(&sig.signer, now, fetch) {
                        ZoneTrust::Secure(keys) => {
                            let rdata = msg
                                .answer
                                .iter()
                                .find(|r| {
                                    r.rr_type == TYPE_CNAME && r.owner == link.0
                                })
                                .map(|r| r.rdata.clone())
                                .unwrap_or_default();
                            let rrset =
                                vec![(link.0.clone(), TYPE_CNAME, rdata)];
                            if keys.iter().any(|k| verify_rrsig(sig, &rrset, k).is_ok()) {
                                verified = true;
                                break;
                            }
                            why = "no key of the signer zone verified it".to_string();
                        }
                        ZoneTrust::Bogus(reason) => {
                            return Verdict::Bogus(format!(
                                "CNAME link {}: signer zone {}",
                                link.0, reason
                            ));
                        }
                        ZoneTrust::Unresolved(reason) => {
                            return Verdict::Unknown(format!(
                                "CNAME link {}: {} — pair refused until the chain resolves",
                                link.0, reason
                            ));
                        }
                        ZoneTrust::Insecure => {
                            // the signer zone is PROVEN insecure → the
                            // boundary: the rest is unsigned by design
                            insecure_crossing = true;
                            break;
                        }
                    }
                }
                if !verified && !insecure_crossing {
                    return Verdict::Bogus(format!(
                        "CNAME link {} -> {}: {}",
                        link.0, link.1, why
                    ));
                }
            }
            // the chain entered a PROVEN-insecure zone: the final A
            // records live there and are unsigned by design
            if insecure_crossing {
                return Verdict::Secure;
            }
        }
        if !rrsigs.is_empty() {
            let mut last_err = String::from("no usable signature");
            for rrsig in &rrsigs {
                // time bounds: an expired or not-yet-valid signature is
                // tampering evidence (replay or clock games) — Bogus
                if !sig_in_window(rrsig, now) {
                    return Verdict::Bogus(
                        "signature outside its validity window".to_string(),
                    );
                }
                // THE SHAPE GATE: rrsig.labels == owner labels (direct),
                // or FEWER (a wildcard expansion — the signed owner was
                // "*.zone"); MORE labels is a bogus shape (no RFC shape
                // produces it).
                let owner = &a_rrset[0].0;
                let owner_labels = owner.split('.').filter(|l| !l.is_empty()).count();
                if rrsig.labels as usize > owner_labels {
                    last_err = format!(
                        "rrsig labels {} > owner labels {} (bogus shape)",
                        rrsig.labels, owner_labels
                    );
                    continue;
                }
                let wildcard = (rrsig.labels as usize) < owner_labels;
                // the verification rrset: for a wildcard expansion the
                // signer signed the WILDCARD name — the owner in the
                // signed-data is "*." + the RRSIG's label count of labels
                let verify_rrset: Vec<(String, u16, Vec<u8>)> = if wildcard {
                    let suffix: Vec<&str> = owner
                        .split('.')
                        .skip(owner_labels - rrsig.labels as usize)
                        .collect();
                    a_rrset
                        .iter()
                        .map(|(_, t, rd)| {
                            (format!("*.{}", suffix.join(".")), *t, rd.clone())
                        })
                        .collect()
                } else {
                    a_rrset.clone()
                };
                match self.zone_trust(&rrsig.signer, now, fetch) {
                    ZoneTrust::Secure(keys) => {
                        let mut verified = false;
                        let mut why = String::from("no key matched");
                        for key in &keys {
                            match verify_rrsig(rrsig, &verify_rrset, key) {
                                Ok(()) => {
                                    verified = true;
                                    break;
                                }
                                Err(e) => why = e,
                            }
                        }
                        if verified {
                            if wildcard {
                                // THE NON-EXISTENCE PROOF: a wildcard
                                // answer MUST carry the signed evidence
                                // that the exact name doesn't exist
                                // (RFC 4035 §5.3.2 + RFC 5155) — without
                                // it, ANY name under the zone is forgeable
                                let ce = owner
                                    .split('.')
                                    .skip(owner_labels - rrsig.labels as usize)
                                    .collect::<Vec<_>>()
                                    .join(".");
                                let next_closer = owner.clone();
                                match self.wildcard_nonexistence_proof(
                                    &msg, &ce, &next_closer, now, fetch,
                                ) {
                                    Ok(()) => return Verdict::Secure,
                                    Err(reason) => {
                                        return Verdict::Bogus(format!(
                                            "wildcard {}: {}",
                                            owner, reason
                                        ))
                                    }
                                }
                            }
                            return Verdict::Secure;
                        }
                        last_err = format!("signature invalid: {why}");
                    }
                    ZoneTrust::Bogus(reason) => {
                        return Verdict::Bogus(format!("signer zone {}: {}", rrsig.signer, reason));
                    }
                    ZoneTrust::Unresolved(reason) => {
                        return Verdict::Unknown(format!(
                            "signer zone {}: {} — pair refused until the chain resolves",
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
        // NO RRSIG on the answer: the signatures would have come from
        // the ANSWER'S OWNER ZONE — the zone that actually serves the
        // name. An ANCESTOR being signed is IRRELEVANT: com's
        // signatures cover com's own data and its children's DS
        // records, NOT github.com's A records (github.com is genuinely
        // unsigned — its DS is absent; its unsigned answers are
        // expected, and com's signedness condemned them for days).
        // THE OWNER-ZONE RULE:
        //   owner cached-Secure or zone_trust Secure → the RRSIGs were
        //     STRIPPED → refuse + flip-count the owner zone (the
        //     flaky-upstream degrade applies)
        //   Insecure → the zone is genuinely unsigned → learn
        //   Unresolved → the owner's chain didn't resolve → soft leg
        //   Bogus → a forged proof around the owner zone → fail-closed
        let owner = match self.find_owner_zone(qname, fetch) {
            Some(z) => z,
            None => {
                return Verdict::Unknown(
                    "owner zone undeterminable (NS probe failed) — pair refused until the chain resolves"
                        .to_string(),
                )
            }
        };
        if self.zone_is_cached_secure(&owner) {
            return self.refuse_stripped(owner);
        }
        match self.zone_trust(&owner, now, fetch) {
            ZoneTrust::Secure(_) => self.refuse_stripped(owner),
            ZoneTrust::Insecure => Verdict::Insecure,
            ZoneTrust::Unresolved(reason) => Verdict::Unknown(format!(
                "owner zone {owner}: {reason} — pair refused until the chain resolves"
            )),
            ZoneTrust::Bogus(reason) => {
                Verdict::Bogus(format!("owner zone {owner}: {reason}"))
            }
        }
    }

    /// THE OWNER ZONE: the zone that would have signed the answer's
    /// RRSIGs — found with ONE NS probe. NS records for qname (answer
    /// or authority) mean qname is its own zone cut (github.com has
    /// its own nameservers); otherwise the authority section names the
    /// enclosing zone: an SOA's owner (the standard negative shape) or
    /// a referral's NS owner. None = undeterminable (the soft leg).
    pub fn find_owner_zone(
        &self,
        qname: &str,
        fetch: &mut dyn ChainFetch,
    ) -> Option<String> {
        let resp = fetch.fetch(&build_query(qname, TYPE_NS))?;
        let msg = parse_message(&resp);
        let name = qname.to_lowercase();
        if msg
            .answer
            .iter()
            .chain(msg.authority.iter())
            .any(|r| r.rr_type == TYPE_NS && r.owner == name)
        {
            return Some(name);
        }
        // A CNAME answer: the NS query was aliased (slack-edge.com → the
        // CDN's hostname). The owner zone is the CNAME TARGET's zone (the
        // target's NS/SOA in the same response, or the parent of the
        // target). Without this, a CDN-fronted name answered its NS query
        // with a CNAME and the probe found no NS/SOA at the queried name —
        // "owner zone undeterminable" (observed live: slack-edge.com).
        if let Some(cn) = msg
            .answer
            .iter()
            .find(|r| r.rr_type == TYPE_CNAME && r.owner == name)
        {
            if let Some((target, _)) = read_name(&cn.rdata, 0) {
                let t = target.trim_end_matches('.').to_lowercase();
                if !t.is_empty() {
                    // THE PARENT'S AUTHORITY: prefer the SAME response's
                    // authority section — the SOA/NS the parent ALREADY
                    // sent for the CNAME target (the authoritative owner
                    // zone of the target, no fresh probe needed). Only if
                    // the response carries none, recurse the probe on the
                    // target; last resort the target's parent. (The
                    // response's records are the upstream's answer to our
                    // own NS query — same trust as any answer we'd fetch
                    // ourselves; no new impersonation surface.)
                    if let Some(soa) = msg.authority.iter().find(|r| r.rr_type == TYPE_SOA) {
                        return Some(soa.owner.clone());
                    }
                    if let Some(ns) = msg
                        .authority
                        .iter()
                        .find(|r| r.rr_type == TYPE_NS && !r.owner.is_empty())
                    {
                        return Some(ns.owner.clone());
                    }
                    return match self.find_owner_zone(&t, fetch) {
                        Some(z) => Some(z),
                        None => t.split_once('.').map(|(_, r)| r.to_string()),
                    };
                }
            }
        }
        if let Some(soa) = msg.authority.iter().find(|r| r.rr_type == TYPE_SOA) {
            return Some(soa.owner.clone());
        }
        if let Some(ns) = msg
            .authority
            .iter()
            .find(|r| r.rr_type == TYPE_NS && !r.owner.is_empty())
        {
            return Some(ns.owner.clone());
        }
        None
    }

    /// Is `zone` in the cached-Secure set (a previously VERIFIED signed
    /// zone) and not expired?
    fn zone_is_cached_secure(&self, zone: &str) -> bool {
        let map = self.zones.lock().unwrap();
        matches!(
            map.get(zone),
            Some(CachedZone::Secure { until, .. }) if *until > Instant::now()
        )
    }

    /// The owner zone is signed but the answer carried no signatures:
    /// the strip response — the strict knob refuses outright; the soft
    /// posture counts the flip and degrades at FLAKY_FLIP_LIMIT (a
    /// flaky upstream must not make whitelisted domains permanently
    /// dead). LOUD either way.
    fn refuse_stripped(&self, zone: String) -> Verdict {
        if self.strict_known_signed {
            return Verdict::Bogus(format!(
                "signed zone {zone} answered without signatures (stripped RRSIGs?)"
            ));
        }
        let flips = {
            let mut map = self.flips.lock().unwrap();
            let count = map.entry(zone.clone()).or_insert(0);
            *count += 1;
            *count
        };
        if flips >= FLAKY_FLIP_LIMIT && !self.flaky_zones.lock().unwrap().contains(zone.as_str()) {
            self.flaky_zones.lock().unwrap().insert(zone.clone());
            (self.log_flip)(format!(
                "[!] DNSSEC: zone {zone} flipped signed/unsigned {flips} times — \
the upstream is inconsistently serving RRSIGs; the zone degrades to \
the soft posture (the unsigned answers learn, LOUDLY logged)"
            ));
        }
        if self.flaky_zones.lock().unwrap().contains(zone.as_str()) {
            return Verdict::Insecure;
        }
        Verdict::Bogus(format!(
            "signed zone {zone} answered without signatures (stripped RRSIGs?)"
        ))
    }

    /// Test/stats observability: how much longer the zone's cached
    /// verdict lives (None = uncached or expired).
    pub fn cached_zone_ttl_secs(&self, zone: &str) -> Option<u64> {
        let map = self.zones.lock().unwrap();
        let until = match map.get(zone) {
            Some(CachedZone::Secure { until, .. })
            | Some(CachedZone::Insecure { until })
            | Some(CachedZone::Bogus { until }) => *until,
            None => return None,
        };
        until.checked_duration_since(Instant::now()).map(|d| d.as_secs())
    }

    /// Resolve + verify the trust chain for `zone` (cached).
    pub fn zone_trust(
        &self,
        zone: &str,
        now: u32,
        fetch: &mut dyn ChainFetch,
    ) -> ZoneTrust {
        if let Some(cached) = self.cached(zone) {
            return match cached {
                CachedZone::Secure { keys, .. } => ZoneTrust::Secure(keys),
                CachedZone::Insecure { .. } => ZoneTrust::Insecure,
                CachedZone::Bogus { .. } => {
                    ZoneTrust::Bogus("chain bogus (cached)".to_string())
                }
            };
        }
        let (verdict, ttl_hint) = self.resolve_zone(zone, now, fetch);
        match &verdict {
            ZoneTrust::Secure(keys) => {
                // THE CACHE TTL FOLLOWS THE ANSWER: the DNSKEY RRset's
                // own TTL (the zone advertises how long its keys may be
                // kept) — never cached beyond what the answer itself
                // allows. 3600 remains the fallback for a TTL-less
                // answer; ttl_secs clamps to [TTL_FLOOR, TTL_CAP].
                self.store(
                    zone,
                    CachedZone::Secure {
                        keys: keys.clone(),
                        until: Instant::now() + ttl_secs(ttl_hint.unwrap_or(3600)),
                    },
                );
            }
            ZoneTrust::Insecure => {
                // the DS denial's SOA MINIMUM (RFC 2308's negative TTL)
                // — the parent's own advertisement of how long the
                // "no DS here" fact may be kept.
                self.store(
                    zone,
                    CachedZone::Insecure {
                        until: Instant::now() + ttl_secs(ttl_hint.unwrap_or(TTL_FLOOR)),
                    },
                );
            }
            // Transport failures are NOT a verdict: nothing unresolved
            // is stored — the zone stays uncached, so the next answer-
            // cache expiry RE-ATTEMPTS the walk. The retry loop is the
            // point: the upstream is asked again until the chain
            // resolves one way or the other (Secure arms the strict
            // defense, Insecure learns, Bogus refuses). The verdict the
            // caller sees is Unknown → the pair gate REFUSES: an answer
            // we don't know about doesn't open the plane.
            ZoneTrust::Unresolved(_) => {}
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
        fetch: &mut dyn ChainFetch,
    ) -> (ZoneTrust, Option<u32>) {
        if zone.is_empty() || zone == "." {
            // THE ROOT: anchor DS → DNSKEY(".") verified by digest, then
            // the root DNSKEY RRset's self-signature.
            let resp = match fetch.fetch(&build_query(".", TYPE_DNSKEY)) {
                Some(r) => r,
                None => {
                    return (
                        ZoneTrust::Unresolved("root DNSKEY fetch failed".to_string()),
                        None,
                    )
                }
            };
            let msg = parse_message(&resp);
            let keys: Vec<DnskeyRecord> = msg
                .answer
                .iter()
                .filter(|r| r.rr_type == TYPE_DNSKEY)
                .filter_map(|r| parse_dnskey(&r.rdata))
                .collect();
            let key_ttl = dnskey_rrset_ttl(&msg);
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
                return (
                    ZoneTrust::Bogus(format!(
                        "root anchor mismatch (served root keys: tags/algs {:?})",
                        served
                    )),
                    None,
                );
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
                        Ok(()) => return (ZoneTrust::Secure(keys), key_ttl),
                        Err(why) => {
                            last_err = format!("key tag {}: {why}", sig.key_tag)
                        }
                    }
                }
            }
            return (ZoneTrust::Bogus(format!(
                "root DNSKEY self-signature invalid ({last_err})"
            )), None);
        }
        // Non-root: the PARENT's keys resolve first (the denial proofs
        // for "no DS" are signed by the parent), then the DS question:
        // a signed DS RRset → secure path; NODATA/NXDOMAIN → the
        // AUTHENTICATED denial decides.
        let parent = match zone.split_once('.') {
            Some((_, rest)) if !rest.is_empty() => rest.to_string(),
            _ => ".".to_string(),
        };
        let parent_keys = match self.zone_trust(&parent, now, fetch) {
            ZoneTrust::Secure(k) => k,
            ZoneTrust::Insecure => return (ZoneTrust::Insecure, None),
            ZoneTrust::Bogus(reason) => {
                return (ZoneTrust::Bogus(format!("parent {parent}: {reason}")), None)
            }
            ZoneTrust::Unresolved(reason) => {
                return (ZoneTrust::Unresolved(format!("parent {parent}: {reason}")), None)
            }
        };
        // THE BATCHED LEVEL: the DS and the DNSKEY are independent
        // questions about the SAME zone — one upstream exchange asks
        // both (the DNSKEY is fetched speculatively; a DS-denied zone
        // wastes its slot, the same slot the serial walk would have
        // spent only on the happy path's delay instead).
        let ds_query = build_query(zone, TYPE_DS);
        let key_query = build_query(zone, TYPE_DNSKEY);
        let batch = fetch.fetch_batch(&[&ds_query, &key_query]);
        let ds_resp = match &batch[0] {
            Some(r) => r.clone(),
            None => return (ZoneTrust::Unresolved("DS fetch failed".to_string()), None),
        };
        let ds_msg = parse_message(&ds_resp);
        if ds_msg.rcode != 0 || ds_msg.answer.is_empty() {
            // NO DS RECORDS: the authenticated denial decides —
            // AuthenticatedNoDs → insecure (proven), Forged → refused,
            // NoProof → the documented residual (soft, logged as such)
            let denial_ttl = denial_soa_ttl(&ds_msg);
            return match evaluate_ds_denial(&ds_msg, zone, &parent_keys, now) {
                DenialProof::AuthenticatedNoDs => (ZoneTrust::Insecure, denial_ttl),
                DenialProof::NoProof => (ZoneTrust::Insecure, denial_ttl),
                DenialProof::Forged(reason) => (
                    ZoneTrust::Bogus(format!("DS denial for {zone}: {reason}")),
                    None,
                ),
            };
        }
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
            return (ZoneTrust::Bogus("DS RRset signature invalid".to_string()), None);
        }
        let ds_records: Vec<DsRecord> = ds_msg
            .answer
            .iter()
            .filter(|r| r.rr_type == TYPE_DS && r.owner == zone)
            .filter_map(|r| parse_ds(&r.rdata))
            .collect();
        // this zone's DNSKEY RRset + self-signature by a DS-matching KSK
        // (fetched in the SAME exchange as the DS above)
        let key_resp = match &batch[1] {
            Some(r) => r.clone(),
            None => return (ZoneTrust::Unresolved("DNSKEY fetch failed".to_string()), None),
        };
        let key_msg = parse_message(&key_resp);
        let key_ttl = dnskey_rrset_ttl(&key_msg);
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
            return (ZoneTrust::Bogus("no DNSKEY matches the DS digest".to_string()), None);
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
            if !sig_in_window(sig, now) {
                return (ZoneTrust::Bogus("DNSKEY signature outside its validity window".to_string()), None);
            }
            for ksk in &ksks {
                if verify_rrsig(sig, &key_rrset, ksk).is_ok() {
                    return (ZoneTrust::Secure(keys), key_ttl);
                }
            }
        }
        (
            ZoneTrust::Bogus("DNSKEY self-signature invalid".to_string()),
            None,
        )
    }
}

/// The minimum TTL across an answer's DNSKEY records — the Secure
/// zone-cache entry's lifetime derives from the ANSWER'S OWN TTL (the
/// zone advertises how long its keys may be kept).
fn dnskey_rrset_ttl(msg: &ParsedMessage) -> Option<u32> {
    msg.answer
        .iter()
        .filter(|r| r.rr_type == TYPE_DNSKEY)
        .map(|r| r.ttl)
        .min()
}

/// The negative TTL from a denial's authority SOA: the rdata's LAST
/// u32 is the SOA MINIMUM field (RFC 2308's negative-cache TTL) — the
/// parent advertises how long the "no DS here" fact may be kept.
fn denial_soa_ttl(msg: &ParsedMessage) -> Option<u32> {
    let soa = msg.authority.iter().find(|r| r.rr_type == TYPE_SOA)?;
    let i = soa.rdata.len().checked_sub(4)?;
    Some(u32::from_be_bytes([
        soa.rdata[i],
        soa.rdata[i + 1],
        soa.rdata[i + 2],
        soa.rdata[i + 3],
    ]))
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

// ═════════════════════════════════════════════════════════════════════
// AUTHENTICATED DENIAL — NSEC (RFC 4034/4035) and NSEC3 (RFC 5155).
// The downgrade residual's closer: a hostile upstream claiming "no DS
// for zone X" must PROVE it with a signature the parent's keys verify;
// an unauthenticated no-DS stays soft (logged as such) but a FORGED
// proof is Bogus (refused).
//
// NSEC3's name hashing is SHA-1 by spec (RFC 5155 §5) — implemented
// inline here because the build machine's crates.io path rides the
// whitelist plane this daemon protects (the unfetchable-dep lesson);
// the function is verified against the canonical RFC 5155 test vector
// AND the RFC 3174 constants. SHA-1 here hashes PUBLIC names with
// PUBLIC salts — no security property rests on it beyond spec
// conformance, which the vectors pin.
// ═════════════════════════════════════════════════════════════════════

pub const TYPE_NSEC3: u16 = 50;
pub const NSEC3_FLAG_OPT_OUT: u8 = 0x01;
pub const NSEC3_ALG_SHA1: u8 = 1;

/// THE FLAKY-FLIP LIMIT: a known-signed zone flipping this many times
/// degrades to the soft posture (the unsigned answers learn). 3 flips
/// = a pattern, not a one-off.
pub const FLAKY_FLIP_LIMIT: u32 = 3;

/// THE CLOCK-SKEW TOLERANCE (RFC 6781 §5.2 convention): validators
/// accept signatures whose inception/expiration windows are off by a
/// small margin — client and server clocks disagree in both
/// directions, and a strict-equality window rejects authentic
/// signatures for an hour on each side. ±1 hour.
pub const SIG_SKEW_SECS: u32 = 3600;

/// The validity-window check WITH skew: `now` within
/// [inception - skew, expiration + skew].
fn sig_in_window(sig: &Rrsig, now: u32) -> bool {
    now + SIG_SKEW_SECS >= sig.inception && now <= sig.expiration + SIG_SKEW_SECS
}

/// Inline SHA-1 (RFC 3174) — NSEC3's mandated hash. Verified against
/// the RFC 3174 constants and the RFC 5155 test vector below.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, wv) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wv);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, wv) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&wv.to_be_bytes());
    }
    out
}

/// The NSEC3 hashed owner value (RFC 5155 §5): SHA-1(canonical(name)
/// ++ salt), then `iterations` rounds of SHA-1(prev ++ salt). The RAW
/// hash bytes — comparisons are byte-wise (the wire owner is the
/// base32hex of this and is never parsed back).
pub fn nsec3_hash(name: &str, salt: &[u8], iterations: u16) -> Vec<u8> {
    let mut h = encode_name_canonical(name);
    h.extend_from_slice(salt);
    let mut digest = sha1(&h).to_vec();
    for _ in 0..iterations {
        let mut next = digest.clone();
        next.extend_from_slice(salt);
        digest = sha1(&next).to_vec();
    }
    digest
}

/// An NSEC record: the NEXT name in canonical order + the type bitmap.
#[derive(Debug, Clone, PartialEq)]
pub struct NsecRecord {
    pub next_name: String,
    pub type_bits: Vec<u8>,
}

pub fn parse_nsec(rdata: &[u8]) -> Option<NsecRecord> {
    let (next_name, off) = read_name(rdata, 0)?;
    if off > rdata.len() {
        return None;
    }
    Some(NsecRecord {
        next_name,
        type_bits: rdata[off..].to_vec(),
    })
}

/// Does the NSEC/NSEC3 type bitmap say `rr_type` exists at the owner?
/// (RFC 4034 §4.1.2 window blocks: block = type >> 8, low = type & 0xFF;
/// 1-byte block number, 1-byte bitmap length, bitmap.)
pub fn nsec_type_exists(bits: &[u8], rr_type: u16) -> bool {
    let (block, low) = ((rr_type >> 8) as u8, (rr_type & 0xFF) as u8);
    let mut i = 0usize;
    while i + 2 <= bits.len() {
        let b = bits[i];
        let len = bits[i + 1] as usize;
        if len == 0 || len > 32 || i + 2 + len > bits.len() {
            return false; // malformed: "not present"
        }
        if b == block {
            let byte_i = i + 2 + (low as usize) / 8;
            return (low as usize) < len * 8 && byte_i < bits.len() && bits[byte_i] & (0x80 >> (low % 8)) != 0;
        }
        i += 2 + len;
    }
    false
}

/// An NSEC3 record: hash params + the next-hashed-owner + type bitmap.
#[derive(Debug, Clone, PartialEq)]
pub struct Nsec3Record {
    pub hash_alg: u8,
    pub flags: u8,
    pub iterations: u16,
    pub salt: Vec<u8>,
    pub next_hashed: Vec<u8>,
    pub type_bits: Vec<u8>,
}

pub fn parse_nsec3(rdata: &[u8]) -> Option<Nsec3Record> {
    if rdata.len() < 5 {
        return None;
    }
    let hash_alg = rdata[0];
    let flags = rdata[1];
    let iterations = u16::from_be_bytes([rdata[2], rdata[3]]);
    let salt_len = rdata[4] as usize;
    let mut off = 5 + salt_len;
    if off + 1 > rdata.len() {
        return None;
    }
    let next_len = rdata[off] as usize;
    off += 1;
    if off + next_len > rdata.len() {
        return None;
    }
    let next_hashed = rdata[off..off + next_len].to_vec();
    off += next_len;
    if off > rdata.len() {
        return None;
    }
    Some(Nsec3Record {
        hash_alg,
        flags,
        iterations,
        salt: rdata[5..5 + salt_len].to_vec(),
        next_hashed,
        type_bits: rdata[off.min(rdata.len())..].to_vec(),
    })
}

/// Does an NSEC/NSEC3 bitmap prove a delegation WITHOUT a DS? RFC 4035
/// §3.1.3.1 + RFC 6820: NS present AND DS absent — the delegation
/// shape, not the no-such-name shape.
pub fn nsec_proves_no_ds(bits: &[u8]) -> bool {
    nsec_type_exists(bits, 2) && !nsec_type_exists(bits, TYPE_DS)
}

/// The verdict for a DS question's denial evidence (from the AUTHORITY
/// section of the NODATA/NXDOMAIN answer, verified against the PARENT's
/// keys).
#[derive(Debug, Clone, PartialEq)]
pub enum DenialProof {
    /// Authenticated: the zone provably has no DS — an insecure
    /// delegation, proven. Pairs learn WITH proof.
    AuthenticatedNoDs,
    /// No denial records offered at all — the documented v1 residual
    /// (a hostile upstream simply omits them). Soft: learn, logged.
    NoProof,
    /// A proof was OFFERED and is FORGED (signature/shape invalid) —
    /// positive tampering evidence. Refused.
    Forged(String),
}

/// base32hex decode (RFC 4648, extended-hex alphabet 0-9A-V) — the
/// NSEC3 owner name is the base32hex of the hashed owner; the chain
/// logic needs it back as raw bytes.
pub fn b32hex_decode(s: &str) -> Option<Vec<u8>> {
    const A: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
    let mut vals = Vec::new();
    for c in s.trim_end_matches('=').bytes() {
        let upper = c.to_ascii_uppercase();
        vals.push(A.iter().position(|a| *a == upper)? as u32);
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(8) {
        let mut n: u64 = 0;
        for v in chunk {
            n = (n << 5) | *v as u64;
        }
        let bits_avail = chunk.len() * 5;
        let bytes = bits_avail / 8;
        for i in 0..bytes {
            out.push(((n >> (bits_avail as u64 - 8 * (i + 1) as u64)) & 0xFF) as u8);
        }
    }
    Some(out)
}

/// Evaluate the DS-denial evidence in a NODATA/NXDOMAIN answer for
/// `zone` (the child whose DS was asked). NSEC/NSEC3 records live in
/// the AUTHORITY section, signed by the PARENT's keys.
pub fn evaluate_ds_denial(
    ds_msg: &ParsedMessage,
    zone: &str,
    parent_keys: &[DnskeyRecord],
    now: u32,
) -> DenialProof {
    let nsecs: Vec<(String, NsecRecord)> = ds_msg
        .authority
        .iter()
        .filter(|r| r.rr_type == TYPE_NSEC)
        .filter_map(|r| parse_nsec(&r.rdata).map(|n| (r.owner.clone(), n)))
        .collect();
    let nsec3s: Vec<(String, Nsec3Record)> = ds_msg
        .authority
        .iter()
        .filter(|r| r.rr_type == TYPE_NSEC3)
        .filter_map(|r| parse_nsec3(&r.rdata).map(|n| (r.owner.clone(), n)))
        .collect();
    if nsecs.is_empty() && nsec3s.is_empty() {
        return DenialProof::NoProof;
    }
    // EVERY offered denial record must verify against the parent keys —
    // one forged record in the answer is tampering evidence. Signatures
    // outside their validity window count as not-current (refused).
    let sig_current = |sig: &Rrsig| now >= sig.inception && now <= sig.expiration;
    let denial_rrset_of = |owner: &str, rr_type: u16, rdata: &[u8]| -> Vec<(String, u16, Vec<u8>)> {
        vec![(owner.to_string(), rr_type, rdata.to_vec())]
    };
    for (owner, rec) in &nsecs {
        let sigs: Vec<Rrsig> = ds_msg
            .authority
            .iter()
            .filter(|r| {
                r.rr_type == TYPE_RRSIG
                    && r.rdata.len() >= 2
                    && r.rdata[0..2] == TYPE_NSEC.to_be_bytes()
                    && r.owner == *owner
            })
            .filter_map(|r| parse_rrsig(&r.rdata))
            .collect();
        let rrset = denial_rrset_of(owner, TYPE_NSEC, &{
            let mut rd = Vec::new();
            rd.extend_from_slice(&encode_name_canonical(&rec.next_name));
            rd.extend_from_slice(&rec.type_bits);
            rd
        });
        // the rdata as RECEIVED (owner-name bytes may differ from the
        // canonical re-encode) — verification uses the wire rdata
        let rrset_wire = denial_rrset_of(
            owner,
            TYPE_NSEC,
            ds_msg
                .authority
                .iter()
                .find(|r| r.rr_type == TYPE_NSEC && r.owner == *owner)
                .map(|r| r.rdata.as_slice())
                .unwrap_or(&[]),
        );
        if sigs.is_empty()
            || !sigs.iter().any(|sig| {
                sig_current(sig)
                    && parent_keys.iter().any(|k| verify_rrsig(sig, &rrset_wire, k).is_ok())
            })
        {
            return DenialProof::Forged(format!(
                "NSEC for {owner}: unsigned, expired, or not signed by the parent"
            ));
        }
        let _ = rrset; // the wire form is the verification input
        let _ = rec;
    }
    // NSEC3 chains: group by params (a single answer can carry several)
    let mut chains: HashMap<(u8, u8, u16, Vec<u8>), Vec<(Vec<u8>, Nsec3Record)>> = HashMap::new();
    for (owner, rec) in &nsec3s {
        // the wire owner = base32hex(hashed-owner) ++ "." ++ zone — the
        // hash label is the FIRST label
        let hash_label = owner.split('.').next().unwrap_or("");
        let owner_hash = match b32hex_decode(hash_label) {
            Some(h) => h,
            None => {
                return DenialProof::Forged(format!(
                    "NSEC3 owner {owner} is not base32hex"
                ))
            }
        };
        chains
            .entry((rec.hash_alg, rec.flags, rec.iterations, rec.salt.clone()))
            .or_default()
            .push((owner_hash, rec.clone()));
    }
    for (owner, _rec) in &nsec3s {
        let sigs: Vec<Rrsig> = ds_msg
            .authority
            .iter()
            .filter(|r| {
                r.rr_type == TYPE_RRSIG
                    && r.rdata.len() >= 2
                    && r.rdata[0..2] == TYPE_NSEC3.to_be_bytes()
                    && r.owner == *owner
            })
            .filter_map(|r| parse_rrsig(&r.rdata))
            .collect();
        let rdata_wire = ds_msg
            .authority
            .iter()
            .find(|r| r.rr_type == TYPE_NSEC3 && r.owner == *owner)
            .map(|r| r.rdata.clone())
            .unwrap_or_default();
        let rrset = denial_rrset_of(owner, TYPE_NSEC3, &rdata_wire);
        if sigs.is_empty()
            || !sigs.iter().any(|sig| {
                sig_current(sig)
                    && parent_keys.iter().any(|k| verify_rrsig(sig, &rrset, k).is_ok())
            })
        {
            return DenialProof::Forged(format!(
                "NSEC3 for {owner}: unsigned, expired, or not signed by the parent"
            ));
        }
    }
    // the proofs are AUTHENTIC — now the DS question itself
    let zone_hash = |rec: &Nsec3Record| nsec3_hash(zone, &rec.salt, rec.iterations);
    for (owner, rec) in &nsecs {
        // NSEC: two shapes prove "no DS at the delegation" —
        // (a) the NSEC's owner == zone (the delegation EXISTS, DS bit
        //     absent), or
        // (b) the NSEC COVERS zone in canonical order (owner < zone <
        //     next_name → the name doesn't exist at all)
        if !nsec_proves_no_ds(&rec.type_bits) {
            continue; // this record proves something else; another may cover
        }
        let zone_canon = encode_name_canonical(zone);
        let owner_canon = encode_name_canonical(owner);
        let next_canon = encode_name_canonical(&rec.next_name);
        if owner_canon == zone_canon || (owner_canon < zone_canon && zone_canon < next_canon) {
            return DenialProof::AuthenticatedNoDs;
        }
    }
    for group in chains.values() {
        for (_, rec) in group {
            if rec.hash_alg != NSEC3_ALG_SHA1 {
                continue; // unsupported hasher: not evidence
            }
            let zh = zone_hash(rec);
            let chain: Vec<(Vec<u8>, Nsec3Record)> = group
                .iter()
                .map(|(h, r)| (h.clone(), r.clone()))
                .collect();
            let mut covers = false;
            for (owner_hash, r) in &chain {
                if owner_hash.as_slice() == zh.as_slice() {
                    // exact match: the name EXISTS — the DS bit decides
                    if !nsec_type_exists(&r.type_bits, TYPE_DS) && nsec_type_exists(&r.type_bits, 2) {
                        return DenialProof::AuthenticatedNoDs;
                    }
                }
                // coverage: owner < zh < next (ring order)
                let prev_lt = owner_hash.as_slice() < zh.as_slice();
                let next_gt = r.next_hashed.as_slice() > zh.as_slice();
                if prev_lt && next_gt && owner_hash.as_slice() < r.next_hashed.as_slice() {
                    covers = true;
                }
            }
            // wrap-around coverage
            if !covers {
                let max_rec = chain.iter().max_by(|a, b| a.0.cmp(&b.0));
                if let Some((owner_hash, r)) = max_rec {
                    if zh.as_slice() < owner_hash.as_slice()
                        || zh.as_slice() > r.next_hashed.as_slice()
                    {
                        covers = true;
                    }
                }
            }
            if covers {
                if rec.flags & NSEC3_FLAG_OPT_OUT != 0 {
                    // opt-out: the covering record may skip the DS bit —
                    // an authenticated INSECURE delegation (weak proof,
                    // RFC 5155 §6 — exactly what opt-out exists for)
                    return DenialProof::AuthenticatedNoDs;
                }
                if nsec_proves_no_ds(&rec.type_bits) {
                    return DenialProof::AuthenticatedNoDs;
                }
                // covered but the bitmap says DS exists?? The DS answer
                // was NODATA while a covering record asserts DS — shape
                // mismatch (forged or broken upstream)
                return DenialProof::Forged(
                    "a covering NSEC3 asserts DS exists but the answer is NODATA".to_string(),
                );
            }
        }
    }
    DenialProof::NoProof
}

/// The ring-order wrap coverage: `name` is covered when it lies in the
/// last record's span (below the highest owner or above the highest
/// next) — the NSEC3 ring wraps at 0xFF….
fn zh_wrap_covers(owner: &[u8], next: &[u8], name: &[u8]) -> bool {
    name < owner || name > next
}

impl DnssecValidator {
    /// THE WILDCARD NON-EXISTENCE PROOF (RFC 4035 §5.3.2 + RFC 5155):
    /// a wildcard-expanded answer must carry, in the AUTHORITY section,
    /// signed evidence that the exact (next-closer) name does not
    /// exist — an NSEC owned by the closest encloser whose next_name
    /// sorts past the next closer, or an NSEC3 chain covering the next
    /// closer's hash — each verified against the signer zone's keys.
    /// Without this proof, ANY name under a wildcard zone is forgeable.
    fn wildcard_nonexistence_proof(
        &self,
        msg: &ParsedMessage,
        closest_encloser: &str,
        next_closer: &str,
        now: u32,
        fetch: &mut dyn ChainFetch,
    ) -> Result<(), String> {
        // the NSEC shape: authority carries an NSEC owned by the closest
        // encloser (or covering the next closer), signed by the zone
        let nsecs: Vec<(String, NsecRecord)> = msg
            .authority
            .iter()
            .filter(|r| r.rr_type == TYPE_NSEC)
            .filter_map(|r| parse_nsec(&r.rdata).map(|n| (r.owner.clone(), n)))
            .collect();
        for (owner, rec) in &nsecs {
            let owner_canon = encode_name_canonical(owner);
            let ce_canon = encode_name_canonical(closest_encloser);
            let nc_canon = encode_name_canonical(next_closer);
            let next_canon = encode_name_canonical(&rec.next_name);
            // the encloser-matching NSEC: owner == closest encloser AND
            // next_name > next closer (the next closer doesn't exist);
            // or a covering NSEC (owner < next_closer < next_name)
            let encloser_match = owner_canon == ce_canon && nc_canon < next_canon;
            let covers = owner_canon < nc_canon && nc_canon < next_canon;
            if encloser_match || covers {
                // verify the NSEC RRset against the signer zone
                let sigs: Vec<Rrsig> = msg
                    .authority
                    .iter()
                    .filter(|r| {
                        r.rr_type == TYPE_RRSIG
                            && r.rdata.len() >= 2
                            && r.rdata[0..2] == TYPE_NSEC.to_be_bytes()
                            && r.owner == *owner
                    })
                    .filter_map(|r| parse_rrsig(&r.rdata))
                    .collect();
                for sig in &sigs {
                    if !sig_in_window(sig, now) {
                        continue;
                    }
                    if sig.signer != closest_encloser {
                        continue;
                    }
                    match self.zone_trust(&sig.signer, now, fetch) {
                        ZoneTrust::Secure(keys) => {
                            let rdata = msg
                                .authority
                                .iter()
                                .find(|r| {
                                    r.rr_type == TYPE_NSEC && r.owner == *owner
                                })
                                .map(|r| r.rdata.clone())
                                .unwrap_or_default();
                            let rrset =
                                vec![(owner.clone(), TYPE_NSEC, rdata)];
                            if keys
                                .iter()
                                .any(|k| verify_rrsig(sig, &rrset, k).is_ok())
                            {
                                return Ok(());
                            }
                        }
                        _ => {}
                    }
                }
                return Err(
                    "the wildcard's NSEC proof is unsigned, invalid, or expired"
                        .to_string(),
                );
            }
        }
        // the NSEC3 shape (RFC 5155 §5.3.2): the closest-encloser proof
        // is a TWO-RECORD pairing — one NSEC3 MATCHING the closest
        // encloser's hash + one NSEC3 COVERING the next closer's hash —
        // each signed by the zone. A single record cannot be both (the
        // encloser exists; the next closer does not). The on-device
        // fixture debug made the pairing explicit.
        let nsec3s: Vec<(String, Nsec3Record)> = msg
            .authority
            .iter()
            .filter(|r| r.rr_type == TYPE_NSEC3)
            .filter_map(|r| parse_nsec3(&r.rdata).map(|n| (r.owner.clone(), n)))
            .collect();
        if !nsec3s.is_empty() {
            let ce = closest_encloser.to_string();
            let nc = next_closer.to_string();
            let mut encloser_ok = false;
            let mut cover_ok = false;
            let mut offered_unverified = false;
            let mut covered_ds_shape_err: Option<String> = None;
            for (owner, rec) in &nsec3s {
                if rec.hash_alg != NSEC3_ALG_SHA1 {
                    continue;
                }
                let hash_label = owner.split('.').next().unwrap_or("");
                let owner_hash = b32hex_decode(hash_label)
                    .ok_or_else(|| "NSEC3 owner is not base32hex".to_string())?;
                let ce_hash = nsec3_hash(&ce, &rec.salt, rec.iterations);
                let nc_hash = nsec3_hash(&nc, &rec.salt, rec.iterations);
                // the record's ROLE: matches the encloser, or covers the
                // next closer (ring order with the wrap)
                let encloser_match = owner_hash == ce_hash;
                let covered_direct = owner_hash < nc_hash
                    && nc_hash < rec.next_hashed
                    && owner_hash < rec.next_hashed;
                let covered_wrap = zh_wrap_covers(&owner_hash, &rec.next_hashed, &nc_hash);
                let covered = covered_direct || covered_wrap;
                if !encloser_match && !covered {
                    continue;
                }
                // verify THIS record's signature against the signer zone
                let sigs: Vec<Rrsig> = msg
                    .authority
                    .iter()
                    .filter(|r| {
                        r.rr_type == TYPE_RRSIG
                            && r.rdata.len() >= 2
                            && r.rdata[0..2] == TYPE_NSEC3.to_be_bytes()
                            && r.owner == *owner
                    })
                    .filter_map(|r| parse_rrsig(&r.rdata))
                    .collect();
                let rdata = msg
                    .authority
                    .iter()
                    .find(|r| r.rr_type == TYPE_NSEC3 && r.owner == *owner)
                    .map(|r| r.rdata.clone())
                    .unwrap_or_default();
                let rrset = vec![(owner.clone(), TYPE_NSEC3, rdata)];
                let mut this_ok = false;
                for sig in &sigs {
                    if !sig_in_window(sig, now) {
                        continue;
                    }
                    if sig.signer != ce {
                        continue;
                    }
                    match self.zone_trust(&sig.signer, now, fetch) {
                        ZoneTrust::Secure(keys) => {
                            if keys.iter().any(|k| verify_rrsig(sig, &rrset, k).is_ok()) {
                                this_ok = true;
                                break;
                            }
                        }
                        ZoneTrust::Bogus(reason) => {
                            return Err(format!("NSEC3 {}: signer zone {}", owner, reason));
                        }
                        _ => {}
                    }
                }
                if !this_ok {
                    offered_unverified = true;
                    continue;
                }
                if encloser_match {
                    encloser_ok = true;
                }
                if covered {
                    cover_ok = true;
                    // the covering record's bitmap asserts the SHAPE: the
                    // next closer does not exist, so DS must be ABSENT —
                    // a covering record asserting DS while the answer is
                    // NODATA is a shape mismatch (forged or broken)
                    if nsec_type_exists(&rec.type_bits, TYPE_DS) {
                        covered_ds_shape_err = Some(
                            "the covering NSEC3 asserts DS exists but the answer carries none".to_string(),
                        );
                    }
                }
            }
            if let Some(reason) = covered_ds_shape_err {
                return Err(reason);
            }
            if encloser_ok && cover_ok {
                return Ok(());
            }
            if offered_unverified {
                return Err(
                    "the wildcard's NSEC3 proof is unsigned, invalid, or expired".to_string(),
                );
            }
            return Err(
                "no NSEC3 record pair proves the wildcard expansion's non-existence".to_string(),
            );
        }
        Err(
            "the wildcard answer carries NO non-existence proof in its authority section"
                .to_string(),
        )
    }
}
