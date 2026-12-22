//! Signed handoff-file poller — the v2 IPC trust gate.
//!
//! The app writes canonical content + ECDSA P-256 signature into the
//! handoff dir (its own filesDir, mode 0600); the daemon (root) mtime-polls
//! and for each changed file: verifies the signature against the pinned
//! pubkey, enforces the monotonic version counter, applies grammar checks,
//! then swaps state atomically. Any failure = keep the previous state
//! (fail-closed semantics for the SWAP; an unpaired daemon serves empty).
//!
//! Signature format (FLOWS.md contract): the app signs
//!   version_le64 || content_bytes
//! with ECDSA P-256 (ASN.1 DER signature from AndroidKeyStore); the .sig
//! file holds base64(DER). The pubkey file holds base64(SEC1 uncompressed
//! point, 65 bytes) — AndroidKeyStore's X.509 encoding is unwrapped by the
//! app before writing; the daemon pins whatever it first sees (TOFU).

use crate::grammar;
use p256::ecdsa::{Signature, VerifyingKey};
#[cfg(feature = "rsa4096")]
use rsa::RsaPublicKey;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

/// Signature algorithms for the handoff trust root (format v2). The tag
/// is written into the pubkey file and stays pinned with the key.
/// Assume-P256-broken policy: new pairings pick the strongest supported
/// algorithm; P-256 remains verify-only for un-migrated deployments.
///
/// Ladder rationale:
/// - mldsa87: post-quantum (KeyMint 4 devices)
/// - rsa2048-pss: the ONLY RSA size StrongBox (citadel/Titan M) must
///   support per the KeyMint HAL spec ("STRONGBOX IKeyMintDevices must
///   support 2048-bit keys") — live-tested: 3072/4096 rejected with
///   UNSUPPORTED_KEY_SIZE. Keystore-native since API 23; its Rust
///   verifier (rsa 0.9, num-bigint-dig) is INDEPENDENT of the
///   crypto-bigint chain flagged by RUSTSEC-2026-0387 — unlike P-384
///   (p384 0.13 = the same crypto-bigint 0.5.5)
/// - rsa4096-pss: kept verify-capable (TEE-generated RSA-4096 keys;
///   the verifier is key-size-agnostic)
/// - ecdsa-p256: legacy devices only, warned in the pairing record
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SigAlgo {
    #[cfg(feature = "mldsa")]
    MlDsa87,
    #[cfg(feature = "rsa4096")]
    Rsa2048Pss,
    #[cfg(feature = "rsa4096")]
    Rsa4096Pss,
    EcdsaP256,
}

impl SigAlgo {
    pub fn tag(&self) -> &'static str {
        match self {
            #[cfg(feature = "mldsa")]
            SigAlgo::MlDsa87 => "mldsa87",
            #[cfg(feature = "rsa4096")]
            SigAlgo::Rsa2048Pss => "rsa2048-pss",
            #[cfg(feature = "rsa4096")]
            SigAlgo::Rsa4096Pss => "rsa4096-pss",
            SigAlgo::EcdsaP256 => "ecdsa-p256",
        }
    }
    pub fn from_tag(tag: &str) -> Option<SigAlgo> {
        match tag {
            #[cfg(feature = "mldsa")]
            "mldsa87" => Some(SigAlgo::MlDsa87),
            #[cfg(feature = "rsa4096")]
            "rsa2048-pss" => Some(SigAlgo::Rsa2048Pss),
            #[cfg(feature = "rsa4096")]
            "rsa4096-pss" => Some(SigAlgo::Rsa4096Pss),
            "ecdsa-p256" => Some(SigAlgo::EcdsaP256),
            _ => None,
        }
    }
    pub fn hardware_required_note(&self) -> &'static str {
        match self {
            #[cfg(feature = "mldsa")]
            SigAlgo::MlDsa87 => {
                "KeyMint 4+ hardware key (post-quantum, mandatory ML-DSA-87 variant)"
            }
            #[cfg(feature = "rsa4096")]
            SigAlgo::Rsa2048Pss => {
                "Keystore RSA-2048 (StrongBox-mandated size), RSASSA-PSS/SHA-384"
            }
            #[cfg(feature = "rsa4096")]
            SigAlgo::Rsa4096Pss => "Keystore RSA-4096, RSASSA-PSS/SHA-384",
            SigAlgo::EcdsaP256 => "legacy (KeyMint < 4 device): ECDSA P-256",
        }
    }
}

/// The pinned trust root: algorithm + parsed public key.
#[derive(Clone)]
pub enum PinnedKey {
    #[cfg(feature = "mldsa")]
    MlDsa87(ml_dsa::VerifyingKey<ml_dsa::MlDsa87>),
    #[cfg(feature = "rsa4096")]
    Rsa2048Pss(RsaPublicKey),
    #[cfg(feature = "rsa4096")]
    Rsa4096Pss(RsaPublicKey),
    EcdsaP256(VerifyingKey),
}

impl PinnedKey {
    /// Construct the RSA variant matching the algo (2048/4096 share the
    /// same key type; the variant only preserves the tag for algo()).
    #[cfg(feature = "rsa4096")]
    fn new_rsa(algo: SigAlgo, key: RsaPublicKey) -> Self {
        match algo {
            SigAlgo::Rsa2048Pss => PinnedKey::Rsa2048Pss(key),
            SigAlgo::Rsa4096Pss => PinnedKey::Rsa4096Pss(key),
            _ => unreachable!("new_rsa called with a non-RSA algo"),
        }
    }

    pub fn algo(&self) -> SigAlgo {
        match self {
            #[cfg(feature = "mldsa")]
            PinnedKey::MlDsa87(_) => SigAlgo::MlDsa87,
            #[cfg(feature = "rsa4096")]
            PinnedKey::Rsa2048Pss(_) => SigAlgo::Rsa2048Pss,
            #[cfg(feature = "rsa4096")]
            PinnedKey::Rsa4096Pss(_) => SigAlgo::Rsa4096Pss,
            PinnedKey::EcdsaP256(_) => SigAlgo::EcdsaP256,
        }
    }

    /// Verify `version_le64 || content` against the pinned key.
    /// ML-DSA/RSA-PSS verify the pure message; P-256 is DER/ECDSA.
    fn verify(&self, message: &[u8], sig_bytes: &[u8]) -> Result<(), String> {
        match self {
            PinnedKey::EcdsaP256(vk) => {
                let sig = Signature::from_der(sig_bytes).map_err(|e| format!("DER: {}", e))?;
                use p256::ecdsa::signature::Verifier;
                vk.verify(message, &sig)
                    .map_err(|e| format!("ECDSA: {}", e))
            }
            #[cfg(feature = "rsa4096")]
            PinnedKey::Rsa2048Pss(vk) | PinnedKey::Rsa4096Pss(vk) => {
                // Key-size-agnostic: the verifier (PSS/SHA-384 over the
                // SPKI-parsed key) works for 2048 and 4096 alike.
                // rsa 0.10 dropped the auto-hashing Verifier — the
                // digest is computed here and verified via PrehashVerifier
                // (the PSS salt rides the signature, so prehash-verify
                // is exactly equivalent).
                use rsa::pss::VerifyingKey;
                use rsa::sha2::{Digest, Sha384};
                use rsa::signature::hazmat::PrehashVerifier;
                let sig = rsa::pss::Signature::try_from(sig_bytes)
                    .map_err(|e| format!("PSS sig: {}", e))?;
                let vk = VerifyingKey::<Sha384>::new(vk.clone());
                vk.verify_prehash(&Sha384::digest(message), &sig)
                    .map_err(|e| format!("RSA-PSS: {}", e))
            }
            #[cfg(feature = "mldsa")]
            PinnedKey::MlDsa87(vk) => {
                use ml_dsa::Signature;
                // ml-dsa 0.1.x API: Signature: TryFrom<&[u8]> (length +
                // decode validated internally); Verifier on the key.
                let sig = Signature::<ml_dsa::MlDsa87>::try_from(sig_bytes)
                    .map_err(|_| format!("sig len {} != ML-DSA-87 sig len", sig_bytes.len()))?;
                use ml_dsa::Verifier;
                vk.verify(message, &sig)
                    .map_err(|e| format!("mldsa: {}", e))
            }
        }
    }
}

pub struct SignedFileState {
    pub mtime: Option<SystemTime>,
    pub version: u64,
    pub content: Vec<u8>,
    /// File size at last accept: mtime-only change detection misses
    /// fast successive writes that land in the same mtime-granularity
    /// window (coarse filesystem timestamps) — the (mtime, size) pair
    /// catches a size-different rewrite even when the mtime matches.
    pub size: u64,
}

pub struct Poller {
    pub handoff_dir: PathBuf,
    pub state_dir: PathBuf,
    pub pinned_key: Mutex<Option<PinnedKey>>,
    pub log: Arc<dyn Fn(String) + Send + Sync>,
    /// Last-seen handoff (mtime, size) fast-path baseline. The Poller is
    /// shared across threads (Arc), so Mutex not RefCell.
    known_mtime: Mutex<std::collections::HashMap<String, (SystemTime, u64)>>,
}

#[derive(Debug)]
pub enum LoadOutcome {
    /// content loaded + state swapped
    Loaded,
    /// file unchanged since last poll
    Unchanged,
    /// rejected (reason logged)
    Rejected(String),
    /// TOFU: no pinned key yet and no pubkey file to pin
    Unpaired,
}

/// base64 (standard alphabet, padding) decode without a dependency.
pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut vals = Vec::with_capacity(s.len());
    for c in s.bytes() {
        if c == b'=' || c == b'\n' || c == b'\r' {
            continue;
        }
        let v = TABLE.iter().position(|t| *t == c)? as u32;
        vals.push(v);
    }
    if vals.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    for chunk in vals.chunks(4) {
        let mut acc = 0u32;
        for (i, v) in chunk.iter().enumerate() {
            acc |= v << (18 - 6 * i);
        }
        out.push((acc >> 16) as u8);
        if chunk.len() > 2 {
            out.push((acc >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

/// base64 encode (standard alphabet, padded).
pub fn b64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let mut acc = 0u32;
        for (i, b) in chunk.iter().enumerate() {
            acc |= (*b as u32) << (16 - 8 * i);
        }
        out.push(TABLE[(acc >> 18) as usize & 63] as char);
        out.push(TABLE[(acc >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(acc >> 6) as usize & 63] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[acc as usize & 63] as char);
        } else {
            out.push('=');
        }
    }
    out
}

impl Poller {
    pub fn new(
        handoff_dir: PathBuf,
        state_dir: PathBuf,
        log: Arc<dyn Fn(String) + Send + Sync>,
    ) -> Self {
        let poller = Poller {
            handoff_dir,
            state_dir,
            pinned_key: Mutex::new(None),
            log,
            known_mtime: Mutex::new(std::collections::HashMap::new()),
        };
        // TOFU: pin from the state dir's pubkey if we have one from a
        // previous run; otherwise the first pubkey file pins + persists.
        let persisted = poller.state_dir.join("pubkey");
        if let Ok(raw) = std::fs::read(&persisted) {
            if let Some((key, _)) = parse_pubkey_file(&raw) {
                let algo = key.algo().tag().to_string();
                *poller.pinned_key.lock().unwrap() = Some(key);
                (poller.log)(format!(
                    "[*] pinned pubkey loaded from state dir ({})",
                    algo
                ));
            }
        }
        poller
    }

    fn pubkey_path(&self) -> PathBuf {
        self.handoff_dir.join("pubkey")
    }

    /// TOFU pinning: if no key pinned, accept the handoff pubkey and
    /// persist it to the root state dir. The file is persisted VERBATIM
    /// (the algorithm tag travels with the key).
    fn ensure_pinned(&self) -> Result<PinnedKey, String> {
        if let Some(k) = self.pinned_key.lock().unwrap().clone() {
            return Ok(k);
        }
        let file = std::fs::read(self.pubkey_path())
            .map_err(|_| "no pubkey file (unpaired)".to_string())?;
        let (key, key_material) = parse_pubkey_file(&file)
            .ok_or_else(|| "pubkey unparseable (unknown algorithm?)".to_string())?;
        let fingerprint = sha256_fingerprint(&key_material);
        (self.log)(format!(
            "[*] pinning pubkey (TOFU), algo={}, sha256={}",
            key.algo().tag(),
            fingerprint
        ));
        // persist to the root state dir — verbatim, tag included
        if !self.state_dir.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(&self.state_dir);
            let tmp = self.state_dir.join("pubkey.tmp");
            if std::fs::write(&tmp, &file).is_ok() {
                let _ = std::fs::rename(&tmp, self.state_dir.join("pubkey"));
            }
        }
        *self.pinned_key.lock().unwrap() = Some(key.clone());
        Ok(key)
    }

    /// Poll one signed file: base filename (e.g. "whitelist"); reads
    /// `<base>` + `<base>.sig`. Returns the outcome; on Loaded, also
    /// returns the parsed content lines + version.
    pub fn poll(
        &self,
        base: &str,
        state: &mut Option<SignedFileState>,
        grammar_check: &dyn Fn(&[u8]) -> Option<Vec<String>>,
    ) -> (LoadOutcome, Option<(u64, Vec<String>)>) {
        let content_path = self.handoff_dir.join(base);
        let sig_path = self.handoff_dir.join(format!("{}.sig", base));
        let (mtime, size): (SystemTime, u64) = match std::fs::metadata(&content_path) {
            Ok(m) => match m.modified().ok() {
                Some(t) => (t, m.len()),
                None => return (LoadOutcome::Unchanged, None),
            },
            Err(_) => {
                // file absent: nothing to do
                return (LoadOutcome::Unchanged, None);
            }
        };
        if let Some(prev) = state {
            // (mtime, size) pair: an mtime match with a different size is
            // a REAL change (same-mtime fast successive writes land in one
            // coarse timestamp window) — never treated as unchanged
            if prev.mtime == Some(mtime) && prev.size == size {
                return (LoadOutcome::Unchanged, None);
            }
        }
        let content = match std::fs::read(&content_path) {
            Ok(c) => c,
            Err(e) => {
                return (
                    LoadOutcome::Rejected(format!("{} unreadable: {}", base, e)),
                    None,
                )
            }
        };
        let sig_raw = match std::fs::read(&sig_path) {
            Ok(s) => s,
            Err(_) => return (LoadOutcome::Rejected(format!("{}.sig missing", base)), None),
        };
        let key = match self.ensure_pinned() {
            Ok(k) => k,
            Err(e) => return (LoadOutcome::Rejected(e.to_string()), None),
        };
        let sig_b64 = String::from_utf8_lossy(&sig_raw);
        let sig_bytes = match b64_decode(sig_b64.trim()) {
            Some(b) => b,
            None => {
                return (
                    LoadOutcome::Rejected(format!("{}.sig not base64", base)),
                    None,
                )
            }
        };
        // version = first 8 bytes LE
        if content.len() < 8 {
            return (
                LoadOutcome::Rejected(format!("{} too short for version", base)),
                None,
            );
        }
        let version = u64::from_le_bytes(content[..8].try_into().unwrap());
        if let Err(e) = key.verify(&content, &sig_bytes) {
            return (
                LoadOutcome::Rejected(format!("{} bad signature: {}", base, e)),
                None,
            );
        }
        let body = &content[8..];
        // version monotonicity (rollback protection) — per-file counter,
        // floored at the persisted counter (survives daemon restarts)
        let floor = state
            .as_ref()
            .map(|s| s.version)
            .unwrap_or(0)
            .max(self.persisted_version(base));
        if version < floor {
            (self.log)(format!(
                "[-] rejected {}: version {} < loaded {} (rollback)",
                base, version, floor
            ));
            return (LoadOutcome::Rejected("version rollback".into()), None);
        }
        let lines = match grammar_check(body) {
            Some(l) => l,
            None => {
                return (
                    LoadOutcome::Rejected(format!("{} grammar check failed", base)),
                    None,
                )
            }
        };
        *state = Some(SignedFileState {
            mtime: Some(mtime),
            version,
            content: content.clone(),
            size,
        });
        (self.log)(format!(
            "[+] {} verified: version {} ({} entries)",
            base,
            version,
            lines.len()
        ));
        (LoadOutcome::Loaded, Some((version, lines)))
    }

    /// Persist the last accepted version for a file to the state dir
    /// (survives daemon restarts so rollback across restarts is rejected).
    pub fn persist_version(&self, base: &str, version: u64) {
        if self.state_dir.as_os_str().is_empty() {
            return;
        }
        let _ = std::fs::create_dir_all(&self.state_dir);
        let path = self.state_dir.join(format!("{}.version", base));
        // base may contain a folder component (linux shape: tcp/… or
        // udp/…) — ensure the parent exists before writing
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(path, version.to_string());
    }

    pub fn persisted_version(&self, base: &str) -> u64 {
        std::fs::read_to_string(self.state_dir.join(format!("{}.version", base)))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    }

    /// "re-enroll" action: clear the pinned key (F5 re-pair flow).
    pub fn unpair(&self) {
        *self.pinned_key.lock().unwrap() = None;
        let _ = std::fs::remove_file(self.state_dir.join("pubkey"));
        (self.log)("[*] unpaired (re-enroll): pinned pubkey cleared".to_string());
    }
}

/// Format-v2 pubkey file: `dnswhitelist pubkey v2 <algo>` header line +
/// base64 key material on the following lines. Returns (algo, key bytes).
/// Legacy files (no v2 header) fall back to the P-256 paths.
///
/// Key material per algorithm:
/// - mldsa87:      raw 2592-byte verification key (SPKI BIT STRING payload)
/// - rsa2048-pss:  X.509 SubjectPublicKeyInfo (DER) of the RSA-2048 key
/// - rsa4096-pss:  X.509 SubjectPublicKeyInfo (DER) of the RSA-4096 key
/// - ecdsa-p256:   SEC1 uncompressed point (65B) or SPKI
pub fn parse_pubkey_v2(raw: &[u8]) -> Option<(SigAlgo, Vec<u8>)> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.lines();
    let header = lines.next()?.trim();
    let rest = header.strip_prefix("dnswhitelist pubkey v2 ")?;
    let algo = SigAlgo::from_tag(rest.trim())?;
    let b64: String = lines
        .next()?
        .trim()
        .chars()
        .filter(|c| *c != '=' && *c != '\n' && *c != '\r')
        .collect();
    let key = b64_decode(&b64)?;
    // per-algorithm length/shape validation happens at key-parse time
    Some((algo, key))
}

/// Parse a pubkey file in either format: v2 tagged (preferred) or legacy
/// (raw/base64 SEC1 = P-256, from older deployments). Returns the key and
/// the key-material bytes (the fingerprint source).
pub fn parse_pubkey_file(raw: &[u8]) -> Option<(PinnedKey, Vec<u8>)> {
    if let Some((algo, key)) = parse_pubkey_v2(raw) {
        return match algo {
            SigAlgo::EcdsaP256 => Some((PinnedKey::EcdsaP256(parse_pubkey(&key)?), key)),
            #[cfg(feature = "rsa4096")]
            SigAlgo::Rsa2048Pss | SigAlgo::Rsa4096Pss => Some((
                PinnedKey::new_rsa(
                    algo,
                    <RsaPublicKey as rsa::pkcs8::DecodePublicKey>::from_public_key_der(&key)
                        .ok()?,
                ),
                key,
            )),
            #[cfg(feature = "mldsa")]
            SigAlgo::MlDsa87 => {
                use ml_dsa::{EncodedVerifyingKey, MlDsa87, VerifyingKey};
                // The app exports the RAW 2592-byte vk (the SPKI BIT
                // STRING payload, ALREADY stripped client-side). Accept
                // the raw length directly; tolerate a full SPKI blob
                // (strip it) for robustness. Double-stripping the raw
                // bytes fails (they're not DER) — the live bug this
                // guards against: parse succeeded (tag ok) then the
                // strip returned None → "unknown algorithm?" rejection.
                let raw_bits = if key.len() == 2592 {
                    key.clone()
                } else {
                    spki_raw_key(&key)?
                };
                // ml-dsa 0.1.x API: VerifyingKey::decode(&EncodedVerifyingKey);
                // the encoded vk for MlDsa87 is exactly 2592 bytes (FIPS 204).
                let enc =
                    <EncodedVerifyingKey<MlDsa87> as TryFrom<&[u8]>>::try_from(raw_bits.as_slice())
                        .ok()?;
                Some((
                    PinnedKey::MlDsa87(VerifyingKey::<MlDsa87>::decode(&enc)),
                    raw_bits,
                ))
            }
        };
    }
    // legacy: raw SEC1 or base64 SEC1 or SPKI-wrapped — P-256 only
    let raw = b64_decode(&String::from_utf8_lossy(raw).trim()).unwrap_or_else(|| raw.to_vec());
    let point = find_sec1_point(&raw)?;
    let vk = parse_pubkey(&point)?;
    Some((PinnedKey::EcdsaP256(vk), point))
}

/// Find the 65-byte uncompressed SEC1 point inside a key blob (raw point
/// or SPKI-wrapped). Mirrors parse_pubkey's scanning.
fn find_sec1_point(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() == 65 && raw[0] == 0x04 {
        return Some(raw.to_vec());
    }
    // anything shorter than a 65-byte uncompressed point can't contain
    // one — None (the fuzzer found the old `0..=max` loop indexing
    // past short blobs: raw[0] on empty, raw[i..i+65] OOB slices)
    if raw.len() < 65 {
        return None;
    }
    let max = raw.len() - 65;
    for i in 0..=max {
        if raw[i] == 0x04 {
            if parse_pubkey(&raw[i..i + 65]).is_some() {
                return Some(raw[i..i + 65].to_vec());
            }
        }
    }
    None
}

/// Walk a DER SubjectPublicKeyInfo down to the BIT STRING payload (the
/// raw key bits): SEQUENCE { SEQUENCE {algid}, BITSTRING }.
fn spki_raw_key(spki: &[u8]) -> Option<Vec<u8>> {
    fn read_len(data: &[u8], off: &mut usize) -> Option<usize> {
        let first = *data.get(*off)?;
        *off += 1;
        if first & 0x80 == 0 {
            return Some(first as usize);
        }
        let n = (first & 0x7F) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for _ in 0..n {
            len = (len << 8) | *data.get(*off)? as usize;
            *off += 1;
        }
        Some(len)
    }
    let mut o = 0usize;
    if spki.get(o)? != &0x30 {
        return None;
    }
    o += 1;
    let _seq_len = read_len(spki, &mut o)?;
    if spki.get(o)? != &0x30 {
        return None;
    }
    o += 1;
    let alg_len = read_len(spki, &mut o)?;
    o += alg_len;
    if spki.get(o)? != &0x03 {
        return None;
    }
    o += 1;
    let bit_len = read_len(spki, &mut o)?;
    if bit_len == 0 || *spki.get(o)? != 0 {
        return None;
    }
    o += 1;
    let bits = bit_len.saturating_sub(1);
    Some(spki.get(o..o + bits)?.to_vec())
}

/// Parse AndroidKeyStore public key: accept raw SEC1 uncompressed (65 bytes,
/// 0x04 prefix) or a PKIX SubjectPublicKeyInfo wrapper (find the 0x04 point).
pub fn parse_pubkey(raw: &[u8]) -> Option<VerifyingKey> {
    if raw.len() == 65 && raw[0] == 0x04 {
        let arr: heap_array::HeapArray = heap_array::HeapArray::from_slice(raw);
        return VerifyingKey::from_sec1_bytes(&arr.0).ok();
    }
    // anything shorter than a 65-byte uncompressed point can't contain
    // one — None (same short-blob class the fuzzer found in
    // find_sec1_point: the old 0..=max loop indexed past short blobs)
    if raw.len() < 65 {
        return None;
    }
    // SPKI: scan for an uncompressed point marker; try every offset where a
    // full 65-byte point fits (AndroidKeyStore SPKI headers vary in length)
    let max = raw.len() - 65;
    for i in 0..=max {
        if raw[i] == 0x04 {
            if let Ok(key) = VerifyingKey::from_sec1_bytes(&raw[i..i + 65]) {
                return Some(key);
            }
        }
    }
    None
}

// small helper to satisfy from_sec1_bytes' &[u8] generic bounds without
// pulling the generic_bytes feature: a transparent wrapper.
mod heap_array {
    pub struct HeapArray(pub Vec<u8>);
    impl HeapArray {
        pub fn from_slice(s: &[u8]) -> Self {
            HeapArray(s.to_vec())
        }
    }
    impl std::ops::Deref for HeapArray {
        type Target = [u8];
        fn deref(&self) -> &[u8] {
            &self.0
        }
    }
}

/// SHA-256 hex fingerprint (p256's sha2 re-export keeps deps down).
pub fn sha256_fingerprint(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(data);
    let out = hasher.finalize();
    out.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Grammar checks passed to poll() — STRICT variants: signed content is
/// written by the app in canonical form, so ANY invalid line rejects the
/// whole file (a signature authenticates the source, not the sanity; the
/// sanity gate is here).
pub fn domain_grammar(body: &[u8]) -> Option<Vec<String>> {
    let text = std::str::from_utf8(body).ok()?;
    let mut domains = std::collections::HashSet::new();
    for line in text.lines() {
        let entry = line.trim().to_lowercase();
        if entry.is_empty() {
            continue;
        }
        let entry = entry.trim_end_matches('.').to_string();
        if !grammar::qname_is_safe(&entry) {
            return None; // strict: any invalid line rejects
        }
        domains.insert(entry);
    }
    Some(domains.into_iter().collect())
}

/// IP list variant (per-proto), strict.
pub fn ip_grammar(body: &[u8]) -> Option<Vec<String>> {
    let text = std::str::from_utf8(body).ok()?;
    let mut nets = std::collections::HashSet::new();
    for line in text.lines() {
        let entry = line.trim();
        if entry.is_empty() || entry.starts_with('#') {
            continue;
        }
        match grammar::valid_ipv4_or_cidr(entry) {
            Some(n) => {
                nets.insert(n);
            }
            None => return None, // strict
        }
    }
    Some(nets.into_iter().collect())
}

/// Config variant, strict: the body must parse + validate COMPLETELY
/// (every key in range, interface names well-formed, subnets parallel).
/// The signature authenticates the source; this gate is the sanity.
/// On success the caller re-parses the body into a Config — a vec return
/// keeps poll()'s line-based contract (empty = valid).
pub fn config_grammar(body: &[u8]) -> Option<Vec<String>> {
    crate::config::from_slice(body).map(|_| Vec::new()).ok()
}

/// Convenience: cheap stat of a handoff file — (mtime, size). The size
/// half catches same-mtime fast successive writes on coarse-timestamp
/// filesystems.
pub fn mtime_of(path: &Path) -> Option<(SystemTime, u64)> {
    let m = std::fs::metadata(path).ok()?;
    Some((m.modified().ok()?, m.len()))
}

impl Poller {
    /// Cheap fast-path check: true when ANY of the handoff files
    /// (whitelist, per-proto ipsets, config) has an mtime different from
    /// the last accepted one. Split-cadence support (Stage 5): the
    /// watchdog stat-checks every second and only runs the full
    /// verify+load path on a real change — reload latency ~1s without
    /// paying the iptables-cycle cost per second.
    /// The watched handoff bases — THE single source of truth for both
    /// the change-detector and the baseline-noter. The lists MUST stay
    /// identical: an asymmetry (daemon_enabled missing from the noter)
    /// made any_mtime_changed return true EVERY tick — a 1s reload
    /// loop (crypto verifies + 5 log lines per second, probed live).
    pub const WATCHED_BASES: [&'static str; 5] = [
        "whitelist",
        "tcp/whitelist_cidrs",
        "udp/whitelist_cidrs",
        "config",
        "daemon_enabled",
    ];

    pub fn any_mtime_changed(&self) -> bool {
        let bases = Self::WATCHED_BASES;
        for base in bases {
            let path = self.handoff_dir.join(base);
            let (mtime, size): (SystemTime, u64) = match mtime_of(&path) {
                Some((t, s)) => (t, s),
                None => continue, // absent: nothing to pick up
            };
            let last = self.known_mtime.lock().unwrap();
            if last
                .get(base)
                .map(|(t, s)| *t != mtime || *s != size)
                .unwrap_or(true)
            {
                return true;
            }
        }
        false
    }

    /// Record the current (mtime, size) as the "seen" baseline (called
    /// after a full load pass so the fast-path stops firing on unchanged
    /// files).
    pub fn note_mtimes_seen(&self) {
        let mut last = self.known_mtime.lock().unwrap();
        last.clear();
        for base in Self::WATCHED_BASES {
            if let Some((t, s)) = mtime_of(&self.handoff_dir.join(base)) {
                last.insert(base.to_string(), (t, s));
            }
        }
    }

    /// Public (mtime, size) reader for a single handoff base
    /// (log-dedup keys).
    pub fn mtime_of_base(&self, base: &str) -> Option<(SystemTime, u64)> {
        mtime_of(&self.handoff_dir.join(base))
    }
}
