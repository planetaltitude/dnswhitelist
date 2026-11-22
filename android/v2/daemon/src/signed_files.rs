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
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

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
    pub pinned_key: Mutex<Option<VerifyingKey>>,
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
    pub fn new(handoff_dir: PathBuf, state_dir: PathBuf, log: Arc<dyn Fn(String) + Send + Sync>) -> Self {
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
            if let Some(key) = parse_pubkey(&raw) {
                *poller.pinned_key.lock().unwrap() = Some(key);
                (poller.log)("[*] pinned pubkey loaded from state dir".to_string());
            }
        }
        poller
    }

    fn pubkey_path(&self) -> PathBuf {
        self.handoff_dir.join("pubkey")
    }

    /// TOFU pinning: if no key pinned, accept the handoff pubkey and
    /// persist it to the root state dir.
    fn ensure_pinned(&self) -> Result<VerifyingKey, String> {
        if let Some(k) = self.pinned_key.lock().unwrap().clone() {
            return Ok(k);
        }
        let file = std::fs::read(self.pubkey_path())
            .map_err(|_| "no pubkey file (unpaired)".to_string())?;
        // Wire format: base64(SEC1) (doc above + app HandoffStore). Fall
        // back to raw SEC1 for pins persisted by older builds (Stage 5:
        // raw-vs-base64 contract mismatch would have broken fresh pins).
        let raw = b64_decode(&String::from_utf8_lossy(&file).trim())
            .unwrap_or(file);
        let key = parse_pubkey(&raw).ok_or_else(|| "pubkey unparseable".to_string())?;
        let fingerprint = sha256_fingerprint(&raw);
        (self.log)(format!("[*] pinning pubkey (TOFU), sha256={}", fingerprint));
        // persist to the root state dir
        if !self.state_dir.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(&self.state_dir);
            let tmp = self.state_dir.join("pubkey.tmp");
            if std::fs::write(&tmp, &raw).is_ok() {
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
                return (LoadOutcome::Rejected(format!("{} unreadable: {}", base, e)), None)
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
            None => return (LoadOutcome::Rejected(format!("{}.sig not base64", base)), None),
        };
        let sig = match Signature::from_der(&sig_bytes) {
            Ok(s) => s,
            Err(_) => return (LoadOutcome::Rejected(format!("{}.sig not DER", base)), None),
        };
        // version = first 8 bytes LE
        if content.len() < 8 {
            return (LoadOutcome::Rejected(format!("{} too short for version", base)), None);
        }
        let version = u64::from_le_bytes(content[..8].try_into().unwrap());
        let body = &content[8..];
        use p256::ecdsa::signature::Verifier;
        if let Err(e) = key.verify(&content, &sig) {
            return (LoadOutcome::Rejected(format!("{} bad signature: {}", base, e)), None);
        }
        // version monotonicity (rollback protection) — per-file counter,
        // floored at the persisted counter (survives daemon restarts)
        let floor = state.as_ref().map(|s| s.version).unwrap_or(0).max(self.persisted_version(base));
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
        (self.log)(format!("[+] {} verified: version {} ({} entries)", base, version, lines.len()));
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

/// Parse AndroidKeyStore public key: accept raw SEC1 uncompressed (65 bytes,
/// 0x04 prefix) or a PKIX SubjectPublicKeyInfo wrapper (find the 0x04 point).
pub fn parse_pubkey(raw: &[u8]) -> Option<VerifyingKey> {
    if raw.len() == 65 && raw[0] == 0x04 {
        let arr: heap_array::HeapArray = heap_array::HeapArray::from_slice(raw);
        return VerifyingKey::from_sec1_bytes(&arr.0).ok();
    }
    // SPKI: scan for an uncompressed point marker; try every offset where a
    // full 65-byte point fits (AndroidKeyStore SPKI headers vary in length)
    let max = raw.len().saturating_sub(65);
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
    pub fn any_mtime_changed(&self) -> bool {
        let bases = [
            "whitelist",
            "tcp/whitelist_cidrs",
            "udp/whitelist_cidrs",
            "config",
        ];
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
        for base in [
            "whitelist",
            "tcp/whitelist_cidrs",
            "udp/whitelist_cidrs",
            "config",
        ] {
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
