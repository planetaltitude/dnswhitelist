//! Restart-on-whitelist-change (Stage 5 feature): a whitelist VERSION
//! change invalidates the domain→IP justification for learned pair
//! rules (pair rules + dns_seen_v4 both reset on daemon start), so the
//! daemon stops itself for a clean supervisor respawn. First load and
//! same-version reloads never restart.

use dns_whitelist_daemon::daemon_loop::{load_signed_state_once, should_restart};
use dns_whitelist_daemon::pipeline::Pipeline;
use dns_whitelist_daemon::signed_files::Poller;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// p256 test signer — same pattern as tests/signed_files.rs.
mod key {
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{Signature, SigningKey};
    use p256::elliptic_curve::rand_core::OsRng;

    pub struct TestSigner {
        key: SigningKey,
    }

    impl TestSigner {
        pub fn new() -> Self {
            TestSigner { key: SigningKey::random(&mut OsRng) }
        }
        /// Sign version_le64 || content → base64 DER text (handoff wire).
        pub fn sign(&self, version: u64, content: &[u8]) -> String {
            let mut msg = Vec::with_capacity(8 + content.len());
            msg.extend_from_slice(&version.to_le_bytes());
            msg.extend_from_slice(content);
            let sig: Signature = self.key.sign(&msg);
            dns_whitelist_daemon::signed_files::b64_encode(sig.to_der().as_bytes())
        }
        /// SEC1-uncompressed pubkey bytes (the daemon pins this).
        pub fn pubkey_sec1(&self) -> String {
            use p256::elliptic_curve::sec1::ToEncodedPoint;
            let point = self.key.verifying_key().to_encoded_point(false);
            dns_whitelist_daemon::signed_files::b64_encode(point.as_bytes())
        }
    }
}

use key::TestSigner;

fn tempdir(prefix: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "{}-{}-{}",
        prefix,
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct H2 {
    handoff: PathBuf,
    poller: Poller,
    restarts: Arc<AtomicU64>,
    log_lines: Arc<Mutex<Vec<String>>>,
    signer: TestSigner,
}

fn make_harness() -> H2 {
    let handoff = tempdir("rs-handoff");
    let state = tempdir("rs-state");
    let restarts = Arc::new(AtomicU64::new(0));
    let log_lines = Arc::new(Mutex::new(Vec::new()));
    let rl = log_lines.clone();
    let poller = Poller::new(
        handoff.clone(),
        state,
        Arc::new(move |line: String| rl.lock().unwrap().push(line)),
    );
    H2 { handoff, poller, restarts, log_lines, signer: TestSigner::new() }
}

impl H2 {
    /// Write a signed whitelist handoff at the given version + content,
    /// plus empty ip files (grammar-clean).
    fn publish(&self, version: u64, body: &str) {        let mut msg = Vec::with_capacity(8 + body.len());
        msg.extend_from_slice(&version.to_le_bytes());
        msg.extend_from_slice(body.as_bytes());
        std::fs::write(self.handoff.join("whitelist"), &msg).unwrap();
        std::fs::write(
            self.handoff.join("whitelist.sig"),
            format!("{}\n", self.signer.sign(version, body.as_bytes())),
        )
        .unwrap();
        // pubkey file (TOFU target) — pin stays consistent per harness
        if !self.handoff.join("pubkey").exists() {
            std::fs::write(
                self.handoff.join("pubkey"),
                format!("{}\n", self.signer.pubkey_sec1()),
            )
            .unwrap();
        }
        for base in ["ips_tcp", "ips_udp"] {
            let mut empty = Vec::with_capacity(8);
            empty.extend_from_slice(&version.to_le_bytes());
            std::fs::write(self.handoff.join(base), &empty).unwrap();
            std::fs::write(
                self.handoff.join(format!("{}.sig", base)),
                format!("{}\n", self.signer.sign(version, b"")),
            )
            .unwrap();
        }
    }

    fn load(&self) {
        let mut pipeline = Pipeline::new(std::collections::HashSet::new(), 64);
        let log = self.log_lines.clone();
        let logfn: Arc<dyn Fn(String) + Send + Sync> =
            Arc::new(move |line: String| log.lock().unwrap().push(line));
        let counter = AtomicU64::new(0); // injectable: isolated per test
        load_signed_state_once(
            &self.poller,
            &mut pipeline,
            &logfn,
            &AtomicBool::new(false),
            &counter,
            &|| {
                self.restarts.fetch_add(1, Ordering::SeqCst);
            },
        );
    }

    fn restart_count(&self) -> u64 {
        self.restarts.load(Ordering::SeqCst)
    }

    fn log_contains(&self, needle: &str) -> bool {
        self.log_lines.lock().unwrap().iter().any(|l| l.contains(needle))
    }
}

#[test]
fn helper_first_load_never_restarts() {
    assert!(!should_restart(0, 5));
}

#[test]
fn helper_same_version_never_restarts() {
    assert!(!should_restart(5, 5));
}

#[test]
fn helper_version_change_restarts() {
    assert!(should_restart(5, 6));
    assert!(should_restart(9, 10));
    assert!(should_restart(5, 4)); // even downgrade-attempts that verify
}

/// The b64_encode used by TestSigner must match the daemon's decoder.
#[test]
fn signer_roundtrip_matches_daemon_b64() {
    let raw = b"\x0f\x02\x21 hello";
    let decoded = dns_whitelist_daemon::signed_files::b64_decode(
        &TestSignerRoundtrip::encode(raw),
    );
    assert_eq!(decoded.as_deref(), Some(&raw[..]));
}

struct TestSignerRoundtrip;
impl TestSignerRoundtrip {
    fn encode(raw: &[u8]) -> String {
        dns_whitelist_daemon::signed_files::b64_encode(raw)
    }
}

#[test]
fn loader_integration_restart_on_version_change() {
    let h = make_harness();
    // fresh counter per harness: 0 = first load in THIS test's lifetime
    let counter = std::cell::Cell::new(0u64);
    // NOTE: load() creates a fresh AtomicU64(0) each call — that makes
    // every call a "first load". For version tracking across calls the
    // test needs a persistent counter; rebuild load to take one.
    let shared_counter = Arc::new(AtomicU64::new(0));
    let mut pipeline = Pipeline::new(std::collections::HashSet::new(), 64);
    let logfn: Arc<dyn Fn(String) + Send + Sync> = {
        let log = h.log_lines.clone();
        Arc::new(move |line: String| log.lock().unwrap().push(line))
    };

    // first load: v5 — no restart (fresh process, fresh state)
    h.publish(5, "bing.com\n");
    load_signed_state_once(&h.poller, &mut pipeline, &logfn, &AtomicBool::new(false), &shared_counter, &|| {
        h.restarts.fetch_add(1, Ordering::SeqCst);
    });
    assert_eq!(0, h.restart_count(), "first load must not restart");
    assert!(h.log_contains("v5 loaded"));

    // same version re-load (mtime changed, same version): no restart
    h.publish(5, "bing.com\n");
    std::thread::sleep(std::time::Duration::from_millis(15)); // mtime tick
    load_signed_state_once(&h.poller, &mut pipeline, &logfn, &AtomicBool::new(false), &shared_counter, &|| {
        h.restarts.fetch_add(1, Ordering::SeqCst);
    });
    assert_eq!(0, h.restart_count(), "same-version reload must not restart");

    // version change: v5 → v6 — restart requested
    h.publish(6, "bing.com\ngithub.com\n");
    std::thread::sleep(std::time::Duration::from_millis(15));
    load_signed_state_once(&h.poller, &mut pipeline, &logfn, &AtomicBool::new(false), &shared_counter, &|| {
        h.restarts.fetch_add(1, Ordering::SeqCst);
    });
    assert_eq!(1, h.restart_count(), "version change must request restart");
    assert!(h.log_contains("restarting for fresh pair state"));

    // another change: v6 → v7 — restarts again
    h.publish(7, "github.com\n");
    std::thread::sleep(std::time::Duration::from_millis(15));
    load_signed_state_once(&h.poller, &mut pipeline, &logfn, &AtomicBool::new(false), &shared_counter, &|| {
        h.restarts.fetch_add(1, Ordering::SeqCst);
    });
    assert_eq!(2, h.restart_count());
}
