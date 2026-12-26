//! Restart-on-whitelist-change (Stage 5 feature): a whitelist VERSION
//! change invalidates the domain→IP justification for learned pair
//! rules (pair rules + dns_seen_v4 both reset on daemon start), so the
//! daemon stops itself for a clean supervisor respawn. First load and
//! same-version reloads never restart.

use p256::elliptic_curve::sec1::ToSec1Point;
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

    pub struct TestSigner {
        key: SigningKey,
    }

    impl TestSigner {
        pub fn new() -> Self {
            TestSigner {
                key: SigningKey::from_slice(&[0x42; 32]).unwrap(),
            }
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
            let point = self.key.verifying_key().to_sec1_point(false);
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
    ipsets: Arc<Mutex<dns_whitelist_daemon::iptables::Ipsets>>,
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
    H2 {
        handoff,
        poller,
        restarts,
        log_lines,
        signer: TestSigner::new(),
        ipsets: Arc::new(Mutex::new(dns_whitelist_daemon::iptables::Ipsets::empty())),
    }
}

impl H2 {
    /// Write a signed whitelist handoff at the given version + content,
    /// plus empty ip files (grammar-clean).
    fn publish(&self, version: u64, body: &str) {
        let mut msg = Vec::with_capacity(8 + body.len());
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
        // ip files written ONCE (first publish only, at the REAL poller
        // base paths — subdirectories of the handoff dir), so later
        // whitelist version bumps don't bump the ipset files' versions:
        // the ipset restart lane is independent (exact-count assertions)
        if !self.handoff.join("tcp/whitelist_cidrs").exists() {
            for (dir, base) in [
                ("tcp", "tcp/whitelist_cidrs"),
                ("udp", "udp/whitelist_cidrs"),
            ] {
                std::fs::create_dir_all(self.handoff.join(dir)).unwrap();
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
    }

    /// Write a signed ipset handoff (per-proto) at the given version.
    /// base: "tcp/whitelist_cidrs" or "udp/whitelist_cidrs".
    fn publish_ipset(&self, base: &str, version: u64, body: &str) {
        let mut msg = Vec::with_capacity(8 + body.len());
        msg.extend_from_slice(&version.to_le_bytes());
        msg.extend_from_slice(body.as_bytes());
        std::fs::write(self.handoff.join(base), &msg).unwrap();
        std::fs::write(
            self.handoff.join(format!("{}.sig", base)),
            format!("{}\n", self.signer.sign(version, body.as_bytes())),
        )
        .unwrap();
    }

    fn restart_count(&self) -> u64 {
        self.restarts.load(Ordering::SeqCst)
    }

    fn log_contains(&self, needle: &str) -> bool {
        self.log_lines
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains(needle))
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
    let decoded = dns_whitelist_daemon::signed_files::b64_decode(&TestSignerRoundtrip::encode(raw));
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
    load_signed_state_once(
        &h.poller,
        &mut pipeline,
        &h.ipsets,
        &logfn,
        &AtomicBool::new(false),
        &shared_counter,
        &AtomicU64::new(0),
        &AtomicU64::new(0),
        &|| {
            h.restarts.fetch_add(1, Ordering::SeqCst);
        },
        None,
        None,
    );
    assert_eq!(0, h.restart_count(), "first load must not restart");
    assert!(h.log_contains("v5 loaded"));

    // same version re-load (mtime changed, same version): no restart
    h.publish(5, "bing.com\n");
    std::thread::sleep(std::time::Duration::from_millis(15)); // mtime tick
    load_signed_state_once(
        &h.poller,
        &mut pipeline,
        &h.ipsets,
        &logfn,
        &AtomicBool::new(false),
        &shared_counter,
        &AtomicU64::new(0),
        &AtomicU64::new(0),
        &|| {
            h.restarts.fetch_add(1, Ordering::SeqCst);
        },
        None,
        None,
    );
    assert_eq!(0, h.restart_count(), "same-version reload must not restart");

    // version change: v5 → v6 — NO restart (pair-retention hot-swap):
    // the whitelist content swaps in place; provenance keeps the pairs
    // whose base is still listed (< PAIR_RETENTION_SECS), deletes the
    // rest. Restart-on-whitelist-change was the cached-IP stall bug.
    h.publish(6, "bing.com\ngithub.com\n");
    std::thread::sleep(std::time::Duration::from_millis(15));
    load_signed_state_once(
        &h.poller,
        &mut pipeline,
        &h.ipsets,
        &logfn,
        &AtomicBool::new(false),
        &shared_counter,
        &AtomicU64::new(0),
        &AtomicU64::new(0),
        &|| {
            h.restarts.fetch_add(1, Ordering::SeqCst);
        },
        None,
        None,
    );
    assert_eq!(
        0,
        h.restart_count(),
        "version change must hot-swap, not restart"
    );
    eprintln!("LOG: {:?}", h.log_lines.lock().unwrap());
    assert!(h.log_contains("pair retention hot-swap"));

    // another change: v6 → v7 — still no restart
    h.publish(7, "github.com\n");
    std::thread::sleep(std::time::Duration::from_millis(15));
    load_signed_state_once(
        &h.poller,
        &mut pipeline,
        &h.ipsets,
        &logfn,
        &AtomicBool::new(false),
        &shared_counter,
        &AtomicU64::new(0),
        &AtomicU64::new(0),
        &|| {
            h.restarts.fetch_add(1, Ordering::SeqCst);
        },
        None,
        None,
    );
    assert_eq!(0, h.restart_count());
}

/// IP whitelist (ipset) lane: first load never restarts, the loaded
/// networks land in the shared state (canonicalized), empty-file lanes
/// stay empty.
#[test]
fn loader_integration_ipset_first_load_swaps_state_without_restart() {
    let h = make_harness();
    let mut pipeline = Pipeline::new(std::collections::HashSet::new(), 64);
    let wl_counter = AtomicU64::new(0);
    let ip_tcp_counter = AtomicU64::new(0);
    let ip_udp_counter = AtomicU64::new(0);
    let load = |h: &H2, pipeline: &mut Pipeline, wl: &AtomicU64, t: &AtomicU64, u: &AtomicU64| {
        let logfn: Arc<dyn Fn(String) + Send + Sync> = {
            let log = h.log_lines.clone();
            Arc::new(move |line: String| log.lock().unwrap().push(line))
        };
        load_signed_state_once(
            &h.poller,
            pipeline,
            &h.ipsets,
            &logfn,
            &AtomicBool::new(false),
            wl,
            t,
            u,
            &|| {
                h.restarts.fetch_add(1, Ordering::SeqCst);
            },
            None,
            None,
        );
    };

    h.publish(5, "bing.com\n");
    h.publish_ipset("tcp/whitelist_cidrs", 6, "151.101.3.42\n198.51.100.0/24\n");
    load(
        &h,
        &mut pipeline,
        &wl_counter,
        &ip_tcp_counter,
        &ip_udp_counter,
    );

    assert_eq!(
        0,
        h.restart_count(),
        "first load of either lane must not restart"
    );
    {
        let ip = h.ipsets.lock().unwrap();
        assert_eq!(2, ip.tcp.len(), "tcp nets loaded");
        assert!(
            ip.tcp.contains("151.101.3.42/32"),
            "host form normalized to /32"
        );
        assert!(ip.tcp.contains("198.51.100.0/24"));
        assert!(ip.udp.is_empty(), "udp lane untouched");
    }
    assert!(h.log_contains("tcp/whitelist_cidrs v6 loaded (2 networks)"));
}

/// IP whitelist lane: a version change requests the same clean restart a
/// whitelist change does; a same-version reload does not.
#[test]
fn loader_integration_ipset_version_change_restarts() {
    let h = make_harness();
    let mut pipeline = Pipeline::new(std::collections::HashSet::new(), 64);
    let wl_counter = AtomicU64::new(0);
    let ip_tcp_counter = AtomicU64::new(0);
    let ip_udp_counter = AtomicU64::new(0);
    let load = |h: &H2, pipeline: &mut Pipeline, wl: &AtomicU64, t: &AtomicU64, u: &AtomicU64| {
        let logfn: Arc<dyn Fn(String) + Send + Sync> = {
            let log = h.log_lines.clone();
            Arc::new(move |line: String| log.lock().unwrap().push(line))
        };
        load_signed_state_once(
            &h.poller,
            pipeline,
            &h.ipsets,
            &logfn,
            &AtomicBool::new(false),
            wl,
            t,
            u,
            &|| {
                h.restarts.fetch_add(1, Ordering::SeqCst);
            },
            None,
            None,
        );
    };

    // baseline: whitelist v5, ipset files at v5 (empty)
    h.publish(5, "bing.com\n");
    load(
        &h,
        &mut pipeline,
        &wl_counter,
        &ip_tcp_counter,
        &ip_udp_counter,
    );
    assert_eq!(0, h.restart_count());

    // ipset version change 5 → 6: restart requested, state swapped
    h.publish_ipset("tcp/whitelist_cidrs", 6, "151.101.3.42\n");
    std::thread::sleep(std::time::Duration::from_millis(15)); // mtime tick
    load(
        &h,
        &mut pipeline,
        &wl_counter,
        &ip_tcp_counter,
        &ip_udp_counter,
    );
    assert_eq!(
        1,
        h.restart_count(),
        "ipset version change must request restart"
    );
    assert!(h.log_contains("tcp/whitelist_cidrs changed v5 → v6"));
    assert!(h.ipsets.lock().unwrap().tcp.contains("151.101.3.42/32"));

    // same-version reload: no restart
    h.publish_ipset("tcp/whitelist_cidrs", 6, "151.101.3.42\n");
    std::thread::sleep(std::time::Duration::from_millis(15));
    load(
        &h,
        &mut pipeline,
        &wl_counter,
        &ip_tcp_counter,
        &ip_udp_counter,
    );
    assert_eq!(
        1,
        h.restart_count(),
        "same-version ipset reload must not restart"
    );
}

/// THE LIFECYCLE PIN: an ipset version change → the clean restart → the
/// rebuilt stream carries the NEW set's confinement admit and NOT the old
/// one (the stream's mangle chain -F replaces the body — no stale admit
/// can survive a grant removal). The static grant's removal is as
/// important as its addition: a removed whitelist_cidrs entry must not
/// keep a hole open in the unshadowable confinement.
#[test]
fn ipset_version_change_rebuilds_the_confinement_admits() {
    use dns_whitelist_daemon::iptables::{build_setup_stream_with_ipsets, Ipsets};
    // the OLD state: the grant 151.101.3.42 (the admit present)
    let mut old = Ipsets::empty();
    old.tcp.insert("151.101.3.42/32".to_string());
    let mut cfg = dns_whitelist_daemon::config::embedded("/nonexistent/h", "/nonexistent/s");
    cfg.whitelist_chain = "WHITELIST".into();
    cfg.main_chain = "FORWARD".into();
    cfg.tether_interfaces = vec!["eth0".into()];
    cfg.tether_subnets = vec!["192.168.43.0/24".into()];
    cfg.comment_mark = true;
    let s_old = build_setup_stream_with_ipsets(&cfg, &old, false);
    assert!(s_old.contains("WHITELIST_MANGLE -d 151.101.3.42/32"), "old admit present");

    // the NEW state: the grant removed (the set is now empty / different)
    let mut new = Ipsets::empty();
    new.tcp.insert("203.0.113.7/32".to_string());
    let s_new = build_setup_stream_with_ipsets(&cfg, &new, false);
    assert!(
        s_new.contains("WHITELIST_MANGLE -d 203.0.113.7/32"),
        "the new grant's admit is in the rebuilt stream"
    );
    assert!(
        !s_new.contains("WHITELIST_MANGLE -d 151.101.3.42/32"),
        "the old grant's admit must NOT survive the rebuild (the stream's mangle chain -F)"
    );
    // the removal case: the set emptied entirely
    let s_empty = build_setup_stream_with_ipsets(&cfg, &Ipsets::empty(), false);
    assert!(!s_empty.contains("WHITELIST_MANGLE -d 203.0.113.7/32"));
    assert!(!s_empty.contains("WHITELIST_MANGLE -d 151.101.3.42/32"));
}
