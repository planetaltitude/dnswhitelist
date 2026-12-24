//! Config hot-reload wiring — the three load_signed_config branches:
//! policy-only diff → hot-swap Shared.teardown_policy (applies at
//! teardown, no restart); firewall-shape diff → clean-restart stop;
//! rejected/rollback → keep the last verified config (fail-closed).
//!
//! Same-version RE-PUBLISH (republishAll after every daemon restart
//! rewrites identical bytes) must also never trigger a restart — the
//! no-restart-loop invariant, pinned here for the config base.

use p256::elliptic_curve::sec1::ToSec1Point;
use dns_whitelist_daemon::config;
use dns_whitelist_daemon::daemon_loop::{load_signed_config, Shared};
use dns_whitelist_daemon::listeners::StopFlag;
use dns_whitelist_daemon::pipeline::Pipeline;
use dns_whitelist_daemon::rate_limiter::RateLimiter;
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
        pub fn sign(&self, version: u64, content: &[u8]) -> String {
            let mut msg = Vec::with_capacity(8 + content.len());
            msg.extend_from_slice(&version.to_le_bytes());
            msg.extend_from_slice(content);
            let sig: Signature = self.key.sign(&msg);
            dns_whitelist_daemon::signed_files::b64_encode(sig.to_der().as_bytes())
        }
        /// Sign with the WRONG key (attacker simulation).
        pub fn sign_wrong_key(version: u64, content: &[u8]) -> String {
            let other = [42u8; 32];
            let secret = p256::SecretKey::from_slice(&other).unwrap();
            let sk = SigningKey::from(&secret);
            let mut msg = Vec::with_capacity(8 + content.len());
            msg.extend_from_slice(&version.to_le_bytes());
            msg.extend_from_slice(content);
            let sig: Signature = sk.sign(&msg);
            dns_whitelist_daemon::signed_files::b64_encode(sig.to_der().as_bytes())
        }
        pub fn pubkey_raw(&self) -> Vec<u8> {
            self.key
                .verifying_key()
                .to_sec1_point(false)
                .as_bytes()
                .to_vec()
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

/// Minimal valid config body with a given teardown policy and interface
/// list (shape-diff material).
fn config_body(policy: &str, interfaces: &[&str]) -> Vec<u8> {
    let ifaces = interfaces
        .iter()
        .map(|i| format!("\"{}\"", i))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        r#"{{
  "dns_whitelist_daemon": {{
    "TETHER_INTERFACES": [{ifaces}],
    "TETHER_SUBNETS": [],
    "PROXY_LISTEN_PORT": 5353,
    "UPSTREAM_DNS": "10.64.0.1",
    "WHITELIST_CHAIN": "WHITELIST",
    "MAIN_CHAIN": "FORWARD",
    "AFWALL_RETURN_CHAINS": ["afwall-wifi-lan", "afwall-tether", "afwall-wifi-postcustom"],
    "HANDOFF_DIR": "/h",
    "STATE_DIR": "/s",
    "TEARDOWN_POLICY": "{policy}"
  }}
}}"#
    )
    .into_bytes()
}

struct H {
    handoff: PathBuf,
    poller: Poller,
    signer: TestSigner,
    shared: Arc<Shared>,
}

fn make_shared() -> (Arc<Shared>, Arc<Mutex<Vec<String>>>) {
    let log_lines = Arc::new(Mutex::new(Vec::new()));
    let log = log_lines.clone();
    let logfn: Arc<dyn Fn(String) + Send + Sync> =
        Arc::new(move |line: String| log.lock().unwrap().push(line));
    let cfg = config::embedded("/h", "/s");
    let shared = Arc::new(Shared {
        cfg,
        stop: StopFlag::new(),
        log: logfn,
        pipeline: Mutex::new(Pipeline::new(std::collections::HashSet::new(), 100)),
        rate_limiter_udp: Arc::new(RateLimiter::new(25, 10)),
        rate_limiter_tcp: Arc::new(RateLimiter::new(25, 10)),
        firewall_ready: Arc::new(AtomicBool::new(true)),
        ipsets: Arc::new(Mutex::new(dns_whitelist_daemon::iptables::Ipsets::empty())),
        teardown_policy: Mutex::new("fail_closed".to_string()),
        pair_queue: std::sync::Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new())),
        pair_queue_cv: std::sync::Arc::new(std::sync::Condvar::new()),
        v6_plane: std::sync::Mutex::new(dns_whitelist_daemon::config::V6Plane { ifaces: vec![] }),
        v6_plane_active: std::sync::atomic::AtomicBool::new(false),
        v6_udp: std::sync::Mutex::new(None),
        udp_workers: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        tcp_clients: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        tcp_client_drops: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        dnssec: dns_whitelist_daemon::dnssec::DnssecValidator::new(),
                stat_queries: std::sync::atomic::AtomicU64::new(0),
                stat_validations: std::sync::atomic::AtomicU64::new(0),
            afwall_chains_missing: std::sync::atomic::AtomicBool::new(false),
                answer_cache: std::sync::Mutex::new(std::collections::HashMap::new()),
        udp_worker_drops: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        iface_map: Vec::new(),
    });
    (shared, log_lines)
}

fn make_harness(shared: Arc<Shared>, shared_logs: Arc<Mutex<Vec<String>>>) -> H {
    let handoff = tempdir("rw-handoff");
    let state = tempdir("rw-state");
    let rl = shared_logs.clone();
    let poller = Poller::new(
        handoff.clone(),
        state,
        Arc::new(move |line: String| rl.lock().unwrap().push(line)),
    );
    let signer = TestSigner::new();
    let h = H {
        handoff,
        poller,
        signer,
        shared,
    };
    // pair: the pubkey file is the TOFU target
    std::fs::write(h.handoff.join("pubkey"), h.signer.pubkey_raw()).unwrap();
    h
}

impl H {
    fn publish(&self, version: u64, body: &[u8], sign_wrong: bool) {
        let mut msg = Vec::with_capacity(8 + body.len());
        msg.extend_from_slice(&version.to_le_bytes());
        msg.extend_from_slice(body);
        std::fs::write(self.handoff.join("config"), &msg).unwrap();
        let sig = if sign_wrong {
            TestSigner::sign_wrong_key(version, body)
        } else {
            self.signer.sign(version, body)
        };
        std::fs::write(self.handoff.join("config.sig"), sig).unwrap();
    }

    fn reload(&self) {
        load_signed_config(&self.poller, &self.shared);
    }

    fn policy(&self) -> String {
        self.shared.teardown_policy.lock().unwrap().clone()
    }
}

#[test]
fn policy_only_diff_hot_swaps_without_restart() {
    let (shared, logs) = make_shared();
    let h = make_harness(shared.clone(), logs.clone());
    assert_eq!("fail_closed", h.policy());

    h.publish(1, &config_body("fail_closed", &["wlan1", "eth0"]), false);
    h.reload();
    assert_eq!("fail_closed", h.policy());
    assert!(!shared.stop.is_set());

    // policy-only change: hot-swap, no restart
    h.publish(2, &config_body("keep_alive", &["wlan1", "eth0"]), false);
    h.reload();
    assert_eq!("keep_alive", h.policy());
    assert!(!shared.stop.is_set(), "policy diff must NOT restart");
    assert!(logs
        .lock()
        .unwrap()
        .iter()
        .any(|l| l.contains("teardown policy: keep_alive")));
}

#[test]
fn shape_diff_restarts() {
    let (shared, logs) = make_shared();
    let h = make_harness(shared.clone(), logs.clone());
    assert!(!shared.stop.is_set());

    // interfaces changed → firewall shape changed → clean restart
    h.publish(1, &config_body("fail_closed", &["wlan1"]), false);
    h.reload();
    assert!(shared.stop.is_set(), "shape diff must request restart");
}

#[test]
fn rejected_config_keeps_last_verified() {
    let (shared, logs) = make_shared();
    let h = make_harness(shared.clone(), logs.clone());

    // last verified state: fail_closed
    h.publish(1, &config_body("fail_closed", &["wlan1", "eth0"]), false);
    h.reload();
    assert_eq!("fail_closed", h.policy());

    // attacker push: correctly-shaped config, WRONG signer — rejected,
    // the running policy survives (fail-closed), no restart
    h.publish(2, &config_body("fail_open", &["wlan1", "eth0"]), true);
    h.reload();
    assert_eq!("fail_closed", h.policy(), "rejected config must not apply");
    assert!(!shared.stop.is_set());
    assert!(logs
        .lock()
        .unwrap()
        .iter()
        .any(|l| l.contains("config rejected")));
}

#[test]
fn same_version_republish_never_restarts() {
    let (shared, logs) = make_shared();
    let h = make_harness(shared.clone(), logs.clone());

    h.publish(1, &config_body("fail_closed", &["wlan1", "eth0"]), false);
    h.reload();
    assert!(!shared.stop.is_set());

    // republishAll rewrites the SAME bytes (mtime changes, version equal):
    // the reload pass re-verifies and must not restart — a regression here
    // would restart-loop the daemon forever after every supervisor respawn
    h.publish(1, &config_body("fail_closed", &["wlan1", "eth0"]), false);
    std::thread::sleep(std::time::Duration::from_millis(15));
    h.reload();
    assert!(
        !shared.stop.is_set(),
        "same-version republish must not restart"
    );
}

#[test]
fn version_floors_are_per_server_isolated() {
    // Server switch = a different handoff dir AND a different state dir
    // (both point at servers/<id>/): a high version floor earned in one
    // server must never reject the fresh low versions of another. If the
    // floors were global, a switch to a new server (commit count 1)
    // would brick its config as "rollback" until the count caught up.
    let (shared_a, _log_a) = make_shared();
    let ha = make_harness(shared_a.clone(), Arc::new(Mutex::new(Vec::new())));
    ha.publish(9, &config_body("fail_closed", &["wlan1", "eth0"]), false);
    ha.reload();
    assert_eq!("fail_closed", ha.policy());

    let (shared_b, _log_b) = make_shared();
    let hb = make_harness(shared_b.clone(), Arc::new(Mutex::new(Vec::new())));
    // server B: version 1 (fresh repo history) — must be ACCEPTED
    hb.publish(1, &config_body("keep_alive", &["wlan1", "eth0"]), false);
    hb.reload();
    assert_eq!(
        "keep_alive",
        hb.policy(),
        "server B v1 must not be a rollback"
    );
    assert!(!shared_b.stop.is_set());

    // and server A's floor does not apply to B's later pushes either
    hb.publish(2, &config_body("fail_open", &["wlan1", "eth0"]), false);
    hb.reload();
    assert_eq!("fail_open", hb.policy());
}
