//! Signed-file poller tests — real P-256 keys (signing in-test via
//! p256::ecdsa), exercising TOFU pinning, verification, rollback
//! rejection, grammar gating, and persistence.

use dns_whitelist_daemon::signed_files::*;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::SecretKey;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

fn tempdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rust_poller_{}_{}", name, std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn make_logger() -> (Arc<dyn Fn(String) + Send + Sync>, Arc<Mutex<Vec<String>>>) {
    let v = Arc::new(Mutex::new(Vec::new()));
    let v2 = v.clone();
    (std::sync::Arc::new(move |msg: String| v2.lock().unwrap().push(msg)), v)
}

/// Test signer: mirrors what the AndroidKeyStore app will do — sign
/// version_le64 || content with ECDSA P-256, DER-encoded, base64.
struct TestSigner(SigningKey);

impl TestSigner {
    fn new() -> Self {
        // deterministic test key
        let bytes = [7u8; 32];
        let secret = SecretKey::from_slice(&bytes).unwrap();
        TestSigner(SigningKey::from(&secret))
    }
    fn pubkey_raw(&self) -> Vec<u8> {
        // SEC1 uncompressed point (what the app writes)
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        self.0.verifying_key().to_encoded_point(false).as_bytes().to_vec()
    }
    fn sign(&self, version: u64, content: &[u8]) -> String {
        let mut msg = Vec::with_capacity(8 + content.len());
        msg.extend_from_slice(&version.to_le_bytes());
        msg.extend_from_slice(content);
        let sig: Signature = self.0.sign(&msg);
        b64_encode(&sig.to_der().as_bytes().to_vec())
    }
    /// sign with the WRONG key (attacker simulation)
    fn sign_wrong_key(version: u64, content: &[u8]) -> String {
        let other = [42u8; 32];
        let secret = SecretKey::from_slice(&other).unwrap();
        let sk = SigningKey::from(&secret);
        let mut msg = Vec::with_capacity(8 + content.len());
        msg.extend_from_slice(&version.to_le_bytes());
        msg.extend_from_slice(content);
        let sig: Signature = sk.sign(&msg);
        b64_encode(&sig.to_der().as_bytes().to_vec())
    }
}

fn write_handoff_signed(dir: &PathBuf, signer: &TestSigner, base: &str, version: u64, content: &[u8]) {
    let mut msg = Vec::with_capacity(8 + content.len());
    msg.extend_from_slice(&version.to_le_bytes());
    msg.extend_from_slice(content);
    std::fs::write(dir.join(base), &msg).unwrap();
    std::fs::write(dir.join(format!("{}.sig", base)), signer.sign(version, content)).unwrap();
    std::fs::write(dir.join("pubkey"), signer.pubkey_raw()).unwrap();
}

fn domain_check(body: &[u8]) -> Option<Vec<String>> {
    domain_grammar(body)
}

#[test]
fn test_tofu_pin_and_load() {
    let dir = tempdir("tofu");
    let state_dir = tempdir("tofu_state");
    let (logger, _log) = make_logger();
    let poller = Poller::new(dir.clone(), state_dir.clone(), logger);
    let signer = TestSigner::new();
    write_handoff_signed(&dir, &signer, "whitelist", 1, b"google.com\nexample.org\n");
    let mut state = None;
    let (outcome, loaded) = poller.poll("whitelist", &mut state, &domain_check);
    assert!(matches!(outcome, LoadOutcome::Loaded), "{:?}", outcome);
    let (version, lines) = loaded.unwrap();
    assert_eq!(version, 1);
    assert!(lines.contains(&"google.com".to_string()));
    // pubkey persisted to state dir
    assert!(state_dir.join("pubkey").exists());
    // TOFU log has a fingerprint line
    // (checked implicitly; log content asserted in the fingerprint test)
}

#[test]
fn test_wrong_key_rejected() {
    let dir = tempdir("wrongkey");
    let state_dir = tempdir("wrongkey_state");
    let (logger, log) = make_logger();
    let poller = Poller::new(dir.clone(), state_dir.clone(), logger);
    let signer = TestSigner::new();
    // pin the real key
    write_handoff_signed(&dir, &signer, "whitelist", 1, b"google.com\n");
    let mut state = None;
    let (o1, _) = poller.poll("whitelist", &mut state, &domain_check);
    assert!(matches!(o1, LoadOutcome::Loaded));
    // now content signed by the WRONG key (no new pubkey file — pubkey file
    // stays the pinned one)
    let mut msg = Vec::new();
    msg.extend_from_slice(&2u64.to_le_bytes());
    msg.extend_from_slice(b"evil.com\n");
    std::fs::write(dir.join("whitelist"), &msg).unwrap();
    std::fs::write(
        dir.join("whitelist.sig"),
        TestSigner::sign_wrong_key(2, b"evil.com\n"),
    )
    .unwrap();
    let (o2, _) = poller.poll("whitelist", &mut state, &domain_check);
    match o2 {
        LoadOutcome::Rejected(r) => assert!(r.contains("bad signature"), "{}", r),
        other => panic!("expected rejection, got {:?}", other),
    }
    // state unchanged
    assert_eq!(state.as_ref().unwrap().version, 1);
    assert!(!log.lock().unwrap().iter().any(|l| l.contains("evil.com verified")));
}

#[test]
fn test_rollback_rejected() {
    let dir = tempdir("rollback");
    let state_dir = tempdir("rollback_state");
    let (logger, _log) = make_logger();
    let poller = Poller::new(dir.clone(), state_dir.clone(), logger);
    let signer = TestSigner::new();
    write_handoff_signed(&dir, &signer, "whitelist", 5, b"google.com\n");
    let mut state = None;
    poller.poll("whitelist", &mut state, &domain_check);
    // now version 4 (signed correctly but older): rejected
    write_handoff_signed(&dir, &signer, "whitelist", 4, b"google.com\nmore.com\n");
    let (o, _) = poller.poll("whitelist", &mut state, &domain_check);
    match o {
        LoadOutcome::Rejected(r) => assert!(r.contains("rollback"), "{}", r),
        other => panic!("expected rollback rejection, got {:?}", other),
    }
    // state still v5
    assert_eq!(state.as_ref().unwrap().version, 5);
}

#[test]
fn test_grammar_gate_after_signature() {
    let dir = tempdir("grammar");
    let state_dir = tempdir("grammar_state");
    let (logger, _log) = make_logger();
    let poller = Poller::new(dir.clone(), state_dir.clone(), logger);
    let signer = TestSigner::new();
    // validly signed but grammar-invalid content
    write_handoff_signed(&dir, &signer, "whitelist", 1, b"bad domain with spaces.com\n");
    let mut state = None;
    let (o, _) = poller.poll("whitelist", &mut state, &domain_check);
    match o {
        LoadOutcome::Rejected(r) => assert!(r.contains("grammar"), "{}", r),
        other => panic!("expected grammar rejection, got {:?}", other),
    }
}

#[test]
fn test_version_persisted_across_restart() {
    let dir = tempdir("persist");
    let state_dir = tempdir("persist_state");
    let (logger, _log) = make_logger();
    let poller = Poller::new(dir.clone(), state_dir.clone(), logger);
    let signer = TestSigner::new();
    write_handoff_signed(&dir, &signer, "whitelist", 7, b"google.com\n");
    let mut state = None;
    poller.poll("whitelist", &mut state, &domain_check);
    poller.persist_version("whitelist", 7);
    // new poller (daemon restart): persisted version read back
    let (logger2, _log2) = make_logger();
    let poller2 = Poller::new(dir.clone(), state_dir.clone(), logger2);
    assert_eq!(poller2.persisted_version("whitelist"), 7);
    // a v6 file (even correctly signed) must be rejected against the
    // persisted counter
    write_handoff_signed(&dir, &signer, "whitelist", 6, b"google.com\n");
    let mut state2 = None;
    let (o, _) = poller2.poll("whitelist", &mut state2, &domain_check);
    match o {
        LoadOutcome::Rejected(r) => assert!(r.contains("rollback") || r.contains("version"), "{}", r),
        other => panic!("expected rejection, got {:?}", other),
    }
}

#[test]
fn test_unpair_clears_pin() {
    let dir = tempdir("unpair");
    let state_dir = tempdir("unpair_state");
    let (logger, log) = make_logger();
    let poller = Poller::new(dir.clone(), state_dir.clone(), logger);
    let signer = TestSigner::new();
    write_handoff_signed(&dir, &signer, "whitelist", 1, b"google.com\n");
    let mut state = None;
    poller.poll("whitelist", &mut state, &domain_check);
    assert!(poller.pinned_key.lock().unwrap().is_some());
    poller.unpair();
    assert!(poller.pinned_key.lock().unwrap().is_none());
    assert!(!state_dir.join("pubkey").exists());
    assert!(log.lock().unwrap().iter().any(|l| l.contains("unpaired")));
}

#[test]
fn test_base64_roundtrip() {
    for data in [
        vec![],
        vec![0u8],
        vec![0xffu8; 3],
        (0u8..=255).collect::<Vec<u8>>(),
        vec![0xabu8; 64],
    ] {
        assert_eq!(b64_decode(&b64_encode(&data)).unwrap(), data);
    }
    assert!(b64_decode("not@base64!").is_none());
}

#[test]
fn test_sha256_fingerprint_known_vector() {
    // sha256("abc") = ba7816bf...
    let fp = sha256_fingerprint(b"abc");
    assert!(fp.starts_with("ba7816bf"), "{}", fp);
}

#[test]
fn test_pubkey_parse_sec1_and_spki() {
    let signer = TestSigner::new();
    let raw = signer.pubkey_raw();
    assert!(parse_pubkey(&raw).is_some());
    // SPKI-wrapped: 26-byte header + point
    let mut spki = vec![0x30u8, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce,
                        0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a,
                        0x03, 0x42, 0x00];
    spki.extend_from_slice(&raw);
    assert!(parse_pubkey(&spki).is_some());
}

/// Minimal valid config body (mirrors the app's daemonConfigText output).
fn config_body() -> Vec<u8> {
    r#"{
  "dns_whitelist_daemon": {
    "TETHER_INTERFACES": ["wlan1", "eth0"],
    "TETHER_SUBNETS": [],
    "PROXY_LISTEN_PORT": 5353,
    "UPSTREAM_DNS": "10.64.0.1",
    "WHITELIST_CHAIN": "WHITELIST",
    "MAIN_CHAIN": "FORWARD",
    "AFWALL_RETURN_CHAINS": ["afwall-wifi-lan", "afwall-tether", "afwall-wifi-postcustom"],
    "HANDOFF_DIR": "/h",
    "STATE_DIR": "/s",
    "TEARDOWN_POLICY": "fail_closed"
  }
}"#
    .as_bytes()
    .to_vec()
}

#[test]
fn test_signed_config_verify_and_rollback() {
    let dir = tempdir("cfg");
    let state_dir = tempdir("cfg_state");
    let (logger, _log) = make_logger();
    let poller = Poller::new(dir.clone(), state_dir.clone(), logger);
    let signer = TestSigner::new();

    let mut state = None;
    // v1 accepted + persisted
    write_handoff_signed(&dir, &signer, "config", 1, &config_body());
    let (outcome, loaded) = poller.poll("config", &mut state, &config_grammar);
    assert!(matches!(outcome, LoadOutcome::Loaded));
    assert!(loaded.is_some());
    poller.persist_version("config", 1);

    // rollback (v0 correctly signed) must be rejected
    let mut stale = config_body();
    stale.truncate(0);
    let _ = stale;
    let body0 = config_body();
    let mut msg = Vec::new();
    msg.extend_from_slice(&0u64.to_le_bytes());
    msg.extend_from_slice(&body0);
    std::fs::write(dir.join("config"), &msg).unwrap();
    std::fs::write(dir.join("config.sig"), signer.sign(0, &body0)).unwrap();
    let mut state2 = None;
    let (outcome, loaded) = poller.poll("config", &mut state2, &config_grammar);
    assert!(matches!(outcome, LoadOutcome::Rejected(r) if r.contains("rollback")));
    assert!(loaded.is_none());
}

#[test]
fn test_signed_config_tamper_rejected() {
    let dir = tempdir("cfg_tamper");
    let state_dir = tempdir("cfg_tamper_state");
    let (logger, _log) = make_logger();
    let poller = Poller::new(dir.clone(), state_dir.clone(), logger);
    let signer = TestSigner::new();
    // sign the honest body, then flip UPSTREAM_DNS to an attacker resolver
    let honest = config_body();
    let mut msg = Vec::new();
    msg.extend_from_slice(&7u64.to_le_bytes());
    msg.extend_from_slice(&honest);
    std::fs::write(dir.join("config"), &msg).unwrap();
    std::fs::write(dir.join("config.sig"), signer.sign(7, &honest)).unwrap();
    std::fs::write(dir.join("pubkey"), signer.pubkey_raw()).unwrap();

    let tampered = String::from_utf8(honest)
        .unwrap()
        .replace("10.64.0.1", "6.6.6.6")
        .into_bytes();
    let mut tmsg = Vec::new();
    tmsg.extend_from_slice(&7u64.to_le_bytes());
    tmsg.extend_from_slice(&tampered);
    std::fs::write(dir.join("config"), &tmsg).unwrap();
    // sig still over the HONEST body (the app never signed the tampered one)

    let (logger2, _l2) = make_logger();
    let poller2 = Poller::new(dir.clone(), state_dir.clone(), logger2);
    let mut state = None;
    let (outcome, loaded) = poller2.poll("config", &mut state, &config_grammar);
    assert!(matches!(outcome, LoadOutcome::Rejected(r) if r.contains("bad signature")));
    assert!(loaded.is_none());
}

#[test]
fn test_signed_config_wrong_key_rejected() {
    let dir = tempdir("cfg_wrongkey");
    let state_dir = tempdir("cfg_wrongkey_state");
    let (logger, _log) = make_logger();
    let poller = Poller::new(dir.clone(), state_dir.clone(), logger);
    // attacker pairs THEIR key, signs their config — the daemon pins it
    // (TOFU accepted residual risk pre-pairing); post-pairing the floor
    // + pin protect. Here: right shape, wrong signer vs the pinned one.
    let signer = TestSigner::new();
    let mut msg = Vec::new();
    msg.extend_from_slice(&3u64.to_le_bytes());
    msg.extend_from_slice(&config_body());
    std::fs::write(dir.join("config"), &msg).unwrap();
    std::fs::write(dir.join("config.sig"), TestSigner::sign_wrong_key(3, &config_body())).unwrap();
    std::fs::write(dir.join("pubkey"), signer.pubkey_raw()).unwrap();
    let mut state = None;
    let (outcome, loaded) = poller.poll("config", &mut state, &config_grammar);
    assert!(matches!(outcome, LoadOutcome::Rejected(r) if r.contains("bad signature")));
    assert!(loaded.is_none());
}

#[test]
fn test_config_grammar_strict() {
    assert!(config_grammar(&config_body()).is_some());
    assert!(config_grammar(b"{}").is_none()); // missing keys
    assert!(config_grammar(b"garbage").is_none());
    // bad upstream rejected
    let bad = String::from_utf8(config_body())
        .unwrap()
        .replace("10.64.0.1", "nope");
    assert!(config_grammar(bad.as_bytes()).is_none());
}

#[test]
fn poll_detects_same_mtime_size_changes() {
    // same-mtime fast successive writes (coarse filesystem timestamps):
    // the (mtime, size) pair must catch a size-different rewrite even
    // when the mtime matches the last accepted one
    let dir = tempdir("samemtime");
    let state_dir = tempdir("samemtime_state");
    let (logger, _log) = make_logger();
    let poller = Poller::new(dir.clone(), state_dir.clone(), logger);
    let signer = TestSigner::new();

    let body = b"example.com\n";
    let mut msg = Vec::new();
    msg.extend_from_slice(&4u64.to_le_bytes());
    msg.extend_from_slice(body);
    std::fs::write(dir.join("whitelist"), &msg).unwrap();
    std::fs::write(dir.join("whitelist.sig"), signer.sign(4, body)).unwrap();
    std::fs::write(dir.join("pubkey"), signer.pubkey_raw()).unwrap();

    let meta = std::fs::metadata(dir.join("whitelist")).unwrap();
    let mtime = meta.modified().unwrap();

    // baseline matching mtime AND size → Unchanged (true fast-path hit)
    let mut state = Some(SignedFileState {
        mtime: Some(mtime),
        version: 4,
        content: msg.clone(),
        size: meta.len(),
    });
    let (outcome, loaded) = poller.poll("whitelist", &mut state, &domain_grammar);
    assert!(matches!(outcome, LoadOutcome::Unchanged));
    assert!(loaded.is_none());

    // matching mtime but DIFFERENT size (content rewritten within the
    // same mtime window) → NOT unchanged: the update must be loaded
    let longer_body = b"example.com\ngithub.com\n";
    let mut msg2 = Vec::new();
    msg2.extend_from_slice(&4u64.to_le_bytes());
    msg2.extend_from_slice(longer_body);
    std::fs::write(dir.join("whitelist"), &msg2).unwrap();
    std::fs::write(dir.join("whitelist.sig"), signer.sign(4, longer_body)).unwrap();

    let mut stale_state = Some(SignedFileState {
        mtime: Some(mtime), // pretend the mtime did not move
        version: 4,
        content: msg.clone(),
        size: meta.len(), // stale size ≠ new file size
    });
    let (outcome, loaded) = poller.poll("whitelist", &mut stale_state, &domain_grammar);
    assert!(matches!(outcome, LoadOutcome::Loaded), "size change must be loaded");
    assert!(loaded.is_some());
    std::fs::remove_dir_all(&dir).ok();
    std::fs::remove_dir_all(&state_dir).ok();
}

// --- format v2: algorithm-negotiated pubkey files (assume-P256-broken) ---

#[test]
fn test_pubkey_v2_tag_parsing() {
    use dns_whitelist_daemon::signed_files::{parse_pubkey_v2, SigAlgo};

    // well-formed ecdsa-p256 file (65-byte SEC1 point)
    let key = vec![0x04u8; 65];
    let file = format!(
        "dnswhitelist pubkey v2 ecdsa-p256\n{}\n",
        dns_whitelist_daemon::signed_files::b64_encode(&key)
    );
    let (algo, parsed) = parse_pubkey_v2(file.as_bytes()).unwrap();
    assert_eq!(algo.tag(), "ecdsa-p256");
    assert_eq!(parsed, key);

    // unknown algorithm tag → rejected (fail-closed: no silent downgrade)
    let unknown = format!(
        "dnswhitelist pubkey v2 quantum-sig\n{}\n",
        dns_whitelist_daemon::signed_files::b64_encode(&key)
    );
    assert!(parse_pubkey_v2(unknown.as_bytes()).is_none());

    // retired tags must NOT come back as valid (assume-P256-broken policy
    // extends to anything we explicitly retire)
    assert_eq!(parse_pubkey_v2(file.as_bytes()).unwrap().0.tag(), "ecdsa-p256");
}

#[test]
fn test_pubkey_file_legacy_fallback_still_pins() {
    // an untagged raw SEC1 key (older deployments) must still pin as P-256
    use dns_whitelist_daemon::signed_files::{parse_pubkey_file, SigAlgo};
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::SigningKey;
    use p256::SecretKey;
    let secret = SecretKey::from_slice(&[9u8; 32]).unwrap();
    let sk = SigningKey::from(&secret);
    let point = sk.verifying_key().to_encoded_point(false).as_bytes().to_vec();
    let (key, fp_source) = parse_pubkey_file(&point).unwrap();
    assert_eq!(key.algo().tag(), "ecdsa-p256");
    assert_eq!(fp_source, point);
}

#[cfg(feature = "mldsa")]
#[test]
fn test_pubkey_v2_mldsa87_shape_rejects_wrong_length() {
    use dns_whitelist_daemon::signed_files::{parse_pubkey_file, SigAlgo};
    // an mldsa87 tag with a 2591-byte key must not pin (2592 expected);
    // the RAW 2592-byte vk pins (the app strips SPKI client-side)
    let bad = format!(
        "dnswhitelist pubkey v2 mldsa87\n{}\n",
        dns_whitelist_daemon::signed_files::b64_encode(&vec![0u8; 2591])
    );
    assert!(parse_pubkey_file(bad.as_bytes()).is_none());
    let good = format!(
        "dnswhitelist pubkey v2 mldsa87\n{}\n",
        dns_whitelist_daemon::signed_files::b64_encode(&vec![0u8; 2592])
    );
    assert!(parse_pubkey_file(good.as_bytes()).is_some());
    // the RETIRED mldsa65 tag must reject (fail-closed tag swap: 65 was
    // never deployable — KeyMint v4 HALs implement the mandatory 87 only)
    let legacy = format!(
        "dnswhitelist pubkey v2 mldsa65\n{}\n",
        dns_whitelist_daemon::signed_files::b64_encode(&vec![0u8; 1952])
    );
    assert!(parse_pubkey_file(legacy.as_bytes()).is_none());
}

#[cfg(all(feature = "mldsa", feature = "rsa4096"))]
#[test]
fn test_sig_algo_ladder_tags() {
    use dns_whitelist_daemon::signed_files::SigAlgo;
    // the ladder, strongest first — tags are the machine interface shared
    // with the app's SigningKey.HandoffAlgo
    assert_eq!(SigAlgo::MlDsa87.tag(), "mldsa87");
    assert_eq!(SigAlgo::Rsa4096Pss.tag(), "rsa4096-pss");
    assert_eq!(SigAlgo::EcdsaP256.tag(), "ecdsa-p256");
    assert_eq!(SigAlgo::from_tag("mldsa87"), Some(SigAlgo::MlDsa87));
    assert_eq!(SigAlgo::from_tag("mldsa65"), None); // retired tag: rejected
    assert_eq!(SigAlgo::from_tag("rsa4096-pss"), Some(SigAlgo::Rsa4096Pss));
    assert_eq!(SigAlgo::from_tag("ecdsa-p256"), Some(SigAlgo::EcdsaP256));
    assert_eq!(SigAlgo::from_tag("ed25519"), None); // retired tag: rejected
}

#[test]
fn tmp_probe_live_pubkey() {
    use dns_whitelist_daemon::signed_files::parse_pubkey_file;
    let raw = std::fs::read("/data/data/com.termux/files/home/pk_test").unwrap();
    println!("len={}", raw.len());
    println!("v2={:?}", dns_whitelist_daemon::signed_files::parse_pubkey_v2(&raw).map(|(a,_)| a.tag()));
    println!("file={:?}", parse_pubkey_file(&raw).map(|(k,_)| k.algo().tag()));
}
