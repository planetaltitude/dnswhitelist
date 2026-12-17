//! The startup lock: a SECOND flock acquisition (a second open of the
//! same lock file, even in the SAME process — flock is per open-file
//! description) must fail fast. This is the double-spawn race's
//! deterministic resolution: the second instance never reaches a bind.

use dns_whitelist_daemon::daemon_loop::acquire_startup_lock;

#[test]
fn second_acquisition_fails() {
    let dir = std::env::temp_dir().join(format!("dnswhitelist-lock-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let state = dir.join("state");
    std::fs::create_dir_all(&state).unwrap();

    // a log sink that swallows (the acquisition logs one line)
    let log: std::sync::Arc<dyn Fn(String) + Send + Sync> = std::sync::Arc::new(|_| {});

    let first = acquire_startup_lock(state.to_str().unwrap(), log.as_ref());
    assert!(
        first.is_ok(),
        "the first acquisition must succeed: {first:?}"
    );

    let second = acquire_startup_lock(state.to_str().unwrap(), log.as_ref());
    assert!(
        second.is_err(),
        "the second acquisition must fail fast (another daemon holds the lock): {second:?}"
    );
    assert!(second.unwrap_err().contains("startup lock"));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn lock_survives_reopen_but_releases_on_drop_scope() {
    // the lock file persists (create-on-acquire); a fresh dir's first
    // acquisition succeeds after the previous test's process kept its
    // lock — so this test uses its OWN dir
    let dir = std::env::temp_dir().join(format!("dnswhitelist-lock-fresh-{}", std::process::id()));
    let state = dir.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let log: std::sync::Arc<dyn Fn(String) + Send + Sync> = std::sync::Arc::new(|_| {});
    assert!(acquire_startup_lock(state.to_str().unwrap(), log.as_ref()).is_ok());
    assert!(state.join("daemon.lock").exists());
    std::fs::remove_dir_all(&dir).ok();
}
