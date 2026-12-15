//! The handoff lock's cross-process contract: uncontended = Ok; a held
//! lock = a bounded, HARD Err (no unlocked mode, no indefinite wedge);
//! release = Ok again. The contender is the daemon's own binary via
//! its `--dev-hold-handoff-lock` test seam — a second PROCESS is
//! required because fcntl record locks do not conflict within one
//! process (the app↔daemon pair is exactly the cross-process case the
//! lock exists for).

use dns_whitelist_daemon::daemon_loop::acquire_handoff_lock;
use std::time::{Duration, Instant};

#[test]
fn handoff_lock_uncontended_ok_contended_err_then_ok() {
    let exe = env!("CARGO_BIN_EXE_dns_whitelist_daemon");
    let dir = std::env::temp_dir().join(format!(
        "dnswhitelist-hlock-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    // 1. uncontended acquire + release
    {
        let f = acquire_handoff_lock(&dir).expect("uncontended acquire must succeed");
        drop(f); // release
    }

    // 2. contended: the child holds the lock; the parent's acquire must
    //    fail hard within the ~2s budget (not block, not proceed)
    let mut child = std::process::Command::new(exe)
        .args([
            "--dev-hold-handoff-lock",
            dir.to_str().unwrap(),
            "4",
        ])
        .spawn()
        .expect("the holder child must spawn");
    let marker = dir.join(".held");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !marker.exists() {
        assert!(
            Instant::now() < deadline,
            "the holder child never signalled (.held missing)"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    let t0 = Instant::now();
    let err = acquire_handoff_lock(&dir);
    let elapsed = t0.elapsed();
    assert!(err.is_err(), "a held lock must fail hard: {err:?}");
    assert!(
        elapsed >= Duration::from_millis(1500) && elapsed <= Duration::from_secs(5),
        "the refusal must respect the ~2s budget: {elapsed:?}"
    );

    // 3. the child exits (its 4s hold ends) → the lock is reacquirable
    let status = child.wait().expect("the holder child must exit");
    assert!(status.success());
    let f = acquire_handoff_lock(&dir).expect("the lock must be reacquirable after release");
    drop(f);
    let _ = std::fs::remove_dir_all(&dir);
}
