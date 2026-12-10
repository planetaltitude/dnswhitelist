//! The watched-bases drift guard: any_mtime_changed and
//! note_mtimes_seen MUST iterate the same set — an asymmetry (the
//! daemon_enabled omission, Dec 2026) made the change-detector fire
//! every tick: a 1s reload loop (crypto verifies + log spam), probed
//! live. The shared WATCHED_BASES constant is the fix; this test pins
//! the two functions' behavior to the same set.

use dns_whitelist_daemon::signed_files::Poller;
use std::sync::Arc;

#[test]
fn watcher_and_notifier_cover_the_same_bases() {
    // a temp handoff dir with one file per base; the poller's state dir
    // empty (no floors)
    let dir = std::env::temp_dir().join(format!("dnw_bases_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for base in Poller::WATCHED_BASES {
        let p = dir.join(base);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, vec![0u8; 8]).unwrap(); // version header only
        std::fs::write(dir.join(format!("{}.sig", base)), "AAAA").unwrap();
    }
    let log: Arc<dyn Fn(String) + Send + Sync> = Arc::new(|_| {});
    let poller = Poller::new(dir.clone(), dir.join("state"), log);

    // the first any_mtime_changed: nothing noted yet → true (changed)
    assert!(poller.any_mtime_changed());
    // note the baselines
    poller.note_mtimes_seen();
    // THE DRIFT GUARD: after noting, EVERY base must compare unchanged —
    // a missed base (the old daemon_enabled omission) makes this false
    assert!(
        !poller.any_mtime_changed(),
        "any_mtime_changed must be false after note_mtimes_seen — \
         a true here means the watcher/noter base lists drifted"
    );
    // touching any ONE base fires exactly that change (the size changes
    // too: the (mtime,size) pair must differ — coarse mtime granularity
    // makes a same-size rewrite ambiguous)
    let p = dir.join("daemon_enabled");
    std::fs::write(&p, vec![0u8; 16]).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    assert!(poller.any_mtime_changed());
    poller.note_mtimes_seen();
    assert!(!poller.any_mtime_changed());
    let _ = std::fs::remove_dir_all(&dir);
}
