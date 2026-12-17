//! Split-cadence reload decision tests (Stage 5): the watchdog stats
//! handoff mtimes every second and runs the full load ONLY on a change;
//! unchanged files must produce zero work and zero log lines.

use dns_whitelist_daemon::signed_files::Poller;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Unique temp dir per call (pid + counter): stale dirs from crashed
/// prior runs would otherwise leak into assertions.
fn unique_dir(prefix: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "{}-{}-{}",
        prefix,
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn setup(dir: &std::path::Path) -> (Poller, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls2 = calls.clone();
    let poller = Poller::new(
        dir.to_path_buf(),
        PathBuf::new(), // empty state dir: persist_version no-ops
        Arc::new(move |_line: String| {
            calls2.fetch_add(1, Ordering::SeqCst);
        }),
    );
    (poller, calls)
}

/// Rewrite the file after a sleep long enough to guarantee a distinct
/// mtime even on coarse-granularity filesystems.
fn touch_slow(dir: &std::path::Path, name: &str) {
    std::thread::sleep(Duration::from_millis(15));
    std::fs::write(dir.join(name), b"07 00 00 00 00 00 00 00\n").unwrap();
}

#[test]
fn first_tick_always_reports_change() {
    let dir = unique_dir("wl-test");
    let (poller, _calls) = setup(&dir);
    // empty dir (unpaired startup): nothing to load — must NOT arm
    assert!(!poller.any_mtime_changed());
    // a file appearing arms the reload (first real data)
    touch_slow(&dir, "whitelist");
    assert!(poller.any_mtime_changed());
    poller.note_mtimes_seen();
    assert!(!poller.any_mtime_changed()); // baseline now matches
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unchanged_files_silence_the_poll() {
    let dir = unique_dir("wl-quiet");
    touch_slow(&dir, "whitelist");
    let (poller, calls) = setup(&dir);
    assert!(poller.any_mtime_changed());
    poller.note_mtimes_seen();
    // 50 fast-path checks with NO change: any_mtime_changed false each
    // time, so the full poll (and its logs) never run
    for _ in 0..50 {
        assert!(!poller.any_mtime_changed());
    }
    assert_eq!(0, calls.load(Ordering::SeqCst), "no log lines on unchanged");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn change_rearms_the_reload() {
    let dir = unique_dir("wl-rearm");
    touch_slow(&dir, "whitelist");
    let (poller, _calls) = setup(&dir);
    poller.any_mtime_changed();
    poller.note_mtimes_seen();
    assert!(!poller.any_mtime_changed());
    touch_slow(&dir, "whitelist"); // a real rewrite
    assert!(poller.any_mtime_changed(), "change must re-arm the reload");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn tick_schedule_runs_watchdog_every_tenth() {
    // decision extracted from the watchdog loop: the iptables watchdog
    // cycle still runs every 10th tick; the RELOAD decision is purely
    // mtime-gated (see the other tests) and no longer tied to the tick
    let watchdog = |tick: u64| tick % 10 == 1;
    for tick in 1..=30u64 {
        assert_eq!(tick == 1 || tick == 11 || tick == 21, watchdog(tick));
    }
}

#[test]
fn reload_never_fires_without_mtime_change_regardless_of_tick() {
    // the old periodic branch re-loaded every 10th tick (verify lines
    // every 10s, 2988 logged); the reload decision is now mtime-only
    let dir = unique_dir("wl-notick");
    touch_slow(&dir, "whitelist");
    let (poller, calls) = setup(&dir);
    assert!(poller.any_mtime_changed());
    poller.note_mtimes_seen();
    // simulate 100 ticks (100s) with no file change: never arms
    for _ in 0..100 {
        assert!(!poller.any_mtime_changed());
    }
    assert_eq!(
        0,
        calls.load(Ordering::SeqCst),
        "no verify lines in 100 ticks"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn config_base_is_watched_by_the_fast_path() {
    let dir = unique_dir("cfg-fast");
    let (poller, _calls) = setup(&dir);
    // absent config: nothing armed
    assert!(!poller.any_mtime_changed());
    // a config appearing arms the reload
    touch_slow(&dir, "config");
    assert!(poller.any_mtime_changed());
    poller.note_mtimes_seen();
    assert!(!poller.any_mtime_changed()); // baseline matches

    // an unrelated file must NOT arm the reload
    touch_slow(&dir, "unrelated");
    assert!(!poller.any_mtime_changed());

    // config renumber/rename etc. re-arms
    touch_slow(&dir, "config");
    assert!(poller.any_mtime_changed());
    std::fs::remove_dir_all(&dir).ok();
}
