//! Timestamp formatting tests (Stage 5): pure-std local time with
//! explicit offset — python daemon parity prefix + the operator's
//! ±HHMM. The math is a pure function (format_epoch_local) so all the
//! interesting cases are testable without a clock or subprocess.

use dns_whitelist_daemon::daemon_loop::{format_epoch_local, parse_offset};

#[test]
fn epoch_zero_utc_is_jan_1() {
    assert_eq!(format_epoch_local(0, 0), "Jan 01 00:00:00 +0000");
}

#[test]
fn negative_offset_rolls_date_back() {
    // -7h offset: midnight UTC = 17:00 Dec 31 local (UTC is 7h ahead)
    assert_eq!(format_epoch_local(0, -25200), "Dec 31 17:00:00 -0700");
}

#[test]
fn known_epoch_fixture_pst() {
    // 2023-11-14T22:13:20Z with -0700 → 15:13:20 Nov 14
    // (22:13:20 UTC - 7h = 15:13:20, same day)
    assert_eq!(
        format_epoch_local(1_700_000_000, -25200),
        "Nov 14 15:13:20 -0700"
    );
}

#[test]
fn positive_offset_rolls_date_forward() {
    // +5:30 (India): midnight UTC → 05:30 same day
    assert_eq!(format_epoch_local(0, 19800), "Jan 01 05:30:00 +0530");
}

#[test]
fn leap_year_date_formats() {
    // 2024-02-29T12:00:00Z, +0000
    // epoch: 2024-03-01T00:00:00Z minus 12h → 1709208000
    assert_eq!(
        format_epoch_local(1_709_208_000, 0),
        "Feb 29 12:00:00 +0000"
    );
}

#[test]
fn year_end_boundary() {
    // 2023-12-31T23:59:59Z
    assert_eq!(
        format_epoch_local(1_704_067_199, 0),
        "Dec 31 23:59:59 +0000"
    );
}

#[test]
fn parse_offset_utc() {
    assert_eq!(parse_offset("+0000"), Some(0));
    assert_eq!(parse_offset("-0700"), Some(-25200));
    assert_eq!(parse_offset("+0530"), Some(19800));
}

#[test]
fn parse_offset_garbage_is_none() {
    assert_eq!(parse_offset(""), None);
    assert_eq!(parse_offset("xx"), None);
    assert_eq!(parse_offset("-2430"), None); // hh > 23
    assert_eq!(parse_offset("+0060"), None); // mm > 59
    assert_eq!(parse_offset("-07:00"), None); // wrong shape
    assert_eq!(parse_offset("0700"), None); // missing sign
}

#[test]
fn offset_string_roundtrip() {
    // parse then format: the offset digits reappear in the prefix
    let off = parse_offset("-0700").unwrap();
    assert_eq!(format_epoch_local(0, off), "Dec 31 17:00:00 -0700");
}

#[test]
fn shape_matches_python_parity_plus_offset() {
    // components: 3-letter month, space, 2-digit day, HH:MM:SS, ±HHMM
    let s = format_epoch_local(1_700_000_000, -25200);
    let parts: Vec<&str> = s.split(' ').collect();
    assert_eq!(parts.len(), 4);
    assert_eq!(parts[0].len(), 3);
    assert!(parts[0].chars().all(|c| c.is_alphabetic()));
    assert_eq!(parts[1].len(), 2);
    assert!(parts[2]
        .split(':')
        .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_digit())));
    let off = parts[3];
    assert!(off.starts_with('-') || off.starts_with('+'));
    assert_eq!(off.len(), 5);
}

// ─── global UDP worker cap (the adversarial spoofed-source bound) ───

#[test]
fn test_udp_worker_cap_cas_semantics() {
    // the accept loop's exact pattern: try_update increments below cap,
    // fails at cap; the worker decrements on exit — concurrency safe
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    let counter = Arc::new(AtomicUsize::new(0));
    const CAP: usize = 8;
    let mut admitted = 0;
    let mut rejected = 0;
    // 20 concurrent "arrivals" against a cap of 8
    let mut handles = Vec::new();
    for _ in 0..20 {
        let c = counter.clone();
        handles.push(std::thread::spawn(move || {
            let admitted = c
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                    if n < CAP {
                        Some(n + 1)
                    } else {
                        None
                    }
                })
                .is_ok();
            if admitted {
                // hold the slot briefly to force contention
                std::thread::sleep(std::time::Duration::from_millis(5));
                c.fetch_sub(1, Ordering::SeqCst);
            }
            admitted
        }));
    }
    for h in handles {
        if h.join().unwrap() {
            admitted += 1;
        } else {
            rejected += 1;
        }
    }
    assert_eq!(admitted + rejected, 20);
    // the cap bounds CONCURRENCY, not total: with 5ms holds, far more
    // than 8 total get admitted across rounds — the invariant is that
    // the counter NEVER exceeded CAP
    assert!(admitted >= CAP, "at least one full round admitted");
    assert_eq!(counter.load(Ordering::SeqCst), 0, "all slots released");
}

#[test]
fn test_udp_worker_cap_never_exceeded_under_storm() {
    // 500 arrivals held open: exactly CAP admitted, the rest dropped,
    // counter returns to 0 after release
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::sync::Mutex;
    let counter = Arc::new(AtomicUsize::new(0));
    let held = Arc::new(Mutex::new(0usize));
    const CAP: usize = 64;
    let mut handles = Vec::new();
    let dropped = Arc::new(AtomicUsize::new(0));
    for _ in 0..500 {
        let c = counter.clone();
        let held = held.clone();
        let dropped = dropped.clone();
        handles.push(std::thread::spawn(move || {
            if c.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                if n < CAP {
                    Some(n + 1)
                } else {
                    None
                }
            })
            .is_ok()
            {
                *held.lock().unwrap() += 1;
                // hold until all arrivals decided (counter never moves)
            } else {
                dropped.fetch_add(1, Ordering::SeqCst);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(held.lock().unwrap().clone(), CAP, "exactly CAP held");
    assert_eq!(dropped.load(Ordering::SeqCst), 500 - CAP, "rest dropped");
    assert_eq!(counter.load(Ordering::SeqCst), CAP, "held slots counted");
}

/// The TCP-client cap (MAX_TCP_CLIENTS, wired into serve_tcp_forever's
/// accept loop): admit below cap, drop AT cap — the fail-closed direction
/// (the client reconnects; DNS tolerates loss). The daemon_loop harness
/// exercises the UDP shape (CAP=64); this pins the TCP decision that the
/// config knob actually gates the accept loop.
#[test]
fn tcp_cap_admits_below_and_drops_at_config_cap() {
    use dns_whitelist_daemon::daemon_loop::tcp_cap_admits;
    // admit: below cap (0..cap) — Some(n+1), the CAS's next value
    assert_eq!(tcp_cap_admits(0, 32), Some(1));
    assert_eq!(tcp_cap_admits(31, 32), Some(32));
    // drop: AT cap and above — None
    assert_eq!(tcp_cap_admits(32, 32), None);
    assert_eq!(tcp_cap_admits(33, 32), None);
    // degenerate cap: config grammar floors at 1 — nothing is admitted
    assert_eq!(tcp_cap_admits(0, 1), Some(1));
    assert_eq!(tcp_cap_admits(1, 1), None);
}

// === the pair-arm gate (the reply path's bounded hold) ===

use dns_whitelist_daemon::daemon_loop::wait_for_pair_arms;

#[test]
fn pair_arms_signaled_before_the_wait_settle_immediately() {
    // the normal case: the pair worker completed the kernel write
    // before the reply path even started waiting
    let (tx, rx) = std::sync::mpsc::channel();
    tx.send(()).unwrap();
    let started = std::time::Instant::now();
    wait_for_pair_arms(vec![rx]);
    assert!(started.elapsed() < std::time::Duration::from_millis(100));
}

#[test]
fn pair_arms_dropped_sender_counts_as_settled() {
    // the queue-cap drop path: the sender dies unread — the receiver
    // sees Disconnected and the wait ends (the pair behaves exactly as
    // it does today; the fail-closed direction is unchanged)
    let (tx, rx) = std::sync::mpsc::channel();
    drop(tx);
    wait_for_pair_arms(vec![rx]);
}

#[test]
fn pair_arms_hold_until_the_sender_answers() {
    // THE INDEFINITE HOLD: a slow arm (the worker busy) is WAITED FOR
    // — no deadline sends the reply unguarded. The sender fires at
    // 80ms; the wait must last at least that long (and end  at the
    // send, not at a guessed budget).
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(80));
        let _ = tx.send(());
    });
    let started = std::time::Instant::now();
    wait_for_pair_arms(vec![rx]);
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(75),
        "the reply must hold until the arm fires, not cut off early"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "the wait ends at the sender's word"
    );
}

#[test]
fn pair_arms_all_must_fire_before_the_reply() {
    // the multi-IP case: EVERY arm must fire — a reply after only the
    // first is the race the gate exists to prevent
    let rxs: Vec<std::sync::mpsc::Receiver<()>> = (0..3)
        .map(|i| {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(20 * (i + 1)));
                let _ = tx.send(());
            });
            rx
        })
        .collect();
    let started = std::time::Instant::now();
    wait_for_pair_arms(rxs);
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(55),
        "all three arms (the last at 60ms) must fire before the reply"
    );
}

#[test]
fn pair_arms_firing_within_the_budget_all_settle() {
    // staggered completions: the wait ends only after the last sender
    let rxs: Vec<std::sync::mpsc::Receiver<()>> = (0..3)
        .map(|i| {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(20 * (i + 1)));
                let _ = tx.send(());
            });
            rx
        })
        .collect();
    wait_for_pair_arms(rxs);
}
