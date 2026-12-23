//! The stats sampler's parsing — every failure path is None (skip the
//! sample, never break the daemon), and the line format is stable
//! (the app's LogParser and the exports consume it).

use dns_whitelist_daemon::stats::{parse_cpu_ticks, process_cpu_ticks, stats_line};

#[test]
fn cpu_ticks_parse_the_comm_trap() {
    // comm with spaces AND parens — the rfind(')') discipline is the
    // whole game; after-comm layout: state ppid pgrp session tty tpgid
    // flags minflt cminflt majflt cmajflt UTIME STIME (indexes 11/12)
    let line = concat!(
        "1234 (dns daemon (weird) v2) R 1 2 3 456 789 0 0 0 0 0 100 200 ",
        "0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0"
    );
    assert_eq!(parse_cpu_ticks(&line), Some((100, 200)));
}

#[test]
fn cpu_ticks_truncated_is_none() {
    assert_eq!(parse_cpu_ticks("1234 (x) R 1 2"), None);
    assert_eq!(parse_cpu_ticks(""), None);
    assert_eq!(parse_cpu_ticks("1234 (x) R 1 2 3 4 5 6 7 8 9 notanumber"), None);
}

#[test]
fn cpu_ticks_live_process() {
    // the REAL /proc/self/stat parses on this machine (a smoke check)
    assert!(process_cpu_ticks().is_some());
}

#[test]
fn stats_line_format_is_stable() {
    assert_eq!(
        stats_line(1240, 80, 9400, 4567, 412, 89, 500, 7),
        "[*] stats: cpu 12.40s total (+0.80s/300s), rss 9400kB, queries 4567, dnssec validations 412, pairs 89/500, zones 7"
    );
}

#[test]
fn battery_reader_smoke() {
    // on a real device the power_supply nodes exist; on a bare VM they
    // may not — BOTH are acceptable (None-safe by design)
    let _ = read_battery();
}
