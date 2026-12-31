//! The periodic self-instrumentation: one line per minute with the
//! daemon's CPU time, RSS, and the query/validate counters — riding
//! the existing log pipeline (the Logs page + the signed export), so
//! perf/battery history is part of the evidence already collected.
//!
//! DESIGN: deliberately dumb. One thread, one /proc read, one log
//! line; every failure path = skip the sample (a missing /proc entry
//! or a parse miss can never break the daemon). The counters are
//! relaxed atomics incremented on the query path.

use crate::daemon_loop::Shared;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

/// Parse utime+stime (clock ticks) from a /proc/<pid>/stat buffer.
/// The comm field may contain spaces and parens — everything after the
/// LAST ')' is field 3 (state); utime/stime are overall fields 14/15,
/// i.e. indexes 11/12 of the after-comm list.
pub fn parse_cpu_ticks(stat_text: &str) -> Option<(u64, u64)> {
    let after = stat_text.rfind(')')? + 2; // past ") "
    let fields: Vec<&str> = stat_text[after..].split_whitespace().collect();
    if fields.len() < 13 {
        return None;
    }
    let utime = fields[11].parse::<u64>().ok()?;
    let stime = fields[12].parse::<u64>().ok()?;
    Some((utime, stime))
}

/// Cumulative CPU ticks for THIS process (utime + stime).
pub fn process_cpu_ticks() -> Option<(u64, u64)> {
    let text = std::fs::read_to_string("/proc/self/stat").ok()?;
    parse_cpu_ticks(&text)
}

/// Resident set size in kB (VmRSS from /proc/self/status).
pub fn process_rss_kb() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: u64 = rest.trim().split_whitespace().next()?.parse().ok()?;
            return Some(kb);
        }
    }
    None
}

/// The log line, as a pure function (testable).
pub fn stats_line(
    cpu_ticks: u64,
    delta_ticks: u64,
    rss_kb: u64,
    queries: u64,
    validations: u64,
    pairs: usize,
    pair_cap: usize,
    zones: usize,
) -> String {
    format!(
        "[*] stats: cpu {:.2}s total (+{:.2}s/300s), rss {}kB, queries {}, dnssec validations {}, pairs {}/{}, zones {}",
        cpu_ticks as f64 / 100.0,
        delta_ticks as f64 / 100.0,
        rss_kb,
        queries,
        validations,
        pairs,
        pair_cap,
        zones
    )
}

/// Spawn the 60-second sampler. Exits cleanly with the daemon (the
/// stop flag's wait is the sleep). Never panics: every read failure
/// just skips the sample.
pub fn spawn_stats_sampler(shared: &Arc<Shared>) {
    let shared = Arc::clone(shared);
    std::thread::spawn(move || {
        let mut last_cpu: Option<u64> = None;
        loop {
            if shared.stop.wait(Duration::from_secs(300)) {
                break;
            }
            let (utime, stime) = match process_cpu_ticks() {
                Some(v) => v,
                None => continue,
            };
            let cpu = utime + stime;
            let delta = last_cpu.map(|prev| cpu.saturating_sub(prev)).unwrap_or(0);
            last_cpu = Some(cpu);
            let rss = process_rss_kb().unwrap_or(0);
            let queries = shared.stat_queries.load(Ordering::Relaxed);
            let validations = shared.stat_validations.load(Ordering::Relaxed);
            // the table occupancy: the pair LRU (cap MAX_ENTRIES) + the
            // DNSSEC zone cache — the numbers with real caps
            let (pairs, pair_cap) = {
                let pipeline = shared.pipeline.lock().unwrap();
                (pipeline.dns_seen.len(), pipeline.max_entries)
            };
            let zones = shared.dnssec.zone_cache_len();
            (shared.log)(stats_line(
                cpu,
                delta,
                rss,
                queries,
                validations,
                pairs,
                pair_cap,
                zones,
            ));
        }
    });
}
