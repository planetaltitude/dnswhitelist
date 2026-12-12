//! Parity tests for rate_limiter — transcribed from the python suite's
//! RateLimiterTests (test_daemon_security.py) using synthetic clocks.

use dns_whitelist_daemon::rate_limiter::RateLimiter;
use std::time::{Duration, Instant};

fn at(secs: f64) -> Instant {
    // synthetic clock anchored at a fixed point
    static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let base = *BASE.get_or_init(Instant::now);
    base + Duration::from_secs_f64(secs)
}

#[test]
fn test_burst_allows_initial_burst() {
    let rl = RateLimiter::new(25, 64);
    for _ in 0..64 {
        assert!(rl.allow_at("10.0.0.1", at(0.0)));
    }
    assert!(!rl.allow_at("10.0.0.1", at(0.0))); // burst exhausted
}

#[test]
fn test_default_burst_is_10() {
    let rl = RateLimiter::new(25, 10);
    for _ in 0..10 {
        assert!(rl.allow_at("10.0.0.1", at(0.0)));
    }
    assert!(!rl.allow_at("10.0.0.1", at(0.0)));
}

#[test]
fn test_refill_over_time() {
    let rl = RateLimiter::new(25, 10);
    for _ in 0..10 {
        assert!(rl.allow_at("10.0.0.1", at(0.0)));
    }
    assert!(!rl.allow_at("10.0.0.1", at(0.0)));
    // 0.08s at 25qps = 2 tokens
    assert!(rl.allow_at("10.0.0.1", at(0.08)));
    assert!(rl.allow_at("10.0.0.1", at(0.08)));
    assert!(!rl.allow_at("10.0.0.1", at(0.08)));
}

#[test]
fn test_per_client_isolation() {
    let rl = RateLimiter::new(25, 10);
    for _ in 0..10 {
        assert!(rl.allow_at("10.0.0.1", at(0.0)));
    }
    assert!(!rl.allow_at("10.0.0.1", at(0.0)));
    // different client unaffected
    assert!(rl.allow_at("10.0.0.2", at(0.0)));
}

#[test]
fn test_disabled_when_qps_zero() {
    let rl = RateLimiter::new(0, 10);
    for _ in 0..1000 {
        assert!(rl.allow_at("10.0.0.1", at(0.0)));
    }
}

#[test]
fn test_prune_stale_buckets() {
    let rl = RateLimiter::new(25, 10);
    assert!(rl.allow_at("10.0.0.1", at(0.0)));
    assert!(rl.allow_at("10.0.0.2", at(0.0)));
    assert_eq!(rl.bucket_count(), 2);
    rl.prune_at(300.0, at(301.0));
    assert_eq!(rl.bucket_count(), 0);
}

#[test]
fn test_burst_64_capacity_matches_config() {
    // config RATE_LIMIT_BURST=64: 64 parallel ChromeOS queries pass
    let rl = RateLimiter::new(25, 64);
    let mut ok = 0;
    for _ in 0..64 {
        if rl.allow_at("10.0.0.1", at(0.0)) {
            ok += 1;
        }
    }
    assert_eq!(ok, 64);
}

// ─── adversarial bounds (the spoofed-source flood class) ───

#[test]
fn test_prune_bounds_memory_under_rotating_sources() {
    // 10_000 distinct spoofed sources, then prune: memory must return
    // to zero (the flood's buckets all go stale together)
    let rl = RateLimiter::new(25, 10);
    for i in 0..10_000 {
        assert!(rl.allow_at(&format!("10.{:.}.0.{}", i / 256, i % 256), at(0.0)));
    }
    assert_eq!(rl.bucket_count(), 10_000);
    rl.prune_at(300.0, at(299.0));
    assert_eq!(rl.bucket_count(), 10_000, "fresh buckets survive");
    rl.prune_at(300.0, at(301.0));
    assert_eq!(rl.bucket_count(), 0, "stale buckets pruned");
}

#[test]
fn test_prune_keeps_active_buckets() {
    // an ACTIVE client (packet 1s ago) must not lose its tokens
    let rl = RateLimiter::new(25, 10);
    assert!(rl.allow_at("10.0.0.9", at(0.0)));
    // a KEEPALIVE packet at 50s: the client is ACTIVE (bucket `last`
    // moves forward — the flood buckets from t=0 stay stale)
    assert!(rl.allow_at("10.0.0.9", at(50.0)));
    rl.prune_at(300.0, at(301.0));
    assert_eq!(rl.bucket_count(), 1, "the active bucket survives");
    // the client kept its bucket (tokens refilled to burst by the
    // 25qps refill since t=50): spend the full burst at ONE instant —
    // all 10 pass, the 11th bites
    let mut ok = 0;
    for _ in 0..10 {
        if rl.allow_at("10.0.0.9", at(301.0)) {
            ok += 1;
        }
    }
    assert_eq!(ok, 10, "active client keeps its full burst");
    assert!(!rl.allow_at("10.0.0.9", at(301.0)), "then the limiter bites");
}
