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
    assert!(
        !rl.allow_at("10.0.0.9", at(301.0)),
        "then the limiter bites"
    );
}

// ── the red-team: the adversarial rate patterns ──
//
// The patterns the red-team walk probes (the CS beacons, the reflected
// DNS, the sustained floods) against the limiter's actual semantics —
// the bounds are the flood-defense; the beacon's DETERRENT is the
// whitelist's refusal, not the limiter.

#[test]
fn redteam_cs_beacon_low_rate_never_trips_the_flood_limiter() {
    // the CS beacon's pacing: one query per minute (the sleep+jitter).
    // The refill (qps × elapsed) clamps at the burst cap, so a 1/min
    // beacon never exhausts the bucket — the beacon's deterrence is
    // the whitelist's refusal, not the rate limiter.
    let rl = RateLimiter::new(25, 10);
    for minute in 0..200u64 {
        assert!(
            rl.allow_at("10.0.0.1", at((minute * 60) as f64)),
            "a 1/min beacon must never trip the flood limiter"
        );
    }
}

#[test]
fn redteam_reflected_dns_combined_rate_capped_recovery_after() {
    // The reflected-DNS attack: the tether-adjacent attacker spoofs
    // the VICTIM's address and floods at 100 qps. The victim's
    // queries share the same bucket (the same-L2 spoofing is
    // un-filterable at our layer — the known trade), so the victim
    // competes with the flood for the qps budget: the COMBINED
    // pass-rate never exceeds the configured cap, the other clients'
    // buckets are untouched, and when the flood stops the refill
    // recovers the bucket within a fraction of a second.
    let rl = RateLimiter::new(25, 10);
    // the sustained spoofed-flood at 100 qps (≥ the 25 qps refill)
    let mut flood_allowed = 0usize;
    for t in 0..400u64 {
        if rl.allow_at("victim", at(t as f64 * 0.01)) {
            flood_allowed += 1;
        }
    }
    let window = 4.0f64;
    let ceiling = 10 + (25.0 * window).ceil() as usize + 1;
    assert!(
        flood_allowed <= ceiling,
        "the flood's pass-through is capped at burst + qps×window (≤{ceiling}), got {flood_allowed}"
    );
    // the other clients are unaffected (the per-src keys)
    assert!(
        rl.allow_at("other-client", at(4.005)),
        "the other clients are unaffected"
    );
    // the flood stops → the refill recovers the victim's bucket
    assert!(
        rl.allow_at("victim", at(5.0)),
        "1s after the flood stops the bucket is refilled (25/s refills a 10-burst in 0.4s)"
    );
}

#[test]
fn redteam_sustained_flood_capped_at_qps_never_more() {
    // The sustained flood (100 qps from one source): the limiter caps
    // the pass-through AT the configured qps (the burst absorbs the
    // first moment; after that the pass-rate = the refill = qps). The
    // flood passes at most burst + qps×window — never more. The
    // healthy clients' buckets are separate and full-capacity.
    let rl = RateLimiter::new(25, 10);
    let window = 4.0f64; // seconds
    let step = 0.01f64;
    let mut allowed = 0usize;
    let steps = (window / step) as u64;
    for t in 0..steps {
        if rl.allow_at("attacker", at(t as f64 * step)) {
            allowed += 1;
        }
    }
    let ceiling = 10 + (25.0 * window).ceil() as usize + 1;
    assert!(
        allowed <= ceiling,
        "the flood passes at most burst + qps×window (≤{ceiling}), got {allowed}"
    );
    // the healthy client: the full burst at the same moments
    for i in 0..10 {
        assert!(
            rl.allow_at("healthy", at(i as f64 * 0.01)),
            "the healthy client gets its full burst"
        );
    }
}
