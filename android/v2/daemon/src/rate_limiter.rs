//! Rate limiter — per-client token bucket, Rust port of the python
//! RateLimiter (default capacity 10, refill qps/s). Parity tests in
//! tests/rate_limiter.rs.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

struct Bucket {
    tokens: f64,
    last: Instant,
}

pub struct RateLimiter {
    qps: f64,
    burst: f64,
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl RateLimiter {
    pub fn new(qps: u64, burst: u64) -> Self {
        RateLimiter {
            qps: qps as f64,
            burst: burst as f64,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// qps <= 0 disables limiting (parity: allow() returns True).
    pub fn allow(&self, client_ip: &str) -> bool {
        self.allow_at(client_ip, Instant::now())
    }

    pub fn allow_at(&self, client_ip: &str, now: Instant) -> bool {
        if self.qps <= 0.0 {
            return true;
        }
        let mut buckets = self.buckets.lock().unwrap();
        let elapsed = match buckets.get(client_ip) {
            Some(b) => now.duration_since(b.last).as_secs_f64().max(0.0),
            None => 0.0,
        };
        let entry = buckets.entry(client_ip.to_string()).or_insert(Bucket {
            tokens: self.burst,
            last: now,
        });
        entry.tokens = (entry.tokens + elapsed * self.qps).min(self.burst);
        if entry.tokens < 1.0 {
            entry.last = now;
            return false;
        }
        entry.tokens -= 1.0;
        entry.last = now;
        true
    }

    /// Drop stale buckets to bound memory under rotating spoofed sources.
    pub fn prune(&self, older_than_secs: f64) {
        self.prune_at(older_than_secs, Instant::now());
    }

    pub fn prune_at(&self, older_than_secs: f64, now: Instant) {
        let mut buckets = self.buckets.lock().unwrap();
        buckets.retain(|_, b| now.duration_since(b.last).as_secs_f64() <= older_than_secs);
    }

    pub fn bucket_count(&self) -> usize {
        self.buckets.lock().unwrap().len()
    }
}
