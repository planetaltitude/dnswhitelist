//! Query pipeline state machine — Rust port of the python Daemon's
//! handle_query/allow_pair decision logic, I/O-free (upstream fetch and
//! rule insertion are injected via the Executor trait). Parity tests in
//! tests/pipeline.rs transcribe HandleQueryTests.

use crate::dns_wire::*;
use crate::grammar::*;
use std::collections::HashSet;

/// What the caller does for each learned pair / inserted rule.
pub trait PairSink {
    fn insert_pair(&mut self, client_ip: &str, resolved_ip: &str);
}

#[derive(Debug, PartialEq)]
pub enum QueryOutcome {
    /// Blocked-domain reply bytes (A 0.0.0.0)
    Blocked(Vec<u8>),
    /// Upstream response (AAAA-stripped) — pairs already recorded
    Forwarded(Vec<u8>),
    /// SERVFAIL reply bytes
    Servfail(Vec<u8>),
    /// Drop silently (invalid query, rate-policy caller handles,
    /// firewall not ready)
    Drop,
}

pub struct Pipeline {
    /// whitelisted domains (lowercase, trailing dot stripped)
    pub whitelist: HashSet<String>,
    pub max_entries: usize,
    /// (client_ip, resolved_ip) pairs already learned
    pub dns_seen_v4: HashSet<(String, String)>,
    /// set when firewall gating fails; queries dropped (fail-closed)
    pub firewall_ready: bool,
}

pub enum PairInsert {
    Inserted,
    Duplicate,
    CapReached(String),
    InvalidIp(String),
    SelfPair,
}

impl Pipeline {
    pub fn new(whitelist: HashSet<String>, max_entries: usize) -> Self {
        Pipeline {
            whitelist,
            max_entries,
            dns_seen_v4: HashSet::new(),
            firewall_ready: true,
        }
    }

    /// allow_pair decision logic (parity: Daemon.allow_pair). The insert
    /// happens via PairSink only when the pair is new and valid; the
    /// dns_seen set updates BEFORE insertion (python semantics: cap
    /// counting happens under the lock before the insert attempt).
    pub fn allow_pair(&mut self, sink: &mut dyn PairSink, client_ip: &str, resolved_ip: &str) -> PairInsert {
        if client_ip == resolved_ip {
            return PairInsert::SelfPair;
        }
        if !(valid_ipv4(client_ip) && valid_ipv4(resolved_ip)) {
            return PairInsert::InvalidIp(format!("{} <-> {}", client_ip, resolved_ip));
        }
        if self.dns_seen_v4.contains(&(client_ip.to_string(), resolved_ip.to_string())) {
            return PairInsert::Duplicate;
        }
        if self.dns_seen_v4.len() >= self.max_entries {
            return PairInsert::CapReached(format!("{} <-> {}", client_ip, resolved_ip));
        }
        self.dns_seen_v4.insert((client_ip.to_string(), resolved_ip.to_string()));
        sink.insert_pair(client_ip, resolved_ip);
        PairInsert::Inserted
    }

    /// handle_query decision logic (parity: Daemon.handle_query).
    /// `upstream_fetch` returns None on upstream failure.
    pub fn handle_query(
        &mut self,
        query_bytes: &[u8],
        client_ip: &str,
        upstream_fetch: &mut dyn FnMut(&[u8]) -> Option<Vec<u8>>,
        sink: &mut dyn PairSink,
    ) -> QueryOutcome {
        if !self.firewall_ready {
            return QueryOutcome::Drop;
        }
        let parsed = match parse_query(query_bytes) {
            Some(p) => p,
            None => return QueryOutcome::Drop,
        };
        if !valid_ipv4(client_ip) {
            return QueryOutcome::Drop;
        }
        // whitelist/ipset reload is mtime-driven at the caller (I/O layer)
        if !qname_is_safe(&parsed.qname) {
            return QueryOutcome::Drop;
        }
        // loopback queries: relay but never learn pairs (the true client is
        // unknowable behind vpnhotspot's forwarder)
        let is_loopback = client_ip == "127.0.0.1" || client_ip == "::1";

        if !domain_in_whitelist(&parsed.qname, &self.whitelist) {
            let response = build_blocked_response(
                u16::from_be_bytes([query_bytes[0], query_bytes[1]]),
                &parsed.qname,
                parsed.qtype,
            );
            return match response {
                Some(r) => QueryOutcome::Blocked(r),
                None => QueryOutcome::Drop,
            };
        }
        let upstream_response = match upstream_fetch(query_bytes) {
            Some(r) => r,
            None => {
                let response = build_servfail(
                    u16::from_be_bytes([query_bytes[0], query_bytes[1]]),
                    &parsed.qname,
                    parsed.qtype,
                );
                return QueryOutcome::Servfail(response.unwrap_or_default());
            }
        };
        let response = strip_aaaa_answers(&upstream_response);
        if parsed.qtype == TYPE_A {
            for resolved_ip in extract_valid_ips_from_wire(&response) {
                if is_loopback {
                    // logged upstream by the caller (log layer); no pair
                    continue;
                }
                let _ = self.allow_pair(sink, client_ip, &resolved_ip);
            }
        }
        QueryOutcome::Forwarded(response)
    }
}
