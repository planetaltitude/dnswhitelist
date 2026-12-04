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
/// Split-phase decision from begin_query (no I/O under the caller's lock
/// past this point; the upstream fetch happens unlocked).
pub enum QueryDecision {
    Drop,
    Blocked(u16, String, u16),
    Forward { id: u16, qname: String, qtype: u16 },
}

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

#[derive(Debug, PartialEq)]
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
        // Phase 1: validation + whitelist decision (no I/O)
        let decision = self.begin_query(query_bytes, client_ip);
        match decision {
            QueryDecision::Drop => return QueryOutcome::Drop,
            QueryDecision::Blocked(id, qname, qtype) => {
                return match build_blocked_response(id, &qname, qtype) {
                    Some(r) => QueryOutcome::Blocked(r),
                    None => QueryOutcome::Drop,
                };
            }
            QueryDecision::Forward { id, qname, qtype } => {
                // Phase 2: upstream fetch happens OUTSIDE any lock (the
                // caller splits phases so the 5s x2 retry window never
                // blocks other clients)
                let upstream_response = match upstream_fetch(query_bytes) {
                    Some(r) => r,
                    None => {
                        return QueryOutcome::Servfail(
                            build_servfail(id, &qname, qtype).unwrap_or_default(),
                        )
                    }
                };
                let response = strip_aaaa_answers(&upstream_response);
                // Phase 3: pair learning under the caller's lock
                if qtype == TYPE_A && client_ip != "127.0.0.1" && client_ip != "::1" {
                    for resolved_ip in extract_valid_ips_from_wire(&response) {
                        let _ = self.allow_pair(sink, client_ip, &resolved_ip);
                    }
                }
                QueryOutcome::Forwarded(response)
            }
        }
    }

    /// Split-phase API (used under a short lock): validate + decide.
    pub fn begin_query(&mut self, query_bytes: &[u8], client_ip: &str) -> QueryDecision {
        self._begin_query(query_bytes, client_ip)
    }

    fn _begin_query(
        &mut self,
        query_bytes: &[u8],
        client_ip: &str,
    ) -> QueryDecision {
        if !self.firewall_ready {
            return QueryDecision::Drop;
        }
        let parsed = match parse_query(query_bytes) {
            Some(p) => p,
            None => return QueryDecision::Drop,
        };
        if !valid_ipv4(client_ip) {
            return QueryDecision::Drop;
        }
        // whitelist/ipset reload is mtime-driven at the caller (I/O layer)
        if !qname_is_safe(&parsed.qname) {
            return QueryDecision::Drop;
        }
        let id = u16::from_be_bytes([query_bytes[0], query_bytes[1]]);
        if !domain_in_whitelist(&parsed.qname, &self.whitelist) {
            return QueryDecision::Blocked(id, parsed.qname, parsed.qtype);
        }
        QueryDecision::Forward {
            id,
            qname: parsed.qname,
            qtype: parsed.qtype,
        }
    }
}
