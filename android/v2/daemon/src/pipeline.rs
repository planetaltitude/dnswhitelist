//! Query pipeline state machine — Rust port of the python Daemon's
//! handle_query/allow_pair decision logic, I/O-free (upstream fetch and
//! rule insertion are injected via the Executor trait). Parity tests in
//! tests/pipeline.rs transcribe HandleQueryTests.

use crate::dns_wire::*;
use crate::grammar::*;
use std::collections::{HashMap, HashSet};

/// Pairs learned from a whitelisted domain survive a whitelist swap for
/// THIS long after their learn (fixed TTL cap — see
/// notes/cached-ip-stall-after-restart.md): real-world answer TTLs
/// average 60-300s, so 300 covers the cache window without pre-warm.
/// Fail-closed knob: a pair past retention dies at the next sweep even
/// if its domain is still whitelisted (the client re-asks; re-learn
/// refreshes the stamp).
pub const PAIR_RETENTION_SECS: u64 = 300;

/// Wall-clock seconds (the retention clock; tests inject `now` — this
/// is only the production source).
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// What the caller does for each learned pair / inserted rule.
pub trait PairSink {
    /// Queue the kernel-side pair insert. Returns the pair's ARM handle:
    /// the kernel write runs on the async pair worker, and the reply
    /// path may WAIT on the handle (bounded) so the client's post-reply
    /// connect cannot outrun the allow rule — the new-pair race. `None`
    /// inside the Arm = nothing to wait for (memory-only sinks in
    /// tests); a None Arm return never happens from the real sink.
    fn insert_pair(&mut self, client_ip: &str, resolved_ip: &str) -> Arm;
    /// Kernel-side delete for an LRU-evicted pair (default: no-op —
    /// memory-only sinks in tests). I/O stays out of pipeline; the
    /// caller runs this on PairInsert::Inserted { evicted: Some }.
    fn delete_pair(&mut self, _client_ip: &str, _resolved_ip: &str) {}
}

/// The pair-arm completion handle (see PairSink::insert_pair). Opaque
/// on purpose: the caller may only WAIT on it (bounded), never inspect
/// it. PartialEq compares presence only (test assertions on
/// PairInsert::Inserted stay shape-based, not channel-identity-based).
#[derive(Debug)]
pub struct Arm(pub(crate) Option<std::sync::mpsc::Receiver<()>>);

impl PartialEq for Arm {
    fn eq(&self, other: &Self) -> bool {
        self.0.is_some() == other.0.is_some()
    }
}

impl Arm {
    /// Take the receiver out for the reply path's bounded wait.
    pub fn take(self) -> Option<std::sync::mpsc::Receiver<()>> {
        self.0
    }

    /// The armed handle (the real sink and the tests construct here).
    pub fn armed(rx: std::sync::mpsc::Receiver<()>) -> Arm {
        Arm(Some(rx))
    }

    /// The nothing-to-wait-for handle (tests, non-kernel sinks).
    pub fn none() -> Arm {
        Arm(None)
    }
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
    /// (client_ip, resolved_ip) pairs already learned, with the stamp of
    /// the most recent use (LRU: Duplicate touches, cap evicts the least
    /// recently used). Eviction is MEMORY-ONLY at this layer — the
    /// caller deletes the evicted pair's kernel rules (see PairInsert).
    pub dns_seen: HashMap<(String, String), u64>,
    /// PROVENANCE for the TTL-bounded pair retention: (client, ip) →
    /// (whitelist BASE that justified the learn, learned_at wall-clock
    /// secs). Written on insert; consulted by the whitelist-swap
    /// retention sweep (keep still-whitelisted pairs < PAIR_RETENTION_
    /// SECS old, delete the rest — fail-closed). In-memory only: a
    /// restart loses it and every pair re-learns on demand.
    pub pair_provenance: HashMap<(String, String), (String, u64)>,
    /// monotonic clock for the LRU stamps
    pub lru_clock: u64,
    /// set when firewall gating fails; queries dropped (fail-closed)
    pub firewall_ready: bool,
    /// The v6 plane's per-query admission: TRUE only for v6-transport
    /// queries (the client's v6 source is the pair's client leg) while
    /// the capability ladder enabled the plane. The caller copies it
    /// from Shared per query (the firewall_ready pattern). Fail-closed
    /// default: a v6 client_ip is DROPPED while this is false.
    pub v6_enabled: bool,
}

#[derive(Debug, PartialEq)]
pub enum PairInsert {
    /// New pair learned. `evicted` carries the LRU-victim pair when the
    /// cap forced one out (None = under cap). The CALLER owns the
    /// kernel-side delete of the victim — pipeline stays I/O-free.
    /// `armed` is the pair's arm handle: the kernel write is queued to
    /// the async pair worker, and the reply path gates on it (bounded)
    /// so the client's post-reply connect cannot outrun the allow rule.
    Inserted {
        evicted: Option<(String, String)>,
        armed: Arm,
    },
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
            dns_seen: HashMap::new(),
            pair_provenance: HashMap::new(),
            lru_clock: 0,
            firewall_ready: true,
            v6_enabled: false,
        }
    }

    /// allow_pair decision logic (parity: Daemon.allow_pair, with a v2
    /// LRU twist: at the cap the LEAST-recently-used pair is evicted
    /// instead of the new pair being refused — v1 python wedged at cap
    /// until restart, a burst of unique domains then made every match
    /// insert nothing). Duplicate touches the stamp (true recency).
    /// The dns_seen map updates BEFORE insertion (python semantics: cap
    /// counting happens under the lock before the insert attempt).
    /// The insert happens via PairSink only when the pair is new and
    /// valid; the evicted pair's kernel-rule delete is the caller's job
    /// (I/O stays out of pipeline).
    /// `qname`: the queried domain (provenance for the retention sweep —
    /// the whitelist BASE covering it decides keep/delete on a swap).
    pub fn allow_pair(
        &mut self,
        sink: &mut dyn PairSink,
        client_ip: &str,
        resolved_ip: &str,
        qname: &str,
    ) -> PairInsert {
        if client_ip == resolved_ip {
            return PairInsert::SelfPair;
        }
        // FAMILY ROUTING (the v6 plane's spine): the pair's two legs
        // must share an address family — a v6 destination from a
        // v4-transport query has no client v6 source to pair (the AAAA
        // policy strips those answers upstream of here; this is the
        // defense-in-depth backstop). The maps are family-agnostic: v6
        // keys can never collide with v4 keys.
        let client_v6 = client_ip.contains(':');
        let resolved_v6 = resolved_ip.contains(':');
        if client_v6 != resolved_v6 {
            return PairInsert::InvalidIp(format!(
                "family mismatch: client {} vs destination {} — a v6 destination requires a v6 client source",
                client_ip, resolved_ip
            ));
        }
        if client_v6 {
            if !(crate::grammar::valid_ipv6(client_ip) && crate::grammar::valid_ipv6(resolved_ip)) {
                return PairInsert::InvalidIp(format!("{} <-> {}", client_ip, resolved_ip));
            }
        } else if !(valid_ipv4(client_ip) && valid_ipv4(resolved_ip)) {
            return PairInsert::InvalidIp(format!("{} <-> {}", client_ip, resolved_ip));
        }
        // THE BOGON GATE (resolved leg only — the client leg is the
        // tether's own RFC1918 subnet by design): a DNS-learned answer
        // must never open private space. Static IP-grant entries are
        // user-typed config and bypass this deliberately (see
        // grammar::bogon_destination_reason).
        if let Some(reason) = crate::grammar::bogon_destination_reason(resolved_ip) {
            return PairInsert::InvalidIp(format!(
                "bogon destination {} ({})",
                resolved_ip, reason
            ));
        }
        let key = (client_ip.to_string(), resolved_ip.to_string());
        self.lru_clock += 1;
        if self.dns_seen.contains_key(&key) {
            // touch: refresh recency, no re-insert (kernel rule still
            // in place; -C-gated re-learning would be a no-op anyway).
            // Refresh the provenance clock too: a hot pair stays
            // retention-eligible as long as its answers keep coming.
            let stamp = self.lru_clock;
            self.dns_seen.insert(key.clone(), stamp);
            if let Some(base) = crate::grammar::whitelist_base_of(qname, &self.whitelist) {
                self.pair_provenance
                    .insert(key, (base.clone(), crate::pipeline::now_secs()));
            }
            return PairInsert::Duplicate;
        }
        // Evict the min-stamp entry when at cap. O(n) scan (n <= 500):
        // eviction is rare after the initial fill, and the scan cost is
        // trivial vs the iptables spawn the delete will cost anyway.
        let mut evicted = None;
        if self.dns_seen.len() >= self.max_entries {
            if let Some(victim) = self
                .dns_seen
                .iter()
                .min_by_key(|(_, stamp)| **stamp)
                .map(|(k, _)| k.clone())
            {
                self.dns_seen.remove(&victim);
                self.pair_provenance.remove(&victim);
                evicted = Some(victim);
            }
        }
        let stamp = self.lru_clock;
        self.dns_seen.insert(key.clone(), stamp);
        if let Some(base) = crate::grammar::whitelist_base_of(qname, &self.whitelist) {
            self.pair_provenance
                .insert(key, (base.clone(), crate::pipeline::now_secs()));
        }
        let armed = sink.insert_pair(client_ip, resolved_ip);
        PairInsert::Inserted { evicted, armed }
    }

    /// WHITELIST-SWAP RETENTION SWEEP (the cached-IP hole fix): the
    /// whitelist changed — decide each learned pair's fate by
    /// provenance instead of restarting for fresh pair state.
    ///   KEEP   : provenance base still whitelisted AND learned < 300s
    ///            ago (the fixed TTL cap — the answer's authority).
    ///            Kernel rule untouched; it targets WHITELIST_OK and
    ///            re-marks through the NEW gen on first packet (lazy).
    ///   DELETE : removed domain, expired retention, or NO provenance
    ///            (pre-upgrade learn / lost map = fail-closed default).
    /// Returns (kept, removed-keys) — the caller enqueues the kernel
    /// deletes through the async pair worker (I/O stays out of here).
    pub fn retention_sweep(&mut self, now: u64) -> (usize, Vec<(String, String)>) {
        let mut removed = Vec::new();
        let mut kept = 0usize;
        let old: Vec<(String, String)> = self.dns_seen.keys().cloned().collect();
        for key in old {
            let keep = match self.pair_provenance.get(&key) {
                Some((base, learned_at)) => {
                    self.whitelist.contains(base)
                        && now.saturating_sub(*learned_at) < PAIR_RETENTION_SECS
                }
                None => false,
            };
            if keep {
                kept += 1;
            } else {
                self.dns_seen.remove(&key);
                self.pair_provenance.remove(&key);
                removed.push(key);
            }
        }
        (kept, removed)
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
                    let qname = qname.clone();
                    for resolved_ip in extract_valid_ips_from_wire(&response) {
                        let _ = self.allow_pair(sink, client_ip, &resolved_ip, &qname);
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

    fn _begin_query(&mut self, query_bytes: &[u8], client_ip: &str) -> QueryDecision {
        if !self.firewall_ready {
            return QueryDecision::Drop;
        }
        let parsed = match parse_query(query_bytes) {
            Some(p) => p,
            None => return QueryDecision::Drop,
        };
        // the v6 plane's admission: a v6 client_ip is served ONLY while
        // the caller copied v6_enabled=true (a v6-transport query while
        // the ladder enabled the plane) — fail-closed default
        if !(valid_ipv4(client_ip) || (self.v6_enabled && crate::grammar::valid_ipv6(client_ip))) {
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
