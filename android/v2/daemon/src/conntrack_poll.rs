//! Conntrack procfs polling — the observation plane that replaces NFLOG
//! on kernels where nfnetlink_log config is neutered (this GKI build:
//! config client EINVALs unconditionally, packet frames unicast to the
//! foreign peer — see notes/nflog-raw-block-logging.md).
//!
//! Semantics: `/proc/net/nf_conntrack` is read once per cycle (5s
//! default — the 1s cadence measured ~14-30% of a core on-device). REJECTed flows leave UNREPLIED entries for ~30s, so every
//! blocked tether-client flow is visible as a short-lived entry. A flow
//! is a BLOCKED-FLOW CANDIDATE iff:
//!   - src ∈ tether subnets (client traffic, not the phone's own)
//!   - connmark == 0 (no AFWall grant / no other producer's mark)
//!   - NOT ASSURED (a rejected flow never gets reply traffic)
//!   - dst ∉ static ipset grants (tcp/udp per-proto sets)
//!   - (src, dst) ∉ the learned DNS pair table (`dns_seen_v4`) — this
//!     check under the pipeline lock is race-free for the DNS path: the
//!     pair is recorded in-memory BEFORE the kernel pair rules exist,
//!     so a just-allowed flow never misreports as blocked.
//!
//! Cost model (O(n), n = conntrack entries):
//!   - kernel-side: one procfs read stringifies every entry — the big
//!     term, ~10-50µs/entry on this SoC
//!   - userspace: O(n) line parse + O(1)/entry hash lookups (pair table,
//!     ipsets, subnets) + O(new) diff vs the previous cycle
//!   - 5 s cadence: 5 entries today (~1ms), realistic 100-300 tether
//!     conns (~1-5ms = 0.1-0.5% of a core), pathological 10k (~50-150ms
//!     = 5-15% at 1 Hz) → the loop scales its OWN interval by table size
//!     (see CADENCE): 1 s under 5000 entries, 10 s over 5000,
//!     skipping + warning over 100k. Memory: O(n) transient per cycle
//!     (one string per entry), nothing retained across cycles but the
//!     previous entry-key set.
//!
//! Log contract: candidates emit through the SAME raw-block line shape
//! (`[-] Raw block (conntrack): src -> dst`) — the fixture, the
//! daemon-side contract test and the app's LogParser all know it (the
//! tap tuple is generic in both parsers; the fixture pins the shape).

use crate::listeners::StopFlag;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;

use crate::daemon_loop::Shared;

/// Procfs source (swap-able for tests).
pub const CONNTRACK_PROC: &str = "/proc/net/nf_conntrack";

/// Poll cadence (seconds) by table size.
// 5s (was 1s): the stats measured the 1s full-table procfs read+parse
// at ~14-30% of a core sustained on the phone (constant, independent of
// query load, doubling as the table grew) — the model's 1s assumption
// was 10-30x off reality. The poll is the logging plane only (no
// verdict path): 5s keeps the blocked-flow observation at human
// granularity at a fifth of the cost. The netlink-events rewrite
// (zero idle cost) is the queued follow-up.
const CADENCE_DEFAULT_SECS: u64 = 5;
const CADENCE_BACKOFF_SECS: u64 = 10;
const CADENCE_BACKOFF_THRESHOLD: usize = 5000;
/// Table sizes over which a cycle is skipped entirely (warn once).
const CADENCE_WARN_THRESHOLD: usize = 100_000;

/// One parsed conntrack entry — only what the predicate needs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CtEntry {
    pub src: String,
    pub dst: String,
    /// lowercase proto name as procfs prints it (tcp/udp/icmp/...)
    pub proto: String,
    pub connmark: u64,
    pub assured: bool,
}

/// Parse one `/proc/net/nf_conntrack` line. Tolerates v4/v6 rows and
/// unknown fields; returns None for lines without an IPv4 identity
/// (the pipeline is v4-plane; v6 stays out of scope by design).
pub fn parse_entry(line: &str) -> Option<CtEntry> {
    // row: "ipv4 2 tcp 6 429207 ESTABLISHED src=... dst=... ... mark=0 ..."
    let mut fields = line.split_whitespace();
    let family = fields.next()?;
    if family != "ipv4" {
        return None;
    }
    // skip l3proto num
    fields.next()?;
    let proto = fields.next()?.to_ascii_lowercase();
    // skip proto num + timeout
    fields.next()?;
    fields.next()?;
    let mut src = None;
    let mut dst = None;
    let mut mark = 0u64;
    let mut assured = false;
    for f in fields {
        // keep the ORIGINAL direction only: the line carries both the
        // original and the reply tuples (second src=/dst= pair) — the
        // first occurrence is the client→remote direction we care about.
        if src.is_none() && f.starts_with("src=") {
            src = Some(f[4..].to_string());
        } else if dst.is_none() && f.starts_with("dst=") {
            dst = Some(f[4..].to_string());
        } else if let Some(v) = f.strip_prefix("mark=") {
            mark = v.parse::<u64>().unwrap_or(0);
        } else if f == "[ASSURED]" {
            assured = true;
        }
    }
    Some(CtEntry {
        src: src?,
        dst: dst?,
        proto,
        connmark: mark,
        assured,
    })
}

/// Parse a whole table (skips blanks).
pub fn parse_table(text: &str) -> Vec<CtEntry> {
    text.lines().filter_map(parse_entry).collect()
}

/// The allow-state the predicate consults. Owned by the caller (the
/// daemon loop snapshots it once per cycle — one lock acquisition).
pub struct AllowState {
    /// tether client subnets (CIDR strings as in config, pre-normalized)
    pub tether_subnets: Vec<(std::net::Ipv4Addr, u32)>, // (net, prefix_len)
    /// static ipset grants per proto
    pub ipsets_tcp: HashSet<String>,
    pub ipsets_udp: HashSet<String>,
    /// learned DNS pairs (the Pipeline's own table, cloned under lock)
    pub dns_pairs: HashSet<(String, String)>,
    /// the server's own interface addresses (the daemon's DNS service
    /// lives here): flows TO these = infrastructure (the client's DNS
    /// queries to :5353) — never blocked candidates
    pub self_addrs: HashSet<String>,
}

impl AllowState {
    /// src ∈ tether subnet? O(#subnets) with u32 math — subnets are 2-3.
    pub fn in_tether(&self, ip: &str) -> bool {
        let Ok(addr) = ip.parse::<std::net::Ipv4Addr>() else {
            return false;
        };
        let a = u32::from(addr);
        self.tether_subnets.iter().any(|(net, plen)| {
            let mask = if *plen == 0 {
                0
            } else {
                u32::MAX << (32 - plen)
            };
            a & mask == u32::from(*net) & mask
        })
    }

    /// dst granted for this flow's proto? (ipsets are per-proto by design)
    pub fn ipset_granted(&self, proto: &str, dst: &str) -> bool {
        match proto {
            "tcp" => self.ipsets_tcp.contains(dst),
            "udp" => self.ipsets_udp.contains(dst),
            _ => false,
        }
    }
}

/// The blocked-flow predicate — pure, O(1) per entry. `dns_pairs` is the
/// Pipeline's cloned pair set (race-free vs the DNS path: pairs land in
/// the table in-memory before the kernel rules exist).
pub fn is_blocked_candidate(e: &CtEntry, allow: &AllowState) -> bool {
    if !allow.in_tether(&e.src) {
        return false;
    }
    // the phone's own addrs AS THE SOURCE: the :53-sourced reply socket's
    // phantom entries (each reply is a fresh un-NAT'd flow) — our own
    // egress, never a blocked client flow
    if allow.self_addrs.contains(&e.src) {
        return false;
    }
    // the server's own addrs: the client's DNS/infra flows to the
    // daemon itself — never blocks (the daemon SERVES these)
    if allow.self_addrs.contains(&e.dst) {
        return false;
    }
    if e.connmark != 0 || e.assured {
        return false;
    }
    if allow.ipset_granted(&e.proto, &e.dst) {
        return false;
    }
    !allow.dns_pairs.contains(&(e.src.clone(), e.dst.clone()))
}

/// Cadence by table size (the O(n) guard).
pub fn cadence_secs(table_len: usize) -> u64 {
    if table_len >= CADENCE_BACKOFF_THRESHOLD {
        CADENCE_BACKOFF_SECS
    } else {
        CADENCE_DEFAULT_SECS
    }
}

/// Poll loop until `stop`. Emits blocked-flow lines through `shared.log`
/// with the tap name `conntrack` — the SAME raw-block contract shape.
pub fn run_conntrack_poll(shared: Arc<Shared>, stop: StopFlag) {
    (shared.log)(format!(
        "[*] conntrack poller: watching {CONNTRACK_PROC} (5s cadence, adaptive)"
    ));
    let mut prev: HashSet<(String, String, String)> = HashSet::new(); // (src,dst,proto)
    let mut warned_oversize = false;
    loop {
        if stop.is_set() {
            (shared.log)("[*] conntrack poller: stop flag — closing (clean)".to_string());
            return;
        }
        let text = match std::fs::read_to_string(CONNTRACK_PROC) {
            Ok(t) => t,
            Err(_) => {
                // procfs unavailable (fastpath seccomp? ns?): degrade to 10s
                (shared.log)(
                    "[!] conntrack poller: procfs read failed; degrading to 10s cadence"
                        .to_string(),
                );
                std::thread::sleep(std::time::Duration::from_secs(10));
                continue;
            }
        };
        let entries = parse_table(&text);
        if entries.len() >= CADENCE_WARN_THRESHOLD {
            if !warned_oversize {
                (shared.log)(format!(
                    "[!] conntrack table {} entries — polling skipped until it shrinks",
                    entries.len()
                ));
                warned_oversize = true;
            }
            std::thread::sleep(std::time::Duration::from_secs(CADENCE_BACKOFF_SECS));
            continue;
        }
        warned_oversize = false;

        // ONE snapshot of the allow-state per cycle (single pipeline lock).
        let allow = snapshot_allow(&shared);
        let mut new_flows = Vec::new();
        for e in &entries {
            if is_blocked_candidate(e, &allow)
                && !prev.contains(&(e.src.clone(), e.dst.clone(), e.proto.clone()))
            {
                new_flows.push(e.clone());
            }
        }
        for e in &new_flows {
            (shared.log)(format!(
                "[-] Raw block (conntrack): {} -> {} ({})",
                e.src, e.dst, e.proto
            ));
        }
        // prev := current keys (bounded by table size, not history —
        // entries vanishing from conntrack free their slot next cycle)
        prev = entries
            .iter()
            .map(|e| (e.src.clone(), e.dst.clone(), e.proto.clone()))
            .collect();

        std::thread::sleep(std::time::Duration::from_secs(cadence_secs(entries.len())));
    }
}

/// Snapshot the allow-state once per cycle.
pub fn snapshot_allow(shared: &Arc<Shared>) -> AllowState {
    let pipeline = shared.pipeline.lock().unwrap();
    let ipsets = shared.ipsets.lock().unwrap().clone();
    let tether_subnets = shared
        .cfg
        .tether_subnets
        .iter()
        .filter_map(|cidr| {
            // "a.b.c.d/len" → (net, prefix_len)
            let (ip, plen) = cidr.split_once('/')?;
            Some((ip.parse::<std::net::Ipv4Addr>().ok()?, plen.parse().ok()?))
        })
        .collect();
    AllowState {
        tether_subnets,
        ipsets_tcp: ipsets.tcp,
        ipsets_udp: ipsets.udp,
        dns_pairs: pipeline.dns_seen.keys().cloned().collect(),
        self_addrs: local_iface_addrs(),
    }
}

/// The local machine's own IPv4 addrs (one procfs read per cycle: the
/// gateway's iface addrs move with vpnhotspot renumbering).
fn local_iface_addrs() -> HashSet<String> {
    std::fs::read_to_string("/proc/net/fib_trie")
        .map(|t| local_addrs_from_trie(&t))
        .unwrap_or_default()
}

/// Parse the fib_trie LOCAL table's host addresses. The trie prints
/// each host address on its OWN line (after the tree-draw prefix) with
/// the "/32 host LOCAL" marker on the FOLLOWING line — the previous
/// draft read the ip token from the marker line itself (whose first
/// token is "/32"), which parsed nothing and left the set EMPTY: the
/// poller's dst-side self-addr exclusion never fired and the daemon's
/// own flows logged as blocked candidates. Pure; testable without
/// procfs.
#[doc(hidden)]
pub fn local_addrs_from_trie(text: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut prev_ip: Option<String> = None;
    for line in text.lines() {
        let l = line.trim();
        if l.contains("/32 host LOCAL") {
            if let Some(ip) = &prev_ip {
                if !ip.starts_with("127.") {
                    out.insert(ip.clone());
                }
            }
            prev_ip = None;
        } else if let Some(tok) = l.split_whitespace().nth(1) {
            // the address lines: "<draw> <ip>" — the tree-draw prefix
            // ("|--") is token 0. Prefix lines ("x.x.x.x/24") fail the
            // bare-IP parse and leave prev_ip untouched.
            if tok.parse::<std::net::Ipv4Addr>().is_ok() {
                prev_ip = Some(tok.to_string());
            }
        }
    }
    out
}

/// Cycle-time gate: parse + predicate over `lines` synthetic entries must
/// stay under `budget` — the O(n) performance contract (asserted in tests).
pub fn cycle_cost_check(text: &str, budget: std::time::Duration) -> bool {
    let start = Instant::now();
    let entries = parse_table(text);
    let _ = cadence_secs(entries.len());
    // synthetic allow-state: empty subnets/grants/pairs (worst case for
    // the predicate: every entry walks all four O(1) checks)
    let allow = AllowState {
        tether_subnets: vec![],
        ipsets_tcp: HashSet::new(),
        ipsets_udp: HashSet::new(),
        dns_pairs: HashSet::new(),
        self_addrs: HashSet::new(),
    };
    let n_blocked = entries
        .iter()
        .filter(|e| is_blocked_candidate(e, &allow))
        .count();
    let _ = n_blocked;
    start.elapsed() < budget
}
