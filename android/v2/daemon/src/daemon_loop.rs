//! Daemon run loop — parity of Daemon.run(): init firewall, IP-set load,
//! spawn listener/watchdog/nflog threads, signal handling, parent-death
//! teardown (the v2 fail-closed lifecycle: the app's death removes all
//! rules even if SIGTERM is lost).

use crate::config::Config;
use crate::executor::{Iptables, Supervisor};
use crate::listeners::{StopFlag, TcpServer, UdpServer};
use crate::pipeline::Pipeline;
use crate::rate_limiter::RateLimiter;
use crate::signed_files::{
    config_grammar, domain_grammar, ip_grammar, LoadOutcome, Poller, SignedFileState,
};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const WATCHDOG_INTERVAL: Duration = Duration::from_secs(10);

// === Timestamp support (pure std; no chrono, no libc externs) ===
//
// The timezone offset is captured from `date +%z` at startup and
// refreshed each watchdog cycle (one toybox spawn per 10s — the same
// Command-based orchestration the daemon uses for ip/iptables). Every
// log line is prefixed "Oct 28 12:22:23 -0700" (python daemon parity
// format + the offset the operator asked for).

static UTC_OFFSET: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// Parse `date +%z` output ("-0700", "+0530") to seconds east of UTC.
pub fn parse_offset(text: &str) -> Option<i32> {
    let t = text.trim();
    let (sign, rest) = match t.strip_prefix('-') {
        Some(r) => (-1, r),
        None => (1, t.strip_prefix('+')?),
    };
    if rest.len() != 4 || !rest.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let hh: i32 = rest[..2].parse().ok()?;
    let mm: i32 = rest[2..].parse().ok()?;
    if hh > 23 || mm > 59 {
        return None;
    }
    Some(sign * (hh * 3600 + mm * 60))
}

/// Spawn `date +%z` and store the offset. Failure keeps the previous
/// value (startup fallback is +0000) — log lines stay correct in UTC
/// with a +0000 marker rather than disappearing.
pub fn refresh_utc_offset(warn: &dyn Fn(String)) {
    let out = std::process::Command::new("date").arg("+%z").output();
    match out {
        Ok(o) if o.status.success() => {
            let text = String::from_utf8_lossy(&o.stdout);
            match parse_offset(&text) {
                Some(off) => {
                    UTC_OFFSET.store(off, Ordering::SeqCst);
                }
                None => warn(format!(
                    "[!] date +%z unparseable ({:?}); keeping previous offset",
                    text.trim()
                )),
            }
        }
        _ => warn("[!] date +%z failed; keeping previous offset".to_string()),
    }
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Format a unix epoch as local wall time given a fixed offset in
/// seconds (pure: no clock reads, no subprocesses — unit-testable).
pub fn format_epoch_local(epoch: i64, offset_sec: i32) -> String {
    let local = epoch + offset_sec as i64;
    let days = local.div_euclid(86400);
    let secs_of_day = local.rem_euclid(86400);
    let (h, m, s) = (
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60,
    );
    // Howard Hinnant's civil_from_days
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let _y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    format!(
        "{} {:02} {:02}:{:02}:{:02} {}{:02}{:02}",
        MONTHS[(month - 1) as usize],
        d,
        h,
        m,
        s,
        if offset_sec < 0 { '-' } else { '+' },
        offset_sec.abs() / 3600,
        (offset_sec.abs() % 3600) / 60,
    )
}

/// The per-line prefix: local wall time + offset.
pub fn timestamp_prefix() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    format_epoch_local(now, UTC_OFFSET.load(Ordering::SeqCst))
}

/// Handoff mtime fast-path poll cadence: every tick stats the three
/// handoff files (cheap); the full verify+load runs only on a change.
pub const RELOAD_POLL_INTERVAL: Duration = Duration::from_secs(1);
const PARENT_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Shared daemon state handed to the listener threads.
pub struct Shared {
    pub cfg: Config,
    pub stop: StopFlag,
    pub log: Arc<dyn Fn(String) + Send + Sync>,
    pub pipeline: Mutex<Pipeline>,
    pub rate_limiter_udp: Arc<RateLimiter>,
    pub rate_limiter_tcp: Arc<RateLimiter>,
    pub firewall_ready: Arc<std::sync::atomic::AtomicBool>,
    /// Static IP-whitelist grants (the signed ipset handoff files),
    /// swapped by load_signed_state on startup and on a verified change;
    /// the Supervisor reads them fresh every cycle. Mutations happen
    /// ONLY in load_signed_state (single writer), reads clone under the
    /// lock.
    pub ipsets: Arc<Mutex<crate::iptables::Ipsets>>,
    /// Latest VERIFIED teardown policy: the config hot-reload swaps this
    /// (policy-only diffs hot-swap; shape diffs clean-restart), teardown
    /// reads it — a Settings change applies on the next close without a
    /// daemon restart, exactly like the old file re-read but signed.
    pub teardown_policy: Mutex<String>,
    /// ASYNC PAIR-APPLY QUEUE: the pair kernel writes (6 iptables
    /// spawns per insert ≈ 120-240ms of toybox latency) move OFF the
    /// DNS-reply critical path — allow_pair's state mutation stays
    /// synchronous (dedup/LRU decisions under the pipeline lock, so
    /// two racing queries can never double-insert), but the sink's
    /// kernel writes enqueue here and ONE worker drains in order.    /// Bounded at PAIR_QUEUE_CAP: overflow drops the OLDEST pending
    /// insert (fail-closed direction — a dropped insert leaves the
    /// pair blocked at the tail until the next DNS re-ask, never
    /// un-allowed). Deletes are NEVER dropped (an un-applied delete
    /// would leave a stale allow rule = fail-open residue); they
    /// bypass the cap.
    pub pair_queue: Arc<Mutex<std::collections::VecDeque<PairOp>>>,
    pub pair_queue_cv: Arc<std::sync::Condvar>,
    /// The v6 plane: the capability ladder's ENABLED ifaces (+ their
    /// serving prefixes) as evaluated by the LAST bring-up. Read by the
    /// reply path (the AAAA policy) and the watchdog (the snap-back
    /// comparison); written by init_firewall's evaluation + the syncs.
    pub v6_plane: Mutex<crate::config::V6Plane>,
    /// The quick read the reply path gates on (empty plane = false =
    /// AAAA stripped + the REJECT plane). Fail-closed default.
    pub v6_plane_active: std::sync::atomic::AtomicBool,
    /// The v6 UDP listener, bound at bring-up BEFORE the plane arms
    /// (a bind failure demotes the whole plane — fail-closed: no
    /// delivery without the listener). Taken by the v6 serve thread.
    pub v6_udp: Mutex<Option<crate::listeners::UdpServer>>,
    /// The per-tether-network reply anchoring: (subnet address,
    /// prefix-len, discovered fwmark, interface) — the fwmark is
    /// tracked and logged for visibility (discovered from netd's
    /// policy tables at bring-up); the ROUTING anchor is the
    /// interface: the reply's per-query socket is SO_BINDTODEVICE'd to
    /// the client's interface, so the reply routes by THAT
    /// interface's own routes — never by the main table's default
    /// (the tunnel), which is why replies died on every tether whose
    /// network didn't happen to be netId 2 under the old fixed-mark
    /// guess. Kept bounded + disjoint by insert_iface_map.
    pub iface_map: Vec<(std::net::Ipv4Addr, u8, u32, String)>,
    /// GLOBAL concurrent UDP-query-worker count (the adversarial cap):
    /// the per-client rate limiter bounds ONE client, but a tether-
    /// adjacent attacker with a raw socket can SPOOF source IPs (new
    /// bucket per packet = unlimited bursts) → without a global cap,
    /// thread spawn is unbounded (~8KB stack + upstream socket each;
    /// 10k pps spoofed = death spiral). Overflow = DROP (fail-closed:
    /// the client retransmits; DNS tolerates loss) + a rate-limited
    /// warning. Not a semaphore — a plain counter with CAS increment:
    /// the accept loop drops when at cap, the worker decrements on exit.
    pub udp_workers: Arc<std::sync::atomic::AtomicUsize>,
    /// Suppressed drop count since the last UDP_WORKER drop warning
    /// (one log line per 60s max — a flood must not spam the log).
    pub udp_worker_drops: Arc<std::sync::atomic::AtomicUsize>,
    /// GLOBAL concurrent TCP-client count — the same adversarial cap as
    /// udp_workers, wired from the config's MAX_TCP_CLIENTS (the TCP
    /// shape is worse than UDP for a slow client: one pinned thread +
    /// an upstream socket per CONNECTION, held as long as the client
    /// keeps the socket open). Overflow = DROP (fail-closed: the client
    /// reconnects; DNS tolerates loss) + a rate-limited warning.
    pub tcp_clients: Arc<std::sync::atomic::AtomicUsize>,
    /// Suppressed drop count since the last TCP-cap drop warning
    /// (one log line per 60s max).
    pub tcp_client_drops: Arc<std::sync::atomic::AtomicUsize>,
    /// The DNSSEC validator (dnssec.rs): per-zone chain cache + the
    /// verdict gate the pair-learn path reads. Zoneless shared state —
    /// the cache survives across queries (that is its point); a config
    /// toggle only flips the per-query gate, the cache stays warm.
    pub dnssec: crate::dnssec::DnssecValidator,
    /// THE STATS COUNTERS (stats.rs's sampler reads them): every query
    /// that reaches run_query_split, and every DNSSEC validation.
    pub stat_queries: std::sync::atomic::AtomicU64,
    pub stat_validations: std::sync::atomic::AtomicU64,
    /// THE AFWALL STATE (set by the setup path when the afwall-*
    /// chain probes fail — AFWall+ not running): the phone's own-app
    /// and INPUT plane is unprotected while this is set. The daemon's
    /// own tether plane remains fail-closed regardless; the flag only
    /// drives the warning.
    pub afwall_chains_missing: std::sync::atomic::AtomicBool,
    /// THE A-ANSWER CACHE: (qname, qtype) → the validated response +
    /// its pair-gate verdict, living EXACTLY within the answer's own
    /// TTL (capped at 60s — see the fill site). Repeat queries skip
    /// BOTH the upstream round-trip and the chain walk; the whitelist
    /// gate runs before the cache, so a de-whitelisted domain never
    /// sees its stale entry, and a Bogus verdict keeps refusing for
    /// the window (the cached verdict IS the security decision).
    pub answer_cache:
        std::sync::Mutex<std::collections::HashMap<(String, u16), AnswerCacheEntry>>,
}

/// One cached upstream answer: the bytes as fetched (DO-forced,
/// pre-AAAA-stripping — the per-transport stripping applies per serve)
/// and the DNSSEC pair-gate verdict computed at fill time.
pub struct AnswerCacheEntry {
    pub response: Vec<u8>,
    pub pair_gate: bool,
    pub expires: std::time::Instant,
}

/// The global concurrent-worker cap. 64 ≈ 250 clients × burst headroom;
/// the phone's CPU dies around a few hundred concurrent upstream
/// fetches anyway, and the pair-apply worker serializes kernel writes
/// behind this regardless.
pub const UDP_WORKER_CAP: usize = 64;

impl Shared {
    pub fn log(&self, msg: String) {
        (self.log)(msg);
    }
}

/// Parent-death watchdog: when the supervisor (the app) dies without a
/// graceful shutdown, ppid becomes 1 (or the supervisor pid vanishes) —
/// tear down the firewall and exit. Belt-and-braces with SIGTERM.
fn parent_pid() -> u32 {
    // /proc/self/stat field 4 (1-indexed) is ppid
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    // comm may contain spaces/parens: skip to the closing paren
    match stat.rfind(')') {
        Some(i) => stat[i + 1..]
            .split_whitespace()
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1),
        None => 1,
    }
}

pub fn run_parent_watchdog(stop: StopFlag, log: Arc<dyn Fn(String) + Send + Sync>) {
    let expected = parent_pid();
    if expected == 1 {
        // started by init (no supervisor): no parent-death teardown
        return;
    }
    loop {
        if stop.is_set() {
            return;
        }
        std::thread::sleep(PARENT_POLL_INTERVAL);
        if parent_pid() != expected {
            (log)("[!] parent (supervisor) died; fail-closed teardown".to_string());
            stop.set();
            return;
        }
    }
}

/// Full firewall teardown (4-chain architecture): shape-free. Delete
/// the 4 jumps, flush the chains (atomic restore), delete the chains.
/// Fail-closed semantics per Stage 5 decision: WHITELIST_RAW is flushed
/// here TOO — with the 4-chain design, "-X fails if referenced" is the
/// only concern; the raw :53 drops no longer persist across shutdown
/// (the app re-adds them within ~1s of relaunch, and the stateless
/// stale-daemon kill closes the orphan window; leaving them was needed
/// only under per-shape teardown where a dead app left no daemon).
/// If that policy changes, it's a one-line -F toggle here.
pub fn teardown_firewall(ipt: &Iptables, cfg: &Config) {
    teardown_firewall_lane(ipt, cfg, RestartLane::FinalStop)
}

/// Which teardown is this: a RESTART lane (the supervisor respawns us —
/// the window drops apply: tether packets must not ride vpnhotspot's
/// unconditional ACCEPTs through the respawn gap) or a FINAL stop (user
/// disable / unpaired — a clean full teardown, no window residue: a
/// permanent tether DROP after disable would be a fail-closed leak of
/// its own). ESTABLISHED-flow re-judging across restarts is NOT a
/// teardown concern anymore: the connmark-generation fastpath
/// (iptables.rs, CONNMARK_GEN_*) invalidates pre-restart entries
/// per-packet — no conntrack writes needed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RestartLane {
    Restart,
    FinalStop,
}

/// THE RESTART-GAP ARMING: the window drops (the FORWARD inline DROPs,
/// position 1 above vpnhotspot's ACCEPTs) + the raw-layer blackout (the
/// tether subnets DROPped at the raw hook — an earlier netfilter
/// priority than filter, so vpnhotspot's ACCEPTs cannot shadow it).
/// Called for the Restart lane REGARDLESS of the teardown policy — the
/// keep_alive policy means "the rules stay", not "the gap is open".
fn arm_restart_gap(ipt: &Iptables, cfg: &Config) {
    for cmd in crate::iptables::build_restart_window_drops(cfg) {
        ipt.run_gated(&("v4", cmd));
    }
    (ipt.log)("[*] restart window armed: FORWARD drops live until the next bring-up (established flows re-judge via the connmark generation)".to_string());
    // THE RAW-LAYER GAP BLACKOUT (the unshadowable layer — see
    // build_restart_raw_drops's doc for the full argument).
    let raw_drops = crate::iptables::build_restart_raw_drops(cfg);
    for cmd in &raw_drops {
        ipt.run_gated(&("v4", cmd.clone()));
    }
    (ipt.log)(format!(
        "[*] raw-layer gap blackout armed: {} subnet DROP(s) + the DHCP RETURNs at the raw hook (unshadowable by the filter plane) — removed by the bring-up's raw-chain flush",
        cfg.tether_subnets.len()
    ));
}

pub fn teardown_firewall_lane(ipt: &Iptables, cfg: &Config, lane: RestartLane) {
    // THE BASE-POLICY LIFECYCLE: the bring-up set FORWARD DROP (the
    // fail-closed base). A FINAL stop (user disable / unpaired — the
    // tether is gone) restores the system default: a permanent DROP
    // after disable would be a fail-closed leak of its own. A RESTART
    // lane KEEPS the DROP (the respawn gap stays fail-closed — the
    // window drops already assume it).
    // Policy comes from the caller: the LATEST VERIFIED config (the
    // hot-reload swaps Shared.teardown_policy; the re-read of the file at
    // teardown was the old unsigned mechanism). The verified config can
    // only have been produced through the signed handoff.
    let policy = &cfg.teardown_policy;
    (ipt.log)(format!(
        "[*] Tearing down iptables rules (policy: {})...",
        policy
    ));
    let (in_chain, nat_chain, raw_chain) = crate::iptables::chain_names();

    // keep_alive: leave EVERYTHING in place — the daemon keeps serving.
    if policy == "keep_alive" {
        // THE GAP: a keep_alive teardown still precedes the daemon's
        // EXIT on a shape-diff restart — the rules stay (the intent),
        // but the gap must FAIL CLOSED: the arming is independent of
        // the policy. (The live bug: the 16:46:15→16:46:24 gap let ~8s
        // of passthrough through vpnhotspot's fresh ACCEPTs because
        // this return skipped the window drops + the raw blackout.)
        if lane == RestartLane::Restart && !cfg.tether_subnets.is_empty() {
            arm_restart_gap(ipt, cfg);
        }
        (ipt.log)("[*] keep_alive: daemon keeps running".to_string());
        return;
    }

    // the leave-behind visibility: the OFF posture's tether/upstream
    // shape, in the same log the walk greps — the teardown companion of
    // the bring-up's "final tether config" line (fresh re-detection: the
    // routing table at exit is the truth, not the bring-up's guess)
    let up_now = crate::config::detect_upstream_iface();
    (ipt.log)(format!(
        "[*] final tether config (teardown): {}",
        crate::config::final_tether_config_line(cfg, up_now.as_deref())
    ));

    // (RESTART LANES: the connmark-generation scheme handles
    // established-flow re-judging at the NEXT bring-up — the new gen
    // fastpath misses old-marked conns, they re-judge through the fresh
    // rules, still-allowed flows re-mark seamlessly. The window DROPs go
    // in at the very END of teardown, below, after the fail_open sweep —
    // the sweep deletes marked inline rules and would kill the window.)

    const CAP: u32 = 8; // jumps: 1 per chain + legacy duplicates

    // 1. Delete the jumps. fail_closed KEEPS the FORWARD→WHITELIST jump
    //    (the chain becomes the block-all tail); fail_open deletes all 4.
    let jump_targets: [(&str, &str, &str, bool); 4] = [
        (
            "filter",
            &cfg.main_chain,
            &cfg.whitelist_chain,
            policy != "fail_closed",
        ),
        ("filter", "INPUT", in_chain, true),
        ("nat", "PREROUTING", nat_chain, true),
        ("raw", "PREROUTING", raw_chain, true),
    ];
    for (table, from_chain, to_chain, delete) in jump_targets {
        if !delete {
            continue;
        }
        let snapshot_args: Vec<String> = if table == "filter" {
            vec!["-S".into(), from_chain.into()]
        } else {
            vec!["-t".into(), table.into(), "-S".into(), from_chain.into()]
        };
        let listing = ipt.run_capture(&("v4", snapshot_args));
        let mut count = listing
            .lines()
            .filter(|l| l.starts_with("-A ") && l.contains(&format!("-j {}", to_chain)))
            .count() as u32;
        count = count.min(CAP);
        // delete attempts: marked FIRST (current-generation jumps carry
        // the ownership marker; a bare -D silently no-ops against them —
        // audit F6, masked by run_gated's "no match = ok" leniency — so
        // fail_closed teardown left dangling jumps + undeletable chains),
        // then bare fallback (pre-marker legacy generations).
        let marked = crate::iptables::comment_args(cfg);
        while count > 0 {
            for variant in 0..2 {
                let mut d: Vec<String> = if table == "filter" {
                    vec!["-D".into(), from_chain.into()]
                } else {
                    vec!["-t".into(), table.into(), "-D".into(), from_chain.into()]
                };
                d.push("-j".into());
                d.push(to_chain.into());
                if variant == 0 {
                    d.extend(marked.iter().cloned());
                }
                if !ipt.run_gated(&("v4", d)) {
                    break;
                }
            }
            count -= 1;
        }
    }

    // 2. Flush chains. fail_closed: WHITELIST keeps ONLY the REJECT tail
    //    (block-all state; the FORWARD jump stays). Everything else is
    //    flushed and deleted. keep_alive already returned above.
    ipt.run_restore(
        &crate::iptables::build_teardown_flush_stream(cfg, &policy),
        false,
    );
    ipt.run_restore(
        &crate::iptables::build_teardown_flush_stream_nat(cfg),
        false,
    );
    ipt.run_restore(
        &crate::iptables::build_teardown_flush_stream_raw(cfg),
        false,
    );

    // 3. Delete the chains. fail_closed KEEPS the WHITELIST chain (it
    //    holds the block-all tail); all others are deleted.
    if policy != "fail_closed" {
        ipt.run_gated(&("v4", vec!["-X".into(), cfg.whitelist_chain.clone()]));
    }
    ipt.run_gated(&("v4", vec!["-X".into(), in_chain.into()]));
    ipt.run_gated(&(
        "v4",
        vec!["-t".into(), "nat".into(), "-X".into(), nat_chain.into()],
    ));
    ipt.run_gated(&(
        "v4",
        vec!["-t".into(), "raw".into(), "-X".into(), raw_chain.into()],
    ));
    // THE MANGLE CONFINEMENT'S CHAINS: deleted with the rest (the OFF
    // state opens the tether — the confinement has no owner left).
    ipt.run_gated(&(
        "v4",
        vec![
            "-t".into(),
            "mangle".into(),
            "-X".into(),
            crate::iptables::MANGLE_CONFINE_CHAIN.into(),
        ],
    ));
    ipt.run_gated(&(
        "v4",
        vec![
            "-t".into(),
            "mangle".into(),
            "-X".into(),
            crate::iptables::MANGLE_VET_CHAIN.into(),
        ],
    ));

    // 3b. fail_open only: sweep rules we own that live INLINE in shared
    //     chains (pre-4-chain generations survive the flush/delete).
    //     Marker pass deletes `--comment dnswhitelist` rules (provably
    //     ours); legacy pass pattern-matches uniquely-ours tokens (port
    //     5353, nflog-group 1, WHITELIST chain name). Bare iface DROPs
    //     are NOT pattern-matched (foreign-deletion risk); DHCP
    //     plumbing is never touched. fail_closed keeps every drop rule
    //     (belt-and-braces DNS blackhole is the POINT of fail_closed);
    //     keep_alive returned at the top.
    if policy == "fail_open" {
        let port = cfg.proxy_listen_port.to_string();
        let snap = |table: &str, chain: &str| -> String {
            let args: Vec<String> = if table == "filter" {
                vec!["-S".into(), chain.into()]
            } else {
                vec!["-t".into(), table.into(), "-S".into(), chain.into()]
            };
            ipt.run_capture(&("v4", args))
        };
        let snapshots = vec![
            (
                "filter:FORWARD".to_string(),
                snap("filter", &cfg.main_chain),
            ),
            ("filter:INPUT".to_string(), snap("filter", "INPUT")),
            ("nat:PREROUTING".to_string(), snap("nat", "PREROUTING")),
            ("raw:PREROUTING".to_string(), snap("raw", "PREROUTING")),
            ("filter:afwall".to_string(), {
                // AFWall chains hold our uid-0 RETURN; the chain name is
                // IN the -S line (-A <chain> ...), so one merged snapshot
                // works — the table prefix is what the caller needs.
                let mut all = String::new();
                for ch in &cfg.afwall_return_chains {
                    all.push_str(&snap("filter", ch));
                }
                all
            }),
        ];
        for (chain_ref, argv) in
            crate::iptables::build_fail_open_sweep(&snapshots, &port, &cfg.tether_interfaces)
        {
            // argv is ["-D", <chain>, ...spec]; non-filter tables need
            // the -t flag FIRST (iptables argv: -t precedes the op)
            let table = chain_ref.split(':').next().unwrap_or("filter");
            let cmd = if table == "filter" {
                argv
            } else {
                let mut with_t = vec!["-t".to_string(), table.to_string()];
                with_t.extend(argv);
                with_t
            };
            ipt.run_gated(&("v4", cmd));
        }
    }

    // 3d. THE V6 SNAP-BACK (fail-closed): the daemon-down posture is
    // v6-dark — the REJECT plane restored for EVERY tether iface. An
    // enabled plane's demotion removed its per-iface REJECTs; without
    // this the daemon-down tether v6 would ride the confinement's
    // tun+ RETURN into an unfiltered masquerade (fail-open). The v6
    // whitelist machinery (the FORWARD jump + the chain's contents)
    // dies here too; the chain itself is flushed (its -N persists for
    // the next bring-up).
    crate::iptables::set_current_v6_plane(crate::config::V6Plane { ifaces: vec![] });
    for (family, cmd) in
        crate::iptables::build_ipv6_block_commands(cfg, &crate::config::V6Plane { ifaces: vec![] })
    {
        ipt.run_gated(&(family, cmd));
    }
    for variant in [
        vec!["-D".into(), cfg.whitelist_chain.clone()],
        vec![
            "-D".into(),
            "FORWARD".into(),
            "-j".into(),
            cfg.whitelist_chain.clone(),
        ],
    ] {
        ipt.run_gated(&("v6", variant));
    }
    ipt.run_gated(&("v6", vec!["-F".into(), cfg.whitelist_chain.clone()]));
    // the v6 nat delivery dies with the plane (the chain flushed; the
    // PREROUTING jump deleted — the next bring-up re-probes)
    ipt.run_gated(&(
        "v6",
        vec![
            "-t".into(),
            "nat".into(),
            "-F".into(),
            "WHITELIST_NAT6".into(),
        ],
    ));
    ipt.run_gated(&(
        "v6",
        vec![
            "-t".into(),
            "nat".into(),
            "-D".into(),
            "PREROUTING".into(),
            "-j".into(),
            "WHITELIST_NAT6".into(),
        ],
    ));

    // 3c. RESTART LANES ONLY, LAST OP: arm the restart-window DROPs.
    //     The window rides INLINE in FORWARD (above the vpnhotspot
    //     ACCEPTs), marked for exact removal in the kernel's canonical
    //     argv order (comment before target). It must be the last thing
    //     inserted so nothing after it can fail and leave the gap open.
    //     (The anti-spoof OUTPUT rules were REMOVED from the design:
    //     their benefit was never observed, and the inverted subnet drop
    //     killed the phone's own DHCP/DNS replies — the gateway IP lives
    //     INSIDE the tether subnet — accumulating 59 copies through the
    //     comment-order normalization bug before the tether died.)
    if lane == RestartLane::Restart && !cfg.tether_subnets.is_empty() {
        arm_restart_gap(ipt, cfg);
    }

    // 3d. THE BASE-POLICY LIFECYCLE: the bring-up set FORWARD DROP (the
    //     fail-closed base — an external actor wiping the FORWARD jump
    //     leaves the packets falling to the policy, not to ACCEPT). A
    //     FINAL stop restores the system default: a permanent DROP after
    //     disable would be a fail-closed leak of its own, and the
    //     fail_open teardown deletes the jumps expecting the tether to
    //     keep flowing. A RESTART lane KEEPS the DROP: the respawn gap
    //     stays fail-closed, matching the window drops above. (The
    //     fail_closed posture's closure comes from the RETAINED chains,
    //     not the base policy.)
    if lane == RestartLane::FinalStop {
        ipt.run_gated(&("v4", vec!["-P".into(), "FORWARD".into(), "ACCEPT".into()]));
        ipt.run_gated(&("v6", vec!["-P".into(), "FORWARD".into(), "ACCEPT".into()]));
        (ipt.log)("[*] FORWARD base policy restored to ACCEPT (final stop)".to_string());
    }

    // 4. Verify.
    let mut residue = 0u32;
    for (table, chain) in [
        ("filter", cfg.whitelist_chain.as_str()),
        ("filter", in_chain),
        ("nat", nat_chain),
        ("raw", raw_chain),
    ] {
        let args: Vec<String> = if table == "filter" {
            vec!["-S".into(), chain.into()]
        } else {
            vec!["-t".into(), table.into(), "-S".into(), chain.into()]
        };
        let out = ipt.run_capture(&("v4", args));
        if out.is_empty() {
            continue; // chain gone entirely: clean
        }
        residue += out.lines().filter(|l| l.starts_with("-A ")).count() as u32;
    }
    if policy == "fail_closed" {
        // WHITELIST intentionally holds the REJECT tail — subtract it
        let whitelisted = ipt
            .run_capture(&("v4", vec!["-S".into(), cfg.whitelist_chain.clone()]))
            .lines()
            .filter(|l| l.contains("-j REJECT"))
            .count() as u32;
        if residue <= whitelisted {
            (ipt.log)("[*] teardown verified clean (fail-closed state active)".to_string());
            return;
        }
    }
    if residue == 0 {
        (ipt.log)("[*] teardown verified clean".to_string());
    } else {
        (ipt.log)(format!("[-] teardown residue: {} rule(s) remain", residue));
    }
}

/// Initialize the firewall at startup. Atomic bring-up (Stage 5): the
/// per-call -C/-I/-A pairs are replaced by (1) a dedup sweep that
/// collapses any accumulated duplicates of our shapes, (2) the
/// -N/-F precondition of the whitelist chain, (3) ONE iptables-restore
/// per table (raw, nat, filter) — kernel-atomic per table. Falls back
/// to the legacy per-call path when restore fails.
pub fn init_firewall(ipt: &Iptables, cfg: &Config, ipsets: &crate::iptables::Ipsets) {
    // THE V6 LADDER, evaluated FIRST (the builders read the process
    // global this sets): a bring-up re-run re-evaluates — the tunnel
    // leg may have changed since the last one (the snap-back path;
    // the fail-closed direction is automatic: a plane LOSS re-arms the
    // REJECT plane in this same rebuild).
    let v6_plane = crate::config::evaluate_v6_plane(cfg, ipt.log.as_ref());
    crate::iptables::set_current_v6_plane(v6_plane);
    (ipt.log)("[*] Setting up iptables chains...".to_string());
    // Four dedicated chains (Stage 5 architecture): every rule we own
    // lives in one of WHITELIST / WHITELIST_IN / WHITELIST_NAT /
    // WHITELIST_RAW — teardown is jumps + flush + -X, no shape matching.
    // Precondition: chains exist (restore streams cannot -N), fresh.
    let (in_chain, nat_chain, raw_chain) = crate::iptables::chain_names();
    ipt.run_gated(&("v4", vec!["-N".into(), cfg.whitelist_chain.clone()]));
    ipt.run_gated(&("v4", vec!["-F".into(), cfg.whitelist_chain.clone()]));
    // WHITELIST_IN lives in filter (v4 default); WHITELIST_NAT / RAW
    // MUST be created in their own tables (a plain -N lands in filter,
    // where the nat/raw restore streams can't see it — the Stage 5
    // "line 2 failed" bug)
    // WHITELIST_IN exists in BOTH families (v4 iptables + v6 ip6tables);
    // the nat/raw chains are v4-only
    ipt.run_gated(&("v6", vec!["-N".into(), in_chain.into()]));
    ipt.run_gated(&("v6", vec!["-F".into(), in_chain.into()]));
    // WHITELIST_OK: the connmark-generation allow chain (filter). The
    // setup stream cannot -N it (restore streams cannot create chains —
    // live failure: "iptables-restore: line 14 failed").
    ipt.run_gated(&(
        "v4",
        vec!["-N".into(), crate::iptables::CONNMARK_OK_CHAIN.into()],
    ));
    // the v6 whitelist plane's chains: WHITELIST + WHITELIST_OK exist in
    // ip6tables too when the capability ladder enables an iface (the v6
    // setup stream flushes+builds them; restore streams cannot -N).
    // Idempotent: they persist across bring-ups; the stream's -F ops
    // flush to fresh contents. Empty plane = skipped (the REJECT plane
    // governs; a stale chain from a previous v6-enabled run is flushed
    // by the teardown's v6 restoration).
    ipt.run_gated(&("v6", vec!["-N".into(), cfg.whitelist_chain.clone()]));
    ipt.run_gated(&("v6", vec!["-F".into(), cfg.whitelist_chain.clone()]));
    ipt.run_gated(&(
        "v6",
        vec!["-N".into(), crate::iptables::CONNMARK_OK_CHAIN.into()],
    ));
    // The supervisor's guard chains: the daemon's restore stream now
    // CARRIES them (single-writer split), so they need the same -N
    // precondition — in BOTH families (the guard is family-identical).
    // The -N fails harmlessly when a previous run (or the supervisor's
    // daemon-down apply) already created them; the stream's -F ops
    // then flush to fresh contents.
    for c in crate::iptables::GUARD_CHAINS {
        ipt.run_gated(&("v4", vec!["-N".into(), c.into()]));
        ipt.run_gated(&("v6", vec!["-N".into(), c.into()]));
    }
    // THE MANGLE CONFINEMENT'S CHAINS (the v4 only — the v6 plane's
    // REJECT posture governs v6): the -N preconditions for the restore
    // stream's :declarations (the -F rides in-stream).
    for c in [
        crate::iptables::MANGLE_CONFINE_CHAIN,
        crate::iptables::MANGLE_VET_CHAIN,
    ] {
        ipt.run_gated(&("v4", vec!["-N".into(), c.into()]));
    }
    for (table, c) in [("filter", in_chain), ("nat", nat_chain), ("raw", raw_chain)] {
        let args: Vec<String> = if table == "filter" {
            vec!["-N".into(), c.into()]
        } else {
            vec!["-t".into(), table.into(), "-N".into(), c.into()]
        };
        ipt.run_gated(&("v4", args));
        // THE RAW CHAIN'S -F IS GONE DELIBERATELY: the bring-up stream
        // declares :WHITELIST_RAW, which flushes-and-recreates the chain
        // ATOMICALLY with the fresh rules — an early -F here killed the
        // restart gap's raw blackout milliseconds before the fresh rules
        // existed: a passthrough window on every restart (the exact
        // exposure the raw blackout exists to prevent). The filter's
        // in_chain -F stays: its INPUT-plane millisecond gap is covered
        // by the base-policy DROP on the FORWARD plane and the INPUT
        // baseline's own tail.
    }
    let planes_armed = crate::tapmirror::tap_armed();
    // bump the CONNMARK generation for this bring-up: every allow rule
    // CONNMARKs with THIS gen and the fastpath only accepts conns
    // carrying it — pre-restart marked conns (the old gen) miss the
    // fastpath and re-judge through the fresh rules (still-allowed
    // flows re-mark seamlessly; de-whitelisted ones die at the tail).
    // Set BEFORE the stream builds: the tail's belt-and-braces conntrack
    // copy reads the same gen.
    let gen = crate::iptables::bump_generation(&cfg.state_dir);
    crate::iptables::set_current_generation(gen);
    (ipt.log)(format!(
        "[*] connmark generation {} armed (established flows re-judge on change)",
        gen
    ));
    let stream = crate::iptables::build_setup_stream_with_ipsets(cfg, ipsets, planes_armed);
    if ipt.run_restore(&stream, false) {
        (ipt.log)("[*] rules applied atomically (iptables-restore)".to_string());
    } else {
        (ipt.log)("[!] restore failed; falling back to per-call setup".to_string());
        for (family, cmd) in
            crate::iptables::build_iptables_commands_with_ipsets(cfg, ipsets, planes_armed)
        {
            ipt.run_gated(&(family, cmd));
        }
        // the guard rides the fallback too (per-call -N/-F/-A/-I)
        for (family, cmd) in crate::iptables::build_guard_commands(cfg) {
            if family == "v4" {
                ipt.run_gated(&(family, cmd));
            }
        }
    }
    // v6 baseline + REJECTs ride their own restore pass (the v4 stream
    // drops (v6, ...) builders; missing v6 INPUT DROPs stalled the
    // firewall-ready gate forever — Stage 5)
    let stream6 = crate::iptables::build_setup_stream_v6(cfg);
    if ipt.run_restore(&stream6, true) {
        (ipt.log)("[*] v6 rules applied atomically (ip6tables-restore)".to_string());
    } else {
        (ipt.log)("[!] v6 restore failed; falling back to per-call v6".to_string());
        for (family, cmd) in crate::iptables::build_iptables_commands(cfg) {
            if family == "v6" {
                ipt.run_gated(&(family, cmd));
            }
        }
        for (family, cmd) in crate::iptables::build_guard_commands(cfg) {
            if family == "v6" {
                ipt.run_gated(&(family, cmd));
            }
        }
    }
    // legacy inline-shape cleanup (one-time per old generation): rules
    // from BEFORE the 4-chain architecture live inline in INPUT/nat/raw.
    // owned_rule_specs still covers those shapes; after this run they
    // are gone for good and the sweep is a cheap no-op.
    dedup_existing(ipt, cfg);
    // stale-iface sweep: owned_rule_specs only knows the CURRENT iface
    // set — rules bound to interfaces that LEFT the config (the USB
    // toggle, a tether that moved) survive the keep_alive teardown
    // forever. Sweep the live -S dumps of the built-in chains for our
    // marked, iface-scoped rules bound to departed ifaces.
    for (table, chain, family) in [
        ("filter", "INPUT", "v4"),
        ("filter", "FORWARD", "v4"),
        ("filter", "OUTPUT", "v4"),
        ("nat", "PREROUTING", "v4"),
        ("raw", "PREROUTING", "v4"),
        ("filter", "INPUT", "v6"),
        ("filter", "FORWARD", "v6"),
    ] {
        let dump_args: Vec<String> = if table == "filter" {
            vec!["-S".into(), chain.into()]
        } else {
            vec!["-t".into(), table.into(), "-S".into(), chain.into()]
        };
        let dump = ipt.run_capture(&(family, dump_args));
        let lines: Vec<String> = dump.lines().map(|l| l.to_string()).collect();
        let current = cfg.all_tether_interfaces.clone();
        for del in crate::iptables::stale_inline_deletes(table, chain, &lines, &current) {
            ipt.run_gated(&(family, del));
        }
    }
    // The jump check: -S + the normalized first-rule match — NOT raw -C:
    // iptables -C is ORDER-SENSITIVE for the match/target tokens, and the
    // atomic restore stores the jump in the CANONICAL shape (the comment
    // match first, the target last) while this check's spec was
    // target-first — the -C misreported the present, working jump as
    // missing → the endless 3-second bring-up loop (each cycle
    // re-inserting and bumping the connmark generation; the RC2 field
    // incident). forward_jump_owner = the same normalized match the
    // watchdog's re-assert uses.
    let dump = ipt.run_capture(&("v4", vec!["-S".to_string(), cfg.main_chain.clone()]));
    let rules: Vec<&str> = dump.lines().filter(|l| l.starts_with("-A ")).collect();
    let jump_ok = crate::iptables::forward_jump_owner(&rules, &cfg.whitelist_chain);
    if !jump_ok {
        (ipt.log)(
            "[!] FORWARD jump missing after setup; packet-level filtering and raw-block logging are OFF"
                .to_string(),
        );
    }

    // LAST OP: the restart-window DROP removal (the previous teardown's
    // armed window — the fresh whitelist rules are live NOW, so lifting
    // the window re-judges every re-SYN by the new state; pre-restart
    // ESTABLISHED conns re-judge via the connmark generation: stale
    // marks miss the fastpath, still-allowed flows re-mark seamlessly).
    // CHECK-then-remove: keep_alive lanes never arm the window, so the
    // -C usually fails — skip the -D silently (no per-bring-up "Bad
    // rule" noise).
    for (check, del) in crate::iptables::build_restart_window_removal(cfg) {
        if ipt.run_gated(&("v4", check)) {
            ipt.run_gated(&("v4", del));
        }
    }
    (ipt.log)("[*] restart window lifted (fresh whitelist live)".to_string());
}

/// Sweep accumulated duplicates of OUR shapes down to at most one
/// generation each. Bounded (cap 8/shape). Uses owned_rule_specs —
/// every shape carries its table+chain so the -D is well-formed
/// (Stage 5 thrash: chain-less -D specs were syntax errors, the sweep
/// became pure log spam).
fn dedup_existing(ipt: &Iptables, cfg: &Config) {
    // delete ALL duplicates down to one (count-1 per shape). The safety
    // cap is high (256) only to bound a pathological -S mismatch; the
    // observed fog was ~300 generations/shape — cap 8 deleted 7 per
    // startup and never converged (Stage 5 thrash lesson).
    const CAP: u32 = 256;
    for spec in crate::iptables::owned_rule_specs(cfg) {
        // count is marker-tolerant (subset match); delete attempts must
        // cover BOTH generations: marked first (current inserts carry
        // the marker; a bare -D silently no-ops against them — audit
        // F9, masked by run_gated's "no match = ok"), then bare
        // (pre-marker legacy shapes).
        let count = ipt.list_count(&spec);
        for _ in 1..count.min(CAP) {
            if !ipt.run_gated(&("v4", spec.delete_argv_marked(cfg))) {
                ipt.run_gated(&("v4", spec.delete_argv()));
            }
        }
    }
}

/// Flush repair (direct detection): the supervisor's baseline_repaired
/// false→true transition is the AFWall-flush signature — a flush
/// empties WHITELIST_IN so the -C INPUT baseline check fails. The
/// watchdog's -C-gated cycle re-asserts every baseline shape, but pair
/// rules are NOT in that path (they exist only as learned state): after
/// a flush, dns_seen still holds every pair while the kernel holds
/// none — every match logs "[.] Matched" and inserts nothing, the
/// REJECT tail blocks everything (the "Matched without Rules inserted"
/// stall).
///
/// Recovery: sweep the MARKED pair rules out of WHITELIST (exact -D on
/// the -S lines; marked = provably ours) and clear dns_seen, so the
/// next whitelisted DNS answer re-learns and re-inserts through the
/// normal allow_pair path (≤10s self-heal, no re-insert sweep).
pub fn handle_flush_repair(
    ipt: &Iptables,
    cfg: &Config,
    pipeline: &mut Pipeline,
    log: &Arc<dyn Fn(String) + Send + Sync>,
) {
    if pipeline.dns_seen.is_empty() {
        return; // nothing learned yet: the flush took nothing we own
    }
    let snapshot = ipt.run_capture(&("v4", vec!["-S".into(), cfg.whitelist_chain.clone()]));
    if snapshot.is_empty() {
        // capture failed: cannot sweep — clear the memory anyway (the
        // kernel side re-learns from fresh answers; stale rules are
        // inert copies of what allow_pair would re-insert)
        let n = pipeline.dns_seen.drain().count();
        (log)(format!(
            "[-] flush detected; -S capture failed, cleared {} learned pair(s) (re-learning from DNS)",
            n
        ));
        return;
    }
    let deletes = crate::iptables::build_pair_sweep(&snapshot);
    let mut done = 0usize;
    for argv in &deletes {
        if ipt.run_gated(&("v4", argv.clone())) {
            done += 1;
        }
    }
    let n = pipeline.dns_seen.drain().count();
    (log)(format!(
        "[-] flush detected; swept {}/{} pair rule(s) from WHITELIST, cleared {} learned pair(s) — re-learning from DNS",
        done,
        deletes.len(),
        n
    ));
}

/// Load the signed handoff files (whitelist + ipsets) at startup. Unpaired
/// or invalid => EMPTY state (fail-closed); the poller keeps retrying on
/// the watchdog cadence so late handoff writes are picked up.
/// [request_restart] fires when the whitelist VERSION changed since the
/// last load (fresh pair-state invariant: learned pair rules must not
/// outlive the domain set that justified them). Startup passes a no-op.
static UNPAIRED_LOGGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Version of the last successfully loaded whitelist (0 = none yet).
/// Process-lifetime static: a restart IS a new process, so the fresh
/// baseline comes free.
static LAST_LOADED_WHITELIST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Versions of the last successfully loaded per-proto ipset files (0 =
/// none yet). A version change joins the whitelist restart lane — ANY
/// config change stops the daemon for a clean supervisor respawn and a
/// fresh bring-up (no hot-swap: there is no diff/swap machinery by
/// design; the atomic bring-up rebuilds everything from current state).
static LAST_LOADED_IPSET_TCP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static LAST_LOADED_IPSET_UDP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// THE BOOT IPSET LOAD: the two signed whitelist_cidrs files, polled
/// BEFORE the first bring-up (the static grants must be in the first
/// stream: the filter's ipset rules + the confinement's static admit).
/// The same poll/persist/swap as load_signed_state_once's ipset loop,
/// without the restart decision (a fresh process cannot restart).
pub fn load_ipsets_boot(
    poller: &Poller,
    ipsets: &Arc<Mutex<crate::iptables::Ipsets>>,
    log: &Arc<dyn Fn(String) + Send + Sync>,
) {
    for (proto_base, is_tcp) in [("tcp/whitelist_cidrs", true), ("udp/whitelist_cidrs", false)] {
        let mut st = None;
        let (_outcome, loaded) = poller.poll(proto_base, &mut st, &ip_grammar);
        if let Some((version, nets)) = loaded {
            poller.persist_version(proto_base, version);
            let set: std::collections::HashSet<String> = nets.into_iter().collect();
            let count = set.len();
            {
                let mut ip = ipsets.lock().unwrap();
                if is_tcp {
                    ip.tcp = set;
                } else {
                    ip.udp = set;
                }
            }
            (log)(format!(
                "[+] {} v{} loaded ({} networks) — in the first bring-up's stream",
                proto_base, version, count
            ));
        } else if let LoadOutcome::Rejected(reason) = _outcome {
            // parity with the post-gate load: a REJECTED ipset (bad
            // signature, grammar) must be loud — the static grant is
            // silently absent otherwise (the Dec-2026 grant-bug lesson)
            let key = format!(
                "{}|{}",
                reason,
                poller
                    .mtime_of_base(proto_base)
                    .map(|t| format!("{:?}", t))
                    .unwrap_or_default()
            );
            if log_reject_once(&key) {
                (log)(format!("[-] {} rejected: {}", proto_base, reason));
            }
        }
    }
}

/// Restart decision: first load (prev 0) and same-version reloads never
/// restart; a version change does. Pure + unit-testable.
pub fn should_restart(prev: u64, new: u64) -> bool {
    prev != 0 && prev != new
}

pub fn load_signed_state(
    poller: &Poller,
    pipeline: &mut Pipeline,
    ipsets: &Arc<Mutex<crate::iptables::Ipsets>>,
    log: &Arc<dyn Fn(String) + Send + Sync>,
    request_restart: &dyn Fn(),
) {
    load_signed_state_once(
        poller,
        pipeline,
        ipsets,
        log,
        &UNPAIRED_LOGGED,
        &LAST_LOADED_WHITELIST,
        &LAST_LOADED_IPSET_TCP,
        &LAST_LOADED_IPSET_UDP,
        request_restart,
        None,
        None,
    )
}

/// Distinct whitelist rejection reasons already logged (dedup — the poll
/// runs every watchdog cycle; one line per reason keeps the log readable).
static REJECT_REASONS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    std::sync::OnceLock::new();

fn log_reject_once(reason: &str) -> bool {
    let m = REJECT_REASONS.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    let mut set = m.lock().unwrap();
    set.insert(reason.to_string())
}

/// Unix-seconds of the last upstream-unreachable log line (rate limit:
/// one warning per minute — a dead upstream fails EVERY query).
static UPSTREAM_FAIL_LOGGED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Unix-seconds of the last MAX_ENTRIES warning (rate limit: one per
/// minute, plus the count suppressed since — a burst of unique domains
/// otherwise spams one line per query). Should be unreachable with the
/// LRU cap (eviction makes room) — the log is the "this changed" tripwire.
static CAP_LOGGED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Count of CapReached refusals suppressed since the last warning line.
static CAP_SUPPRESSED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Log a rate-limited per-minute warning via the caller's log closure;
/// `suppressed` should carry the count suppressed since the last emission.
fn log_rate_limited(
    clock: &std::sync::atomic::AtomicU64,
    log: &Arc<dyn Fn(String) + Send + Sync>,
    line: String,
) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let last = clock.load(Ordering::SeqCst);
    if now.saturating_sub(last) < 60 {
        return;
    }
    if clock
        .compare_exchange(last, now, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        (log)(line);
    }
}

pub fn load_signed_state_once(
    poller: &Poller,
    pipeline: &mut Pipeline,
    ipsets: &Arc<Mutex<crate::iptables::Ipsets>>,
    log: &Arc<dyn Fn(String) + Send + Sync>,
    logged_unpaired: &std::sync::atomic::AtomicBool,
    last_loaded: &std::sync::atomic::AtomicU64,
    last_ipset_tcp: &std::sync::atomic::AtomicU64,
    last_ipset_udp: &std::sync::atomic::AtomicU64,
    request_restart: &dyn Fn(),
    pair_queue: Option<&Arc<Mutex<std::collections::VecDeque<PairOp>>>>,
    pair_queue_cv: Option<&Arc<std::sync::Condvar>>,
) {
    let mut wl_state = None;
    let floor = poller.persisted_version("whitelist");
    let (outcome, loaded) = poller.poll("whitelist", &mut wl_state, &domain_grammar);
    if let Some((version, lines)) = loaded {
        let set: HashSet<String> = lines.into_iter().collect();
        pipeline.whitelist = set;
        pipeline.max_entries = pipeline.max_entries.max(1);
        poller.persist_version("whitelist", version);
        let _ = floor;
        (log)(format!(
            "[+] whitelist v{} loaded ({} domains)",
            version,
            pipeline.whitelist.len()
        ));
        // Pair-state policy on a whitelist change: the OLD behavior
        // restarted for fresh pair state (killing ALL pairs — clients
        // with cached DNS answers then hit tail REJECTs until TTL;
        // notes/cached-ip-stall-after-restart.md). The retention sweep
        // replaces the restart: keep pairs whose provenance base is
        // still whitelisted AND < PAIR_RETENTION_SECS old, enqueue
        // deletes for the rest through the async pair worker (fail-
        // closed: removed/expired/no-provenance pairs die immediately).
        // Kept pairs keep their kernel rules (they target WHITELIST_OK
        // and re-mark through the NEW gen on first packet — lazy).
        // NO restart fires for whitelist content anymore (the gen on
        // the kept pairs' conns is irrelevant: fastpath re-marks on
        // the first packet through the fresh chain). request_restart
        // stays wired for the OTHER lanes (grants/config/iface).
        let prev = last_loaded.swap(version, Ordering::SeqCst);
        if should_restart(prev, version) {
            let (kept, removed) = pipeline.retention_sweep(crate::pipeline::now_secs());
            (log)(format!(
                "[*] whitelist changed v{} → v{}; pair retention hot-swap: kept {}, deleted {} (no restart)",
                prev, version, kept, removed.len()
            ));
            for (vc, vr) in removed {
                if let (Some(q), Some(cv)) = (pair_queue, pair_queue_cv) {
                    pair_queue_push_raw(
                        q,
                        cv,
                        PairOp::Delete {
                            client_ip: vc,
                            resolved_ip: vr,
                        },
                        log,
                    );
                }
            }
        }
    } else {
        // Log the specific reason (bad signature, not base64, rollback…)
        // once per distinct reason — the generic "unpaired" line hides
        // actionable rejects (Stage 5: ".sig not base64" was invisible).
        // The reject line fires once per (reason, version) pair so a NEW
        // rejected version is not silently swallowed by the dedup.
        if let LoadOutcome::Rejected(reason) = outcome {
            let key = format!(
                "{}|{}",
                reason,
                poller
                    .mtime_of_base("whitelist")
                    .map(|t| format!("{:?}", t))
                    .unwrap_or_default()
            );
            if log_reject_once(&key) {
                (log)(format!("[-] whitelist rejected: {}", reason));
            }
        }
        if !logged_unpaired.swap(true, std::sync::atomic::Ordering::Relaxed) {
            (log)("[*] whitelist not loaded (unpaired or rejected); serving empty".to_string());
        }
    }
    for (proto_base, last_ipset) in [
        ("tcp/whitelist_cidrs", last_ipset_tcp),
        ("udp/whitelist_cidrs", last_ipset_udp),
    ] {
        let mut st = None;
        let (outcome, loaded) = poller.poll(proto_base, &mut st, &ip_grammar);
        if let Some((version, nets)) = loaded {
            poller.persist_version(proto_base, version);
            let set: std::collections::HashSet<String> = nets.into_iter().collect();
            let proto = if proto_base.starts_with("tcp") {
                "tcp"
            } else {
                "udp"
            };
            let count = set.len();
            // swap the grant state BEFORE the restart decision: the
            // in-memory state is always the latest verified set, and on a
            // version change the clean restart re-reads it fresh anyway.
            {
                let mut ip = ipsets.lock().unwrap();
                if proto == "tcp" {
                    ip.tcp = set;
                } else {
                    ip.udp = set;
                }
            }
            (log)(format!(
                "[+] {} v{} loaded ({} networks)",
                proto_base, version, count
            ));
            let prev = last_ipset.swap(version, Ordering::SeqCst);
            if should_restart(prev, version) {
                (log)(format!(
                    "[*] {} changed v{} → v{}; restarting for fresh rules",
                    proto_base, prev, version
                ));
                request_restart();
            }
        } else if let LoadOutcome::Rejected(reason) = outcome {
            // silent rejection hid the Dec-2026 grant bug (binary-garbage
            // state made ip_grammar reject every publish; no line = a
            // multi-session hunt) — same log_reject_once as the whitelist
            let key = format!(
                "{}|{}",
                reason,
                poller
                    .mtime_of_base(proto_base)
                    .map(|t| format!("{:?}", t))
                    .unwrap_or_default()
            );
            if log_reject_once(&key) {
                (log)(format!("[-] {} rejected: {}", proto_base, reason));
            }
        }
    }
}

/// Config hot-reload (watchdog reload branch, runs only on a real mtime
/// change): verify the signed config, then
/// - policy-only diff → hot-swap Shared.teardown_policy (a Settings
///   toggle applies on the next close, no restart — the signed
///   replacement for the old file re-read at teardown),
/// - shape diff (interfaces/upstream/ports/chains) → clean restart
///   (fresh rules; same mechanism as whitelist changes),
/// - rejected/rollback → keep the last verified config (fail-closed).
pub fn load_signed_config(poller: &Poller, shared: &Arc<Shared>) {
    let mut state = None;
    let (outcome, loaded) = poller.poll("config", &mut state, &config_grammar);
    if let Some((version, _)) = &loaded {
        let body = &state.as_ref().unwrap().content[8..];
        match crate::config::from_slice(body) {
            Ok(new_cfg) => {
                poller.persist_version("config", *version);
                if crate::config::same_except_policy(&shared.cfg, &new_cfg) {
                    let mut policy = shared.teardown_policy.lock().unwrap();
                    if *policy != new_cfg.teardown_policy {
                        *policy = new_cfg.teardown_policy.clone();
                        (shared.log)(format!(
                            "[+] config v{} loaded (teardown policy: {})",
                            version, policy
                        ));
                    }
                } else {
                    (shared.log)(format!(
                        "[*] config v{}: firewall shape changed; restarting for fresh rules",
                        version
                    ));
                    shared.stop.set();
                }
            }
            Err(e) => {
                (shared.log)(format!(
                    "[!] config v{} rejected at parse: {} (keeping last verified)",
                    version, e
                ));
            }
        }
    } else if let LoadOutcome::Rejected(reason) = outcome {
        (shared.log)(format!(
            "[-] config rejected: {} (keeping last verified)",
            reason
        ));
    }
    // Unpaired/Unchanged: nothing to do (unpaired is impossible once the
    // key is pinned; Unchanged means the fast-path already covered it)
}
/// Startup firewall gate — runs the supervisor's watchdog cycle while
/// waiting so a concurrently-starting AFWall+ (which flushes all chains)
/// gets our rules re-asserted and the gate can pass ("pick up the firewall
/// when it starts"). Returns false when the stop flag fired first (clean
/// teardown path). Testable against a fake iptables binary directory.
///
/// Two recovery levels: the per-call re-assert cycle fixes DISPLACED jumps
/// (our jump lines live inline in the built-in chains AFWall flushes), but
/// the dedicated chains' CONTENTS (WHITELIST_IN baseline etc.) come from
/// the atomic bring-up restore streams — once those are flushed only a
/// re-run of init_firewall restores them. Learned pair rules die with the
/// flush either way, so the re-run is lossless. Re-init is paced (every
/// 3rd failed cycle) so a mid-boot AFWall doesn't thrash the restore.
pub fn wait_for_firewall_ready(
    supervisor: &mut Supervisor,
    ipt: &Iptables,
    cfg: &Config,
    stop: &StopFlag,
    log: &Arc<dyn Fn(String) + Send + Sync>,
    ipsets: &Arc<Mutex<crate::iptables::Ipsets>>,
) -> bool {
    let mut logged_waiting = false;
    let mut failed_cycles: u32 = 0;
    loop {
        if supervisor.watchdog_cycle() {
            return true;
        }
        if !logged_waiting {
            (log)("[*] Waiting for firewall to be ready...".to_string());
            logged_waiting = true;
        }
        failed_cycles += 1;
        if failed_cycles % 3 == 0 {
            (log)(
                "[*] per-call re-assert insufficient (chains flushed?); re-running atomic bring-up"
                    .to_string(),
            );
            init_firewall(ipt, cfg, &ipsets.lock().unwrap().clone());
        }
        if stop.wait(Duration::from_millis(500)) {
            return false;
        }
    }
}

/// The full daemon main loop. Returns after stop + teardown.
///
/// `handoff_dir` / `state_dir` are the ONLY CLI inputs: the runtime
/// config is the signed handoff file (`config` + `config.sig`, verified
/// against the TOFU-pinned key) — falling back to
/// [`crate::config::embedded`] defaults when unpaired/rejected.
// The startup lock: an exclusive flock(2) on <state_dir>/daemon.lock —
// kernel-managed, released automatically on process death (no stale
// locks, no pidfile staleness). FLOCK — not fcntl — because the
// semantics differ exactly where it matters: flock locks are per
// OPEN FILE DESCRIPTION (a same-process second open must FAIL its
// non-blocking acquire — the double-spawn race's second branch), while
// fcntl record locks are per-process (a re-acquire SUCCEEDS —
// tests/startup_lock.rs pins this). The inverse constraint pins the
// handoff lock below to fcntl. Both via nix's typed wrappers.
const FLOCK_WAIT: &str =
    "another live daemon holds the startup lock — this instance exits; the supervisor's ladder will retry";

/// Acquire the exclusive startup lock. Ok = this process owns it (the
/// File is deliberately leaked — the lock must outlive the function and
/// release on process death). Err = another live daemon holds it.
pub fn acquire_startup_lock(state_dir: &str, log: &dyn Fn(String)) -> Result<(), String> {
    let path = std::path::Path::new(state_dir).join("daemon.lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&path)
        .map_err(|e| format!("the startup lock file unopenable ({}): {e}", path.display()))?;
    let locked = match nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock) {
        Ok(guard) => guard,
        Err(_) => return Err(FLOCK_WAIT.to_string()),
    };
    // hold the File open for the process lifetime (the flock dies with
    // the fd's owner; forgetting the guard keeps it alive deliberately —
    // Flock's Drop would unlock, so this forget is load-bearing)
    std::mem::forget(locked);
    (log)("[*] startup lock acquired (this instance owns the daemon role)".to_string());
    Ok(())
}

// The handoff lock: an exclusive fcntl record lock (F_SETLK) on
// <handoff_dir>/.handoff.lock, held across the bring-up's signed-file
// reads. FCNTL — not flock — because the OTHER side is the app, whose
// java.nio FileLock is fcntl-based; the two mechanisms do not
// interoperate (and the startup lock's constraint runs the other way —
// see its comment: flock's per-open-file-description semantics are
// what the double-spawn race needs there). The lock makes the app's
// signed write-batches atomic
// to our reads: each file is written via temp+rename (individually
// atomic), but a config+config.sig PAIR spans two renames — a read
// between them verifies a mismatched pair and fail-closes to embedded
// defaults (the daemon comes up blind for no good reason).
//
// Deadlock discipline: held ONLY across the bootstrap reads (no
// iptables work, no subprocess spawns inside); the app holds it only
// across its own write batches (version count + hardware sign + two
// renames — milliseconds, no user interaction inside the window); the
// daemon's startup flock nests ABOVE it (startup → handoff) and the
// app never takes the startup lock — no cycle. fcntl locks die with
// the owning process, so a killed app cannot wedge a bring-up.
//
// Adversary note: the lock file lives inside the app's sandbox (other
// apps cannot touch it); root can delete or hold it, but root is
// already the trust boundary. Semantics stay simple by decision: the
// acquisition is a bounded non-blocking wait and a HELD lock FAILS the
// bring-up loudly (the supervisor's ladder retries) — no degraded
// unlocked mode, because an unlocked read would reintroduce the exact
// config/sig pair race the lock exists to close. And nothing in this
// codebase deletes the lock file — deleting it while held swaps the
// inode and silently breaks mutual exclusion (a directory-wide cleanup
// must always exclude `.handoff.lock`).
/// Acquire the handoff lock with a bounded non-blocking wait: try
/// `F_SETLK` for up to 2s (the app's write window is milliseconds);
/// a HELD lock is a hard bring-up failure — the caller logs the Err
/// and exits, and the supervisor's ladder retries (the startup lock's
/// exact contract). No degraded unlocked mode: an unlocked read would
/// reintroduce the config/sig pair race the lock exists to close.
/// Ok(file) = held (drop the File to release); Err = timed out or the
/// lock file was unopenable / the fcntl failed. Pub for the
/// lock-contention test (tests/handoff_lock.rs) and the CLI's
/// --dev-hold-handoff-lock seam.
pub fn acquire_handoff_lock(handoff_dir: &std::path::Path) -> Result<std::fs::File, String> {
    use nix::fcntl::{fcntl, FcntlArg};
    use std::time::{Duration, Instant};
    let path = handoff_dir.join(".handoff.lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&path)
        .map_err(|e| format!("the handoff lock file unopenable ({}): {e}", path.display()))?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        // fcntl — not flock — see the handoff-lock comment above: the
        // app's java.nio FileLock is an fcntl record lock and the two
        // mechanisms do not interoperate. Per-process semantics are
        // exactly right here (the reader and the app writer are
        // different processes; a same-process re-acquire cannot occur).
        let fl = nix::libc::flock {
            l_type: nix::libc::F_WRLCK as i16,
            l_whence: nix::libc::SEEK_SET as i16,
            l_start: 0,
            l_len: 0, // 0 = to end-of-file (whole file)
            l_pid: 0,
        };
        if fcntl(&file, FcntlArg::F_SETLK(&fl)).is_ok() {
            return Ok(file);
        }
        if Instant::now() >= deadline {
            return Err(
                "another process holds the handoff lock — bring-up refused; the supervisor's ladder will retry"
                    .to_string(),
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub fn run(handoff_dir: &str, state_dir: &str, log: Arc<dyn Fn(String) + Send + Sync>) {
    // timestamp support: capture the timezone offset before anything
    // logs, and wrap the sink so every line carries "Mon DD HH:MM:SS
    // ±HHMM" (python daemon parity + the offset).
    refresh_utc_offset(&|m: String| (log)(m));
    let log: Arc<dyn Fn(String) + Send + Sync> = {
        let inner = log;
        Arc::new(move |msg: String| inner(format!("{} {}", timestamp_prefix(), msg)))
    };
    // the startup lock: FIRST (the double-spawn race — two bring-ups
    // in the same second, the second's bind hitting EADDRINUSE — dies
    // here, loudly, before any iptables state is touched; the
    // supervisor's respawn ladder retries)
    if let Err(e) = acquire_startup_lock(state_dir, log.as_ref()) {
        (log)(format!("[!] {e}"));
        return;
    }
    let ipt = Iptables::new(log.clone());
    let stop = StopFlag::new();

    // signed-config bootstrap: the runtime config comes from the handoff
    // dir (`config` + `config.sig`, ECDSA over version||body, TOFU-pinned
    // key — the same trust gate as the whitelist). No verified config:
    // embedded defaults baked into the binary (fresh install → unpaired
    // startup, same first-run UX; bad sig/rollback → fail-closed
    // defaults + loud log; a compromised app process cannot move
    // UPSTREAM_DNS/TETHER_INTERFACES/TEARDOWN_POLICY without the
    // screenlock-gated key session).
    let handoff = PathBuf::from(handoff_dir);
    let state = PathBuf::from(state_dir);
    let bootstrap_poller = Arc::new(Poller::new(handoff.clone(), state.clone(), log.clone()));
    // the handoff lock: across BOTH bootstrap reads (the config pair
    // and the flag pair) — released when the flag's value is decided
    let handoff_lock = match acquire_handoff_lock(&handoff) {
        Ok(f) => f,
        Err(e) => {
            (log)(format!("[!] {e}"));
            return;
        }
    };
    let mut config_state: Option<SignedFileState> = None;
    let mut cfg: Config = {
        let mut verified: Option<Config> = None;
        match bootstrap_poller.poll("config", &mut config_state, &config_grammar) {
            (LoadOutcome::Loaded, Some((version, _))) => {
                if let Ok(c) =
                    crate::config::from_slice(&config_state.as_ref().unwrap().content[8..])
                {
                    bootstrap_poller.persist_version("config", version);
                    (log)(format!(
                        "[*] config: using verified config v{} from handoff",
                        version
                    ));
                    verified = Some(c);
                } else {
                    (log)("[!] config: re-parse failed; using embedded defaults".to_string());
                }
            }
            (LoadOutcome::Unpaired, _) => {
                (log)("[*] config: unpaired (no pinned key) — using embedded defaults".to_string());
            }
            (LoadOutcome::Rejected(reason), _) => {
                (log)(format!(
                    "[!] config: rejected ({}); using embedded defaults (fail-closed)",
                    reason
                ));
            }
            _ => {
                (log)("[*] config: absent — using embedded defaults (fail-closed)".to_string());
            }
        }
        verified.unwrap_or_else(|| crate::config::embedded(handoff_dir, state_dir))
    };

    // auto-detect mode (Stage 5): empty TETHER_SUBNETS = resolve from
    // the live interface addresses; vpnhotspot renumbers the tether
    // network between runs and static subnets blackholed client DNS.
    crate::config::set_tether_iface_names(&cfg.all_tether_interfaces);
    crate::config::resolve_tether_subnets(&mut cfg, log.as_ref());
    // ── THE V6 LADDER + THE DELIVERY PROBE (the v6 spec's stages 3-4) ──
    // the bind FIRST (a bind failure demotes the whole plane BEFORE it
    // arms — fail-closed: no delivery without the listener), then the
    // per-iface delivery probe (NAT66 REDIRECT → DNAT fallback), THEN
    // the plane arms (init_firewall's builders read the global).
    let v6_candidates = crate::config::evaluate_v6_plane(&cfg, log.as_ref());
    let v6_udp_listener = if v6_candidates.is_empty() {
        None
    } else {
        match crate::listeners::UdpServer::bind_v6(cfg.proxy_listen_port) {
            Ok(s) => {
                (log)(format!(
                    "[*] v6 UDP resolver listening on [::]:{} (V6ONLY)",
                    cfg.proxy_listen_port
                ));
                Some(s)
            }
            Err(e) => {
                (log)(format!(
                    "[!] v6 UDP bind failed: {} — the v6 plane demotes wholesale (the REJECT plane governs)",
                    e
                ));
                None
            }
        }
    };
    let v6_plane = if v6_udp_listener.is_none() && !v6_candidates.is_empty() {
        crate::config::V6Plane { ifaces: vec![] }
    } else {
        let log2 = log.clone();
        v6_delivery_refine(v6_candidates, log.as_ref(), &mut |iface, proto, gw6| {
            // the REAL prober: the nat chain armed once, then
            // REDIRECT (NAT66) probed, then the DNAT fallback
            use std::cell::Cell;
            thread_local! {
                static NAT_READY: Cell<bool> = const { Cell::new(false) };
            }
            if !NAT_READY.get() {
                ipt.run_gated(&(
                    "v6",
                    vec![
                        "-t".into(),
                        "nat".into(),
                        "-N".into(),
                        "WHITELIST_NAT6".into(),
                    ],
                ));
                ipt.run_gated(&(
                    "v6",
                    vec![
                        "-t".into(),
                        "nat".into(),
                        "-F".into(),
                        "WHITELIST_NAT6".into(),
                    ],
                ));
                if !ipt.run_gated(&(
                    "v6",
                    vec![
                        "-t".into(),
                        "nat".into(),
                        "-C".into(),
                        "PREROUTING".into(),
                        "-j".into(),
                        "WHITELIST_NAT6".into(),
                    ],
                )) {
                    ipt.run_gated(&(
                        "v6",
                        vec![
                            "-t".into(),
                            "nat".into(),
                            "-I".into(),
                            "PREROUTING".into(),
                            "1".into(),
                            "-j".into(),
                            "WHITELIST_NAT6".into(),
                        ],
                    ));
                }
                (log2)(format!(
                    "[*] v6 delivery: the nat chain armed (WHITELIST_NAT6 ← PREROUTING 1)"
                ));
                NAT_READY.set(true);
            }
            // REDIRECT (NAT66) probe: -C (present?) then -I 1
            let red_c = vec![
                "-t".into(),
                "nat".into(),
                "-C".into(),
                "WHITELIST_NAT6".into(),
                "-i".into(),
                iface.to_string(),
                "-p".into(),
                proto.to_string(),
                "--dport".into(),
                "53".into(),
                "-j".into(),
                "REDIRECT".into(),
                "--to-ports".into(),
                "5353".into(),
            ];
            if ipt.run_gated(&("v6", red_c.clone())) {
                return Some(crate::config::V6Delivery::Redirect);
            }
            let mut red_i = vec![
                "-t".into(),
                "nat".into(),
                "-I".into(),
                "WHITELIST_NAT6".into(),
                "1".into(),
            ];
            red_i.extend(red_c.into_iter().skip(4));
            if ipt.run_gated(&("v6", red_i)) {
                return Some(crate::config::V6Delivery::Redirect);
            }
            // the DNAT fallback (needs the iface's global v6 address)
            if let Some(gw) = gw6 {
                let dnat_c = vec![
                    "-t".into(),
                    "nat".into(),
                    "-C".into(),
                    "WHITELIST_NAT6".into(),
                    "-i".into(),
                    iface.to_string(),
                    "-p".into(),
                    proto.to_string(),
                    "--dport".into(),
                    "53".into(),
                    "-j".into(),
                    "DNAT".into(),
                    "--to-destination".into(),
                    format!("[{}]:5353", gw),
                ];
                if ipt.run_gated(&("v6", dnat_c.clone())) {
                    return Some(crate::config::V6Delivery::Dnat(gw.to_string()));
                }
                let mut dnat_i = vec![
                    "-t".into(),
                    "nat".into(),
                    "-I".into(),
                    "WHITELIST_NAT6".into(),
                    "1".into(),
                ];
                dnat_i.extend(dnat_c.into_iter().skip(4));
                if ipt.run_gated(&("v6", dnat_i)) {
                    return Some(crate::config::V6Delivery::Dnat(gw.to_string()));
                }
            }
            None
        })
    };
    crate::iptables::set_current_v6_plane(v6_plane.clone());

    // SIGNED DAEMON-ENABLED FLAG (Gatekeeper-gated in the app): "off" =
    // the fail_open teardown (our rules removed, other apps' rules
    // intact) + exit — the explicit user disable outranks everything
    // (keep_alive included). Missing/unreadable: treated as disabled
    // UNTIL the flag file exists? NO: missing = ENABLED (the pre-flag
    // deployments' compatibility — the flag file appears on the first
    // toggle; absent = the user never disabled). Garbage body = OFF
    // (fail-closed: a malformed flag never leaves the firewall running).
    let mut flag_state: Option<SignedFileState> = None;
    let daemon_enabled = match bootstrap_poller.poll("daemon_enabled", &mut flag_state, &|raw| {
        // the grammar probe: the 8-byte version header + an on/off body
        let body = std::str::from_utf8(raw).ok()?;
        crate::grammar::parse_enabled_flag(body).map(|_| vec![body.trim().to_string()])
    }) {
        (LoadOutcome::Loaded, Some((version, lines))) => {
            bootstrap_poller.persist_version("daemon_enabled", version);
            let on =
                crate::grammar::parse_enabled_flag(lines.first().map(|s| s.as_str()).unwrap_or(""))
                    .unwrap_or(false);
            (log)(format!(
                "[*] daemon_enabled flag: {} (v{})",
                if on { "on" } else { "off" },
                version
            ));
            on
        }
        (LoadOutcome::Unpaired, _) => {
            (log)(
                "[*] daemon_enabled flag: unpaired — treating as enabled (pre-flag install)"
                    .to_string(),
            );
            true
        }
        _ => {
            // absent (no file yet) = enabled (pre-flag compat); a
            // malformed/rejected flag = OFF (fail-closed)
            let flag_path = bootstrap_poller.handoff_dir.join("daemon_enabled");
            if !flag_path.exists() {
                (log)("[*] daemon_enabled flag: absent — enabled (pre-flag install)".to_string());
                true
            } else {
                (log)(
                    "[!] daemon_enabled flag: unreadable/malformed — FAIL-CLOSED: daemon disabled"
                        .to_string(),
                );
                false
            }
        }
    };
    drop(handoff_lock); // the bootstrap reads are done; writes may proceed
    if !daemon_enabled {
        (log)(
            "[*] daemon disabled by signed config — running the fail_open teardown and exiting"
                .to_string(),
        );
        let mut off_cfg = cfg.clone();
        off_cfg.teardown_policy = "fail_open".to_string();
        teardown_firewall(&ipt, &off_cfg);
        (log)("[*] Stopped (disabled)".to_string());
        return;
    }

    // one-line effective tether map: "which interfaces does the running
    // daemon serve, at which addresses" is the first thing to check when
    // a tether's DNS misbehaves — make it always answerable from the log.
    if cfg.tether_interfaces.is_empty() {
        (log)("[*] tether: (no interfaces up — no tether rules this run)".to_string());
        // LOUD (the [-] severity puts it in the client-visible warning
        // filter): a no-iface bring-up means tether DNS is DEAD until
        // the subnet-change detector sees the iface return (≤10s after
        // link-up). Without this line the symptom is a silent blank log
        // with a healthy-looking daemon — cost a diagnosis session
        // (2026-12-11: "no dns traffic in the logs" while eth0 was
        // link-down during bring-up).
        (log)("[-] WARNING: no tether interfaces at bring-up — tether DNS dead until the subnet detector sees a link (checks every 10s)".to_string());
    } else {
        let map = cfg
            .tether_interfaces
            .iter()
            .zip(cfg.tether_subnets.iter())
            .map(|(i, s)| format!("{}={}", i, s))
            .collect::<Vec<_>>()
            .join(", ");
        (log)(format!("[*] tether: {}", map));
    }

    // ownership-marker capability probe: rules in shared chains get
    // `-m comment --comment dnswhitelist` only when the kernel supports
    // xt_comment (kernels without it reject the rule — fail-closed bring
    // up would die). One cheap call; failure keeps unmarked rules.
    cfg.comment_mark = ipt
        .run(&(
            "v4",
            vec![
                "-m".to_string(),
                "comment".to_string(),
                "--help".to_string(),
            ],
        ))
        .map(|r| r.rc == 0)
        .unwrap_or(false);
    if !cfg.comment_mark {
        (log)("[!] xt_comment unavailable; shared-chain rules unmarked (fail_open sweep falls back to shape matching)".to_string());
    }

    // tap binds FIRST: the TEE rule's emission consults TAP_ARMED
    // (the mirror rule only exists while a listener is bound)
    let tap_bound = crate::tapmirror::bind_taps(&cfg.tether_interfaces, &log);
    (log)(format!(
        "[*] tee plane: {}",
        if tap_bound.is_empty() {
            "tap bind failed — tee rule skipped"
        } else {
            "taps bound — tee rule armed"
        }
    ));
    // static IP-whitelist grants: the Arc is created BEFORE the bring-up
    // (the Supervisor reads it every cycle) and moves into Shared below.
    // THE SIGNED IPSETS LOAD BEFORE THE BRING-UP (the two signed
    // whitelist_cidrs files): the static grants must be in the FIRST
    // stream — the filter's ipset rules AND the mangle confinement's
    // static admit (the stream-only admit has no per-cycle re-assert).
    // (The load after the bring-up would leave the stream built with
    // the empty sets: the grant never materializes.) The post-gate
    // load_signed_state still runs (same versions → no restart).
    let ipsets: Arc<Mutex<crate::iptables::Ipsets>> =
        Arc::new(Mutex::new(crate::iptables::Ipsets::empty()));
    load_ipsets_boot(&bootstrap_poller, &ipsets, &log);
    init_firewall(&ipt, &cfg, &ipsets.lock().unwrap().clone());

    // fail-closed gate: block until the firewall is confirmed, RUNNING THE
    // WATCHDOG while we wait (AFWall-startup race): AFWall+ flushes all
    // chains as it boots. If it flushes after our init_firewall, nothing
    // would ever re-insert our rules during this wait — the watchdog thread
    // only exists after spawn_all below — and firewall_ready() would never
    // pass again: the daemon hung forever on "Waiting for firewall to be
    // ready" (observed when DNS Whitelist started before AFWall+). Running
    // supervisor cycles here re-asserts our rules within ~1s of AFWall
    // settling, so the daemon picks up the firewall when it starts. The
    // tether plane stays fail-closed the whole time either way: our
    // WHITELIST chain tail is REJECT by construction.
    let mut supervisor = Supervisor::new(&ipt, &cfg, ipsets.clone());
    if !wait_for_firewall_ready(&mut supervisor, &ipt, &cfg, &stop, &log, &ipsets) {
        // stop-flag exit during the gate = respawn pending (supervisor
        // cycle) — restart lane: window + flush cover the respawn gap
        teardown_firewall_lane(&ipt, &cfg, RestartLane::Restart);
        return;
    }

    // signed state: the bootstrap poller (created above for the config
    // verify) continues as THE poller — one pinned-key instance, one
    // mtime baseline.
    let poller = bootstrap_poller;
    let pipeline = Pipeline::new(HashSet::new(), cfg.max_entries);
    // the reply-mark map: the tether (subnet, mark) entries for the
    // resolver's per-reply fwmark marking. The discovery = netd's
    // per-network policy tables via ip rule/route; a failed discovery
    // records mark 0 (UNMARKED — the reply follows the main table,
    // deterministic per environment) with a loud log — never the
    // legacy netId-2 guess, which routed replies out whichever network
    // happened to own netId 2 (the "tethering works sometimes" bug).
    let mut iface_map: Vec<(std::net::Ipv4Addr, u8, u32, String)> = Vec::new();
    for (iface, subnet) in cfg.tether_interfaces.iter().zip(&cfg.tether_subnets) {
        let addr_str = subnet.split('/').next().unwrap_or("");
        let len = subnet
            .split('/')
            .nth(1)
            .and_then(|l| l.parse::<u8>().ok())
            .unwrap_or(32);
        let Ok(addr) = addr_str.parse::<std::net::Ipv4Addr>() else {
            continue;
        };
        let (mark, table, rule) = match crate::listeners::discover_iface_fwmark(iface) {
            Some((m, t, r)) => (m, t, r),
            None => {
                (log)(format!(
                    "[!] no fwmark discovered for {iface} — the reply is DEVICE-BOUND to the iface instead (routing unaffected); the mark is tracked at 0 for visibility"
                ));
                (0, String::new(), String::new())
            }
        };
        if crate::listeners::insert_iface_map(
            &mut iface_map,
            (addr, len, mark, iface.clone()),
            crate::listeners::REPLY_MARK_MAP_CAP,
        ) {
            // netId = mark >> 16 for netd-style marks — ties our line
            // directly to the system logcat's network{N}. Tracked for
            // visibility; the ROUTING anchor is the SO_BINDTODEVICE on
            // the reply clones.
            let net_id = mark >> 16;
            let net_part = if net_id > 0 {
                format!("netId {net_id}, ")
            } else {
                String::new()
            };
            let provenance = if table.is_empty() {
                String::new()
            } else {
                format!(" ({net_part}table {table}, via \"{rule}\")")
            };
            (log)(format!(
                "[*] reply anchor: {iface} {addr}/{len} fwmark {mark:#x}{provenance}"
            ));
        } else {
            (log)(format!(
                "[!] reply anchor for {iface} {addr}/{len} dropped (overlapping subnet or map cap) — its clients follow the earlier mapping"
            ));
        }
    }
    let shared = Arc::new(Shared {
        pipeline: Mutex::new(pipeline),
        rate_limiter_udp: Arc::new(RateLimiter::new(cfg.rate_limit_qps, cfg.rate_limit_burst)),
        rate_limiter_tcp: Arc::new(RateLimiter::new(cfg.rate_limit_qps, cfg.rate_limit_burst)),
        firewall_ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        cfg: cfg.clone(),
        stop: StopFlag::new(),
        log: log.clone(),
        ipsets,
        teardown_policy: Mutex::new(cfg.teardown_policy.clone()),
        pair_queue: Arc::new(Mutex::new(std::collections::VecDeque::new())),
        pair_queue_cv: Arc::new(std::sync::Condvar::new()),
        dnssec: crate::dnssec::DnssecValidator::new(),
        stat_queries: std::sync::atomic::AtomicU64::new(0),
        stat_validations: std::sync::atomic::AtomicU64::new(0),
        afwall_chains_missing: std::sync::atomic::AtomicBool::new(false),
        answer_cache: std::sync::Mutex::new(std::collections::HashMap::new()),
        v6_plane: Mutex::new(crate::config::V6Plane { ifaces: vec![] }),
        v6_plane_active: std::sync::atomic::AtomicBool::new(false),
        v6_udp: Mutex::new(None),
        udp_workers: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        udp_worker_drops: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        tcp_clients: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        tcp_client_drops: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        iface_map,
    });
    // the shared stop is separate from the outer run stop? Keep one:
    let _ = &shared;

    {
        let mut pipeline = shared.pipeline.lock().unwrap();
        // startup load: no restart possible (fresh process, fresh state)
        load_signed_state(&poller, &mut pipeline, &shared.ipsets, &log, &|| {});
    }
    // baseline the mtimes so the watchdog's fast-path doesn't re-load
    // (and re-verify) the unchanged files on its first tick
    poller.note_mtimes_seen();

    // threads: UDP, TCP, watchdog, NFLOG, parent-death
    let threads = spawn_all(cfg.clone(), shared.clone(), poller.clone(), tap_bound);
    let _ = threads;

    // signal handling: SIGTERM/SIGINT → stop
    install_signal_handlers(&shared.stop, log.clone());

    // main wait loop
    while !shared.stop.is_set() {
        std::thread::sleep(Duration::from_millis(200));
    }

    // teardown honors the LATEST verified policy (config hot-reload swaps
    // it mid-run — the old file re-read, now signed).
    // LANE: the main-loop exit is a RESTART in every supervised shape —
    // config change, subnet change, tap escalation, parent-death, SIGHUP
    // — the supervisor respawns (keep_alive semantics aside). A FINAL
    // stop only happens via the daemon_enabled=off paths below, which
    // run their own fail_open teardown before reaching this line... so
    // reaching here = respawn pending = window + conntrack flush apply.
    let mut teardown_cfg = cfg.clone();
    teardown_cfg.teardown_policy = shared.teardown_policy.lock().unwrap().clone();
    teardown_firewall_lane(&ipt, &teardown_cfg, RestartLane::Restart);
    (log)("[*] Stopped".to_string());
}

pub fn spawn_all(
    cfg: Config,
    shared: Arc<Shared>,
    poller: Arc<Poller>,
    tap_bound: Vec<(String, i32)>,
) -> Vec<std::thread::JoinHandle<()>> {
    let mut handles = Vec::new();
    // UDP listener
    {
        let cfg = cfg.clone();
        let shared = shared.clone();
        handles.push(std::thread::spawn(move || {
            serve_udp_forever(&cfg, &shared);
        }));
    }
    // TCP listener
    {
        let cfg = cfg.clone();
        let shared = shared.clone();
        handles.push(std::thread::spawn(move || {
            serve_tcp_forever(&cfg, &shared);
        }));
    }
    // conntrack poll: blocked-flow IP logging (the NFLOG replacement on
    // kernels with a neutered nfnetlink_log config — see the module docs)
    {
        let shared = shared.clone();
        let stop = shared.stop.clone();
        handles.push(std::thread::spawn(move || {
            crate::conntrack_poll::run_conntrack_poll(shared, stop);
        }));
    }
    // (the nfqueue log plane is GONE: it was built for kernels where
    // NFLOG config is blocked, but the tail's NFQUEUE handoff was
    // removed before it ever shipped — the tee-mirror is the blocked-
    // flow log plane everywhere. Git history carries the module if a
    // future kernel ever needs it.)
    // tee-mirror consumer: AF_PACKET tap on the mirror surface — reads
    // the TEE-cloned doomed packets (full headers) and logs the blocked
    // flows (the reject-moment plane that works on this kernel)
    {
        let shared = shared.clone();
        let stop = shared.stop.clone();
        let shared2 = shared.clone();
        handles.push(std::thread::spawn(move || {
            let allow_fn: Arc<dyn Fn() -> crate::conntrack_poll::AllowState + Send + Sync> =
                Arc::new(move || crate::conntrack_poll::snapshot_allow(&shared2));
            crate::tapmirror::run_tapmirror(shared, stop, tap_bound, allow_fn);
        }));
    }
    // watchdog
    {
        let shared = shared.clone();
        let poller = poller.clone();
        handles.push(std::thread::spawn(move || {
            let ipt = Iptables::new(shared.log.clone());
            let mut supervisor = Supervisor::new(&ipt, &shared.cfg, shared.ipsets.clone());
            let mut tick = 0u64;
            // consecutive failed firewall-ready cycles (no flush detected):
            // 3 in a row → escalate to a full atomic bring-up re-run (the
            // mid-run mirror of wait_for_firewall_ready's escalation)
            let mut failed_ready_cycles = 0u32;
            loop {
                if shared.stop.wait(RELOAD_POLL_INTERVAL) {
                    return;
                }
                tick += 1;
                // split cadence (Stage 5): the reload pass fires ONLY on a
                // real mtime change — unchanged files produce zero verify
                // lines and zero crypto work. The 10s tick runs solely the
                // iptables watchdog cycle (reasserts, readiness).
                if poller.any_mtime_changed() {
                    {
                        let mut pipeline = shared.pipeline.lock().unwrap();
                        // whitelist change → own clean stop → supervisor
                        // respawns (fresh pair state; existing backoff)
                        load_signed_state(&poller, &mut pipeline, &shared.ipsets, &shared.log, &|| {
                            shared.stop.set()
                        });
                    }
                    // config change → verify → policy-only diffs hot-swap
                    // into Shared.teardown_policy (applies on next close,
                    // no restart); shape diffs → clean restart for fresh
                    // rules (same mechanism as whitelist changes)
                    load_signed_config(&poller, &shared);
                    // daemon_enabled mid-run: off → the fail_open teardown
                    // + exit (the explicit user disable outranks everything,
                    // keep_alive included); on→off→on re-enable rides the
                    // supervisor's respawn path (the app publishes + the
                    // daemon exits; the supervisor respawns on the next
                    // open or monitor tick — for the enabled case the
                    // app's toggle ALSO triggers ACTION_RESTART directly)
                    {
                        let mut flag_state: Option<SignedFileState> = None;
                        let (outcome, loaded) = poller.poll(
                            "daemon_enabled",
                            &mut flag_state,
                            &|raw| {
        let body = std::str::from_utf8(raw).ok()?;
                                crate::grammar::parse_enabled_flag(body)
                                    .map(|_| vec![body.trim().to_string()])
                            },
                        );
                        if let Some((version, lines)) = loaded {
                            poller.persist_version("daemon_enabled", version);
                            let on = crate::grammar::parse_enabled_flag(
                                lines.first().map(|s| s.as_str()).unwrap_or(""),
                            )
                            .unwrap_or(false);
                            if !on {
                                (shared.log)("[*] daemon disabled by signed config (mid-run) — fail_open teardown + exit".to_string());
                                let mut off_cfg = shared.cfg.clone();
                                off_cfg.teardown_policy = "fail_open".to_string();
                                teardown_firewall(&ipt, &off_cfg);
                                (shared.log)("[*] Stopped (disabled)".to_string());
                                shared.stop.set();
                                return;
                            } else {
                                (shared.log)(format!("[*] daemon_enabled flag: on (v{}) — continuing", version));
                            }
                        } else if let LoadOutcome::Rejected(reason) = outcome {
                            (shared.log)(format!("[!] daemon_enabled flag rejected: {} — keeping current state", reason));
                        }
                    }
                    poller.note_mtimes_seen();
                }
                // NAT-REASSERT FAST PATH (the vpnhotspot take-over race):
                // a tether cycle re-arms vpnhotspot's DNAT rules ON TOP of
                // our REDIRECTs at any moment; the 10s watchdog gap was up
                // to 10s of dead DNS for the client. The nat position check
                // is cheap (one capture + line scan, no rule writes unless
                // displaced) — run it EVERY tick; the FULL watchdog cycle
                // (jumps/fastpath/ap-isolate/subnet checks) stays on the
                // 10s tick. The re-assert's conntrack flush rides along.
                supervisor.reassert_nat_position();
                if tick % 10 == 1 {
                    // DST-safe: refresh the timezone offset each cycle
                    // (one `date` spawn per 10s)
                    refresh_utc_offset(&|m: String| (shared.log)(m));
                    // RATE-LIMITER BUCKET PRUNE (the adversarial memory
                    // bound): buckets grow per distinct source IP and
                    // prune() was never wired — a spoofed-source flood
                    // (new bucket per packet) grows memory without
                    // bound. Stale = no packet for 300s. Two locks per
                    // 10s, nanoscale.
                    shared.rate_limiter_udp.prune(300.0);
                    shared.rate_limiter_tcp.prune(300.0);
                    // Subnet change detection (auto-detect mode): the
                    // tether can come up / renumber MID-RUN — the
                    // startup detection is blind to it (Stage 5: client
                    // DNS died silently for hours). A change → clean
                    // restart for a fresh full setup (stateless, same
                    // path as restart-on-whitelist-change).
                    if crate::config::subnet_set_changed(
                        &shared.cfg,
                        &shared.cfg.tether_interfaces,
                        &shared.cfg.tether_subnets,
                    ) {
                        (shared.log)(
                            "[*] tether subnets appeared/changed; restarting for fresh rules"
                                .to_string(),
                        );
                        shared.stop.set();
                        return;
                    }
                    // the v6 ladder's mid-run re-eval (the snap-back's
                    // live counterpart): a tunnel/iface losing (or
                    // gaining) v6 changes the enabled set — restart for
                    // fresh rules. Fail-closed by direction: a plane
                    // LOSS re-arms the REJECT plane at the next
                    // bring-up; a plane GAIN needs the fresh rules too.
                    let fresh_v6 = crate::config::evaluate_v6_plane_quiet(&shared.cfg);
                    {
                        let current = shared.v6_plane.lock().unwrap();
                        if fresh_v6.ifaces != current.ifaces {
                            (shared.log)(format!(
                                "[*] v6 capability changed: {:?} → {:?}; restarting for fresh rules",
                                current.ifaces, fresh_v6.ifaces
                            ));
                            drop(current);
                            shared.stop.set();
                            return;
                        }
                    }
                    let ready = supervisor.watchdog_cycle();
                    // THE AFWALL STATE: the cycle's -S probes tell whether
                    // AFWall's chains exist — the state-change warning
                    // fires (the user's fail-open report made it loud)
                    note_afwall_state(&shared, supervisor.afwall_chains_missing);
                    if supervisor.flush_detected {
                        // A full flush empties the DEDICATED chains too
                        // (WHITELIST_IN etc.): the per-call re-assert only
                        // writes inline built-in-chain copies, so without a
                        // bring-up re-run the resolver stays fail-closed
                        // (firewall_ready never passes) until an external
                        // restart trigger. Re-run the atomic bring-up
                        // immediately — the -F inside kills pair rules,
                        // which is exactly what handle_flush_repair wants
                        // (fresh pair state either way).
                        (shared.log)(
                            "[*] flush detected; re-running atomic bring-up (dedicated chains rebuilt)"
                                .to_string(),
                        );
                        init_firewall(&ipt, &shared.cfg, &shared.ipsets.lock().unwrap().clone());
                        // re-assert the baseline transition state: the
                        // re-init ran INSIDE a cycle that already flagged
                        // baseline_missing; the NEXT cycle re-checks from
                        // the restored chains. Sweep pair rules after the
                        // flush so dns_seen matches the emptied kernel.
                        let mut pipeline = shared.pipeline.lock().unwrap();
                        handle_flush_repair(&ipt, &shared.cfg, &mut pipeline, &shared.log);
                    } else if !ready {
                        // no flush, but something is off (displaced rules
                        // the per-call cycle could not fix): give the next
                        // cycles a chance to self-heal before escalating
                        // (keeps the escalation off the startup AFWall
                        // race, which wait_for_firewall_ready owns)
                        failed_ready_cycles += 1;
                        if failed_ready_cycles % 3 == 0 {
                            (shared.log)(
                                "[*] per-call re-assert insufficient; re-running atomic bring-up"
                                    .to_string(),
                            );
                            init_firewall(&ipt, &shared.cfg, &shared.ipsets.lock().unwrap().clone());
                            let mut pipeline = shared.pipeline.lock().unwrap();
                            handle_flush_repair(&ipt, &shared.cfg, &mut pipeline, &shared.log);
                        }
                    }
                    if ready {
                        failed_ready_cycles = 0;
                    }
                    shared
                        .firewall_ready
                        .store(ready, Ordering::Relaxed);
                }
            }
        }));
    }
    // pair-apply worker: drains the async pair queue (kernel writes off
    // the DNS-reply critical path — see Shared.pair_queue docs)
    {
        let shared = shared.clone();
        handles.push(std::thread::spawn(move || {
            pair_apply_worker(shared);
        }));
    }
    // NFLOG consumer
    {
        let shared = shared.clone();
        handles.push(std::thread::spawn(
            move || match crate::nflog_consumer::bind_nflog(1) {
                Some(fd) => {
                    (shared.log)("[*] NFLOG consumer listening on group 1".to_string());
                    crate::nflog_consumer::run_consumer(fd, shared.stop.0.clone(), |msg| {
                        (shared.log)(msg);
                    });
                }
                None => {
                    (shared.log)(
                        "[!] NFLOG consumer unavailable (EPERM); raw blocks not logged".to_string(),
                    );
                }
            },
        ));
    }
    // parent-death watchdog
    {
        let shared = shared.clone();
        handles.push(std::thread::spawn(move || {
            run_parent_watchdog(shared.stop.clone(), shared.log.clone());
        }));
    }
    // the stats sampler (exits immediately on stop — safe to join)
    {
        let shared = shared.clone();
        handles.push(std::thread::spawn(move || {
            crate::stats::spawn_stats_sampler(&shared);
        }));
    }
    handles
}

fn serve_udp_forever(cfg: &Config, shared: &Arc<Shared>) {
    // the LISTENER carries no mark: the mark is meaningless on the
    // receive side, and the reply CLONES get their per-reply mark
    // below (an inherited mark here would be the stale netId-2 guess)
    let server = match UdpServer::bind(cfg.proxy_listen_port) {
        Ok(s) => s,
        Err(e) => {
            shared.log(format!(
                "[!] UDP bind failed: {} (another daemon on :{}?)",
                e, cfg.proxy_listen_port
            ));
            shared.stop.set();
            return;
        }
    };
    serve_udp_loop(cfg, shared, server, "");
}

/// THE AFWALL-MISSING WARNING: logged once per STATE CHANGE (set when
/// the afwall-* chain probes fail, cleared when they exist again). The
/// phone's own-app and INPUT plane is AFWall's job — the daemon does
/// not cover it, and its absence must be LOUD in the log (the user's
/// fail-open report: with AFWall not enabled, the phone's own plane is
/// wide open while the daemon's tether plane stays fail-closed).
pub fn note_afwall_state(shared: &Arc<Shared>, missing: bool) {
    let prev = shared.afwall_chains_missing.swap(missing, Ordering::Relaxed);
    if prev != missing {
        if missing {
            (shared.log)(
                "[!] AFWALL CHAINS MISSING — the phone's own-app/INPUT plane is UNPROTECTED (AFWall+ is not running; its chains do not exist). The tether plane remains fail-closed (this daemon's rules). Enable AFWall+ to restore the phone's own-app filtering.".to_string(),
            );
        } else {
            (shared.log)(
                "[*] AFWall chains present again — the phone's own-app/INPUT plane protection restored (AFWall+ running)".to_string(),
            );
        }
    }
}

/// The query loop, family-parameterized: the SAME structure serves the
/// v4 listener (0.0.0.0:5353) and the v6 listener ([::]:5353, V6ONLY)
/// — the worker caps, the rate limiter, the reply anchoring, and the
/// pair-arm gate are shared (the Atomics are the same Shared fields).
/// `label` distinguishes the log lines. The per-reply socket clone is
/// the listener's own family (a v6 client gets a v6 reply socket —
/// SO_BINDTODEVICE works on both).
fn serve_udp_loop(cfg: &Config, shared: &Arc<Shared>, server: UdpServer, label: &str) {
    shared.log(format!(
        "[*] dnssec validation: {} (the DO bit forced on forwarded A queries)",
        if cfg.dnssec_validation { "ON" } else { "OFF" }
    ));
    shared.log(format!(
        "[*] UDP resolver listening on :{}{}",
        cfg.proxy_listen_port,
        if label.is_empty() {
            String::new()
        } else {
            format!(" ({})", label)
        }
    ));
    // THREADED QUERY WORKERS (the v1.2.5 headline — re-apply of
    // ee95616, lost in 020a6e0's stale-copy re-apply): the serial
    // loop drained one query per upstream round-trip — a slow
    // upstream (5s timeout × 2 retries per query) stopped the loop
    // from recv()-ing and ~1.25MB of client queries piled up unread
    // in the socket buffer (client-visible: every DNS lookup times
    // out while the daemon logs happily). Now: the accept loop ONLY
    // recv()s + rate-checks and hands (data, src) to a detached
    // worker; replies go out via a cloned socket (UDP send_to needs
    // no state). Flood-bounded by the rate limiter (25 qps/client,
    // burst 10 — checked BEFORE the spawn so a flood spawns nothing);
    // each worker lives one query.
    while !shared.stop.is_set() {
        let (data, src, orig) = match server.recv() {
            Ok(r) => r,
            Err(_) => break, // shutdown or fatal
        };
        if !shared.rate_limiter_udp.allow(&src.ip().to_string()) {
            RATE_LIMITED_DROPS.fetch_add(1, Ordering::Relaxed);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let last = RATE_LIMITED_WARN_AT.load(Ordering::SeqCst);
            if now.saturating_sub(last) >= 60
                && RATE_LIMITED_WARN_AT
                    .compare_exchange(last, now, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                let dropped = RATE_LIMITED_DROPS.swap(0, Ordering::Relaxed);
                shared.log(format!(
                    "[-] rate limited {} queries in the last 60s; the last from {}",
                    dropped,
                    src.ip(),
                ));
            }
            continue;
        }
        let shared = shared.clone();
        let reply_sock = match server.sock.try_clone() {
            Ok(s) => s,
            Err(_) => continue,
        };
        let stats = server.stats.clone();
        // GLOBAL CAP (adversarial spoofed-src protection): CAS increment
        // — at cap, drop NOW (fail-closed, the client retransmits) and
        // log at most once per 60s (flood must not spam the log).
        if shared
            .udp_workers
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                if n < UDP_WORKER_CAP {
                    Some(n + 1)
                } else {
                    None
                }
            })
            .is_err()
        {
            let drops = shared.udp_worker_drops.fetch_add(1, Ordering::Relaxed) + 1;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let last = UDP_WORKER_DROP_LOGGED.load(Ordering::SeqCst);
            if now.saturating_sub(last) >= 60
                && UDP_WORKER_DROP_LOGGED
                    .compare_exchange(last, now, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                shared.log(format!(
                    "[!] UDP worker cap ({}) reached: dropped {} queries since last warning (fail-closed; spoofed-source flood likely)",
                    UDP_WORKER_CAP,
                    drops
                ));
                shared.udp_worker_drops.store(0, Ordering::Relaxed);
            }
            continue;
        }
        std::thread::spawn(move || {
            let log = shared.log.clone();
            let mut sink = RuleInsertSink {
                shared: shared.clone(),
            };
            // The per-query diagnostic line (the rc8 walk instrument):
            // the tuple the query arrived with + the pre-NAT original
            // destination + the DNS transaction ID. The reply log below
            // carries the SAME id — the pair makes the round-trip
            // auditable line-against-line in daemon.log.
            log(format!(
                "query: ← {} redirect-to={} id={} len={}",
                src,
                orig.as_ref()
                    .map(|(ip, port)| format!("{ip}:{port}"))
                    .unwrap_or_else(|| "none".into()),
                dns_id(&data),
                data.len(),
            ));
            // The mislabel check: the REDIRECTed query's post-NAT
            // destination must be one of OUR tether addresses. NOTE the
            // known limitation (documented, not fixed): IP_RECVORIGDST-
            // ADDR reports the destination AS THE PACKET REACHED THE
            // SOCKET — under REDIRECT that is the POST-NAT dst — so this
            // check cannot see the client's original dst and is
            // effectively vacuous for REDIRECT'd queries (it still
            // catches the non-REDIRECT'd arrivals: the local/foreign
            // queries aimed elsewhere). Anything else reaching the
            // resolver is a mislabeled/foreign packet (a raw-socket
            // attacker, a policy-table escape) — dropped with a bounded
            // warning carrying the detail. The orig-dst-less fallback
            // (the sockopt hiccup) proceeds unfiltered: failing closed
            // there would take down all DNS on a sockopt hiccup.
            if let Some((dst_ip, dst_port)) = orig {
                if !crate::listeners::addr_in_tracked_subnets(&shared.iface_map, dst_ip) {
                    MISLABELED_DROPS.fetch_add(1, Ordering::Relaxed);
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let last = MISLABELED_WARN_AT.load(Ordering::SeqCst);
                    if now.saturating_sub(last) >= 60
                        && MISLABELED_WARN_AT
                            .compare_exchange(last, now, Ordering::SeqCst, Ordering::SeqCst)
                            .is_ok()
                    {
                        let dropped = MISLABELED_DROPS.swap(0, Ordering::Relaxed);
                        log(format!(
                            "[!] dropped {} mislabeled/foreign queries in the last 60s; the last: src={} orig-dst={}:{} (not a tracked tether address)",
                            dropped, src, dst_ip, dst_port,
                        ));
                    }
                    shared.udp_workers.fetch_sub(1, Ordering::SeqCst);
                    return;
                }
            }
            if let Some(r) = run_query_split(
                &shared,
                &data,
                &src.ip().to_string(),
                shared.cfg.upstream_dns,
                &mut sink,
            ) {
                // the reply's routing anchor: SO_BINDTODEVICE the client's
                // tether interface — the route then follows THAT
                // interface's own routes (its connected route reaches the
                // client), never the main table's default (the tunnel).
                // Listener-sourced (sport 5353) = the rc7-proven shape —
                // the delivery depends on the conntrack reverse-NAT
                // rewriting the sport to :53, which rc7's walks
                // demonstrated. The :53-sourced raw-socket variant was
                // TRIED AND REVERTED: its correctly-tupled replies were
                // not delivered even with the client-side app fixed (the
                // self-built-header egress path — cause open, noted in
                // the design doc).
                let mut anchor = String::from("UNBOUND");
                if let std::net::IpAddr::V4(client) = src.ip() {
                    if let Some(iface) =
                        crate::listeners::iface_for_client(&shared.iface_map, client)
                    {
                        if !crate::listeners::set_so_bindtodevice(&reply_sock, &iface) {
                            log(format!("[!] reply SO_BINDTODEVICE failed for {iface} — the reply may not reach the client"));
                        }
                        anchor = iface;
                    } else {
                        // LOUD (the rc8 walk's silent-loss candidate): no
                        // anchor = the reply's route falls to the policy
                        // default — the tunnel — where a successful send
                        // blackholes it with NO error. Name it per-query.
                        log(format!(
                            "[!] reply: no tether anchor for {client} — sending UNBOUND (route = policy default)"
                        ));
                    }
                }
                match reply_sock.send_to(&r, src) {
                    Ok(_) => {
                        log(format!(
                            "reply: → {} id={} len={} anchor={} (listener)",
                            src,
                            dns_id(&r),
                            r.len(),
                            anchor,
                        ));
                    }
                    Err(e) => {
                        stats.reply_errors.fetch_add(1, Ordering::Relaxed);
                        // full tuple + errno: distinguishes route (ENETUNREACH/
                        // EHOSTUNREACH), policy (EPERM), and socket (EAGAIN)
                        // failure classes for the wlan1-reply bug
                        log(format!(
                            "[!] reply send failed: {} -> {} bytes: {} (errno {})",
                            src,
                            r.len(),
                            e,
                            e.raw_os_error().unwrap_or(-1),
                        ));
                    }
                }
            }
            shared.udp_workers.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

/// Unix-seconds of the last UDP_WORKER-cap drop warning (rate limit).
static UDP_WORKER_DROP_LOGGED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Unix-seconds of the last TCP-cap drop warning (rate limit).
static TCP_CLIENT_DROP_LOGGED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The TCP-client cap decision, pure for the unit test: `n < cap` →
/// admit (Some(n+1), the CAS's next value), else None (drop at cap).
/// Mirrors the UDP workers' closure; the accept loop feeds it to
/// try_update against `shared.tcp_clients`.
pub fn tcp_cap_admits(n: usize, cap: usize) -> Option<usize> {
    if n < cap {
        Some(n + 1)
    } else {
        None
    }
}

/// The DNS transaction ID of a wire message (bytes 0..2, big-endian) —
/// the query/reply log lines' join key. Short/empty payloads read as
/// "?" (never panic on a malformed datagram for a log line's sake).
pub fn dns_id(data: &[u8]) -> String {
    if data.len() >= 2 {
        format!("{:#06x}", u16::from_be_bytes([data[0], data[1]]))
    } else {
        "?".to_string()
    }
}

/// The mislabeled/foreign-query drop bookkeeping: the drop counter +
/// the last warning's unix-seconds (the same 60s-dedup pattern as the
/// worker-cap warning — a flood must not spam the log, which is
/// itself a DoS on the log).
static MISLABELED_DROPS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static MISLABELED_WARN_AT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The rate-limited query/connection bookkeeping: the same 60s-dedup
/// pattern for both listeners' limiters.
static RATE_LIMITED_DROPS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static RATE_LIMITED_WARN_AT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The reply-path's pair-arm hold budget (ms): the bounded wait between
/// queueing a NEW pair's kernel write and sending the DNS reply. The
/// client's post-reply connect must not outrun the allow rule (the
/// fail-closed tail would REJECT its first SYN — the
/// reload-after-whitelisting symptom). One deadline across ALL of a
/// reply's new pairs; exhaustion = send anyway (bounded degradation).
/// 250ms ≈ a 50-op queue drain at observed per-op costs — far above the
/// normal one-op case (~5ms), far below any DNS timeout.

/// Wait for the reply's pair arms to fire, against ONE shared deadline.
/// Pure control flow (unit-tested): a fired arm (Ok), a dropped sender
/// (Disconnected — the op was queue-dropped at cap or the worker died:
/// either way the wait ends; the pair behaves as it does today), and a
/// still-pending arm at deadline exhaustion (Timeout → counted) are the
/// three outcomes. Returns the timed-out count for the rate-limited
/// warning.
/// THE GATE: the reply holds until every NEW pair this answer learned
/// has its kernel rule armed — the client's post-reply connect then
/// always lands on an allow rule instead of racing the fail-closed
/// tail. THE HOLD IS INDEFINITE BY DESIGN (the user's call): the
/// client cannot resolve without this reply anyway, so holding until
/// the pair is inserted costs nothing the client can observe — while
/// the old 250ms boundary sent the reply early and left the first
/// connect racing the tail (the live 'pair-arm wait timed out for 8
/// pair(s) — reply sent unguarded' at the CDN bursts). The arm fires
/// on completion — success OR failure — and a dropped sender (the
/// queue-cap eviction) disconnects the receiver, so the wait always
/// ends at the worker's word, never at a guessed deadline.
pub fn wait_for_pair_arms(arms: Vec<std::sync::mpsc::Receiver<()>>) {
    for rx in arms {
        // Ok: the pair armed. Err: the sender dropped (the queue-cap
        // eviction) — the pair is not armed; the reply proceeds (the
        // client's connect REJECTs visibly, the diagnosable direction).
        let _ = rx.recv();
    }
}

/// One pair-learn step, shared by the v4 and v6 loops (the same
/// verdicts, the same logs, the same arm collection — the loops differ
/// only in the address family they feed; the v6 loop exists only for
/// v6-transport queries while the plane is active).
fn learn_one_pair(
    shared: &Arc<Shared>,
    pipeline: &mut crate::pipeline::Pipeline,
    sink: &mut dyn crate::pipeline::PairSink,
    client_ip: &str,
    resolved_ip: &str,
    qname: &str,
    arms: &mut Vec<std::sync::mpsc::Receiver<()>>,
) {
    match pipeline.allow_pair(sink, client_ip, resolved_ip, qname) {
        crate::pipeline::PairInsert::Inserted { evicted, armed } => {
            // LRU eviction: drop the victim's kernel rules (memory state
            // already freed inside allow_pair). A delete of an
            // already-absent rule fails harmlessly under run_gated.
            if let Some((vc, vr)) = evicted {
                sink.delete_pair(&vc, &vr);
                (shared.log)(format!("[.] Evicted pair (LRU cap): {} ↔ {}", vc, vr));
            }
            // the reply gates on this pair's arm (multi-IP answers
            // collect one per NEW pair; duplicates contribute nothing —
            // their rules armed long ago)
            if let Some(rx) = armed.take() {
                arms.push(rx);
            }
        }
        // Duplicate stays silent (v1 parity): a burst of repeat queries
        // would spam.
        crate::pipeline::PairInsert::Duplicate => {}
        crate::pipeline::PairInsert::SelfPair => {}
        crate::pipeline::PairInsert::InvalidIp(reason) => {
            // v1 parity (daemon line 1501): every invalid pair is logged
            // — rare, and it is a security-relevant signal (the family
            // mismatch lands here too: a v6 destination without a v6
            // client source).
            (shared.log)(format!("[!] Refusing pair with invalid IP: {}", reason));
        }
        // Unreachable with the LRU cap (eviction makes room) — kept as
        // the tripwire for a logic bug, rate-limited to 1/min with the
        // suppressed count (v1 parity text, daemon line 1507).
        crate::pipeline::PairInsert::CapReached(reason) => {
            CAP_SUPPRESSED.fetch_add(1, Ordering::Relaxed);
            let suppressed = CAP_SUPPRESSED.load(Ordering::Relaxed);
            log_rate_limited(
                &CAP_LOGGED,
                &shared.log,
                format!(
                    "[!] MAX_ENTRIES reached; refusing pair {} ({} suppressed since last warning)",
                    reason,
                    suppressed.saturating_sub(1)
                ),
            );
        }
    }
}

/// The delivery probe's refine: per candidate iface, ONE udp probe
/// (the tcp v6 transport is not shipped — its tail REJECT governs and
/// clients fall back to v4); a failed probe DEMOTES the iface (the
/// REJECT plane governs it — fail-closed). The real prober arms the
/// nat chain once (WHITELIST_NAT6 ← PREROUTING) then probes REDIRECT
/// (NAT66) with the DNAT fallback. Pure w.r.t. the prober (unit-test
/// seam).
pub fn v6_delivery_refine(
    candidates: crate::config::V6Plane,
    log: &dyn Fn(String),
    probe: &mut dyn FnMut(&str, &str, Option<&str>) -> Option<crate::config::V6Delivery>,
) -> crate::config::V6Plane {
    let mut ifaces = Vec::new();
    for entry in candidates.ifaces {
        let gw6 = crate::config::iface_global_v6(&entry.iface)
            .map(|s| s.split('/').next().unwrap_or("").to_string())
            .filter(|g| !g.is_empty());
        match probe(&entry.iface, "udp", gw6.as_deref()) {
            Some(delivery) => {
                (log)(format!(
                    "[*] v6 delivery: {} armed ({:?}; UDP transport — the v6 TCP DNS stays tail-REJECTed, clients fall back to v4)",
                    entry.iface, delivery
                ));
                ifaces.push(crate::config::V6Iface {
                    iface: entry.iface,
                    prefix: entry.prefix,
                    delivery,
                });
            }
            None => {
                (log)(format!(
                    "[*] v6 delivery: {} DEMOTED (neither NAT66 REDIRECT nor DNAT available — the fail-closed REJECT plane governs)",
                    entry.iface
                ));
            }
        }
    }
    crate::config::V6Plane { ifaces }
}

/// Split-phase query execution for listener threads: validate under lock,
/// fetch upstream UNLOCKED (the 5s x2 retry window must never block other
/// clients' queries), pair-learn under lock, return the reply bytes.
/// pub(crate)-visible for the firewall-gate propagation tests.
pub fn run_query_split(
    shared: &Arc<Shared>,
    query: &[u8],
    client_ip: &str,
    upstream: std::net::SocketAddr,
    sink: &mut dyn crate::pipeline::PairSink,
) -> Option<Vec<u8>> {
    shared
        .stat_queries
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let decision = {
        let mut pipeline = shared.pipeline.lock().unwrap();
        // per-query fail-closed gate: the watchdog stores firewall readiness
        // (a mid-run AFWall flush un-verifies the firewall until its next
        // cycle re-asserts the rules) — queries served in that window would
        // bypass the whitelist firewall. Without this copy the flag was
        // never read: pipeline.firewall_ready was initialized true and
        // stayed true forever (dead gate).
        pipeline.firewall_ready = shared.firewall_ready.load(Ordering::Relaxed);
        pipeline.begin_query(query, client_ip)
    };
    match decision {
        crate::pipeline::QueryDecision::Drop => None,
        crate::pipeline::QueryDecision::Blocked(id, qname, qtype) => {
            // Blocked log parity (python daemon line 1609): the Logs
            // page's "Blocked" chip filters on this exact prefix.
            (shared.log)(format!("[-] Blocked: {} from {}", qname, client_ip));
            crate::dns_wire::build_blocked_response(id, &qname, qtype)
        }
        crate::pipeline::QueryDecision::Forward { id, qname, qtype } => {
            // THE A-ANSWER CACHE: within the ANSWER'S OWN TTL (capped at
            // 60s) the validated response serves instantly — both the
            // upstream round-trip and the chain walk disappear for
            // repeat queries. The verdict is cached WITH the bytes: a
            // Bogus answer keeps its refusal for the window (the
            // cached verdict IS the security decision). The whitelist
            // gate already ran (begin_query), so a de-whitelisted
            // domain never sees its stale entry. The raw response is
            // what's cached: the AAAA stripping below is per-serve (it
            // depends on the CLIENT's transport, not the answer).
            let v6_transport = client_ip.contains(':');
            let v6_serving = v6_transport && shared.v6_plane_active.load(Ordering::Relaxed);
            let cache_key = (qname.clone(), qtype);
            let cached = {
                let mut cache = shared.answer_cache.lock().unwrap();
                match cache.get(&cache_key) {
                    Some(hit) if hit.expires > std::time::Instant::now() => {
                        // THE ID DISCIPLINE: the cached bytes carry the
                        // FILLING query's transaction ID — every served
                        // reply must echo the ASKING query's ID instead.
                        // Serving stale IDs is a poisoning surface (the
                        // redteam's pipelined/edge/zero-ID probes caught
                        // exactly this: every repeat query answered with
                        // the first query's ID).
                        let mut response = hit.response.clone();
                        if response.len() >= 2 {
                            response[0..2].copy_from_slice(&id.to_be_bytes());
                        }
                        Some((response, hit.pair_gate))
                    }
                    Some(_) => {
                        cache.remove(&cache_key);
                        None
                    }
                    None => None,
                }
            };
            let (up, pair_gate) = match cached {
                Some((response, gate)) => (response, gate),
                None => {
            // DNSSEC DO-bit relay (advisory — see upstream::ensure_edns_do):
            // when dnssec_validation is on, EVERY forwarded A query
            // carries the DO flag (an OPT is appended for non-EDNS
            // clients) so the upstream returns the signature material
            // the pair-path validator needs; responses without it are
            // served exactly as before (no requirement).
            let query = crate::upstream::ensure_edns_do(query, shared.cfg.dnssec_validation);
            // THE FORCE AUDIT: when validation is on, a forwarded A query
            // MUST carry an EDNS OPT (client-provided with the DO bit set,
            // or the appended one). Absent = the relay failed for this
            // shape — log it (the upstream then answers UNSIGNED and the
            // known-signed refusals fire; the 2026-12-22 19:10 github.com
            // case). The client's query len is what the listener logged.
            if shared.cfg.dnssec_validation && qtype == crate::dns_wire::TYPE_A && query.len() >= 12 {
                let arcount = u16::from_be_bytes([query[10], query[11]]);
                if arcount == 0 {
                    (shared.log)(format!(
                        "[!] dnssec force: the forwarded A query carries NO EDNS OPT (forwarded len {}) — the upstream will answer unsigned",
                        query.len()
                    ));
                }
            }
                match crate::upstream::query_upstream(upstream, &query) {
                    Some(up) => {
                    // THE DNSSEC GATE: the upstream's answer is validated
                    // BEFORE any pair learns from it — the served answer
                    // is unchanged (the client still gets it); the
                    // FIREWALL is what DNSSEC modulates. Bogus = positive
                    // tampering evidence = no pairs from this answer.
                    let pair_gate = if shared.cfg.dnssec_validation
                        && qtype == crate::dns_wire::TYPE_A
                        && client_ip != "127.0.0.1"
                        && client_ip != "::1"
                    {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs() as u32)
                            .unwrap_or(0);
                        let mut fetch = crate::upstream::ChainUpstream { upstream };
                        shared
                            .stat_validations
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let vstart = std::time::Instant::now();
                        match shared.dnssec.validate(&up, &qname, now, &mut fetch) {
                            _verdict @ (crate::dnssec::Verdict::Secure
                            | crate::dnssec::Verdict::Insecure) => {
                                let ms = vstart.elapsed().as_millis();
                                if ms > 50 {
                                    (shared.log)(format!(
                                        "[*] stats: dnssec validate {ms}ms for {qname} (first-seen zone walk)"
                                    ));
                                }
                                true
                            }
                            crate::dnssec::Verdict::Unknown(why) => {
                                // THE POLICY: an answer we don't know about is
                                // not FORWARDED and does not open the plane.
                                // The walk already retried the upstream for
                                // the full resolution deadline; still
                                // unresolved → the client gets NXDOMAIN — a
                                // definitive negative it can retry LATER
                                // (each retry re-walks fresh; nothing
                                // unresolved is ever stored). The NXDOMAIN is
                                // cached at the answer-cache cap so a retry
                                // stampede doesn't hold a worker for a full
                                // deadline apiece.
                                (shared.log)(format!(
                                    "[!] DNSSEC chain unresolved for {qname}: {why} — NXDOMAIN after the resolution deadline (the client can retry later)"
                                ));
                                let reply = crate::dns_wire::build_nxdomain(
                                    id,
                                    qname.as_str(),
                                    qtype,
                                )
                                .unwrap_or_default();
                                if qtype == crate::dns_wire::TYPE_A {
                                    let mut cache = shared.answer_cache.lock().unwrap();
                                    cache.insert(
                                        cache_key.clone(),
                                        AnswerCacheEntry {
                                            response: reply.clone(),
                                            pair_gate: false,
                                            expires: std::time::Instant::now()
                                                + std::time::Duration::from_secs(60),
                                        },
                                    );
                                }
                                return Some(reply);
                            }
                            crate::dnssec::Verdict::Bogus(why) => {
                                (shared.log)(format!(
                                    "[!] DNSSEC: {qname}: {why} — pair REFUSED (fail-closed)"
                                ));
                                false
                            }
                        }
                    } else {
                        true
                    };
                    // THE CACHE FILL: A answers live within the
                    // ANSWER'S OWN TTL (capped at 60s — fresh enough
                    // that a de-whitelisting purge window stays short);
                    // a TTL-0 answer is never cached (zero means
                    // "don't you dare").
                    if qtype == crate::dns_wire::TYPE_A {
                        if let Some(secs) =
                            crate::dns_wire::min_answer_ttl_of_type(&up, crate::dns_wire::TYPE_A)
                        {
                            if secs > 0 {
                                let mut cache = shared.answer_cache.lock().unwrap();
                                cache.insert(
                                    cache_key.clone(),
                                    AnswerCacheEntry {
                                        response: up.clone(),
                                        pair_gate,
                                        expires: std::time::Instant::now()
                                            + std::time::Duration::from_secs(secs.min(60) as u64),
                                    },
                                );
                            }
                        }
                    }
                        (up, pair_gate)
                    }
                    None => {
                    // Upstream failure is otherwise SILENT (client gets
                    // SERVFAIL, indistinguishable from "no connectivity")
                    // — the Stage 5 outage (stale UPSTREAM_DNS in
                    // vpnhotspot) cost an hour of debugging with zero log
                    // evidence. Rate-limit: one line per minute so a
                    // dead upstream doesn't spam every query.
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let last = UPSTREAM_FAIL_LOGGED.load(Ordering::SeqCst);
                    if now.saturating_sub(last) >= 60
                        && UPSTREAM_FAIL_LOGGED
                            .compare_exchange(last, now, Ordering::SeqCst, Ordering::SeqCst)
                            .is_ok()
                    {
                        (shared.log)(format!(
                            "[!] upstream {} unreachable; queries will fail (SERVFAIL) until it recovers",
                            upstream
                        ));
                    }
                        return crate::dns_wire::build_servfail(id, qname.as_str(), qtype);
                    }
                }
                }
            };
                    // THE V6 AAAA POLICY: AAAA answers are served only to
                    // v6-transport queries (the client's v6 source is the
                    // pair's client leg) while the capability ladder
                    // enabled the plane — everyone else gets the
                    // IPv4-only firewall (AAAA stripped; the fail-closed
                    // default). The A extraction reads the same body
                    // either way (A records live in both shapes). The
                    // CACHE path strips per-serve too: the policy depends
                    // on the CLIENT's transport, not the answer.
                    let stripped =
                        crate::dns_wire::aaaa_policy_response(&up, v6_transport, v6_serving);
                    let mut arms: Vec<std::sync::mpsc::Receiver<()>> = Vec::new();
                    if pair_gate
                        && qtype == crate::dns_wire::TYPE_A
                        && client_ip != "127.0.0.1"
                        && client_ip != "::1"
                    {
                        let mut pipeline = shared.pipeline.lock().unwrap();
                        for resolved_ip in crate::dns_wire::extract_valid_ips_from_wire(&stripped) {
                            // Matched log line parity (python daemon line
                            // 243): the IPs page's LogParser consumes this
                            // exact format — the machine interface.
                            (shared.log)(format!(
                                "[.] Matched {}: {} ↔ {}",
                                qname, client_ip, resolved_ip
                            ));
                            learn_one_pair(
                                &shared,
                                &mut pipeline,
                                sink,
                                client_ip,
                                &resolved_ip,
                                &qname,
                                &mut arms,
                            );
                        }
                        // the v6 loop: only for v6-transport queries while
                        // the plane is active — the pair legs share a
                        // family (allow_pair backstops the mismatch)
                        if v6_serving {
                            for resolved_ip in
                                crate::dns_wire::extract_valid_ipv6s_from_wire(&stripped)
                            {
                                (shared.log)(format!(
                                    "[.] Matched {}: {} ↔ {}",
                                    qname, client_ip, resolved_ip
                                ));
                                learn_one_pair(
                                    &shared,
                                    &mut pipeline,
                                    sink,
                                    client_ip,
                                    &resolved_ip,
                                    &qname,
                                    &mut arms,
                                );
                            }
                        }
                    }
                    // THE GATE: the reply holds until every NEW pair
                    // this answer learned has its kernel rule armed —
                    // the client's post-reply connect then always lands
                    // on an allow rule instead of racing the fail-closed
                    // tail. INDEFINITE BY DESIGN: the client cannot
                    // resolve without this reply anyway; the worker's
                    // arm (success or failure) or the eviction's
                    // disconnect always ends the wait.
                    wait_for_pair_arms(arms);
                    Some(stripped)
        }
    }
}

/// Cap of pending pair ops in the async queue: bounds memory AND the
/// kernel-rule overshoot window (a queued insert delays the pair's
/// arming; a queued delete delays the residue removal). 64 ≈ 10 new
/// domains' worth of 6-op inserts — far above any observed burst,
/// far below "unbounded".
pub const PAIR_QUEUE_CAP: usize = 64;

/// One queued kernel-write batch for the pair worker.
pub enum PairOp {
    /// fresh pair learned: the 6 marked inserts. `arm` is the reply
    /// path's completion handle — the worker signals it after the
    /// batch lands (success or failure), and the reply waits on it
    /// (indefinite: the arm fires on completion — the reply is the
    /// client's cue that the pair is armed) so the post-reply connect
    /// cannot outrun the allow rule (the new-pair race the async queue
    /// used to expose: the pair armed ~100ms after the reply).
    Insert {
        client_ip: String,
        resolved_ip: String,
        arm: Option<std::sync::mpsc::Sender<()>>,
    },
    /// LRU-evicted pair: the exact -D batch of the insert
    Delete {
        client_ip: String,
        resolved_ip: String,
    },
}

/// The pair-apply worker: drains the queue in order, one iptables
/// batch at a time (thread-local executor, same as the old inline
/// path). Exits on the stop flag AFTER draining (a clean shutdown
/// loses nothing that matters: teardown flushes the chains anyway;
/// mid-queue inserts die with the process = fail-closed).
pub fn pair_apply_worker(shared: Arc<Shared>) {
    let mut ipt: Option<Iptables> = None;
    loop {
        let op = {
            let mut q = shared.pair_queue.lock().unwrap();
            loop {
                if let Some(op) = q.pop_front() {
                    break op;
                }
                if shared.stop.is_set() {
                    return;
                }
                q = shared
                    .pair_queue_cv
                    .wait_timeout(q, Duration::from_millis(500))
                    .unwrap()
                    .0;
            }
        };
        if ipt.is_none() {
            ipt = Some(Iptables::new(shared.log.clone()));
        }
        let ipt = ipt.as_ref().unwrap();
        match &op {
            PairOp::Insert {
                client_ip,
                resolved_ip,
                arm,
            } => {
                // FAMILY ROUTING: the pair shapes are family-neutral
                // (addresses + ports only) — the binary is the family.
                // v6 pairs land in the ip6tables WHITELIST chain (the
                // v6 plane's mirror of the v4 shapes).
                let fam = if resolved_ip.contains(':') {
                    "v6"
                } else {
                    "v4"
                };
                // THE BATCHED ARM: one restore commit per pair (the
                // filter block + the mangle mirror) — the 8-pair bursts
                // arm inside the reply's 250ms arm-wait instead of
                // overrunning it (the live 'pair-arm wait timed out for
                // 8 pair(s) — reply sent unguarded' race at the retry).
                let v6 = fam == "v6";
                let batched = crate::iptables::build_pair_stream(
                    &shared.cfg,
                    client_ip,
                    resolved_ip,
                    v6,
                )
                .map(|stream| ipt.run_restore(&stream, v6))
                .unwrap_or(false);
                if !batched {
                    // the per-call fallback (the restore unavailable/the
                    // binary missing) — the rule-by-rule path as before
                    for cmd in
                        crate::iptables::build_pair_commands(&shared.cfg, client_ip, resolved_ip)
                    {
                        ipt.run_gated(&(fam, cmd));
                    }
                }
                // the arm fires on completion — success OR failure: the
                // reply's bounded wait ends either way (a failed insert
                // sends the reply too; the connection REJECTs visibly,
                // which is the diagnosable failure, vs DNS going dark
                // for a broken firewall).
                if let Some(arm) = arm {
                    let _ = arm.send(());
                }
                (shared.log)(format!(
                    "[+] Rules inserted: {} ↔ {}",
                    client_ip, resolved_ip
                ));
            }
            PairOp::Delete {
                client_ip,
                resolved_ip,
            } => {
                // family routing mirrors the insert arm (an LRU eviction
                // of a v6 pair deletes from the ip6tables chain)
                let fam = if resolved_ip.contains(':') {
                    "v6"
                } else {
                    "v4"
                };
                for cmd in
                    crate::iptables::build_pair_delete_commands(&shared.cfg, client_ip, resolved_ip)
                {
                    ipt.run_gated(&(fam, cmd));
                }
            }
        }
        // batch pacing: the spawns are the cost; no sleep needed. A
        // queue that never drains under sustained load means the rate
        // limiter is broken — watchdog territory, not ours.
        if shared.stop.is_set() {
            let q = shared.pair_queue.lock().unwrap();
            if q.is_empty() {
                return;
            }
        }
    }
}

/// Enqueue with the fail-closed cap semantics: inserts bound (oldest
/// dropped), deletes unbounded.
fn pair_queue_push(shared: &Arc<Shared>, op: PairOp) {
    pair_queue_push_raw(&shared.pair_queue, &shared.pair_queue_cv, op, &shared.log);
}

fn pair_queue_push_raw(
    queue: &Arc<Mutex<std::collections::VecDeque<PairOp>>>,
    cv: &Arc<std::sync::Condvar>,
    op: PairOp,
    log: &Arc<dyn Fn(String) + Send + Sync>,
) {
    let mut q = queue.lock().unwrap();
    if q.len() >= PAIR_QUEUE_CAP {
        match &op {
            // DELETE: never drop (fail-open residue risk) — evict an
            // INSERT from the front instead to make room
            PairOp::Delete { .. } => {
                if let Some(front) = q.iter().position(|o| matches!(o, PairOp::Insert { .. })) {
                    q.remove(front);
                    log("[!] pair queue full: dropped oldest INSERT (fail-closed)".to_string());
                }
                q.push_back(op);
            }
            PairOp::Insert { .. } => {
                q.pop_front();
                q.push_back(op);
                log("[!] pair queue full: dropped oldest INSERT (fail-closed)".to_string());
            }
        }
    } else {
        q.push_back(op);
    }
    cv.notify_one();
}

struct RuleInsertSink {
    shared: Arc<Shared>,
}

impl crate::pipeline::PairSink for RuleInsertSink {
    fn insert_pair(&mut self, client_ip: &str, resolved_ip: &str) -> crate::pipeline::Arm {
        // ASYNC: state (dedup/LRU) was already decided synchronously in
        // allow_pair; only the kernel writes move to the worker — WITH
        // the completion handle now: the reply path gates on the arm
        // (bounded) instead of racing it (the old "~100ms later than
        // the DNS reply" window was exactly the client's first-SYN
        // race against the fail-closed tail).
        let (tx, rx) = std::sync::mpsc::channel();
        pair_queue_push(
            &self.shared,
            PairOp::Insert {
                client_ip: client_ip.to_string(),
                resolved_ip: resolved_ip.to_string(),
                arm: Some(tx),
            },
        );
        crate::pipeline::Arm(Some(rx))
    }

    /// LRU-evicted pair: delete the exact -D of the insert commands.
    /// Absent-rule failures are tolerated by the executor ("No
    /// chain/target/match" on -D => fine); a stale half-pair (rare
    /// partial failure) is inert until the next flush-repair sweep.
    /// Deletes are NEVER queue-dropped (fail-open residue risk).
    fn delete_pair(&mut self, client_ip: &str, resolved_ip: &str) {
        pair_queue_push(
            &self.shared,
            PairOp::Delete {
                client_ip: client_ip.to_string(),
                resolved_ip: resolved_ip.to_string(),
            },
        );
    }
}

fn serve_tcp_forever(cfg: &Config, shared: &Arc<Shared>) {
    // the LISTENER carries no mark (see serve_udp_forever): the
    // accepted streams get their per-connection mark below
    let server = match TcpServer::bind(cfg.proxy_listen_port) {
        Ok(s) => s,
        Err(e) => {
            shared.log(format!("[!] TCP bind failed: {}", e));
            shared.stop.set();
            return;
        }
    };
    server
        .listener
        .set_nonblocking(true)
        .expect("nonblocking accept");
    shared.log(format!(
        "[*] TCP resolver listening on :{}",
        cfg.proxy_listen_port
    ));
    while !shared.stop.is_set() {
        match server.listener.accept() {
            Ok((mut stream, addr)) => {
                // the reply's routing anchor: SO_BINDTODEVICE the client's
                // tether interface (see serve_udp_forever) — the accepted
                // stream inherits the listener's (none), so set it per
                // connection
                if let std::net::IpAddr::V4(client) = addr.ip() {
                    if let Some(iface) =
                        crate::listeners::iface_for_client(&shared.iface_map, client)
                    {
                        if !crate::listeners::set_so_bindtodevice(&stream, &iface) {
                            shared.log(format!("[!] reply SO_BINDTODEVICE failed for {iface} — the reply may not reach the client"));
                        }
                    }
                }
                if !shared.rate_limiter_tcp.allow(&addr.ip().to_string()) {
                    RATE_LIMITED_DROPS.fetch_add(1, Ordering::Relaxed);
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let last = RATE_LIMITED_WARN_AT.load(Ordering::SeqCst);
                    if now.saturating_sub(last) >= 60
                        && RATE_LIMITED_WARN_AT
                            .compare_exchange(last, now, Ordering::SeqCst, Ordering::SeqCst)
                            .is_ok()
                    {
                        let dropped = RATE_LIMITED_DROPS.swap(0, Ordering::Relaxed);
                        shared.log(format!(
                            "[-] rate limited {} connections in the last 60s; the last from {}",
                            dropped,
                            addr.ip(),
                        ));
                    }
                    continue;
                }
                let shared = shared.clone();
                // GLOBAL CAP (wired from the config's MAX_TCP_CLIENTS —
                // the same adversarial-cap pattern as the UDP workers):
                // one pinned thread + an upstream socket per CONNECTION,
                // held as long as the client keeps the socket open — a
                // slow client herd must not accumulate threads unbounded.
                // At cap: drop NOW (fail-closed, the client reconnects)
                // and log at most once per 60s.
                if shared
                    .tcp_clients
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                        crate::daemon_loop::tcp_cap_admits(n, cfg.max_tcp_clients)
                    })
                    .is_err()
                {
                    let drops = shared.tcp_client_drops.fetch_add(1, Ordering::Relaxed) + 1;
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let last = TCP_CLIENT_DROP_LOGGED.load(Ordering::SeqCst);
                    if now.saturating_sub(last) >= 60
                        && TCP_CLIENT_DROP_LOGGED
                            .compare_exchange(last, now, Ordering::SeqCst, Ordering::SeqCst)
                            .is_ok()
                    {
                        shared.log(format!(
                            "[!] TCP client cap ({}) reached: dropped {} connections since last warning (fail-closed; slow-client herd likely)",
                            cfg.max_tcp_clients, drops
                        ));
                        shared.tcp_client_drops.store(0, Ordering::Relaxed);
                    }
                    continue;
                }
                std::thread::spawn(move || {
                    let upstream = shared.cfg.upstream_dns;
                    // The TCP connection may outlive a whitelist swap (a
                    // pipelined client can sit on one connection). Re-read
                    // the shared pipeline per query instead of snapshotting
                    // at accept time: the whitelist must reflect the
                    // daemon's CURRENT state, not a stale accept-time copy.
                    // dns_seen dedup stays in the shared pipeline so a
                    // pair learned on TCP isn't re-inserted by UDP (and
                    // vice versa) — matching the python single-Daemon
                    // semantics.
                    let mut sink = RuleInsertSink {
                        shared: shared.clone(),
                    };
                    TcpServer::serve_client(&mut stream, &mut |q| {
                        run_query_split(&shared, q, &addr.ip().to_string(), upstream, &mut sink)
                    });
                    shared.tcp_clients.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(_) => break,
        }
    }
}

static SHARED_STOP: std::sync::OnceLock<StopFlag> = std::sync::OnceLock::new();

extern "C" fn on_signal(_sig: i32) {
    // async-signal-safe: only set an atomic (nix's SigHandler::Handler
    // carries the raw C int — the Signal newtype is not required to
    // store the flag)
    if let Some(flag) = SHARED_STOP.get() {
        flag.set();
    }
}

fn install_signal_handlers(stop: &StopFlag, log: Arc<dyn Fn(String) + Send + Sync>) {
    use nix::sys::signal::{sigaction, SaFlags, SigAction, SigHandler, SigSet, Signal};
    if SHARED_STOP.set(stop.clone()).is_ok() {
        // SAFETY: sigaction installs `on_signal` for SIGTERM/SIGINT —
        // the handler is async-signal-safe (one atomic store), the
        // install runs once per process (the OnceLock guard above) at
        // bring-up before the worker threads spawn, and nix's typed
        // SigHandler/SigSet/SaFlags uphold the sigaction(2) contract.
        // SA_RESTART matches the BSD semantics bionic's signal(3)
        // provided (the previous hand-rolled behavior — interrupted
        // syscalls auto-restart, which the blocking reads here rely
        // on). The returned prior action is discarded: no recovery
        // path exists or is wanted — the install is one-way.
        unsafe {
            let action = SigAction::new(
                SigHandler::Handler(on_signal),
                SaFlags::SA_RESTART,
                SigSet::empty(),
            );
            let _ = sigaction(Signal::SIGTERM, &action); // 15
            let _ = sigaction(Signal::SIGINT, &action); // 2
        }
    } else {
        (log)("[!] signal handlers already installed".to_string());
    }
}

impl StopFlag {
    /// wait for the flag or the timeout; returns true when stopped.
    pub fn wait(&self, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        while !self.is_set() {
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        true
    }
}
