//! iptables command builders — Rust port of the python builders
//! (dns_whitelist_daemon_android.py:305-745). All functions return
//! `(family, argv)` tuples with family "v4"/"v6"; no execution.

pub const ALLOWED_PORTS_TCP: &str = "22,80,123,443,1025:65535";
pub const ALLOWED_PORTS_UDP: &str = "123,443,1025:65535";
pub const NFLOG_SNAPLEN: u32 = 512;
pub const NFLOG_GROUP: u16 = 1;
/// NFLOG budget: 30/min with burst 30. The 5/min tail starved the raw-block
/// log (raw blocks SHARE the -m limit quota across all NFLOG rules in the
/// limit module's per-rule counters... each rule counts its own, but 5/min
/// per rule still meant at most 5 blocks/min/shape — one busy domain
/// drowned the rest). 30/min is plenty for visibility while still bounding
/// the netlink volume; the consumer-side 60s dedup bounds the log lines.
pub const NFLOG_RATE_LIMIT: &str = "30/min";
pub const NFLOG_RATE_BURST: u32 = 30;
/// Legacy shapes (5/min) accepted by whitelisted_chain_rule so rules from
/// before the bump still match during dedup/teardown sweeps.
pub const LEGACY_NFLOG_RATE_LIMITS: [&str; 1] = ["5/min"];

/// Dedicated per-table chains (Stage 5 architecture): every rule we own
/// lives in ONE of these four, so teardown = delete 4 jumps + flush +
/// delete the chains. No shape matching anywhere.
pub fn chain_names() -> (&'static str, &'static str, &'static str) {
    // (INPUT-chain, NAT-chain, RAW-chain); the filter chain is the
    // configured WHITELIST chain itself
    ("WHITELIST_IN", "WHITELIST_NAT", "WHITELIST_RAW")
}

pub type FamilyArgv = (&'static str, Vec<String>);

fn v(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| s.to_string()).collect()
}

pub use crate::config::Config;
pub use crate::config::COMMENT_MARK;

/// Ownership-marker args for rules we insert into SHARED built-in
/// chains: the fail_open sweep deletes by `--comment dnswhitelist`
/// (provably ours — zero foreign-deletion risk). Empty when the kernel
/// lacks xt_comment (probed at startup): unmarked rules then rely on
/// the unique-shape matching in the sweep's legacy pass.
pub fn comment_args(cfg: &Config) -> Vec<String> {
    if cfg.comment_mark {
        vec![
            "-m".into(),
            "comment".into(),
            "--comment".into(),
            COMMENT_MARK.into(),
        ]
    } else {
        vec![]
    }
}

/// Restore-stream jump line into a shared chain (`-I <from> 1 -j <to>`),
/// marked when comment_mark is on. Owned-chain jumps are still marked:
/// the sweep's marker pass only deletes jumps whose TARGET is one of our
/// chain names, so a foreign rule can never match regardless.
pub fn jump_line(cfg: &Config, from_chain: &str, to_chain: &str) -> String {
    if cfg.comment_mark {
        format!(
            "-I {} 1 -m comment --comment {} -j {}",
            from_chain, COMMENT_MARK, to_chain
        )
    } else {
        format!("-I {} 1 -j {}", from_chain, to_chain)
    }
}

/// v6 variant (ip6tables-restore stream).
pub fn jump_line_v6(cfg: &Config, from_chain: &str, to_chain: &str) -> String {
    if cfg.comment_mark {
        format!(
            "-I {} 1 -m comment --comment {} -j {}",
            from_chain, COMMENT_MARK, to_chain
        )
    } else {
        format!("-I {} 1 -j {}", from_chain, to_chain)
    }
}

/// Restore-stream AFWall RETURN line (shared AFWall chain), marked.
pub fn afwall_return_line(cfg: &Config, chain: &str) -> String {
    if cfg.comment_mark {
        format!(
            "-I {} 1 -m comment --comment {} -m owner --uid-owner 0 -j RETURN",
            chain, COMMENT_MARK
        )
    } else {
        format!("-I {} 1 -m owner --uid-owner 0 -j RETURN", chain)
    }
}

// ── the supervisor's guard chains, carried by the daemon's restore ──
//
// Single-writer split (the rc4 fix): while the daemon runs, ITS
// bring-up restore carries the supervisor's guard (DNSWL_INPUT /
// DNSWL_OUTPUT / DNSWL_FWD_CONFINE + their built-in jumps) — the
// supervisor applies only in the daemon-down moments (pre-spawn,
// death-hook, teardown), so the two processes never restore over each
// other. The rc3 field failure was exactly that overlap: the
// supervisor's plain-table restore wiped the daemon's FORWARD jump
// mid-bring-up, every 30s pass, silently. Names mirror the app's
// `DnswlFirewall` (dev.dnswhitelist.app.firewall) — keep in lockstep.

pub const GUARD_INPUT_CHAIN: &str = "DNSWL_INPUT";
pub const GUARD_OUTPUT_CHAIN: &str = "DNSWL_OUTPUT";
pub const GUARD_FWD_CONFINE_CHAIN: &str = "DNSWL_FWD_CONFINE";

/// The chains the fail_open sweep must NEVER delete even though they
/// carry our marker: the guard is the supervisor's surface — the
/// daemon's teardown leaves it standing (the supervisor reshapes it
/// for the daemon-down posture).
pub const GUARD_CHAINS: [&str; 3] = [
    GUARD_INPUT_CHAIN,
    GUARD_OUTPUT_CHAIN,
    GUARD_FWD_CONFINE_CHAIN,
];

/// The confinement-jump iface set: EVERY tether-capable candidate,
/// toggle-independent (row E of the firewall matrix — an
/// unconfigured-but-plugged USB iface is LOCKED DOWN, never unruled;
/// only the chain's CONTENTS follow the toggle via the configured
/// RETURNs). Mirrors the app's `DeviceStore.CANDIDATE_TETHER_
/// INTERFACES` (base + USB) — keep in lockstep.
pub const TETHER_CANDIDATES: [&str; 5] = ["wlan1", "eth0", "usb0", "rndis0", "ncm0"];

/// DNSWL_INPUT's contents (one family) — STATIC, never state-shaped:
/// lo/established/DHCP RETURNs, both DNS ports' RETURNs, then the
/// terminal DROP. Both RETURNs live in every state — :5353 is the
/// daemon resolver's delivery path (a dead listener falls through at
/// the socket layer, harmless); :53 is netd's proxy path, matched on
/// the CONNTRACK ORIGINAL port (`--ctorigdstport 53`): netd DNATs the
/// client's :53 to its local proxy port (an ephemeral, re-bound per
/// session) before INPUT, so a post-NAT port match can never work —
/// the pre-NAT tuple's :53 always does. While the daemon runs, our
/// PREROUTING REDIRECT intercepts the client's :53 to :5353 first and
/// this rule matches it too (the conntrack ORIGINAL port survives the
/// REDIRECT) — the same verdict the :5353 RETURN already gave.
/// Iface-agnostic on purpose (zero drift when ifaces appear or
/// renumber). The terminal rule is a PLAIN DROP — not `--ctstate NEW`
/// — so NEW *and* INVALID states die here: a NEW-only tail lets
/// conntrack-INVALID spoofed packets fall past the chain end back to
/// INPUT's policy ACCEPT. Mirror of `DnswlFirewall.inputRules`; locked
/// to the Kotlin side by `guard_mirror.spec` (both suites assert
/// against it).
pub fn guard_input_rules() -> Vec<Vec<String>> {
    vec![
        v(&["-i", "lo", "-j", "RETURN"]),
        v(&[
            "-m",
            "conntrack",
            "--ctstate",
            "ESTABLISHED,RELATED",
            "-j",
            "RETURN",
        ]),
        v(&[
            "-p", "udp", "--sport", "67", "--dport", "68", "-j", "RETURN",
        ]),
        v(&[
            "-p", "udp", "--sport", "68", "--dport", "67", "-j", "RETURN",
        ]),
        v(&[
            "-p", "udp", "--sport", "546", "--dport", "547", "-j", "RETURN",
        ]),
        v(&[
            "-p", "udp", "--sport", "547", "--dport", "546", "-j", "RETURN",
        ]),
        v(&["-p", "udp", "--dport", "5353", "-j", "RETURN"]),
        v(&["-p", "tcp", "--dport", "5353", "-j", "RETURN"]),
        v(&["-m", "conntrack", "--ctorigdstport", "53", "-j", "RETURN"]),
        v(&["-j", "DROP"]),
    ]
}

/// DNSWL_OUTPUT's contents — the static lockdown+exemption shape:
///   -o lo RETURN (netd's local proxy/IPC untouched)
///   -o tun+ uid-0 ACCEPTs: the daemon's upstream egress (udp/53,
///     tcp/53, tcp/853) above AFWall's jump — uid-scoped so no app can
///     ride the exemptions; tcp/443 is GONE (the daemon never uses it,
///     and an all-UID tun+ :443 ACCEPT let every app bypass
///     fw_OUTPUT/bw_OUTPUT/AFWall for all HTTPS)
///   the resolver replies' ACCEPT: udp sport-5353 uid-0; tcp
///     sport-5353 by CONNTRACK (ESTABLISHED,RELATED) — the split is
///     deliberate: xt_owner evaluates FALSE for TCP server-side
///     SYN-ACK (TCP_NEW_SYN_RECV) and TIME_WAIT segments (sk_socket ==
///     NULL in owner_mt()), so a uid-0 TCP rule would blackhole every
///     TCP DNS reply under AFWall; conntrack matches the
///     kernel-generated segments while an app's outbound NEW TCP from
///     sport 5353 stays governed
///   -o tun+ RETURN: everything else tunnel-bound falls DOWN to
///     netd/AFWall/OS policy (no bypass)
///   off-tunnel :53/:853 REJECT (ANY uid — incl. netd/NetworkStack's
///     PROTECTED_FROM_VPN connectivity probes, which bypass VpnService
///     even under Always-on + block-without-VPN) — the probes die at
///     DNS resolution, never hitting the wire; v4 AND v6 both carry
///     the same shape. GATED by [block_off_tunnel_dns]: OFF (the
///     client-without-VPN role) omits exactly these four REJECTs — the
///     phone's own DNS rides its upstream through the tether server's
///     whitelist resolver (with a VPN on the phone the traffic rides
///     tun+ anyway, so ON is safe there).
/// Mirror of `DnswlFirewall.outputRules`; locked to the Kotlin side by
/// `guard_mirror.spec` (the spec carries the ON/default shape; the OFF
/// variant = the spec minus exactly the four REJECT lines, asserted in
/// the mirror tests).
pub fn guard_output_rules(block_off_tunnel_dns: bool) -> Vec<Vec<String>> {
    vec![
        v(&["-o", "lo", "-j", "RETURN"]),
        v(&[
            "-o",
            "tun+",
            "-m",
            "owner",
            "--uid-owner",
            "0",
            "-p",
            "udp",
            "--dport",
            "53",
            "-j",
            "ACCEPT",
        ]),
        v(&[
            "-o",
            "tun+",
            "-m",
            "owner",
            "--uid-owner",
            "0",
            "-p",
            "tcp",
            "--dport",
            "53",
            "-j",
            "ACCEPT",
        ]),
        v(&[
            "-o",
            "tun+",
            "-m",
            "owner",
            "--uid-owner",
            "0",
            "-p",
            "tcp",
            "--dport",
            "853",
            "-j",
            "ACCEPT",
        ]),
        v(&[
            "-m",
            "owner",
            "--uid-owner",
            "0",
            "-p",
            "udp",
            "--sport",
            "5353",
            "-j",
            "ACCEPT",
        ]),
        v(&[
            "-m",
            "conntrack",
            "--ctstate",
            "ESTABLISHED,RELATED",
            "-p",
            "tcp",
            "--sport",
            "5353",
            "-j",
            "ACCEPT",
        ]),
        v(&["-o", "tun+", "-j", "RETURN"]),
    ]
    .into_iter()
    .chain(if block_off_tunnel_dns {
        vec![
            v(&["-p", "udp", "--dport", "53", "-j", "REJECT"]),
            v(&["-p", "tcp", "--dport", "53", "-j", "REJECT"]),
            v(&["-p", "tcp", "--dport", "853", "-j", "REJECT"]),
            v(&["-p", "udp", "--dport", "853", "-j", "REJECT"]),
        ]
    } else {
        vec![]
    })
    .collect::<Vec<_>>()
}

/// DNSWL_FWD_CONFINE's contents: the tethered clients may only egress
/// via the VPN interface. The loose form (tether↔tether RETURNs for
/// the CONFIGURED ifaces) is the `!ap_isolate` branch — the daemon is
/// running by definition inside its own restore, so the
/// `(daemonRunning || !flagOn)` half of the supervisor's condition is
/// always true here. Terminal rule: UNCONDITIONAL DROP — a
/// `--ctstate NEW` tail lets pre-existing ESTABLISHED conntrack
/// entries ride straight through a toggle-off lockdown (the rc3
/// field report's fully-open USB client). Mirror of
/// `DnswlFirewall.confinementRules` in its daemon-running form.
pub fn guard_confine_rules(cfg: &Config) -> Vec<Vec<String>> {
    let mut rules: Vec<Vec<String>> = Vec::new();
    // Row E, total lockdown: an UNCONFIGURED candidate iface's DROP
    // comes FIRST — before the tun RETURN — so a plugged-but-
    // unconfigured usb0/rndis0/ncm0 gets NOTHING (not even
    // tunnel-bound traffic). The -i scoping keeps the rule inert for
    // every other iface entering this shared chain.
    for iface in TETHER_CANDIDATES {
        if !cfg.all_tether_interfaces.iter().any(|c| c == iface) {
            rules.push(v(&["-i", iface, "-j", "DROP"]));
        }
    }
    rules.push(v(&["-o", "tun+", "-j", "RETURN"]));
    if !cfg.ap_isolate {
        for iface in &cfg.all_tether_interfaces {
            rules.push(v(&["-o", iface, "-j", "RETURN"]));
        }
    }
    rules.push(v(&["-j", "DROP"]));
    rules
}

/// The confinement jumps' seat decision (pure, order-faithful): given
/// the FORWARD `-A` lines in kernel order, the whitelist jump's chain
/// name and the candidate ifaces — Ok(()) when every candidate's jump
/// sits directly below the whitelist jump (or at the top of FORWARD
/// when the jump is absent: the confinement must stay real above VPN
/// Hotspot's accept-all when the daemon is down). Err(inserts) = the
/// delete-all + re-seat plan: the 1-based insert position per
/// candidate, in candidate order. The runtime half (the delete/insert
/// execution against the live table) lives in
/// executor::reassert_confinement_jumps.
pub fn confinement_seat(
    rules: &[String],
    whitelist_chain: &str,
    candidates: &[&str],
) -> Result<(), Vec<(usize, String)>> {
    let is_confine = |l: &str| l.contains(&format!("-j {GUARD_FWD_CONFINE_CHAIN}"));
    let wl = rules
        .iter()
        .position(|l| l.contains(&format!("-j {whitelist_chain}")));
    let seat = wl.map(|i| i + 1).unwrap_or(0);
    let seated_ok = rules.len() >= seat + candidates.len()
        && (0..candidates.len()).all(|i| {
            rules[seat + i].contains(&format!("-i {} ", candidates[i]))
                && is_confine(&rules[seat + i])
        })
        // EXACTLY the candidate count: two writers once both seated
        // their own set (the daemon's bring-up inserts, the
        // supervisor's daemon-down apply re-seats) and the first five
        // satisfied the order check forever — ten jumps, every check
        // green. Excess jumps are benign at packet time (RETURN/DROP
        // is idempotent) but they are a layout lie: the re-seat
        // collapses them.
        && rules.iter().filter(|l| is_confine(l)).count() == candidates.len();
    if seated_ok {
        return Ok(());
    }
    Err((0..candidates.len())
        .map(|i| (seat + i + 1, candidates[i].to_string()))
        .collect())
}

/// The guard section of ONE filter restore stream: the three chain
/// flushes (fresh contents per bring-up), the contents, and the jumps.
/// Emitted LAST in the stream: the later `-I INPUT 1` lands ABOVE the
/// daemon's own WHITELIST_IN jump (DNSWL_INPUT owns INPUT 1,
/// WHITELIST_IN rides at 2), and the confinement jumps' explicit
/// `2..` positions seat them directly below the whitelist jump (whose
/// own `-I FORWARD 1` ran earlier in the stream). `is_v6` only picks
/// the jump-line renderer — the contents are family-identical.
pub fn build_guard_stream_ops(cfg: &Config, is_v6: bool) -> Vec<String> {
    let mut ops: Vec<String> = Vec::new();
    for c in GUARD_CHAINS {
        ops.push(format!("-F {}", c));
    }
    let mut push_rules = |chain: &str, rules: &Vec<Vec<String>>| {
        for r in rules {
            let mut a: Vec<String> = vec!["-A".into(), chain.into()];
            a.extend(r.iter().cloned());
            ops.push(a.join(" "));
        }
    };
    push_rules(GUARD_INPUT_CHAIN, &guard_input_rules());
    push_rules(GUARD_OUTPUT_CHAIN, &guard_output_rules(cfg.block_off_tunnel_dns));
    push_rules(GUARD_FWD_CONFINE_CHAIN, &guard_confine_rules(cfg));
    // the built-in jumps: INPUT/OUTPUT at position 1 (emitted after the
    // daemon's own INPUT jump above — the later -I 1 wins position 1)
    if is_v6 {
        ops.push(jump_line_v6(cfg, "INPUT", GUARD_INPUT_CHAIN));
        ops.push(jump_line_v6(cfg, "OUTPUT", GUARD_OUTPUT_CHAIN));
    } else {
        ops.push(jump_line(cfg, "INPUT", GUARD_INPUT_CHAIN));
        ops.push(jump_line(cfg, "OUTPUT", GUARD_OUTPUT_CHAIN));
    }
    // the confinement jumps: directly below the whitelist jump
    for (i, iface) in TETHER_CANDIDATES.iter().enumerate() {
        let mut a: Vec<String> = vec![
            "-I".into(),
            cfg.main_chain.clone(),
            (i as u32 + 2).to_string(),
            "-i".into(),
            iface.to_string(),
            "-j".into(),
            GUARD_FWD_CONFINE_CHAIN.into(),
        ];
        a.extend(comment_args(cfg));
        ops.push(a.join(" "));
    }
    ops
}

/// The guard as per-call argv (the restore-failure fallback path and
/// the -N preconditions). v4+v6 pairs; the shapes are the same ones
/// the stream renders.
pub fn build_guard_commands(cfg: &Config) -> Vec<FamilyArgv> {
    let mut out: Vec<FamilyArgv> = Vec::new();
    for family in ["v4", "v6"] {
        for c in GUARD_CHAINS {
            out.push((family, vec!["-N".into(), c.into()]));
            out.push((family, vec!["-F".into(), c.into()]));
        }
        let mut push = |chain: &str, rules: &Vec<Vec<String>>| {
            for r in rules {
                let mut a: Vec<String> = vec!["-A".into(), chain.into()];
                a.extend(r.iter().cloned());
                out.push((family, a));
            }
        };
        push(GUARD_INPUT_CHAIN, &guard_input_rules());
        push(GUARD_OUTPUT_CHAIN, &guard_output_rules(cfg.block_off_tunnel_dns));
        push(GUARD_FWD_CONFINE_CHAIN, &guard_confine_rules(cfg));
        // the built-in jumps, marked like every shared-chain rule (the
        // jump_line semantics — v4 and v6 render identically)
        for (from, to) in [("INPUT", GUARD_INPUT_CHAIN), ("OUTPUT", GUARD_OUTPUT_CHAIN)] {
            let mut j: Vec<String> = vec!["-I".into(), from.into(), "1".into()];
            j.extend(comment_args(cfg));
            j.extend(vec!["-j".into(), to.into()]);
            out.push((family, j));
        }
        for (i, iface) in TETHER_CANDIDATES.iter().enumerate() {
            let mut a: Vec<String> = vec![
                "-I".into(),
                cfg.main_chain.clone(),
                (i as u32 + 2).to_string(),
                "-i".into(),
                iface.to_string(),
                "-j".into(),
                GUARD_FWD_CONFINE_CHAIN.into(),
            ];
            a.extend(comment_args(cfg));
            out.push((family, a));
        }
    }
    out
}

/// The v6 plane's process-global slot (the current_generation pattern:
/// set by init_firewall BEFORE the streams build; the per-call builders
/// read the same value — both copies of one bring-up always agree).
/// Empty = the fail-closed REJECT plane governs (v6 dark for tether).
static CURRENT_V6_PLANE: std::sync::OnceLock<std::sync::Mutex<crate::config::V6Plane>> =
    std::sync::OnceLock::new();

pub fn set_current_v6_plane(plane: crate::config::V6Plane) {
    CURRENT_V6_PLANE
        .get_or_init(|| std::sync::Mutex::new(crate::config::V6Plane { ifaces: vec![] }))
        .lock()
        .unwrap()
        .clone_from(&plane);
}

pub fn current_v6_plane() -> crate::config::V6Plane {
    CURRENT_V6_PLANE
        .get_or_init(|| std::sync::Mutex::new(crate::config::V6Plane { ifaces: vec![] }))
        .lock()
        .unwrap()
        .clone()
}

/// IPv6 is not supported for tethered clients: REJECT DNS/DoT egress
/// (kills hardcoded-v6 resolvers fast) and REJECT all forwarded v6 from
/// tether interfaces — EXCEPT the ifaces the capability ladder ENABLED
/// (the v6 whitelist plane governs those; the OUTPUT REJECTs stay
/// unconditional — they gate the phone's own v6 DNS egress via the
/// tether, not the client plane, and the resolver's replies are
/// sport-5353, untouched). Parity: build_ipv6_block_commands.
pub fn build_ipv6_block_commands(cfg: &Config, plane: &crate::config::V6Plane) -> Vec<FamilyArgv> {
    let mut cmds = Vec::new();
    for iface in &cfg.tether_interfaces {
        let enabled = plane.enabled(iface);
        // v6 egress: block DNS and DoT so hardcoded-v6 resolvers fail fast
        for (proto, port) in [("udp", "53"), ("tcp", "53"), ("tcp", "853"), ("udp", "853")] {
            cmds.push((
                "v6",
                v(&[
                    "-C", "OUTPUT", "-o", iface, "-p", proto, "--dport", port, "-j", "REJECT",
                ]),
            ));
            cmds.push((
                "v6",
                v(&[
                    "-I", "OUTPUT", "1", "-o", iface, "-p", proto, "--dport", port, "-j", "REJECT",
                ]),
            ));
        }
        // v6 forwarding: REJECT everything leaving a tether client via
        // v6 — SKIPPED for the ladder-enabled ifaces (their v6 is
        // judged by the v6 whitelist chain; the fail-closed tail
        // governs there)
        if enabled {
            continue;
        }
        for proto in ["udp", "tcp", "icmp", "ipv6-icmp", "sctp"] {
            cmds.push((
                "v6",
                v(&["-C", "FORWARD", "-i", iface, "-p", proto, "-j", "REJECT"]),
            ));
            cmds.push((
                "v6",
                v(&[
                    "-I", "FORWARD", "1", "-i", iface, "-p", proto, "-j", "REJECT",
                ]),
            ));
        }
    }
    cmds
}

pub fn build_ipv6_teardown_commands(cfg: &Config) -> Vec<FamilyArgv> {
    let mut cmds = Vec::new();
    for iface in &cfg.tether_interfaces {
        for (proto, port) in [("udp", "53"), ("tcp", "53"), ("tcp", "853"), ("udp", "853")] {
            cmds.push((
                "v6",
                v(&[
                    "-D", "OUTPUT", "-o", iface, "-p", proto, "--dport", port, "-j", "REJECT",
                ]),
            ));
        }
        for proto in ["udp", "tcp", "icmp", "ipv6-icmp", "sctp"] {
            cmds.push((
                "v6",
                v(&["-D", "FORWARD", "-i", iface, "-p", proto, "-j", "REJECT"]),
            ));
        }
    }
    cmds
}

/// NFLOG prefixes: discriminate the two tap sources in the log. The
/// kernel frame carries no L4 payload (no ports parseable), so the
/// prefix is the ONLY way to tell a raw-table pre-DNS drop from a
/// WHITELIST-tail reject (both feed group 1; without the prefix every
/// line logs identically as 'Raw block' and 'site does not load'
/// incidents are undiagnosable — observed live: 'Raw block: client ->
/// 185.199.x' could be either a :53 drop or an HTTPS tail reject).
pub const NFLOG_PREFIX_RAW: &str = "raw53";
pub const NFLOG_PREFIX_TAIL: &str = "tail";

fn nflog_tail_args(prefix: &str) -> Vec<String> {
    let mut t = v(&["-m", "limit", "--limit", NFLOG_RATE_LIMIT, "--limit-burst"]);
    t.push(NFLOG_RATE_BURST.to_string());
    t.extend(v(&[
        "-j",
        "NFLOG",
        "--nflog-prefix",
        prefix,
        "--nflog-size",
    ]));
    t
}

/// Tether-INPUT baseline. All rules insert at INPUT 1, so the LAST emitted
/// rule for an iface ends up topmost. Parity: build_inbound_baseline_commands.
pub fn build_inbound_baseline_commands(cfg: &Config) -> Vec<FamilyArgv> {
    let mut cmds = Vec::new();
    for iface in &cfg.tether_interfaces {
        for family in ["v4", "v6"] {
            // -C must match the INSERT exactly (marked): bare checks fail
            // against marked rules on iptables-legacy, the watchdog then
            // re-inserts every cycle → unbounded shared-chain accumulation
            // (stall #3 class, audit F1)
            let mut drop_check = v(&["-C", "INPUT", "-i", iface, "-j", "DROP"]);
            drop_check.extend(comment_args(cfg));
            cmds.push((family, drop_check));
            let mut drop = v(&["-I", "INPUT", "1", "-i", iface, "-j", "DROP"]);
            drop.extend(comment_args(cfg));
            cmds.push((family, drop));
            let mut nflog = vec!["-C".to_string(), "INPUT".into(), "-i".into(), iface.clone()];
            nflog.extend(comment_args(cfg));
            nflog.extend(nflog_tail_args("in"));
            nflog.push(NFLOG_SNAPLEN.to_string());
            nflog.push("--nflog-group".into());
            nflog.push(NFLOG_GROUP.to_string());
            cmds.push((family, nflog));
            let mut nflog_i = vec![
                "-I".to_string(),
                "INPUT".into(),
                "1".into(),
                "-i".into(),
                iface.clone(),
            ];
            nflog_i.extend(comment_args(cfg));
            nflog_i.extend(nflog_tail_args("in"));
            nflog_i.push(NFLOG_SNAPLEN.to_string());
            nflog_i.push("--nflog-group".into());
            nflog_i.push(NFLOG_GROUP.to_string());
            cmds.push((family, nflog_i));
        }
        let mut dhcp = v(&[
            "-I", "INPUT", "1", "-i", iface, "-p", "udp", "--sport", "68", "--dport", "67", "-j",
            "ACCEPT",
        ]);
        dhcp.extend(comment_args(cfg));
        // marked check (audit F2): matches the marked insert exactly
        let mut dhcp_check = v(&[
            "-C", "INPUT", "-i", iface, "-p", "udp", "--sport", "68", "--dport", "67", "-j",
            "ACCEPT",
        ]);
        dhcp_check.extend(comment_args(cfg));
        cmds.push(("v4", dhcp_check));
        cmds.push(("v4", dhcp));
    }
    cmds
}

pub fn build_input_rules(cfg: &Config) -> Vec<FamilyArgv> {
    let mut cmds = Vec::new();
    let port = cfg.proxy_listen_port.to_string();
    for iface in &cfg.tether_interfaces {
        for proto in ["udp", "tcp"] {
            let mut check = v(&[
                "-C",
                "INPUT",
                "-i",
                iface,
                "-m",
                "conntrack",
                "--ctstate",
                "DNAT",
                "-p",
                proto,
                "--dport",
                &port,
                "-j",
                "ACCEPT",
            ]);
            let mut insert = v(&[
                "-I",
                "INPUT",
                "1",
                "-i",
                iface,
                "-m",
                "conntrack",
                "--ctstate",
                "DNAT",
                "-p",
                proto,
                "--dport",
                &port,
                "-j",
                "ACCEPT",
            ]);
            check.extend(comment_args(cfg));
            insert.extend(comment_args(cfg));
            cmds.push(("v4", check));
            cmds.push(("v4", insert));
        }
    }
    cmds
}

/// AP-isolation guard: REJECT same-interface client-to-client FORWARD
/// traffic. Position 2 in FORWARD — directly below our marked
/// WHITELIST jump (position 1), above vpnhotspot's per-iface DROPs, so
/// inter-client packets die before ANY foreign evaluation while
/// whitelisted internet traffic still flows through the jump. Marked
/// for the dedup/reassert machinery. Skipped entirely when
/// cfg.ap_isolate is false (the toggle-off path: teardown sweep
/// removes existing guards via owned_rule_specs).
pub fn build_ap_isolate_commands(cfg: &Config) -> Vec<FamilyArgv> {
    let mut cmds = Vec::new();
    if !cfg.ap_isolate {
        return cmds;
    }
    for iface in &cfg.tether_interfaces {
        let mut check = v(&[
            "-C",
            &cfg.main_chain,
            "-i",
            iface,
            "-o",
            iface,
            "-j",
            "REJECT",
            "--reject-with",
            "icmp-port-unreachable",
        ]);
        check.extend(comment_args(cfg));
        let mut insert = v(&[
            "-I",
            &cfg.main_chain,
            "2",
            "-i",
            iface,
            "-o",
            iface,
            "-j",
            "REJECT",
            "--reject-with",
            "icmp-port-unreachable",
        ]);
        insert.extend(comment_args(cfg));
        cmds.push(("v4", check));
        cmds.push(("v4", insert));
    }
    cmds
}

/// Raw-table non-gateway :53 drops (pre-conntrack; prevents reply-tuple
/// conflicts). Parity: build_resolver_destination_rules.
pub fn build_resolver_destination_rules(cfg: &Config) -> Vec<FamilyArgv> {
    let mut cmds = Vec::new();
    for (iface, subnet) in cfg.tether_interfaces.iter().zip(cfg.tether_subnets.iter()) {
        let gw = gateway_from_subnet(subnet);
        for proto in ["udp", "tcp"] {
            let mut base = vec![
                "-i".to_string(),
                iface.clone(),
                "-p".to_string(),
                proto.to_string(),
                "--dport".to_string(),
                "53".to_string(),
                "!".to_string(),
                "-d".to_string(),
                gw.clone(),
            ];
            base.extend(comment_args(cfg));
            let mut nflog_c = vec![
                "-t".to_string(),
                "raw".into(),
                "-C".to_string(),
                "PREROUTING".into(),
            ];
            nflog_c.extend(base.clone());
            nflog_c.extend(nflog_tail_args("raw53"));
            nflog_c.push(NFLOG_SNAPLEN.to_string());
            nflog_c.push("--nflog-group".into());
            nflog_c.push(NFLOG_GROUP.to_string());
            cmds.push(("v4", nflog_c));

            let mut nflog_i = vec![
                "-t".to_string(),
                "raw".into(),
                "-I".to_string(),
                "PREROUTING".into(),
                "1".into(),
            ];
            nflog_i.extend(base.clone());
            nflog_i.extend(nflog_tail_args("raw53"));
            nflog_i.push(NFLOG_SNAPLEN.to_string());
            nflog_i.push("--nflog-group".into());
            nflog_i.push(NFLOG_GROUP.to_string());
            cmds.push(("v4", nflog_i));

            let mut drop_c = vec![
                "-t".to_string(),
                "raw".into(),
                "-C".to_string(),
                "PREROUTING".into(),
            ];
            drop_c.extend(base.clone());
            drop_c.push("-j".into());
            drop_c.push("DROP".into());
            cmds.push(("v4", drop_c));

            let mut drop_i = vec![
                "-t".to_string(),
                "raw".into(),
                "-I".to_string(),
                "PREROUTING".into(),
                "1".into(),
            ];
            drop_i.extend(base);
            drop_i.push("-j".into());
            drop_i.push("DROP".into());
            cmds.push(("v4", drop_i));
        }
    }
    cmds
}

/// Per-proto pair rules. Parity: build_pair_commands. MARKED: the
/// ownership marker makes flush-repair sweeps provably-ours (exact -D
/// on the -S line, immune to kernel shape normalization). The marker
/// goes BEFORE the target: the kernel lists -m modules before
/// `-j <target>` (validated live: every marked rule lists back with
/// the target terminal), so the `ends_with("-j ACCEPT")` shape
/// predicates in whitelisted_chain_rule match marked pair rules
/// without any stripping.
///
/// Target = WHITELIST_OK (not ACCEPT): the allow chain CONNMARKs the
/// conn with the current generation before accepting — established-
/// flow re-judging across restarts (the connmark-generation scheme;
/// see connmark_fastpath_rule).
pub fn build_pair_commands(cfg: &Config, client_ip: &str, resolved_ip: &str) -> Vec<Vec<String>> {
    let chain = &cfg.whitelist_chain;
    let mut cmds = Vec::new();
    for spec in [
        vec![
            "-s",
            client_ip,
            "-d",
            resolved_ip,
            "-p",
            "tcp",
            "-m",
            "multiport",
            "--dports",
            ALLOWED_PORTS_TCP,
        ],
        vec![
            "-s",
            resolved_ip,
            "-d",
            client_ip,
            "-p",
            "tcp",
            "-m",
            "multiport",
            "--sports",
            ALLOWED_PORTS_TCP,
        ],
        vec![
            "-s",
            client_ip,
            "-d",
            resolved_ip,
            "-p",
            "udp",
            "-m",
            "multiport",
            "--dports",
            ALLOWED_PORTS_UDP,
        ],
        vec![
            "-s",
            resolved_ip,
            "-d",
            client_ip,
            "-p",
            "udp",
            "-m",
            "multiport",
            "--sports",
            ALLOWED_PORTS_UDP,
        ],
        vec!["-s", client_ip, "-d", resolved_ip, "-p", "icmp"],
        vec!["-s", resolved_ip, "-d", client_ip, "-p", "icmp"],
    ] {
        // PAIR_INSERT_POSITION (2): below the conntrack fast-path rule
        // at position 1 — established traffic matches one rule instead
        // of walking the whole pair list (which grows unbounded with
        // DNS round-robin pairs)
        let mut cmd = vec!["-I".to_string(), chain.clone(), PAIR_INSERT_POSITION.into()];
        cmd.extend(spec.iter().map(|s| s.to_string()));
        cmd.extend(comment_args(cfg));
        cmd.extend(["-j".to_string(), CONNMARK_OK_CHAIN.to_string()]);
        cmds.push(cmd);
    }
    // THE MANGLE MIRROR: the pair grant exists at the unshadowable
    // layer too — the same -s/-d pair legs. A shadow window (vpnhotspot's
    // ACCEPTs above the filter rules) cannot let one client ride
    // another's grant: the cross-client packet misses BOTH mirrors and
    // dies at the confinement's tail DROP (the mirrors themselves ACCEPT
    // — they PASS the confinement; the per-client scoping lives in the
    // filter). ONE rule per pair (outside
    // the spec loop — the mirror is per-pair, not per-spec).
    let mut mirror = vec![
        "-t".to_string(),
        "mangle".to_string(),
        "-A".to_string(),
        MANGLE_VET_CHAIN.to_string(),
        "-s".to_string(),
        client_ip.to_string(),
        "-d".to_string(),
        resolved_ip.to_string(),
    ];
    mirror.extend(comment_args(cfg));
    // THE TARGET IS ACCEPT, NOT RETURN: RETURN hands the packet back to
    // the caller's next rule — the confinement's tail DROP (the live
    // failure: "all ip traffic seems blocked, dns is fine" — every
    // pair-granted packet matched its mirror, returned, and died at the
    // tail). The mangle ACCEPT means "pass the confinement; the filter
    // still adjudicates" — the pairs' per-client scoping lives there,
    // unchanged.
    mirror.extend(["-j".to_string(), "ACCEPT".to_string()]);
    cmds.push(mirror);
    cmds
}


/// Per-proto pair DELETES for an LRU-evicted pair: the exact -D of
/// each build_pair_commands insert. Deletion is -C-gated at the
/// executor (run_gated): a rule already gone (flush, partial loss)
/// fails the -C harmlessly — "No chain/target/match" -D failures are
/// explicitly tolerated (executor.rs). Marked, so any delete we issue
/// is provably-ours by construction.
pub fn build_pair_delete_commands(
    cfg: &Config,
    client_ip: &str,
    resolved_ip: &str,
) -> Vec<Vec<String>> {
    build_pair_commands(cfg, client_ip, resolved_ip)
        .into_iter()
        .map(|mut cmd| {
            cmd[0] = "-D".to_string();
            cmd
        })
        .collect()
}

/// THE BATCHED PAIR ARM: one restore stream covering a pair's whole
/// command set — the filter block (the pair rules) + the mangle block
/// (the confinement mirror). One iptables-restore --noflush commit
/// instead of one process spawn per rule: the 8-pair bursts (a CDN
/// answer's IP set) arm in ~10ms/pair instead of ~30-50ms/pair, so
/// the reply's arm-wait (250ms) holds and the client's first connect
/// never races the fail-closed tail. The v6 pair carries the filter
/// block only (the mangle confinement is v4; the v6 plane's REJECT
/// posture governs v6). None = no commands (nothing to batch).
pub fn build_pair_stream(
    cfg: &Config,
    client_ip: &str,
    resolved_ip: &str,
    v6: bool,
) -> Option<String> {
    let mut filter_ops: Vec<String> = Vec::new();
    let mut mangle_ops: Vec<String> = Vec::new();
    for cmd in build_pair_commands(cfg, client_ip, resolved_ip) {
        if cmd.first().map(|t| t == "-t").unwrap_or(false) {
            if cmd.len() > 3 && cmd[1] == "mangle" {
                if !v6 {
                    // strip the "-t mangle" pair: the block declares the table
                    mangle_ops.push(cmd[2..].join(" "));
                }
            }
        } else {
            filter_ops.push(cmd.join(" "));
        }
    }
    if filter_ops.is_empty() && mangle_ops.is_empty() {
        return None;
    }
    let mut out = String::new();
    if !filter_ops.is_empty() {
        out.push_str(&restore_block("filter", &filter_ops));
    }
    if !mangle_ops.is_empty() {
        out.push_str(&restore_block("mangle", &mangle_ops));
    }
    Some(out)
}

/// Per-proto static IP-whitelist state (the signed ipset handoff files,
/// tcp/whitelist_cidrs + udp/whitelist_cidrs). Canonical network strings
/// ("192.0.2.10/32"). Empty = no static grants; every consumer (setup
/// stream, watchdog cycle) must treat empty as a no-op, never as "wipe".
#[derive(Default, Clone, Debug)]
pub struct Ipsets {
    pub tcp: std::collections::HashSet<String>,
    pub udp: std::collections::HashSet<String>,
}

impl Ipsets {
    pub fn empty() -> Self {
        Self::default()
    }
    pub fn is_empty(&self) -> bool {
        self.tcp.is_empty() && self.udp.is_empty()
    }
}

/// The two rule bodies (src-side and dst-side) for one network, WITHOUT
/// the leading op/chain tokens — the shared core of every ipset emission
/// form: build_ipset_commands (-I wrapper), the setup stream (-A) and the
/// watchdog cycle (-C check + -I 2 re-assert). Parity: the Python
/// daemon's build_ipset_commands spec tuple.
pub fn ipset_rule_specs(network: &str, proto: &str) -> Vec<Vec<String>> {
    let ports = if proto == "tcp" {
        ALLOWED_PORTS_TCP
    } else {
        ALLOWED_PORTS_UDP
    };
    vec![
        v(&[
            "-s",
            network,
            "-p",
            proto,
            "-m",
            "multiport",
            "--dports",
            ports,
            "-j",
            CONNMARK_OK_CHAIN,
        ]),
        v(&[
            "-p",
            proto,
            "-m",
            "multiport",
            "--sports",
            ports,
            "-d",
            network,
            "-j",
            CONNMARK_OK_CHAIN,
        ]),
    ]
}

/// Permanent IP-whitelist rules for one network, scoped to one protocol.
/// Parity: build_ipset_commands.
pub fn build_ipset_commands(cfg: &Config, network: &str, proto: &str) -> Vec<Vec<String>> {
    let chain = &cfg.whitelist_chain;
    let mut cmds = Vec::new();
    for spec in ipset_rule_specs(network, proto) {
        let mut cmd = vec!["-I".to_string(), chain.clone()];
        cmd.extend(spec);
        cmds.push(cmd);
    }
    cmds
}

/// Watchdog-cycle re-assert pairs for the static grants: a `-C` check
/// followed by a `-I <chain> 2` insert per rule. Position 2 (the
/// PAIR_INSERT_POSITION slot), NOT 1 — the conntrack fast-path owns
/// position 1 and its re-assert would fight anything inserted above it.
/// The -C gating means only rules actually missing from the kernel get
/// inserted (AFWall-flush self-heal for the static-grant plane).
/// THE CONFINEMENT'S TAIL POSITION: the WHITELIST_MANGLE chain's rule
/// count at the time the stream built it — DHCP, established, one local
/// RETURN per tether subnet, the VET jump, then the admits, then the
/// tail DROP. The tail is the LAST rule; "-I <chain> <count>" seats the
/// re-asserted admit immediately ABOVE the tail (the count-th position
/// is the tail's own). The admits' count is per-ipsets (variable), but
/// they all sit above the tail — inserting at the tail's position
/// (the chain end) always lands in the admit block's tail.
fn confine_chain_len(cfg: &Config) -> usize {
    3 + cfg.tether_subnets.len() + 1 // DHCP + established + locals + VET jump (the tail is the count-th)
}

pub fn build_ipset_reassert_commands(cfg: &Config, ipsets: &Ipsets) -> Vec<FamilyArgv> {
    let chain = &cfg.whitelist_chain;
    let mut cmds: Vec<FamilyArgv> = Vec::new();
    for (proto, nets) in [("tcp", &ipsets.tcp), ("udp", &ipsets.udp)] {
        let mut sorted: Vec<&String> = nets.iter().collect();
        sorted.sort(); // deterministic emission (HashSet order is random)
        for net in sorted {
            for spec in ipset_rule_specs(net, proto) {
                let mut c = vec!["-C".to_string(), chain.clone()];
                c.extend(spec.clone());
                cmds.push(("v4", c));
                let mut i = vec!["-I".to_string(), chain.clone(), "2".to_string()];
                i.extend(spec);
                cmds.push(("v4", i));
            }
            // THE CONFINEMENT ADMIT'S RE-ASSERT: the static grant has TWO
            // legs — the filter's ipset rule (above) and the mangle
            // confinement's admit (-d net -p proto → ACCEPT). A flush can
            // wipe one without the other; the watchdog re-assert must
            // restore BOTH, or the grant is blocked again (the admit is
            // the unshadowable layer — without it the confinement's tail
            // DROP eats the packet before the re-asserted filter rule).
            let mut mc = vec![
                "-t".to_string(), "mangle".to_string(),
                "-C".to_string(), MANGLE_CONFINE_CHAIN.to_string(),
                "-d".to_string(), net.clone(),
                "-p".to_string(), proto.to_string(),
            ];
            mc.extend(comment_args(cfg));
            mc.extend(["-j".to_string(), "ACCEPT".to_string()]);
            cmds.push(("v4", mc));
            // THE INSERT MUST LAND BEFORE THE TAIL DROP: the stream
            // puts the admits before the tail; a re-assert appended
            // with -A would sit AFTER the terminal DROP — a dead rule
            // (the static grant stays blocked because the packet hits
            // the DROP first). The tail is the chain's LAST rule (the
            // stream appends it last and nothing reorders the chain),
            // so inserting at the tail's position — "-I <chain> <pos>"
            // with pos = the current rule count — pushes the tail down
            // and seats the admit immediately above it.
            let mut mc_c = vec![
                "-t".to_string(), "mangle".to_string(),
                "-C".to_string(), MANGLE_CONFINE_CHAIN.to_string(),
                "-d".to_string(), net.clone(),
                "-p".to_string(), proto.to_string(),
            ];
            mc_c.extend(comment_args(cfg));
            mc_c.extend(["-j".to_string(), "ACCEPT".to_string()]);
            cmds.push(("v4", mc_c));
            let count = confine_chain_len(cfg);
            let mut mi = vec![
                "-t".to_string(), "mangle".to_string(),
                "-I".to_string(), MANGLE_CONFINE_CHAIN.to_string(),
                count.to_string(),
                "-d".to_string(), net.clone(),
                "-p".to_string(), proto.to_string(),
            ];
            mi.extend(comment_args(cfg));
            mi.extend(["-j".to_string(), "ACCEPT".to_string()]);
            cmds.push(("v4", mi));
        }
    }
    cmds
}

/// REDIRECT rules per iface/proto (nat PREROUTING). Extracted from
/// build_iptables_commands' first loop for reuse by the position check.
/// NOTE: unmarked — `redirect_spec` is also used by position checks and
/// legacy-exact deletes; the marked variant for setup/sweep lives in
/// `redirect_spec_marked`.
pub fn redirect_spec(iface: &str, proto: &str, port: &str) -> Vec<String> {
    v(&[
        "-i",
        iface,
        "-p",
        proto,
        "--dport",
        "53",
        "-j",
        "REDIRECT",
        "--to-ports",
        port,
    ])
}

/// Marked REDIRECT spec (setup stream + sweep matching). `redirect_spec`
/// (unmarked) stays the canonical shape for `-C`/position checks — the
/// kernel matches rules regardless of the comment, so checks work
/// against both generations.
pub fn redirect_spec_marked(cfg: &Config, iface: &str, proto: &str, port: &str) -> Vec<String> {
    let mut spec = redirect_spec(iface, proto, port);
    spec.extend(comment_args(cfg));
    spec
}

// === Atomic restore-stream support (Stage 5 redesign) ===
//
// iptables-restore --noflush commits a whole table in ONE kernel
// operation (probed live: -A/-D lines commit atomically; -X is NOT
// supported inside a stream and stays per-call). Bring-up and the
// chain flush go through these builders so rule state transitions are
// never observable mid-flight (no "jump present, chain empty" windows).

/// One table block of a restore stream: "*<table>\n<ops>\nCOMMIT\n".
pub fn restore_block(table: &str, ops: &[String]) -> String {
    let mut out = format!("*{}\n", table);
    for op in ops {
        out.push_str(op);
        out.push('\n');
    }
    out.push_str("COMMIT\n");
    out
}

/// Extract just the operation args from an argv tuple whose first
/// element is the op (-A/-I/-D/...) and the rest the rule match/target
/// spec — restore streams take bare "-A CHAIN ..." lines with NO
/// leading table flag (the *table header scopes them).
pub fn restore_op_line(argv: &[String]) -> Option<String> {
    if argv.is_empty() {
        return None;
    }
    let mut it = argv.iter();
    let op = it.next()?.as_str();
    if !matches!(op, "-A" | "-I" | "-D" | "-F" | "-N" | "-X") {
        return None;
    }
    let mut line = String::from(op);
    // -I with a position number is not needed in a fresh stream; skip it
    let mut skip_position = op == "-I";
    for arg in it {
        if skip_position && arg.parse::<u32>().is_ok() {
            skip_position = false;
            continue;
        }
        line.push(' ');
        line.push_str(arg);
    }
    Some(line)
}

/// v6 bring-up stream: the per-call builders emit (v6, argv) tuples for
/// the INPUT baseline DROPs and the v6 REJECT block; the setup restore
/// stream is v4-only, so v6 needs its own ip6tables-restore pass (same
/// --noflush atomicity). Ops: -A only (preconditions stay per-call).
/// The v6 WHITELIST chain's rule bodies — the ONE declaration of the
/// chain's fail-closed shapes, consumed by the v6 setup stream (the -A
/// build; the P2P rows carry at_top = the -I-1 position) AND by the
/// per-call re-assert (-C/-A pairs). Shared so the two builders cannot
/// drift. Empty plane = empty list (the callers gate on it).
pub fn v6_whitelist_chain_bodies(
    cfg: &Config,
    plane: &crate::config::V6Plane,
    gen: u32,
) -> Vec<(bool, Vec<String>)> {
    let chain = &cfg.whitelist_chain;
    let mut out: Vec<(bool, Vec<String>)> = Vec::new();
    // THE DOCUMENTED CONTRACT (the header above): an empty plane returns
    // an EMPTY list — the callers gate on is_empty(), and this backstops
    // a future caller that forgets (a stray fastpath body in an
    // undeclared chain is not a rule, it is a bug).
    if plane.is_empty() {
        return out;
    }
    // the gen-gated fastpath FIRST (the same position discipline as
    // v4). COMMENT BEFORE TARGET (kernel canonical — the restart-
    // window lesson: the comment-after form never matches its own
    // -C/-D). Same for every body below.
    let rule = connmark_fastpath_rule(gen);
    let (matches, target) = rule.split_at(rule.len() - 2);
    let mut body = matches.to_vec();
    body.extend(comment_args(cfg));
    body.extend(target.to_vec());
    let _ = chain;
    out.push((false, body));
    // the AP-isolate-gated P2P returns: -i/-o scoped (the serving
    // prefixes make -s/-d redundant) — at_top: in-stream -I 1 lands
    // ABOVE the fastpath, the same mechanics the v4 stream's -I-1 P2P
    // returns use
    if !cfg.ap_isolate {
        for ia in &plane.ifaces {
            for ib in &plane.ifaces {
                let mut body = vec![
                    "-i".to_string(),
                    ia.iface.clone(),
                    "-o".to_string(),
                    ib.iface.clone(),
                ];
                body.extend(comment_args(cfg));
                body.extend(["-j".to_string(), "RETURN".to_string()]);
                out.push((true, body));
            }
        }
    }
    for entry in &plane.ifaces {
        let prefix = &entry.prefix;
        // the DoT v6 :853 in-chain REJECT (the dot_rules v6 cousin)
        for proto in ["tcp", "udp"] {
            let mut nflog = vec![
                "-s".to_string(),
                prefix.clone(),
                "-p".to_string(),
                proto.to_string(),
                "--dport".to_string(),
                "853".to_string(),
            ];
            nflog.extend(nflog_tail_args("dot853"));
            nflog.push(NFLOG_SNAPLEN.to_string());
            nflog.push("--nflog-group".into());
            nflog.push(NFLOG_GROUP.to_string());
            out.push((false, nflog));
            let mut rej = vec![
                "-s".to_string(),
                prefix.clone(),
                "-p".to_string(),
                proto.to_string(),
                "--dport".to_string(),
                "853".to_string(),
            ];
            rej.extend(comment_args(cfg));
            rej.extend(["-j".to_string(), "REJECT".to_string()]);
            out.push((false, rej));
        }
        // the client→gateway :53 marking (the delivery's FORWARD leg)
        let mut ok = vec![
            "-s".to_string(),
            prefix.clone(),
            "-d".to_string(),
            prefix.clone(),
            "-p".to_string(),
            "udp".to_string(),
            "--dport".to_string(),
            "53".to_string(),
        ];
        ok.extend(comment_args(cfg));
        ok.extend(["-j".to_string(), CONNMARK_OK_CHAIN.to_string()]);
        out.push((false, ok));
    }
    // the tail: the gen-gated conntrack copy (re-judges — the same
    // reason the v4 tail carries it) + the terminal REJECT
    let rule = connmark_fastpath_rule(gen);
    let (matches, target) = rule.split_at(rule.len() - 2);
    let mut conntrack = matches.to_vec();
    conntrack.extend(comment_args(cfg));
    conntrack.extend(target.to_vec());
    out.push((false, conntrack));
    let rej = vec![
        "-j".to_string(),
        "REJECT".to_string(),
        "--reject-with".to_string(),
        "icmp-port-unreachable".to_string(),
    ];
    let _ = rej;
    let mut tail_rej = comment_args(cfg);
    tail_rej.extend([
        "-j".to_string(),
        "REJECT".to_string(),
        "--reject-with".to_string(),
        "icmp-port-unreachable".to_string(),
    ]);
    out.push((false, tail_rej));
    out
}

/// The v6 plane's per-call re-assert: -C-gated re-inserts for the
/// FORWARD jump and the v6 WHITELIST chain's contents (the AFWall-flush
/// self-heal — the same discipline the v4 shapes ride; an AFWall flush
/// wipes v6 chains exactly as it wipes v4). Empty plane = no ops (the
/// REJECT plane's re-assert rides build_ipv6_block_commands).
pub fn build_v6_plane_reassert_commands(
    cfg: &Config,
    plane: &crate::config::V6Plane,
    gen: u32,
) -> Vec<FamilyArgv> {
    let mut cmds: Vec<FamilyArgv> = Vec::new();
    let plane_ref = plane;
    if plane.is_empty() {
        return cmds;
    }
    let chain = &cfg.whitelist_chain;
    // the jump: -C then -I 1 (the forward_jump_owner discipline, v6) —
    // comment BEFORE target (kernel canonical)
    let mut chk = vec!["-C".to_string(), "FORWARD".to_string()];
    chk.extend(comment_args(cfg));
    chk.extend(["-j".to_string(), chain.clone()]);
    cmds.push(("v6", chk));
    let mut ins = vec!["-I".to_string(), "FORWARD".to_string(), "1".to_string()];
    ins.extend(comment_args(cfg));
    ins.extend(["-j".to_string(), chain.clone()]);
    cmds.push(("v6", ins));
    // the chain's contents: -C (found anywhere = skip) / -A (append)
    for (_at_top, body) in v6_whitelist_chain_bodies(cfg, plane_ref, gen) {
        let mut chk = vec!["-C".to_string(), chain.clone()];
        chk.extend(body.iter().cloned());
        cmds.push(("v6", chk));
        let mut ins = vec!["-A".to_string(), chain.clone()];
        ins.extend(body);
        cmds.push(("v6", ins));
    }
    // the nat delivery rules (the probe's choices, -C-gated re-inserts)
    for entry in &plane.ifaces {
        for proto in ["udp"] {
            let (target, to) = match &entry.delivery {
                crate::config::V6Delivery::Redirect => (
                    "REDIRECT".to_string(),
                    vec!["--to-ports".to_string(), "5353".to_string()],
                ),
                crate::config::V6Delivery::Dnat(gw) => (
                    "DNAT".to_string(),
                    vec!["--to-destination".to_string(), format!("[{}]:5353", gw)],
                ),
            };
            let mut chk = vec![
                "-t".to_string(),
                "nat".to_string(),
                "-C".to_string(),
                "WHITELIST_NAT6".to_string(),
                "-i".to_string(),
                entry.iface.clone(),
                "-p".to_string(),
                proto.to_string(),
                "--dport".to_string(),
                "53".to_string(),
                "-j".to_string(),
                target.clone(),
            ];
            chk.extend(to.clone());
            cmds.push(("v6", chk));
            let mut ins = vec![
                "-t".to_string(),
                "nat".to_string(),
                "-I".to_string(),
                "WHITELIST_NAT6".to_string(),
                "1".to_string(),
                "-i".to_string(),
                entry.iface.clone(),
                "-p".to_string(),
                proto.to_string(),
                "--dport".to_string(),
                "53".to_string(),
                "-j".to_string(),
                target,
            ];
            ins.extend(to);
            cmds.push(("v6", ins));
        }
    }
    cmds
}

pub fn build_setup_stream_v6(cfg: &Config) -> String {
    let plane = current_v6_plane();
    let gen = current_generation();
    let plane_ref = &plane;
    let mut filter_ops: Vec<String> = Vec::new();
    let (in_chain, _, _) = chain_names();
    // v6 baseline rules live in the v6 WHITELIST_IN chain (same 4-chain
    // layout); the jump from INPUT comes first (position 1 = topmost)
    filter_ops.push(jump_line_v6(cfg, "INPUT", in_chain));
    for (family, cmd) in build_inbound_baseline_commands(cfg) {
        if family != "v6" {
            continue;
        }
        let stripped: Vec<String> = cmd
            .iter()
            .skip_while(|a| *a != "-C" && *a != "-I" && *a != "-A")
            .cloned()
            .collect();
        if let Some(line) = restore_op_line(&stripped) {
            let mut a: Vec<String> = line.split_whitespace().map(|s| s.to_string()).collect();
            a[0] = "-A".to_string();
            a[1] = in_chain.to_string();
            filter_ops.push(a.join(" "));
        }
    }
    for (family, cmd) in build_ipv6_block_commands(cfg, &plane) {
        if family != "v6" {
            continue;
        }
        let stripped: Vec<String> = cmd
            .iter()
            .skip_while(|a| *a != "-C" && *a != "-I" && *a != "-A")
            .cloned()
            .collect();
        if let Some(line) = restore_op_line(&stripped) {
            let mut a: Vec<String> = line.split_whitespace().map(|s| s.to_string()).collect();
            a[0] = "-A".to_string();
            // v6 REJECTs stay inline in FORWARD (they guard against
            // hardcoded-v6 resolvers escaping via FORWARD, not INPUT)
            filter_ops.push(a.join(" "));
        }
    }
    // the v6 whitelist plane: the FORWARD jump + the chain contents —
    // only when the capability ladder enabled an iface (an empty plane
    // leaves the blanket REJECT plane governing, byte-identical to the
    // pre-v6 posture). The chain mirrors the v4 fail-closed shapes 1:1
    // via the SHARED body list (the re-assert parses the same bodies —
    // no stream/re-assert drift). NO TEE (the AF_PACKET tap is v4-only;
    // not a security gate).
    if !plane.is_empty() {
        let chain = &cfg.whitelist_chain;
        // the gen-bearing allow chain rides the v6 restore too (the -N
        // precondition is init_firewall's job — v6 included)
        filter_ops.push(restore_op_line(&v(&["-F", CONNMARK_OK_CHAIN])).unwrap_or_default());
        for op in connmark_ok_rules(gen) {
            let mut a = vec!["-A".to_string(), CONNMARK_OK_CHAIN.to_string()];
            a.extend(op);
            filter_ops.push(restore_op_line(&a).unwrap());
        }
        // the base-policy fail-closed (the v4 comment): the v6 plane's
        // gaps deny too
        filter_ops.push(":FORWARD DROP".to_string());
        // the whitelist chain: declared (flush) then built
        filter_ops.push(format!(":{} - [0:0]", chain));
        for (at_top, body) in v6_whitelist_chain_bodies(cfg, plane_ref, gen) {
            let mut op = if at_top {
                vec!["-I".to_string(), chain.clone(), "1".to_string()]
            } else {
                vec!["-A".to_string(), chain.clone()]
            };
            op.extend(body);
            filter_ops.push(op.join(" "));
        }
        // the FORWARD jump: -I 1 in-stream (topmost; the per-call
        // re-assert's -C/-I pair keeps it seated against displacement)
        let mut jump = vec!["-I".to_string(), "FORWARD".to_string(), "1".to_string()];
        jump.extend(comment_args(cfg));
        jump.extend(["-j".to_string(), chain.clone()]);
        filter_ops.push(jump.join(" "));
    }
    // the supervisor's guard chains ride the v6 stream too (the same
    // family-identical contents; the candidates are v4-named ifaces
    // that exist in v6 as well)
    filter_ops.extend(build_guard_stream_ops(cfg, true));
    restore_block("filter", &filter_ops)
}

/// Bring-up stream (v4): everything the per-call build_iptables_commands
/// would add, grouped by table for one atomic commit each. Precondition
/// (handled per-call by the caller): -N/-F of the whitelist chain.
/// Wrapper for callers without grant state (dev tooling, tests): the
/// bring-up plan for an empty ipset set. Production callers use the
/// `_with` form with the loaded nets.
pub fn build_setup_stream(cfg: &Config) -> String {
    build_setup_stream_with_ipsets(cfg, &Ipsets::empty(), false)
}

pub fn build_setup_stream_with_ipsets(cfg: &Config, ipsets: &Ipsets, planes_armed: bool) -> String {
    build_setup_stream_gen(
        cfg,
        ipsets,
        planes_armed,
        crate::iptables::current_generation(),
    )
}

/// `gen`-parameterized form: `gen` = the connmark generation for this
/// bring-up (see connmark_fastpath_rule). The plain form reads the
/// process-global CURRENT gen (set by init_firewall just before the
/// stream builds).
pub fn build_setup_stream_gen(
    cfg: &Config,
    ipsets: &Ipsets,
    planes_armed: bool,
    gen: u32,
) -> String {
    let mut nat_ops: Vec<String> = Vec::new();
    let mut filter_ops: Vec<String> = Vec::new();
    let mut raw_ops: Vec<String> = Vec::new();
    // THE BASE-POLICY FAIL-CLOSED: the kernel's FORWARD policy becomes
    // DROP for the daemon's lifetime. Every protection the daemon owns
    // lives INSIDE its chains (the pairs, the fail-closed tail) — an
    // external actor wiping the FORWARD jump (vpnhotspot's iface-flap
    // chain rebuild, observed live 2026-12-23: the jump missing ~4s
    // until the watchdog repaired) leaves the packets falling to THIS
    // policy, not to ACCEPT. Fail-closed by construction, not by
    // repair latency. The teardown restores the system default
    // (teardown_firewall_lane).
    filter_ops.push(":FORWARD DROP".to_string());
    let chain = &cfg.whitelist_chain;
    let (in_chain, nat_chain, raw_chain) = chain_names();
    let port = cfg.proxy_listen_port.to_string();

    // the gen-bearing allow chain: -F (fresh set+accept ops carry THIS
    // bring-up's gen), then the two ops. The -N precondition is init_
    // firewall's job (restore streams cannot -N — Stage 5 lesson: the
    // chain must exist before the stream runs; the live failure was
    // "iptables-restore: line 14 failed" = the -N op rejected).
    // Lives in filter (the pairs/grants that jump to it are v4 filter).
    filter_ops.push(restore_op_line(&v(&["-F", CONNMARK_OK_CHAIN])).unwrap_or_default());
    for op in connmark_ok_rules(gen) {
        let mut a = vec!["-A".to_string(), CONNMARK_OK_CHAIN.to_string()];
        a.extend(op);
        filter_ops.push(restore_op_line(&a).unwrap());
    }

    for iface in &cfg.tether_interfaces {
        for proto in ["udp", "tcp"] {
            let spec = redirect_spec_marked(cfg, iface, proto, &port);
            let mut a = vec!["-A".to_string(), nat_chain.into()];
            a.extend(spec);
            nat_ops.push(restore_op_line(&a).unwrap());
        }
    }
    if !nat_ops.is_empty() {
        // the jump lives in the SAME table as the chain it targets:
        // nat PREROUTING → WHITELIST_NAT (position 1, above vpnhotspot)
        nat_ops.push(jump_line(cfg, "PREROUTING", &nat_chain));
    }
    filter_ops.push(jump_line(cfg, &cfg.main_chain, &chain));
    // AP-isolation guards ride the same filter commit, appended AFTER
    // the jump (streams append in order → they land at FORWARD 2+,
    // below the jump — same relative position the per-call -I 2 gives)
    for (family, cmd) in build_ap_isolate_commands(cfg) {
        if family != "v4" {
            continue;
        }
        if let Some(line) = restore_op_line(&cmd) {
            // force -A: the builder emits -C checks and -I 2 pairs
            let mut a: Vec<String> = line.split_whitespace().map(|s| s.to_string()).collect();
            if a[0] == "-C" || a[0] == "-I" {
                a[0] = "-A".into();
                // drop the "-I CHAIN 2" position token (a[2] == "2")
                if a.len() > 2 && a[2] == "2" {
                    a.remove(2);
                }
                filter_ops.push(a.join(" "));
            }
        }
    }

    for (family, cmd) in build_resolver_destination_rules(cfg) {
        if family != "v4" {
            continue;
        }
        // strip the leading "-t raw" pair; target the RAW chain
        let stripped: Vec<String> = cmd
            .iter()
            .skip_while(|a| *a != "-C" && *a != "-I" && *a != "-A")
            .cloned()
            .collect();
        if let Some(line) = restore_op_line(&stripped) {
            // force -A (the builder emits -C checks and -I 1 pairs)
            let mut a: Vec<String> = line.split_whitespace().map(|s| s.to_string()).collect();
            a[0] = "-A".to_string();
            a[1] = raw_chain.to_string();
            raw_ops.push(a.join(" "));
        }
    }
    // THE MANGLE CONFINEMENT: the chain pair (CONFINE + the VET
    // sub-chain), declared (flush) and built in the SAME atomic stream
    // as everything else. THE BODY's order: the DHCP RETURN, the
    // established RETURN, the local-subnet RETURNs, → the VET chain
    // (the pair-grant mirrors live there, appended by the pair
    // lifecycle), → the tail DROP. A tether packet that matches none of
    // the RETURNs dies HERE — before the filter table, before
    // vpnhotspot's ACCEPTs, unshadowable.
    let mut mangle_ops: Vec<String> = Vec::new();
    mangle_ops.push(format!(":{} - [0:0]", MANGLE_CONFINE_CHAIN));
    mangle_ops.push(format!(":{} - [0:0]", MANGLE_VET_CHAIN));
    // the clients' DHCP requests survive the confinement
    mangle_ops.push(format!(
        "-A {} -p udp --dport 67 {} -j RETURN",
        MANGLE_CONFINE_CHAIN,
        comment_args(cfg).join(" ")
    ));
    // the pre-vetted flows continue (the pair-granted connections'
    // established packets ride the connmark the filter's grants wrote)
    mangle_ops.push(format!(
        "-A {} -m conntrack --ctstate ESTABLISHED,RELATED {} -j RETURN",
        MANGLE_CONFINE_CHAIN,
        comment_args(cfg).join(" ")
    ));
    // the local traffic (the gateway/the DNS delivery/the
    // client-to-client) stays in the AP-isolate's domain
    for sub in &cfg.tether_subnets {
        mangle_ops.push(format!(
            "-A {} -d {} {} -j RETURN",
            MANGLE_CONFINE_CHAIN,
            sub,
            comment_args(cfg).join(" ")
        ));
    }
    // the pair-grant mirrors: appended by the pair lifecycle (-A into
    // the VET chain — no position dance; the fall-through returns here
    // and dies at the tail)
    mangle_ops.push(format!(
        "-A {} {} -j {}",
        MANGLE_CONFINE_CHAIN,
        comment_args(cfg).join(" "),
        MANGLE_VET_CHAIN
    ));
    // THE STATIC-IP GRANTS (the signed whitelist_cidrs networks): the
    // confinement's tail DROP must not eat them — the filter's own
    // ipset rules (below, in the filter table) adjudicate the ports,
    // the confinement only has to let the destination through. THE
    // DESTINATION MATCH: the grant's packet is the CLIENT → the
    // granted IP (the source is the tether client — the -s form would
    // never match). The RETURN leg needs no admit: ESTABLISHED,RELATED
    // above picks it up once the connection is marked. The confinement
    // is daemon-owned (created by this stream, deleted at teardown) —
    // the grant exists only while the daemon runs; an ipset version
    // change clean-restarts and this stream rebuilds with the new set.
    for (proto, nets) in [("tcp", &ipsets.tcp), ("udp", &ipsets.udp)] {
        let mut sorted: Vec<&String> = nets.iter().collect();
        sorted.sort(); // deterministic stream (HashSet order is random)
        for net in sorted {
            let mut r = vec![
                "-A".to_string(),
                MANGLE_CONFINE_CHAIN.to_string(),
                "-d".to_string(),
                net.clone(),
                "-p".to_string(),
                proto.to_string(),
            ];
            r.extend(comment_args(cfg));
            r.extend(["-j".to_string(), "ACCEPT".to_string()]);
            mangle_ops.push(r.join(" "));
        }
    }
    // THE TAIL: everything un-RETURNed dies before the filter table
    mangle_ops.push(format!(
        "-A {} {} -j DROP",
        MANGLE_CONFINE_CHAIN,
        comment_args(cfg).join(" ")
    ));
    // the jumps: per tether iface, at position 1 (the earliest in the
    // mangle PREROUTING — the confinement judges before anything else
    // in the mangle plane)
    for iface in &cfg.tether_interfaces {
        let mut jump = vec![
            "-I".to_string(),
            "PREROUTING".to_string(),
            "1".to_string(),
            "-i".to_string(),
            iface.clone(),
        ];
        jump.extend(comment_args(cfg));
        jump.extend([
            "-j".to_string(),
            MANGLE_CONFINE_CHAIN.to_string(),
        ]);
        mangle_ops.push(jump.join(" "));
    }

    if !raw_ops.is_empty() {
        // THE IN-STREAM -F IS THE ATOMIC SWAP: the -F inside the SAME
        // restore commit that installs the fresh rules — the restart
        // gap's raw blackout (the teardown-armed subnet DROPs) never has
        // an exposed removal moment: the blackout and the fresh rules
        // swap in one kernel operation. (The init's separate raw -F was
        // REMOVED for exactly this — it killed the blackout BEFORE the
        // fresh rules existed: a millisecond-scale passthrough window on
        // every restart. Pattern parity: the CONNMARK_OK_CHAIN's in-stream
        // -F above.)
        raw_ops.push(format!("-F {}", raw_chain));
        // raw PREROUTING → WHITELIST_RAW (position 1, pre-conntrack)
        raw_ops.push(jump_line(cfg, "PREROUTING", &raw_chain));
    }

    // INPUT-baseline rules live in the WHITELIST_IN chain. Append order
    // = final layout order: DNAT accepts FIRST (topmost — the delivery
    // path for redirected :5353), then DHCP accept, then NFLOG, DROP
    // last (bottom). (Getting this backwards = 166 packets dropped at
    // position 1 while the accepts below starve — Stage 5.)
    // MARKED: the v6 path (build_setup_stream_v6 → build_inbound_
    // baseline_commands) inserts these shapes with the ownership
    // marker; these v4 lines went unmarked and the readiness check
    // (one shape for both families) failed against the v4 variant —
    // third instance of the marked-vs-bare -C mismatch.
    for iface in &cfg.tether_interfaces {
        let mut ops: Vec<String> = Vec::new();
        let mark = comment_args(cfg).join(" ");
        // :5353 DNAT delivery accepts (tcp, udp) — topmost
        for proto in ["tcp", "udp"] {
            ops.push(format!(
                "-A {} -i {} -m conntrack --ctstate DNAT -p {} --dport {} -j ACCEPT{}",
                in_chain,
                iface,
                proto,
                port,
                if mark.is_empty() {
                    String::new()
                } else {
                    format!(" {}", mark)
                },
            ));
        }
        // DHCP accept
        ops.push(format!(
            "-A {} -i {} -p udp --sport 68 --dport 67 -j ACCEPT{}",
            in_chain,
            iface,
            if mark.is_empty() {
                String::new()
            } else {
                format!(" {}", mark)
            },
        ));
        // NFLOG tap
        let mut nflog = vec![
            "-A".to_string(),
            in_chain.into(),
            "-i".into(),
            iface.clone(),
        ];
        nflog.extend(comment_args(cfg));
        nflog.extend(nflog_tail_args("in"));
        nflog.push(NFLOG_SNAPLEN.to_string());
        nflog.push("--nflog-group".into());
        nflog.push(NFLOG_GROUP.to_string());
        ops.push(restore_op_line(&nflog).unwrap());
        // DROP last (bottom)
        let mut drop = vec![
            "-A".to_string(),
            in_chain.into(),
            "-i".into(),
            iface.clone(),
        ];
        drop.extend(comment_args(cfg));
        drop.extend(vec!["-j".into(), "DROP".into()]);
        ops.push(restore_op_line(&drop).unwrap());
        filter_ops.extend(ops);
    }
    // INPUT jump (top of INPUT, above AFWall/foreign rules)
    filter_ops.push(jump_line(cfg, "INPUT", in_chain));
    // THE AFWALL-BYPASS INSERTS ARE *NOT* IN THE ATOMIC STREAM: they
    // insert INTO AFWall's own chains — when AFWall+ is not running the
    // chains do not exist, the inserts fail, and (caught live
    // 2026-12-22 10:30) the WHOLE ATOMIC STREAM ABORTED at that line —
    // the daemon's own fail-closed rules (the tail REJECT etc.) never
    // placed and the FORWARD plane fell open for the fallback window.
    // The fail-closed base must not share a transaction with
    // AFWall-dependent inserts: they ride afwall_bypass_commands()
    // (per-call, each failure isolated, the rest unaffected).
    // CONNTRACK FAST-PATH FIRST (before any pair/subnet/tail rule): the
    // WHITELIST chain is pair-accumulation-ordered (every learned pair
    // inserts above), so a tail-position ESTABLISHED,RELATED ACCEPT sank
    // below ~1050 pair rules — every established packet traversed the
    // whole pair list (observed live: chain at 1051 rules, conntrack
    // rule LAST, intermittent stalls on both tethers). Restore streams
    // append in order, so emitting this op FIRST lands it at position 1.
    // Pair inserts use -I <chain> 2 (PAIR_INSERT_POSITION) to stay below
    // it; the watchdog re-asserts its position when displaced. MARKED:
    // the marker is the re-assert's identification anchor (exact match,
    // immune to ctstate-order normalization).
    let mut fastpath = vec!["-A".to_string(), chain.clone()];
    fastpath.extend(connmark_fastpath_rule(gen));
    fastpath.extend(comment_args(cfg));
    filter_ops.push(restore_op_line(&fastpath).unwrap());
    // Static IP-whitelist grants: appended AFTER the fastpath, BEFORE the
    // subnet/dot/tail rules (stream append order = final chain layout; an
    // append after the tail REJECT would be a dead rule). v4-only: the
    // grants are IPv4 networks (ip_grammar rejects anything else).
    // Client-to-client early-RETURNs (the AP-isolate-gated P2P path):
    // AP-isolate OFF → client↔client leaves the whitelist chain BEFORE
    // the pairs/cidrs/tail — the internet-only whitelist never judges
    // local addresses; AP-isolate ON → no early-RETURNs (the packets
    // fall to the tail / the FORWARD-2 guard: isolation is absolute).
    // The supervisor's confinement carries the matching tether↔tether
    // RETURN (the same signed flag, the same condition) — the pair of
    // rules composes into the P2P posture with no whitelist policy for
    // local addresses at all.
    for cmd in client_to_client_returns(cfg) {
        // the whitelist chain name in the builder is cfg.whitelist_chain —
        // this stream's target chain is the same by construction
        filter_ops.push(restore_op_line(&cmd).unwrap());
    }
    for (proto, nets) in [("tcp", &ipsets.tcp), ("udp", &ipsets.udp)] {
        let mut sorted: Vec<&String> = nets.iter().collect();
        sorted.sort(); // deterministic stream (HashSet order is random)
        for net in sorted {
            for spec in ipset_rule_specs(net, proto) {
                let mut a = vec!["-A".to_string(), chain.clone()];
                a.extend(spec);
                filter_ops.push(restore_op_line(&a).unwrap());
            }
        }
    }
    for subnet in &cfg.tether_subnets {
        for rule in subnet_dns_rules(subnet) {
            let mut a = vec!["-A".to_string(), chain.clone()];
            a.extend(rule);
            filter_ops.push(restore_op_line(&a).unwrap());
        }
        for rule in dot_rules(subnet) {
            let mut a = vec!["-A".to_string(), chain.clone()];
            a.extend(rule);
            filter_ops.push(restore_op_line(&a).unwrap());
        }
    }
    for rule in tail_rules(cfg, true, planes_armed) {
        let mut a = vec!["-A".to_string(), chain.clone()];
        a.extend(rule);
        filter_ops.push(restore_op_line(&a).unwrap());
    }

    // ── the supervisor's guard chains (carried while we run) ──
    // LAST in the stream: the later -I 1 ops land above the daemon's
    // own INPUT jump, and the confinement jumps' explicit 2.. positions
    // seat below the whitelist jump emitted earlier in this stream.
    filter_ops.extend(build_guard_stream_ops(cfg, false));

    let mut out = String::new();
    out.push_str(&restore_block("raw", &raw_ops));
    out.push_str(&restore_block("mangle", &mangle_ops));
    out.push_str(&restore_block("nat", &nat_ops));
    out.push_str(&restore_block("filter", &filter_ops));
    out
}

/// Teardown stream: flush ALL four owned chains in one filter commit
/// (pair rules die atomically with the baseline reload). The nat/raw
/// chains are flushed by their own restore passes at teardown.
/// Teardown flush stream: flush ALL four owned chains in one filter
/// commit (pair rules die atomically with the baseline reload). The nat/raw
/// chains are flushed by their own restore passes at teardown.
/// fail_closed: after the flush, the WHITELIST chain is re-populated
/// with JUST the REJECT tail — the FORWARD jump stays, so all new
/// subnet traffic is rejected while the app is closed.
pub fn build_teardown_flush_stream(cfg: &Config, policy: &str) -> String {
    let (in_chain, _nat, _raw) = chain_names();
    let mut ops = vec![
        format!("-F {}", cfg.whitelist_chain),
        format!("-F {}", in_chain),
    ];
    if policy == "fail_closed" {
        ops.push(format!(
            "-A {} -j REJECT --reject-with icmp-port-unreachable",
            cfg.whitelist_chain
        ));
    }
    restore_block("filter", &ops)
}

pub fn build_teardown_flush_stream_nat(_cfg: &Config) -> String {
    let (_, nat_chain, _) = chain_names();
    restore_block("nat", &[format!("-F {}", nat_chain)])
}

pub fn build_teardown_flush_stream_raw(_cfg: &Config) -> String {
    let (_, _, raw_chain) = chain_names();
    restore_block("raw", &[format!("-F {}", raw_chain)])
}

/// Delete-all-matching sweep: turn one spec into N exact -D commands,
/// executing until absent, bounded by cap. Pure decision lives in
/// sweep_needed (unit-testable); the caller loops.
pub fn delete_argv(spec: &[String]) -> Vec<String> {
    let mut d = vec!["-D".to_string()];
    d.extend(spec.iter().cloned());
    d
}

/// A rule shape owned by (table, chain) — the atomic-sweep unit. The
/// chain is explicit: a bare "-j WHITELIST" spec is meaningless without
/// knowing WHICH chain holds it (the Stage 5 thrash bug: -D emitted
/// without a chain = syntax error, sweep became a no-op that spammed).
#[derive(Clone)]
pub struct RuleSpec {
    pub table: &'static str,
    pub chain: String,
    pub spec: Vec<String>,
}

impl RuleSpec {
    /// `iptables -t <table> -D <chain> <spec…>` — the exact inverse of
    /// the -I shape that added it (chain name first, then match/target).
    pub fn delete_argv(&self) -> Vec<String> {
        let mut d: Vec<String> = if self.table == "filter" {
            vec!["-D".into(), self.chain.clone()]
        } else {
            vec![
                "-t".into(),
                self.table.into(),
                "-D".into(),
                self.chain.clone(),
            ]
        };
        d.extend(self.spec.iter().cloned());
        d
    }

    /// delete_argv with the ownership marker appended AFTER -j <target>
    /// (a valid argv order: -C/D are position-independent). Current-
    /// generation inserts are marked; a bare delete silently no-ops
    /// against a marked rule on iptables-legacy, so sweeps must try
    /// marked first and fall back to the bare shape for legacy
    /// generations (audit F9).
    pub fn delete_argv_marked(&self, cfg: &Config) -> Vec<String> {
        let mut d = self.delete_argv();
        d.extend(comment_args(cfg));
        d
    }

    /// True when an `-S <chain>` line contains every spec token
    /// (normalized whitespace; -S lines start with "-A <chain> ").
    pub fn matches(&self, line: &str) -> bool {
        let norm: Vec<&str> = line.split_whitespace().collect();
        // chain guard: -S lines start with "-A <chain>"; a line from
        // another chain must never match (belt-and-braces — the caller
        // now snapshots per-chain, this keeps matches() safe standalone)
        if norm.len() < 2 || norm[0] != "-A" || norm[1] != self.chain {
            return false;
        }
        self.spec.iter().all(|tok| {
            // kernel normalization (observed live, raw table): host
            // address '-d 1.2.3.4' is listed as '-d 1.2.3.4/32' — strip
            // the /32 suffix from -S tokens before comparing
            let tok = tok.strip_suffix("/32").unwrap_or(tok);
            norm.iter()
                .any(|n| n.strip_suffix("/32").unwrap_or(n) == tok)
        })
    }
}

/// All OUR rule shapes (the dedup/teardown sweep source of truth).
/// Every shape the setup stream adds appears exactly once here.
pub fn owned_rule_specs(cfg: &Config) -> Vec<RuleSpec> {
    let port = cfg.proxy_listen_port.to_string();
    let mut out = Vec::new();
    // nat: REDIRECTs
    for iface in &cfg.tether_interfaces {
        for proto in ["udp", "tcp"] {
            out.push(RuleSpec {
                table: "nat",
                chain: "PREROUTING".into(),
                spec: redirect_spec(iface, proto, &port),
            });
        }
    }
    // raw: :53 NFLOG+DROP fail-closed shapes
    for (idx, iface) in cfg.tether_interfaces.iter().enumerate() {
        let gw = gateway_from_subnet(&cfg.tether_subnets[idx]);
        for proto in ["udp", "tcp"] {
            let mut nflog = vec![
                "-i".into(),
                iface.clone(),
                "-p".into(),
                proto.into(),
                "--dport".into(),
                "53".into(),
                "!".into(),
                "-d".into(),
                gw.clone(),
            ];
            nflog.extend(nflog_tail_args("raw53"));
            nflog.push(NFLOG_SNAPLEN.to_string());
            nflog.push("--nflog-group".into());
            nflog.push(NFLOG_GROUP.to_string());
            // the live -S line drops --limit-burst (kernel normalization,
            // same class whitelisted_chain_rule tolerates) — matches()
            // only needs spec⊆line, so drop it from the spec too
            if let Some(pos) = nflog.iter().position(|t| t == "--limit-burst") {
                nflog.drain(pos..=pos + 1);
            }
            out.push(RuleSpec {
                table: "raw",
                chain: "PREROUTING".into(),
                spec: nflog,
            });
            out.push(RuleSpec {
                table: "raw",
                chain: "PREROUTING".into(),
                spec: vec![
                    "-i".into(),
                    iface.clone(),
                    "-p".into(),
                    proto.into(),
                    "--dport".into(),
                    "53".into(),
                    "!".into(),
                    "-d".into(),
                    gw.clone(),
                    "-j".into(),
                    "DROP".into(),
                ],
            });
        }
    }
    // filter: FORWARD jump. The FORWARD -i <iface> -j DROP rules
    // belong to vpnhotspot/AFWall (NOT ours — live -S shows 5x dupes we
    // never inserted); claiming them made our dedup/teardown delete
    // THEIR fail-close rules. INPUT iface DROPs ARE ours (below).
    out.push(RuleSpec {
        table: "filter",
        chain: cfg.main_chain.clone(),
        spec: vec!["-j".into(), cfg.whitelist_chain.clone()],
    });
    // The other three entry-chain jumps. Every bring-up inserts one of
    // each (-I 1) and keep_alive teardown never removes them, so
    // restart-heavy sessions accumulated 5/7/10 copies (observed live
    // after the self-heal made mid-run restarts common): every tether
    // packet traversed the target chain once per stale jump. These
    // chains are daemon-private (the names are ours alone) so the
    // dedup sweep cannot collide with foreign rules here.
    let (in_chain, nat_chain, raw_chain) = chain_names();
    out.push(RuleSpec {
        table: "filter",
        chain: "INPUT".into(),
        spec: vec!["-j".into(), in_chain.into()],
    });
    out.push(RuleSpec {
        table: "nat",
        chain: "PREROUTING".into(),
        spec: vec!["-j".into(), nat_chain.into()],
    });
    out.push(RuleSpec {
        table: "raw",
        chain: "PREROUTING".into(),
        spec: vec!["-j".into(), raw_chain.into()],
    });
    // AP-isolation guards: same-iface FORWARD REJECT per tether iface.
    // Gated on the config flag so the toggle-off teardown sweep finds
    // and removes them (specs are the sweep's source of truth).
    if cfg.ap_isolate {
        for iface in &cfg.tether_interfaces {
            out.push(RuleSpec {
                table: "filter",
                chain: cfg.main_chain.clone(),
                spec: vec![
                    "-i".into(),
                    iface.clone(),
                    "-o".into(),
                    iface.clone(),
                    "-j".into(),
                    "REJECT".into(),
                    "--reject-with".into(),
                    "icmp-port-unreachable".into(),
                ],
            });
        }
    }
    out
}

/// The AP-isolate-gated client-to-client early-RETURNs: AP-isolate
/// OFF → one marked `-I WHITELIST 1 -s <s> -d <d> -j RETURN` per
/// ordered tether-subnet pair (client↔client leaves the whitelist
/// chain before the pairs/cidrs/tail — the internet-only whitelist
/// never judges local addresses); AP-isolate ON → empty (the packets
/// fall to the tail / the FORWARD-2 guard: isolation is absolute). The
/// supervisor's confinement carries the matching tether↔tether RETURN
/// (the same signed flag, the same condition) — the pair composes the
/// P2P posture with no whitelist policy for local addresses at all.
pub fn client_to_client_returns(cfg: &Config) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    if cfg.ap_isolate {
        return out;
    }
    for s in &cfg.tether_subnets {
        for d in &cfg.tether_subnets {
            let mut cmd = vec![
                "-I".to_string(),
                cfg.whitelist_chain.clone(),
                "1".to_string(),
                "-s".to_string(),
                s.clone(),
                "-d".to_string(),
                d.clone(),
                "-j".to_string(),
                "RETURN".to_string(),
            ];
            cmd.extend(comment_args(cfg));
            out.push(cmd);
        }
    }
    out
}

/// True when the FIRST rule of the main chain (FORWARD) is our
/// whitelist jump — anything accepted before it bypasses filtering
/// entirely (vpnhotspot_fwd ACCEPTs all tether traffic, observed live:
/// WHITELIST counters stayed at 0 with the jump at position 4).
/// Input lines are `-S FORWARD` output filtered to `-A ` rules.
pub fn forward_jump_owner(rules: &[&str], whitelist_chain: &str) -> bool {
    match rules.first() {
        // `-A FORWARD -j WHITELIST` (suffix may carry counters in -L form;
        // -S form ends with the chain name)
        Some(first) => {
            first.contains(&format!("-j {} ", whitelist_chain))
                || first.ends_with(&format!("-j {}", whitelist_chain))
        }
        None => true, // empty chain: nothing to displace (setup will add)
    }
}

/// The stale-iface sweep, PURE: given ONE chain's `-S` dump lines, the
/// current tether iface set — the MARKED rules iface-scoped to an
/// interface that has LEFT the config (the keep_alive teardown never
/// runs on a config-shape restart, so the last generation's inline
/// per-iface rules — the tether INPUT baseline, the AP-isolate guards —
/// would otherwise accumulate forever). Unmarked lines and iface-less
/// marked lines (the whitelist jumps, the connmark fastpath) survive.
/// Returns fully-formed delete argv with the `-t` table prefix for
/// non-filter tables (the Stage-5 lesson: chain-less -D specs were
/// syntax errors, the sweep became log spam).
pub fn stale_inline_deletes(
    table: &str,
    chain: &str,
    lines: &[String],
    current_ifaces: &[String],
) -> Vec<Vec<String>> {
    let prefix = format!("-A {chain} ");
    let mut out = Vec::new();
    for line in lines {
        let line = line.trim();
        let Some(rest) = line.strip_prefix(&prefix) else {
            continue;
        };
        if !rest.contains(COMMENT_MARK) {
            continue; // not ours
        }
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let iface = tokens
            .iter()
            .position(|t| *t == "-i")
            .and_then(|p| tokens.get(p + 1).copied());
        let Some(iface) = iface else { continue }; // iface-less: keep
        if current_ifaces.iter().any(|c| c == iface) {
            continue; // still in the config: keep
        }
        let mut del = Vec::new();
        if table != "filter" {
            del.push("-t".to_string());
            del.push(table.to_string());
        }
        del.push("-D".to_string());
        del.push(chain.to_string());
        del.extend(tokens.iter().map(|t| t.to_string()));
        out.push(del);
    }
    out
}

#[cfg(test)]
mod client_to_client_tests {
    use super::client_to_client_returns;
    use crate::config::test_cfg;

    use std::collections::HashSet;

    fn cfg_with(isolate: bool, subnets: &[&str]) -> crate::config::Config {
        let mut cfg = test_cfg();
        cfg.ap_isolate = isolate;
        cfg.tether_subnets = subnets.iter().map(|s| s.to_string()).collect();
        cfg
    }

    #[test]
    fn isolate_off_emits_subnet_pair_returns() {
        let cfg = cfg_with(false, &["10.36.1.0/24", "10.155.1.0/24"]);
        let cmds = client_to_client_returns(&cfg);
        // N² ordered pairs, each a marked early-RETURN at the whitelist top
        assert_eq!(cmds.len(), 4);
        for c in &cmds {
            assert!(c.contains(&"-I".to_string()));
            assert!(c.contains(&"WHITELIST".to_string()));
            assert!(c.contains(&"1".to_string()));
            assert!(c.contains(&"-j".to_string()) && c.contains(&"RETURN".to_string()));
            assert!(c.iter().any(|t| t.contains("dnswhitelist")));
        }
        let srcs: HashSet<&String> = cmds
            .iter()
            .filter_map(|c| c.iter().position(|t| t == "-s").and_then(|p| c.get(p + 1)))
            .collect();
        assert_eq!(srcs.len(), 2);
    }

    #[test]
    fn isolate_on_emits_nothing() {
        let cfg = cfg_with(true, &["10.36.1.0/24"]);
        assert!(client_to_client_returns(&cfg).is_empty());
    }
}

#[cfg(test)]
mod stale_inline_deletes_tests {
    use super::stale_inline_deletes;

    fn lines(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn sweeps_departed_iface_rules() {
        let input = lines(&[
            "-A INPUT -i usb0 -p udp --dport 5353 -j RETURN -m comment --comment dnswhitelist",
            "-A INPUT -i eth0 -p udp --dport 5353 -j RETURN -m comment --comment dnswhitelist",
        ]);
        let dels = stale_inline_deletes("filter", "INPUT", &input, &vec!["eth0".to_string()]);
        assert_eq!(dels.len(), 1);
        let d = &dels[0];
        assert_eq!(d[0], "-D");
        assert_eq!(d[1], "INPUT");
        assert!(d.contains(&"-i".to_string()) && d.contains(&"usb0".to_string()));
        // the spec tokens survive verbatim (an exact -D match)
        assert!(d.contains(&"--dport".to_string()) && d.contains(&"5353".to_string()));
        assert!(d.iter().any(|t| t.contains("dnswhitelist")));
    }

    #[test]
    fn keeps_current_iface_and_unmarked_rules() {
        let input = lines(&[
            "-A INPUT -i eth0 -p udp --dport 5353 -j RETURN -m comment --comment dnswhitelist",
            "-A INPUT -i usb0 -p udp --dport 53 -j ACCEPT", // unmarked: not ours
        ]);
        assert!(stale_inline_deletes(
            "filter",
            "INPUT",
            &input,
            &vec!["eth0".to_string(), "usb0".to_string()]
        )
        .is_empty());
    }

    #[test]
    fn keeps_iface_less_marked_rules() {
        // the connmark fastpath + the whitelist jumps carry no -i
        let input = lines(&[
            "-A FORWARD -j WHITELIST -m comment --comment dnswhitelist",
            "-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN -m comment --comment dnswhitelist",
        ]);
        assert!(
            stale_inline_deletes("filter", "FORWARD", &input, &vec!["eth0".to_string()]).is_empty()
        );
        assert!(stale_inline_deletes("filter", "INPUT", &input, &Vec::<String>::new()).is_empty());
    }

    #[test]
    fn nat_deletes_carry_the_table_prefix() {
        let input = lines(&[
            "-A PREROUTING -i usb0 -p udp --dport 53 -j REDIRECT --to-ports 5353 -m comment --comment dnswhitelist",
        ]);
        let dels = stale_inline_deletes("nat", "PREROUTING", &input, &vec!["eth0".to_string()]);
        assert_eq!(dels.len(), 1);
        assert_eq!(
            &dels[0][0..3],
            &["-t".to_string(), "nat".to_string(), "-D".to_string()]
        );
        assert_eq!(dels[0][3], "PREROUTING");
    }

    #[test]
    fn ap_isolate_guards_sweep() {
        let input = lines(&[
            "-A FORWARD -i usb0 -o usb0 -j REJECT --reject-with icmp-port-unreachable -m comment --comment dnswhitelist",
        ]);
        let dels = stale_inline_deletes("filter", "FORWARD", &input, &vec!["eth0".to_string()]);
        assert_eq!(dels.len(), 1);
        assert!(dels[0].contains(&"usb0".to_string()));
    }

    #[test]
    fn duplicates_each_get_a_delete() {
        let input = lines(&[
            "-A INPUT -i usb0 -p udp --dport 5353 -j RETURN -m comment --comment dnswhitelist",
            "-A INPUT -i usb0 -p udp --dport 5353 -j RETURN -m comment --comment dnswhitelist",
        ]);
        assert_eq!(
            stale_inline_deletes("filter", "INPUT", &input, &vec!["eth0".to_string()]).len(),
            2
        );
    }

    #[test]
    fn non_matching_prefix_ignored() {
        let input = lines(&["-A FORWARD -i usb0 -j DROP -m comment --comment dnswhitelist"]);
        // the chain name is part of the prefix: FORWARD lines don't sweep INPUT
        assert!(stale_inline_deletes("filter", "INPUT", &input, &Vec::<String>::new()).is_empty());
    }

    #[test]
    fn kernel_normalized_module_order_still_swept() {
        // the kernel lists comment modules FIRST (the afwall_return_tests
        // observation) — the marker check is order-agnostic
        let input = lines(&[
            "-A INPUT -m comment --comment dnswhitelist -i usb0 -p udp --dport 5353 -j RETURN",
        ]);
        assert_eq!(
            stale_inline_deletes("filter", "INPUT", &input, &vec!["eth0".to_string()]).len(),
            1
        );
    }
}

pub fn subnet_dns_rules(subnet: &str) -> Vec<Vec<String>> {
    vec![
        v(&[
            "-s",
            subnet,
            "-d",
            subnet,
            "-p",
            "udp",
            "--dport",
            "53",
            "-j",
            CONNMARK_OK_CHAIN,
        ]),
        v(&[
            "-d",
            subnet,
            "-p",
            "udp",
            "--sport",
            "53",
            "-j",
            CONNMARK_OK_CHAIN,
        ]),
    ]
}

fn dot_rules(subnet: &str) -> Vec<Vec<String>> {
    // DoT from hardcoded-IP resolvers rejected above the chain tail
    let mut out = Vec::new();
    for proto in ["tcp", "udp"] {
        let mut nflog = vec![
            "-s".to_string(),
            subnet.to_string(),
            "-p".to_string(),
            proto.to_string(),
            "--dport".to_string(),
            "853".to_string(),
        ];
        nflog.extend(nflog_tail_args("dot853"));
        nflog.push(NFLOG_SNAPLEN.to_string());
        nflog.push("--nflog-group".into());
        nflog.push(NFLOG_GROUP.to_string());
        out.push(nflog);
        out.push(vec![
            "-s".to_string(),
            subnet.to_string(),
            "-p".to_string(),
            proto.to_string(),
            "--dport".to_string(),
            "853".to_string(),
            "-j".to_string(),
            "REJECT".to_string(),
        ]);
    }
    out
}

// ─── CONNMARK GENERATION: established-flow re-judging without conntrack
// ─── writes (the P1a alternative — chosen over the netlink CT-DELETE
// ─── flush: zero kernel-write permissions needed, and still-allowed
// ─── flows SURVIVE a restart seamlessly instead of being killed).
//
// The shelter problem: the conntrack fastpath accepts on ctstate alone,
// so a pre-restart ESTABLISHED entry (tcp-established ≈ 5 days) keeps
// riding `-m conntrack --ctstate ESTABLISHED -j ACCEPT` even after the
// whitelist changed — judged by the OLD verdict, not the new rules.
//
// The fix: every allow rule jumps to WHITELIST_OK, which CONNMARKs the
// conn with the current GENERATION before accepting; the fastpath only
// accepts conns carrying the CURRENT gen. After a restart (new gen),
// stale-marked conns miss the fastpath and fall through to the rules:
//   - still allowed → matches an allow rule → re-marked, seamless
//   - no longer allowed → tail REJECT, conn dies
// The stale state self-invalidates per-packet. No ctnetlink, no procfs
// enumeration, no kernel-write permission (connmark match+target both
// probed available on-device 2026-12-10).
//
// Mark-bit budget: netd's accounting marks observed up to 0x20000 (bit
// 17). Gen lives in bits 26-29 (mask 0x3C000000) — clear of netd, 4
// bits = gen mod 16 (enough: a restart that flips 4 bits of gen while
// the old conn is STILL ALIVE would need 8 same-timer-window restarts;
// a collision only delays the re-judge by one gen cycle, fail-visible
// in the log). --set-xmark with the mask preserves foreign bits.

/// The connmark mask (bits 26-29) and the gen-bearing chain name.
pub const CONNMARK_GEN_MASK: &str = "0x3C000000";
pub const CONNMARK_OK_CHAIN: &str = "WHITELIST_OK";
/// THE MANGLE CONFINEMENT (the unshadowable layer): the mangle
/// table's PREROUTING hook runs at priority -150 — BEFORE the filter
/// table's hooks — so a DROP here kills the packet before ANY
/// filter-table rule, and vpnhotspot's filter-plane ACCEPTs (re-inserted
/// above our rules at every iface cycle) cannot shadow it. vpnhotspot
/// writes filter/nat only: this layer's only writer is the daemon.
/// THE CONFINE chain: the static posture (the DHCP/the established/
/// the local RETURNs, then the tail DROP). THE VET chain: the PAIR
/// GRANTS mirrored at this layer (-s client -d ip) — the pair's BOTH
/// legs, so a shadow window cannot let one client ride another's
/// grant: the cross-client packet falls to the tail DROP HERE.
pub const MANGLE_CONFINE_CHAIN: &str = "WHITELIST_MANGLE";
pub const MANGLE_VET_CHAIN: &str = "WHITELIST_MVET";

/// Process-global CURRENT generation (set once per bring-up by
/// init_firewall before the stream builders run; read by tail_rules and
/// the watchdog-cycle re-asserts). u32 AtomicU32; 0 = pre-init (the
/// plain fastpath shape — matches the pre-connmark kernels/behavior).
static CURRENT_GEN: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

pub fn set_current_generation(g: u32) {
    CURRENT_GEN.store(g, std::sync::atomic::Ordering::Relaxed);
}

pub fn current_generation() -> u32 {
    CURRENT_GEN.load(std::sync::atomic::Ordering::Relaxed)
}

/// The fastpath rule for gen `g`: established conns marked with the
/// CURRENT generation pass in one rule; anything else falls through to
/// re-judging. Kept the conntrack ctstate guard: only ESTABLISHED/RELATED
/// conns consult the mark (NEW conns always walk the rules).
pub fn connmark_fastpath_rule(g: u32) -> Vec<String> {
    v(&[
        "-m",
        "conntrack",
        "--ctstate",
        "ESTABLISHED,RELATED",
        "-m",
        "connmark",
        "--mark",
        &format!("{}/{}", g << 26, CONNMARK_GEN_MASK),
        "-j",
        "ACCEPT",
    ])
}

/// The gen-bearing allow chain's two ops: set the conn's gen bits, then
/// accept. Every allow rule (pairs, ipset grants, subnet DNS) targets
/// this chain instead of ACCEPT directly. The chain is flushed/recreated
/// by each bring-up — the SET op is gen-parameterized, so the gen is
/// baked in at bring-up and refreshed by every restart.
///
/// NOTE: callers must emit these INSIDE their own `-A WHITELIST_OK`
/// op wrapper (the bare -j forms are op-less and only meaningful as
/// chain bodies).
pub fn connmark_ok_rules(g: u32) -> Vec<Vec<String>> {
    vec![
        v(&[
            "-j",
            "CONNMARK",
            "--set-xmark",
            &format!("{}/{}", g << 26, CONNMARK_GEN_MASK),
        ]),
        v(&["-j", "ACCEPT"]),
    ]
}

/// Monotonic generation counter: `state_dir/connmark_gen` = last gen.
/// Bring-up reads, adds 1 mod 16, persists. Crash between iptables apply
/// and persist = the same gen reused once — harmless (the old conns with
/// that gen are at most one restart stale; the window drops covered the
/// gap). Wrapped mod 16 to fit the 4-bit budget; collision window is
/// negligible and fail-visible.
pub fn bump_generation(state_dir: &str) -> u32 {
    let path = std::path::Path::new(state_dir).join("connmark_gen");
    let last: u32 = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let next = (last + 1) % 16;
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&path, next.to_string());
    next
}

/// Position pair rules are inserted at: 2 = directly below the
/// conntrack fast-path (which owns position 1). Keeps established
/// traffic at a single-rule match while new pairs stay first among
/// the pair rules.
pub const PAIR_INSERT_POSITION: &str = "2";

/// The WHITELIST chain tail: NFLOG tap (best-effort, harmless when
/// undelivered) + NFQUEUE (log-only handoff to the daemon's consumer)
/// + REJECT (the terminal blocker). `include_conntrack` gates the tail
/// conntrack copy: the bring-up STREAM emits the marked fast-path at
/// position 1 (see build_setup_stream) and its tail copy is the
/// position-1-loss fallback; the per-call builder (watchdog path) must
/// NOT re-add it — its exact-shape -C loses to the kernel's
/// ctstate-order normalization and inserts one duplicate per cycle.
/// Mid-run existence is the conntrack fast-path re-assert's job.
///
/// WHY THIS SHAPE (the vpnhotspot fail-open finding): the queue verdict
/// ACCEPT must NOT let the packet return to FORWARD — vpnhotspot_acl
/// holds unconditional per-client ACCEPTs (`-s/-d <client> -j ACCEPT`)
/// that terminate FORWARD for every unlearned packet = fail-open. The
/// kernel REJECT stays IN-CHAIN, after the queue rule: the consumer's
/// ACCEPT verdict (post-log) lands on the REJECT — the daemon is a pure
/// logger (zero blocking semantics), iptables does the blocking, and
/// vpnhotspot is unreachable by construction.
///
/// Fail-closed: consumer stall → queue timeout drops the packet
/// (no --queue-bypass); consumer death → watchdog teardown. Allowed
/// traffic never queues (fast-path + pair rules + ipsets ACCEPT above).
fn tail_rules(cfg: &Config, include_conntrack: bool, include_tee: bool) -> Vec<Vec<String>> {
    // marked: same marker anchor as the position-1 fast-path — an
    // unmarked tail copy would accumulate one per bring-up (each
    // generation's copy unremovable by the marker-keyed sweeps).
    // GEN-GATED (same as the position-1 fastpath): a plain ctstate
    // copy here would re-shelter pre-restart conns that fell past a
    // displaced position-1 rule — the tail copy must re-judge too.
    // The gen comes from the process-global (set by init_firewall
    // BEFORE the stream builds; the per-call builder reads the same
    // value — both copies of one bring-up always agree).
    let mut conntrack = connmark_fastpath_rule(current_generation());
    conntrack.extend(comment_args(cfg));
    let mut out = Vec::new();
    if include_conntrack {
        out.push(conntrack);
    }
    // (the NFLOG tail tap + NFQUEUE log-only handoff were REMOVED: on
    // this kernel neither delivers — no NF_LOG_IPV4 backend / queue-
    // create blocked — and the tee-mirror below is the working plane;
    // see notes/nflog-raw-block-logging.md. The other taps raw53/
    // dot853/in stay — separate cleanup.)
    // tee-mirror handoff (the reject-moment log plane that works on this
    // kernel): gated on the AF_PACKET tap being bound at bring-up —
    // the mirror rule only exists while the listener exists (hygiene:
    // no mirror pile-up when the sniffer is dead; NOT a security gate —
    // the REJECT below blocks regardless).
    if include_tee {
        let tee = v(&[
            "-j",
            "TEE",
            "--gateway",
            "127.0.0.1",
            "-m",
            "limit",
            "--limit",
            "30/min",
            "--limit-burst",
            "30",
        ]);
        if cfg.comment_mark {
            let mut marked = comment_args(cfg);
            marked.extend(tee);
            out.push(marked);
        } else {
            out.push(tee);
        }
    }
    // terminal blocker — in-chain AFTER the queue and tee (vpnhotspot
    // fail-open gap: the packet must never return to FORWARD
    // un-terminated)
    let rej = v(&["-j", "REJECT", "--reject-with", "icmp-port-unreachable"]);
    if cfg.comment_mark {
        let mut marked = comment_args(cfg);
        marked.extend(rej);
        out.push(marked);
    } else {
        out.push(rej);
    }
    out
}

/// The RESTART-WINDOW DROP: inserted at teardown (restart lanes only),
/// removed by the next bring-up's last op. It outlives the daemon's
/// exit (iptables persists) and kills every tether-client packet in
/// the respawn gap — pre-restart ESTABLISHED flows cannot shelter
/// under the fresh bring-up's conntrack fastpath: every tether flow
/// is re-judged by the NEW whitelist state. The phone's own
/// connections are untouched (tether-subnet-scoped src).
///
/// INLINE IN FORWARD (not the WHITELIST chain): the fail_open teardown
/// deletes the owned chains BEFORE the window goes in (it must be the
/// last teardown op — see teardown_firewall_lane). Marked for exact
/// removal; ABOVE the vpnhotspot_acl ACCEPTs (position 1).
///
/// ARGV ORDER: comment BEFORE the target — the kernel canonicalizes
/// `-m comment` ahead of `-j <target>` in every -S listing (validated
/// live), and -C/-D matching is order-sensitive. Comment-after-target
/// argvs never match their own inserts (the anti-spoof OUTPUT rules
/// accumulated 59 copies through exactly this bug before removal).
pub fn build_restart_window_drops(cfg: &Config) -> Vec<Vec<String>> {
    cfg.tether_subnets
        .iter()
        .map(|sub| {
            let mut r = vec!["-I".to_string(), cfg.main_chain.clone(), "1".to_string()];
            r.extend(["-s".to_string(), sub.clone()]);
            r.extend(comment_args(cfg));
            r.extend(["-j".to_string(), "DROP".to_string()]);
            r
        })
        .collect()
}

/// THE RAW-LAYER GAP BLACKOUT (the Restart-lane teardown's last op):
/// the tether subnets DROPped at the RAW hook for the daemon-restart
/// gap. THE PERSISTENCE ARGUMENT: the raw table's PREROUTING hook runs
/// at an EARLIER netfilter priority than filter — a packet dropped
/// here dies before any filter-table rule, so vpnhotspot's filter-plane
/// ACCEPTs (its unconditional tether ACCEPTs, re-inserted at every
/// iface cycle) CANNOT shadow it. And vpnhotspot never writes the raw
/// table: this layer's only writer is the daemon. The window drops in
/// the filter lose the position race to vpnhotspot's re-inserts; these
/// don't race at all.
///
/// The gap becomes a TOTAL tether blackout (new + established): the
/// fail-closed philosophy for the window — during it we forward
/// nothing, because nothing can be adjudicated. The DHCP RETURNs ride
/// above the drops: the clients' renewals and the phone's DHCP replies
/// survive the gap (the raw PREROUTING sees INCOMING traffic; the
/// phone's own replies ride OUTPUT and were never at risk — but the
/// clients' DHCP DISCOVER/REQUEST is incoming and must not die).
///
/// LIFECYCLE: inserted at the teardown's last op; the bring-up's raw
/// chain -F (init_firewall's precondition loop) removes them — the
/// flush→stream sequence is one process's back-to-back ops, so the
/// exposure after the flush is milliseconds. The keep_alive lane never
/// reaches this (its teardown returns early). -I 1 ordering: the DROPs
/// are inserted FIRST (they sink), the DHCP RETURNs LAST (they rise to
/// the top).
pub fn build_restart_raw_drops(cfg: &Config) -> Vec<Vec<String>> {
    let (_, _, raw_chain) = chain_names();
    let mut out: Vec<Vec<String>> = Vec::new();
    for sub in &cfg.tether_subnets {
        let mut r = vec!["-t".to_string(), "raw".to_string(), "-I".to_string(), raw_chain.to_string(), "1".to_string()];
        r.extend(["-s".to_string(), sub.clone()]);
        r.extend(comment_args(cfg));
        r.extend(["-j".to_string(), "DROP".to_string()]);
        out.push(r);
    }
    for (sp, dp) in [(67u16, 68u16), (68u16, 67u16), (546u16, 547u16), (547u16, 546u16)] {
        let mut r = vec!["-t".to_string(), "raw".to_string(), "-I".to_string(), raw_chain.to_string(), "1".to_string()];
        r.extend(["-p".to_string(), "udp".to_string(), "--sport".to_string(), sp.to_string(), "--dport".to_string(), dp.to_string()]);
        r.extend(comment_args(cfg));
        r.extend(["-j".to_string(), "RETURN".to_string()]);
        out.push(r);
    }
    out
}

/// The restart-window DROP's removal (init_firewall's last op — the
/// fresh rules are live before this runs, so re-SYNs after it are
/// judged by the new whitelist). CHECK-then-remove: a `-C` pair precedes
/// every `-D` — the window is frequently absent (keep_alive lanes never
/// arm it — their teardown returns before section 3c — so a fresh
/// respawn usually finds nothing to remove), and an unconditional -D
/// logged a benign "Bad rule" once per bring-up. Callers gate the -D on
/// the -C result (run_gated's rc).
///
/// Argv order: comment BEFORE the target (kernel canonical — validated
/// live; the comment-after-target form never matches its own insert).
pub fn build_restart_window_removal(cfg: &Config) -> Vec<(Vec<String>, Vec<String>)> {
    cfg.tether_subnets
        .iter()
        .map(|sub| {
            let mut c = vec!["-C".to_string(), cfg.main_chain.clone()];
            c.extend(["-s".to_string(), sub.clone()]);
            c.extend(comment_args(cfg));
            c.extend(["-j".to_string(), "DROP".to_string()]);
            let mut d = vec!["-D".to_string(), cfg.main_chain.clone()];
            d.extend(["-s".to_string(), sub.clone()]);
            d.extend(comment_args(cfg));
            d.extend(["-j".to_string(), "DROP".to_string()]);
            (c, d)
        })
        .collect()
}

/// All iptables invocations as (family, argv) tuples. Order matters.
/// Parity: build_iptables_commands.
pub fn build_iptables_commands(cfg: &Config) -> Vec<FamilyArgv> {
    build_iptables_commands_with_ipsets(cfg, &Ipsets::empty(), false)
}

/// The full per-call command list. `ipsets` carries the static grants
/// (loaded from the signed ipset handoff files): each rule emits as a
/// -C/-I 2 re-assert pair so the watchdog cycle both inserts missing
/// grants (bring-up ordering, AFWall-flush self-heal) and no-ops when
/// they are already present.
pub fn build_iptables_commands_with_ipsets(
    cfg: &Config,
    ipsets: &Ipsets,
    planes_armed: bool,
) -> Vec<FamilyArgv> {
    let main_chain = &cfg.main_chain;
    let chain = &cfg.whitelist_chain;
    let mut cmds: Vec<FamilyArgv> = Vec::new();

    for iface in &cfg.tether_interfaces {
        for proto in ["udp", "tcp"] {
            // marked: this per-call path inserts INLINE rules (legacy
            // fallback); unmarked checks would miss marked rules and
            // duplicate them
            let spec = redirect_spec_marked(cfg, iface, proto, &cfg.proxy_listen_port.to_string());
            cmds.push(("v4", {
                let mut c = vec![
                    "-t".to_string(),
                    "nat".into(),
                    "-C".to_string(),
                    "PREROUTING".into(),
                ];
                c.extend(spec.clone());
                c
            }));
            cmds.push(("v4", {
                let mut c = vec![
                    "-t".to_string(),
                    "nat".into(),
                    "-I".to_string(),
                    "PREROUTING".into(),
                    "1".into(),
                ];
                c.extend(spec);
                c
            }));
        }
    }

    cmds.push(("v4", v(&["-N", chain])));
    cmds.push(("v4", v(&["-F", chain])));
    let mut jump_check = v(&["-C", main_chain, "-j", chain]);
    jump_check.extend(comment_args(cfg));
    let mut jump_insert = v(&["-I", main_chain, "1", "-j", chain]);
    jump_insert.extend(comment_args(cfg));
    cmds.push(("v4", jump_check));
    cmds.push(("v4", jump_insert));

    // Raw-table non-gateway DNS drops: emitted FIRST (pre-conntrack)
    cmds.extend(build_resolver_destination_rules(cfg));
    // Tether-INPUT baseline, then the :5353 delivery ACCEPTs
    cmds.extend(build_inbound_baseline_commands(cfg));
    cmds.extend(build_input_rules(cfg));
    cmds.extend(build_ap_isolate_commands(cfg));

    // AFWall REJECTs uid-0 LAN egress; our RETURN rules re-assert.
    // The -C gate here is token-ORDER-sensitive: the kernel lists the
    // inserted "-m owner --uid-owner 0 -m comment ... -j RETURN" back
    // as "-m comment ... -m owner --uid-owner 0 -j RETURN" (module
    // order normalized), so the exact -C fails against our own insert
    // every bring-up → one duplicate per bring-up per chain (observed
    // live: 3/6/5 copies). Gate on a per-chain -S snapshot with the
    // set-match semantic instead: insert ONLY when zero RETURNs with
    // our uid-0 + comment shape exist (any token order). The executor
    // runs -S right before the insert and drops the insert when the
    // count is nonzero (RETURN_SNAPSHOT sentinel below).
    for afwall_chain in &cfg.afwall_return_chains {
        cmds.push(("v4", v(&["-S", afwall_chain])));
        let mut insert = v(&[
            "-I",
            afwall_chain,
            "1",
            "-m",
            "owner",
            "--uid-owner",
            "0",
            "-j",
            "RETURN",
        ]);
        insert.extend(comment_args(cfg));
        cmds.push(("v4", insert));
    }

    for subnet in &cfg.tether_subnets {
        for rule in subnet_dns_rules(subnet) {
            cmds.push(("v4", {
                let mut c = vec!["-C".to_string(), chain.clone()];
                c.extend(rule.clone());
                c
            }));
            cmds.push(("v4", {
                let mut c = vec!["-A".to_string(), chain.clone()];
                c.extend(rule);
                c
            }));
        }
        for rule in dot_rules(subnet) {
            cmds.push(("v4", {
                let mut c = vec!["-C".to_string(), chain.clone()];
                c.extend(rule.clone());
                c
            }));
            cmds.push(("v4", {
                let mut c = vec!["-A".to_string(), chain.clone()];
                c.extend(rule);
                c
            }));
        }
    }

    for rule in tail_rules(cfg, false, planes_armed) {
        cmds.push(("v4", {
            let mut c = vec!["-C".to_string(), chain.clone()];
            c.extend(rule.clone());
            c
        }));
        cmds.push(("v4", {
            let mut c = vec!["-A".to_string(), chain.clone()];
            c.extend(rule);
            c
        }));
    }
    let plane = current_v6_plane();
    cmds.extend(build_ipv6_block_commands(cfg, &plane));
    // the v6 plane's re-assert: the FORWARD jump + the v6 WHITELIST
    // chain's contents (-C-gated; the AFWall-flush self-heal) — empty
    // plane = no ops (the REJECT plane above governs)
    cmds.extend(build_v6_plane_reassert_commands(
        cfg,
        &plane,
        current_generation(),
    ));
    cmds.extend(build_ipset_reassert_commands(cfg, ipsets));
    cmds
}

/// Shared-chain teardown. Parity: build_teardown_commands.
pub fn build_teardown_commands(cfg: &Config) -> Vec<FamilyArgv> {
    let mut cmds = Vec::new();
    // THE BASE-POLICY RESTORE (the CLI's final-stop path): the bring-up
    // set FORWARD DROP — a manual teardown restores the system default
    // (parity with teardown_firewall_lane's FinalStop).
    cmds.push(("v4", vec!["-P".into(), "FORWARD".into(), "ACCEPT".into()]));
    cmds.push(("v6", vec!["-P".into(), "FORWARD".into(), "ACCEPT".into()]));
    // THE MANGLE CONFINEMENT'S TEARDOWN: the jumps deleted, the chains
    // flushed+deleted (the OFF state opens the tether).
    for iface in &cfg.tether_interfaces {
        let mut jump_rm = vec![
            "-t".to_string(),
            "mangle".to_string(),
            "-D".to_string(),
            "PREROUTING".to_string(),
            "-i".to_string(),
            iface.clone(),
        ];
        jump_rm.extend(comment_args(cfg));
        jump_rm.extend(["-j".to_string(), MANGLE_CONFINE_CHAIN.to_string()]);
        cmds.push(("v4", jump_rm));
    }
    for chain in [MANGLE_CONFINE_CHAIN, MANGLE_VET_CHAIN] {
        cmds.push((
            "v4",
            vec![
                "-t".to_string(),
                "mangle".to_string(),
                "-F".to_string(),
                chain.to_string(),
            ],
        ));
        cmds.push((
            "v4",
            vec![
                "-t".to_string(),
                "mangle".to_string(),
                "-X".to_string(),
                chain.to_string(),
            ],
        ));
    }
    for (idx, iface) in cfg.tether_interfaces.iter().enumerate() {
        for proto in ["udp", "tcp"] {
            let spec = redirect_spec(iface, proto, &cfg.proxy_listen_port.to_string());
            cmds.push(("v4", {
                let mut c = vec![
                    "-t".to_string(),
                    "nat".into(),
                    "-D".to_string(),
                    "PREROUTING".into(),
                ];
                c.extend(spec);
                c
            }));
        }
        // raw-table non-gateway DNS drops (NFLOG + DROP shapes).
        // BOUNDS-CHECKED via .get(), not indexed: an autodetect config
        // (--check, or any path that skips resolve_tether_subnets)
        // carries an EMPTY subnets list — indexing tether_subnets[idx]
        // panicked here (len 0, idx 0). In production the lists stay
        // parallel (resolve drops unaddressed ifaces from BOTH), so the
        // guard never skips a live rule; a subnet-less iface simply has
        // no non-gateway drop (no gateway → no shape).
        let Some(subnet) = cfg.tether_subnets.get(idx) else {
            continue;
        };
        let gw = gateway_from_subnet(subnet);
        for proto in ["udp", "tcp"] {
            let base = vec![
                "-D".to_string(),
                "PREROUTING".into(),
                "-i".to_string(),
                iface.clone(),
                "-p".to_string(),
                proto.to_string(),
                "--dport".to_string(),
                "53".to_string(),
                "!".to_string(),
                "-d".to_string(),
                gw.clone(),
            ];
            let mut nflog = vec!["-t".to_string(), "raw".into()];
            nflog.extend(base.clone());
            nflog.extend(nflog_tail_args("raw53"));
            nflog.push(NFLOG_SNAPLEN.to_string());
            nflog.push("--nflog-group".into());
            nflog.push(NFLOG_GROUP.to_string());
            cmds.push(("v4", nflog));
            let mut drop = vec!["-t".to_string(), "raw".into()];
            drop.extend(base);
            drop.push("-j".into());
            drop.push("DROP".into());
            cmds.push(("v4", drop));
        }
    }
    // Remove the jump (2x bounded sweep of legacy duplicates)
    for _ in 0..2 {
        cmds.push((
            "v4",
            v(&["-D", &cfg.main_chain, "-j", &cfg.whitelist_chain]),
        ));
    }
    // AFWall uid-0 RETURN rule: exactly one exact-spec delete per chain
    for afwall_chain in &cfg.afwall_return_chains {
        cmds.push((
            "v4",
            v(&[
                "-D",
                afwall_chain,
                "-m",
                "owner",
                "--uid-owner",
                "0",
                "-j",
                "RETURN",
            ]),
        ));
    }
    // INPUT baseline teardown (+ legacy shapes)
    let port = cfg.proxy_listen_port.to_string();
    for iface in &cfg.tether_interfaces {
        for family in ["v4", "v6"] {
            cmds.push((family, v(&["-D", "INPUT", "-i", iface, "-j", "DROP"])));
            let mut nflog = vec!["-D".to_string(), "INPUT".into(), "-i".into(), iface.clone()];
            nflog.extend(nflog_tail_args("in"));
            nflog.push(NFLOG_SNAPLEN.to_string());
            nflog.push("--nflog-group".into());
            nflog.push(NFLOG_GROUP.to_string());
            cmds.push((family, nflog));
        }
        cmds.push((
            "v4",
            v(&[
                "-D", "INPUT", "-i", iface, "-p", "udp", "--sport", "68", "--dport", "67", "-j",
                "ACCEPT",
            ]),
        ));
        for proto in ["udp", "tcp"] {
            cmds.push((
                "v4",
                v(&[
                    "-D",
                    "INPUT",
                    "-i",
                    iface,
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "DNAT",
                    "-p",
                    proto,
                    "--dport",
                    &port,
                    "-j",
                    "ACCEPT",
                ]),
            ));
            for subnet in &cfg.tether_subnets {
                cmds.push((
                    "v4",
                    v(&[
                        "-D", "INPUT", "-i", iface, "-s", subnet, "-p", proto, "--dport", &port,
                        "-j", "ACCEPT",
                    ]),
                ));
            }
            cmds.push((
                "v4",
                v(&[
                    "-D", "INPUT", "-i", iface, "-p", proto, "--dport", &port, "-j", "DROP",
                ]),
            ));
        }
    }
    cmds.extend(build_ipv6_teardown_commands(cfg));
    cmds
}

/// Return the operation token (-C/-I/-A/-D/-N/-F) from an iptables argv,
/// skipping leading -t table flags. Parity: _cmd_op.
/// True when an `-S <afwall_chain>` snapshot contains at least one
/// `-A ...` line with our uid-0 RETURN shape: `-m owner --uid-owner 0`
/// (any token order) + optional ownership comment, `-j RETURN`
/// terminal, and NO protocol/service scoping (kernel module-order
/// normalization defeated the exact -C gate — one duplicate per
/// bring-up, observed live: 3/6/5 copies across the three chains).
/// AFWall's own uid-0 rules are proto-scoped (`-p udp ... --sport 53`)
/// and do NOT match: our shape is the bare catch-all RETURN.
pub fn afwall_uid0_return_present(snapshot: &str) -> bool {
    const OUR_MODULES: [&str; 2] = ["owner", "comment"];
    snapshot.lines().any(|line| {
        let t: Vec<&str> = line.split_whitespace().collect();
        if t.len() < 6 || t[0] != "-A" {
            return false;
        }
        if t[t.len() - 1] != "RETURN" || t[t.len() - 2] != "-j" {
            return false;
        }
        let body = &t[1..t.len() - 2];
        // -p <proto> scoping = a foreign (AFWall) rule
        if body.iter().any(|b| *b == "-p") {
            return false;
        }
        // every -m module in the body must be one of ours (owner/comment);
        // udp/tcp/multiport/conntrack/limit = a foreign proto-scoped rule
        let mut module_ok = true;
        let mut i = 0;
        while i < body.len() {
            if body[i] == "-m" && i + 1 < body.len() {
                if !OUR_MODULES.contains(&body[i + 1]) {
                    module_ok = false;
                }
                i += 2;
                continue;
            }
            i += 1;
        }
        module_ok
            && body.iter().any(|b| *b == "--uid-owner")
            && body.iter().any(|b| *b == "0")
            && body.iter().any(|b| *b == "owner")
    })
}

pub fn cmd_op(cmd: &[String]) -> &'static str {
    for token in cmd {
        match token.as_str() {
            "-C" => return "-C",
            "-S" => return "-S",
            "-I" => return "-I",
            "-A" => return "-A",
            "-D" => return "-D",
            "-N" => return "-N",
            "-F" => return "-F",
            "-t" => {}
            _ => {}
        }
    }
    "?"
}

fn gateway_from_subnet(subnet: &str) -> String {
    subnet.split('/').next().unwrap_or("").to_string()
}

/// True when an `iptables -S WHITELIST` line matches a rule shape we
/// generate. Tolerates kernel normalizations observed on-device:
/// reject-with suffix, --limit-burst 5 dropped, -m udp/tcp suffix,
/// conntrack state reorder. Foreign targets/modules rejected outright.
/// Parity: _whitelisted_chain_rule.
pub fn whitelisted_chain_rule(line: &str, _cfg: &Config) -> bool {
    let s: String = line.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.starts_with("-P ") || s.starts_with("-N ") {
        return true;
    }
    if !(s.starts_with("-A ") || s.starts_with("-I ")) {
        return false;
    }
    let body = s.splitn(3, ' ').nth(2).unwrap_or("").to_string();
    for foreign in [
        "-j LOG",
        "--log-prefix",
        "-j DNAT",
        "-j SNAT",
        "-j MARK",
        "-m mark",
        "-j RETURN",
    ] {
        if body.contains(foreign) {
            return false;
        }
    }
    let body = body
        .replace(" --reject-with icmp-port-unreachable", "")
        .replace(
            "--ctstate RELATED,ESTABLISHED",
            "--ctstate ESTABLISHED,RELATED",
        );
    // GEN-GATED fastpath shapes (position-1 + tail copy): connmark
    // match between the ctstate and the target — the plain ctstate
    // ACCEPT no longer exists in our emissions (kept for legacy
    // generations still to sweep)
    if body == "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT" {
        return true;
    }
    if body.contains("-m conntrack --ctstate ESTABLISHED,RELATED")
        && body.contains("-m connmark --mark")
        && body.ends_with("-j ACCEPT")
    {
        return true;
    }
    // the gen-bearing allow chain's own ops (-N/-F/its set+accept rules
    // ride inside WHITELIST_OK, not here — but the -S listing of the
    // chain header counts as ours)
    if body == "-j CONNMARK --set-xmark"
        || body.contains("-j CONNMARK") && body.contains("--set-xmark")
    {
        return true;
    }
    if body.ends_with(&format!("-j {}", CONNMARK_OK_CHAIN)) {
        // allow rules JUMPING to the allow chain: pair rules (multiport),
        // ipset grants (multiport), subnet DNS (udp 53), icmp pairs
        if body.contains("-m multiport")
            && (body.contains(&format!("--dports {}", ALLOWED_PORTS_TCP))
                || body.contains(&format!("--dports {}", ALLOWED_PORTS_UDP))
                || body.contains(&format!("--sports {}", ALLOWED_PORTS_TCP))
                || body.contains(&format!("--sports {}", ALLOWED_PORTS_UDP)))
        {
            return true;
        }
        if body.contains("-p udp") && (body.contains("--dport 53") || body.contains("--sport 53")) {
            return true;
        }
        if body.contains("-p icmp") && !has_foreign_match_module(&body) {
            return true;
        }
        return false;
    }
    // NFLOG shapes: current rate + legacy rates (rules inserted before a
    // rate bump must still match the dedup/teardown sweeps). Kernel
    // prints NFLOG options group-first regardless of insertion order
    // (the -X "Directory not empty" misfire).
    let nflog_rates: Vec<String> = LEGACY_NFLOG_RATE_LIMITS
        .iter()
        .chain(std::iter::once(&NFLOG_RATE_LIMIT))
        .flat_map(|rate| {
            let bursts = if *rate == NFLOG_RATE_LIMIT {
                vec![NFLOG_RATE_BURST.to_string()]
            } else {
                vec!["5".to_string()]
            };
            bursts.into_iter().flat_map(move |burst| {
                [
                    format!("-m limit --limit {rate} -j NFLOG --nflog-group 1"),
                    format!("-m limit --limit {rate} -j NFLOG --nflog-size 512 --nflog-group 1"),
                    format!("-m limit --limit {rate} --limit-burst {burst} -j NFLOG --nflog-group 1"),
                    format!("-m limit --limit {rate} --limit-burst {burst} -j NFLOG --nflog-size 512 --nflog-group 1"),
                    format!("-m limit --limit {rate} --limit-burst {burst} -j NFLOG --nflog-group 1 --nflog-size 512"),
                    format!("-m limit --limit {rate} -j NFLOG --nflog-group 1 --nflog-size 512"),
                ]
            })
        })
        .collect();
    if nflog_rates.iter().any(|shape| *shape == body) {
        return true;
    }
    if body == "-j REJECT" {
        return true;
    }
    // intra-subnet DNS ACCEPT / DNS reply ACCEPT (-m udp suffix tolerated)
    if body.contains("-p udp")
        && body.contains("--dport 53")
        && body.ends_with("-j ACCEPT")
        && !body.contains("-m multiport")
    {
        return true;
    }
    if body.contains("-p udp")
        && body.contains("--sport 53")
        && body.ends_with("-j ACCEPT")
        && !body.contains("-m multiport")
    {
        return true;
    }
    // DoT REJECTs (+ their NFLOGs) per subnet/proto
    if body.contains("--dport 853")
        && (body.ends_with("-j REJECT") || (body.contains("-j NFLOG") && body.contains("-m limit")))
    {
        return true;
    }
    // pair rules / ipset rules: multiport port lists in either direction
    if body.contains("-m multiport")
        && (body.contains(&format!("--dports {}", ALLOWED_PORTS_TCP))
            || body.contains(&format!("--dports {}", ALLOWED_PORTS_UDP))
            || body.contains(&format!("--sports {}", ALLOWED_PORTS_TCP))
            || body.contains(&format!("--sports {}", ALLOWED_PORTS_UDP)))
        && body.ends_with("-j ACCEPT")
    {
        return true;
    }
    // icmp pair rules (the ownership comment module is tolerated —
    // marked pair rules carry `-m comment` before the target; any
    // OTHER -m module means it's not a bare icmp pair rule)
    if body.contains("-p icmp") && body.ends_with("-j ACCEPT") && !has_foreign_match_module(&body) {
        return true;
    }
    false
}

/// True when the body carries a match module OTHER than the ownership
/// comment (conntrack/limit/owner/... = not a bare pair rule shape).
fn has_foreign_match_module(body: &str) -> bool {
    let toks: Vec<&str> = body.split_whitespace().collect();
    let mut i = 0;
    while i < toks.len() {
        if toks[i] == "-m" {
            let module = toks.get(i + 1).copied().unwrap_or("");
            if module != "comment" {
                return true;
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    false
}

// === fail_open legacy sweep (ownership-marker based) ===
//
// Fail_open teardown must leave NO dnswhitelist rules behind — but
// generations from before the 4-chain architecture live INLINE in
// shared chains (raw PREROUTING :53 drops, nat REDIRECTs, INPUT
// baseline) and survive chain flush/delete. The sweep is two passes:
//
// 1. MARKER pass (provably ours): exact -D of every -S line carrying
//    `--comment dnswhitelist`. Zero foreign-deletion risk by
//    construction.
// 2. LEGACY pass (pre-marker generations): pattern-match on shapes
//    with provably-unique tokens — port 5353 (our proxy port, only we
//    bind it), nflog-group 1 (our NFLOG group), the WHITELIST chain
//    name (ours), REDIRECT --to-ports <port>. Bare iface DROPs are
//    deliberately NOT pattern-matched (a foreign tool could insert
//    the identical shape); current-generation bare shapes are removed
//    by the marker pass, stale ones don't affect forwarded client
//    traffic. DHCP plumbing is never pattern-matched.

/// True when an -S line belongs to us by the marker. Token-subset match
/// (kernel normalization tolerant, mirrors RuleSpec::matches style).
pub fn line_is_marked(line: &str) -> bool {
    let norm: Vec<&str> = line.split_whitespace().collect();
    norm.iter().any(|t| {
        let t = t.strip_suffix("/32").unwrap_or(t);
        *t == *COMMENT_MARK
    })
}

/// One pattern delete decision for the legacy pass. Pure: (line, port,
/// tether_ifaces) → Some(-D argv) when the line matches a uniquely-ours
/// legacy shape, None otherwise (foreign, or ambiguous bare DROP).
/// Input line is the raw `-A CHAIN ...` -S output.
pub fn legacy_sweep_delete(line: &str, port: &str, ifaces: &[String]) -> Option<Vec<String>> {
    let norm: Vec<String> = line
        .split_whitespace()
        .map(|t| t.strip_suffix("/32").unwrap_or(t).to_string())
        .collect();
    if norm.len() < 2 || norm[0] != "-A" {
        return None;
    }
    let chain = norm[1].clone();
    let has = |t: &str| norm.iter().any(|n| n == t);
    // foreign targets are never ours
    for foreign in ["-j DNAT", "-j SNAT", "-j MARK", "-j LOG"] {
        if norm.windows(2).any(|w| w.join(" ") == foreign) {
            return None;
        }
    }
    let d = |args: Vec<String>| {
        let mut out = vec!["-D".to_string()];
        out.extend(args);
        out
    };
    // FORWARD jump to OUR chain: unique by chain name, no iface needed
    if chain == "FORWARD"
        && norm.last().map(|t| t == "WHITELIST").unwrap_or(false)
        && norm.windows(2).any(|w| w[0] == "-j")
    {
        return Some(d(norm[1..].to_vec()));
    }
    let iface_of = || -> Option<String> {
        let mut it = norm.iter();
        while let Some(a) = it.next() {
            if a == "-i" {
                return it.next().cloned();
            }
        }
        None
    };
    let iface = iface_of()?;
    if !ifaces.iter().any(|i| *i == iface) {
        return None; // not a tether iface: not ours
    }
    if has("--dport") && norm.iter().any(|n| n == "53") {
        // raw :53 shapes: NFLOG group token proves ownership; a bare
        // DROP (or REJECT) on dport 53 in the raw table on a tether
        // iface is ours — the raw table is pre-NAT (no REDIRECT/DNAT
        // targets there for other tools) and the :53 non-gateway drop
        // design is exclusively ours
        if has("--nflog-group") && norm.iter().any(|n| n == "1") {
            return Some(d(norm[1..].to_vec()));
        }
        if has("-j")
            && norm
                .last()
                .map(|t| t == "DROP" || t == "REJECT")
                .unwrap_or(false)
        {
            return Some(d(norm[1..].to_vec()));
        }
        // nat REDIRECT to OUR port: --to-ports 5353 (unique: only we bind)
        if norm
            .windows(2)
            .any(|w| w[0] == "--to-ports" && w[1] == port)
        {
            return Some(d(norm[1..].to_vec()));
        }
    }
    // INPUT legacy delivery shapes: our proxy port
    if chain == "INPUT" && has("--dport") && norm.iter().any(|n| n == port) {
        // DNAT-accept / subnet-accept / legacy proto-DROP for :5353
        return Some(d(norm[1..].to_vec()));
    }
    None
}

/// The full fail_open sweep: for each shared-chain snapshot, emit exact
/// -D argvs for marked lines (marker pass) and legacy-unique shapes
/// (legacy pass). Pure over the snapshots; the caller executes gated.
/// Snapshot chain_ref format: "<table>:<chain>" — the delete argv uses
/// the CHAIN from the line itself, the table prefix tells the caller
/// whether `-t` is needed.
pub fn build_fail_open_sweep(
    snapshots: &[(String, String)], // (table:chain, -S output)
    port: &str,
    ifaces: &[String],
) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    const CAP: usize = 64; // bound pathological duplication
    for (chain_ref, snap) in snapshots {
        let mut count = 0usize;
        for line in snap.lines() {
            if count >= CAP {
                break;
            }
            if !(line.starts_with("-A ") || line.starts_with("-I ")) {
                continue;
            }
            // The supervisor's guard jumps carry our marker (shared
            // ownership marker) but are NOT ours to remove: the
            // daemon-down posture (the INPUT baseline + the
            // confinement) must survive our teardown — the supervisor
            // reshapes the guard itself.
            if line_jumps_to_guard(line) {
                continue;
            }
            if line_is_marked(line) {
                let argv = sweep_delete_argv(line);
                out.push((chain_ref.clone(), argv));
                count += 1;
                continue;
            }
            if let Some(argv) = legacy_sweep_delete(line, port, ifaces) {
                out.push((chain_ref.clone(), argv));
                count += 1;
            }
        }
    }
    out
}

/// -D argv from an -S line: replace the leading -A/-I with -D (the rest
/// of the line IS the exact rule spec the kernel printed).
fn sweep_delete_argv(line: &str) -> Vec<String> {
    let mut argv: Vec<String> = line.split_whitespace().map(|s| s.to_string()).collect();
    argv[0] = "-D".to_string();
    argv
}

/// True when the -S line's `-j` target is one of the supervisor's
/// guard chains (see GUARD_CHAINS).
fn line_jumps_to_guard(line: &str) -> bool {
    let toks: Vec<&str> = line.split_whitespace().collect();
    for w in toks.windows(2) {
        if w[0] == "-j" && GUARD_CHAINS.contains(&w[1]) {
            return true;
        }
    }
    false
}

/// Flush-repair sweep: delete EVERY learned-pair rule in the WHITELIST
/// chain snapshot. Fired when an external flush (AFWall+) wiped the
/// baseline: learned-pair state in dns_seen_v4 and the kernel must both
/// reset so the next DNS answer re-learns cleanly (the watchdog's
/// -C-gated cycle restores everything else the flush killed).
///
/// Identification: MARKED lines (line_is_marked) carrying a pair shape
/// — multiport dports/sports with our allowed port lists, or the bare
/// icmp pair ACCEPT. The marker makes the delete provably-ours by
/// construction; the -D is built from the kernel-printed -S line
/// (sweep_delete_argv), so kernel normalization is a non-issue.
/// Legacy UNMARKED pair rules (pre-marker binary generations) are NOT
/// swept here: they are dead after a flush anyway (the flush removed
/// them) — a surviving copy would only matter with a partial loss,
/// which the bare-shape paths in the dedup/teardown sweeps still own.
/// Pure over the snapshot; the caller executes. Bounded by CAP.
pub fn build_pair_sweep(snapshot: &str) -> Vec<Vec<String>> {
    const CAP: usize = 4096;
    let mut out = Vec::new();
    for line in snapshot.lines() {
        if out.len() >= CAP {
            break;
        }
        if !(line.starts_with("-A ") || line.starts_with("-I ")) {
            continue;
        }
        if !line_is_marked(line) {
            continue;
        }
        if !is_pair_rule_line(line) {
            continue;
        }
        out.push(sweep_delete_argv(line));
    }
    out
}

/// Pair-shape test over a raw -S line (/32-tolerant). Marked pair
/// rules list back with the marker before the terminal `-j ACCEPT`
/// (validated live), so the same ends_with predicates as
/// whitelisted_chain_rule match without marker stripping.
fn is_pair_rule_line(line: &str) -> bool {
    let norm: String = line.split_whitespace().collect::<Vec<_>>().join(" ");
    let body = match norm.splitn(3, ' ').nth(2) {
        Some(b) => b.to_string(),
        None => return false,
    };
    let tcp = format!("--dports {}", ALLOWED_PORTS_TCP);
    let tcp_s = format!("--sports {}", ALLOWED_PORTS_TCP);
    let udp = format!("--dports {}", ALLOWED_PORTS_UDP);
    let udp_s = format!("--sports {}", ALLOWED_PORTS_UDP);
    // BOTH targets: current-generation pair rules jump to the
    // gen-bearing allow chain (CONNMARK_OK); legacy generations ended
    // in plain ACCEPT. Either shape is provably a pair rule (marked
    // already checked by the caller).
    let multiport_pair = body.contains("-m multiport")
        && (body.contains(&tcp)
            || body.contains(&tcp_s)
            || body.contains(&udp)
            || body.contains(&udp_s));
    if multiport_pair
        && (body.ends_with("-j ACCEPT") || body.ends_with(&format!("-j {}", CONNMARK_OK_CHAIN)))
    {
        return true;
    }
    if body.contains("-p icmp")
        && (body.ends_with("-j ACCEPT") || body.ends_with(&format!("-j {}", CONNMARK_OK_CHAIN)))
        && !has_foreign_match_module(&body)
    {
        return true;
    }
    false
}

#[cfg(test)]
mod afwall_return_tests {
    use super::afwall_uid0_return_present;

    #[test]
    fn matches_kernel_normalized_marked_shape() {
        // what the kernel lists back after our marked insert (module
        // order normalized: comment first, owner second)
        let snap = "-A afwall-wifi-postcustom -m comment --comment dnswhitelist -m owner --uid-owner 0 -j RETURN\n-A afwall-wifi-postcustom -m owner --uid-owner 1014 -j RETURN";
        assert!(afwall_uid0_return_present(snap));
    }

    #[test]
    fn matches_insert_order_shape() {
        let snap =
            "-A afwall-tether -m owner --uid-owner 0 -m comment --comment dnswhitelist -j RETURN";
        assert!(afwall_uid0_return_present(snap));
    }

    #[test]
    fn matches_unmarked_legacy_shape() {
        let snap = "-A afwall-wifi-lan -m owner --uid-owner 0 -j RETURN";
        assert!(afwall_uid0_return_present(snap));
    }

    #[test]
    fn rejects_afwall_own_proto_scoped_rules() {
        // AFWall's own uid-0 rules are proto-scoped (--sport 53 etc.):
        // they must NOT satisfy our dedup gate
        let snap = "-A afwall-wifi-tether -p udp -m owner --uid-owner 0 -m udp --sport 53 -j RETURN\n-A afwall-tether -m owner --uid-owner 9999 -j RETURN";
        assert!(!afwall_uid0_return_present(snap));
    }

    #[test]
    fn rejects_empty_and_foreign() {
        assert!(!afwall_uid0_return_present(""));
        assert!(!afwall_uid0_return_present(
            "-A afwall-x -m owner --uid-owner 1014 -j RETURN"
        ));
        // -j RETURN not terminal → not our shape
        assert!(!afwall_uid0_return_present(
            "-A afwall-x -m owner --uid-owner 0 -j RETURN -m comment --comment x"
        ));
    }

    #[test]
    fn rejects_uid_other_than_zero() {
        assert!(!afwall_uid0_return_present(
            "-A afwall-wifi-lan -m owner --uid-owner 1052 -j RETURN"
        ));
    }
}
