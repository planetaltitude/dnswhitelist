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

/// IPv6 is not supported for tethered clients: REJECT DNS/DoT egress
/// (kills hardcoded-v6 resolvers fast) and REJECT all forwarded v6 from
/// tether interfaces. Parity: build_ipv6_block_commands.
pub fn build_ipv6_block_commands(cfg: &Config) -> Vec<FamilyArgv> {
    let mut cmds = Vec::new();
    for iface in &cfg.tether_interfaces {
        // v6 egress: block DNS and DoT so hardcoded-v6 resolvers fail fast
        for (proto, port) in [("udp", "53"), ("tcp", "53"), ("tcp", "853"), ("udp", "853")] {
            cmds.push((
                "v6",
                v(&["-C", "OUTPUT", "-o", iface, "-p", proto, "--dport", port, "-j", "REJECT"]),
            ));
            cmds.push((
                "v6",
                v(&["-I", "OUTPUT", "1", "-o", iface, "-p", proto, "--dport", port, "-j", "REJECT"]),
            ));
        }
        // v6 forwarding: REJECT everything leaving a tether client via v6
        for proto in ["udp", "tcp", "icmp", "ipv6-icmp", "sctp"] {
            cmds.push(("v6", v(&["-C", "FORWARD", "-i", iface, "-p", proto, "-j", "REJECT"])));
            cmds.push(("v6", v(&["-I", "FORWARD", "1", "-i", iface, "-p", proto, "-j", "REJECT"])));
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
                v(&["-D", "OUTPUT", "-o", iface, "-p", proto, "--dport", port, "-j", "REJECT"]),
            ));
        }
        for proto in ["udp", "tcp", "icmp", "ipv6-icmp", "sctp"] {
            cmds.push(("v6", v(&["-D", "FORWARD", "-i", iface, "-p", proto, "-j", "REJECT"])));
        }
    }
    cmds
}

fn nflog_tail_args() -> Vec<String> {
    let mut t = v(&["-m", "limit", "--limit", NFLOG_RATE_LIMIT, "--limit-burst"]);
    t.push(NFLOG_RATE_BURST.to_string());
    t.extend(v(&["-j", "NFLOG", "--nflog-size"]));
    t
}

/// Tether-INPUT baseline. All rules insert at INPUT 1, so the LAST emitted
/// rule for an iface ends up topmost. Parity: build_inbound_baseline_commands.
pub fn build_inbound_baseline_commands(cfg: &Config) -> Vec<FamilyArgv> {
    let mut cmds = Vec::new();
    for iface in &cfg.tether_interfaces {
        for family in ["v4", "v6"] {
            cmds.push((family, v(&["-C", "INPUT", "-i", iface, "-j", "DROP"])));
            cmds.push((family, v(&["-I", "INPUT", "1", "-i", iface, "-j", "DROP"])));
            let mut nflog = vec!["-C".to_string(), "INPUT".into(), "-i".into(), iface.clone()];
            nflog.extend(nflog_tail_args());
            nflog.push(NFLOG_SNAPLEN.to_string());
            nflog.push("--nflog-group".into());
            nflog.push(NFLOG_GROUP.to_string());
            cmds.push((family, nflog));
            let mut nflog_i = vec!["-I".to_string(), "INPUT".into(), "1".into(), "-i".into(), iface.clone()];
            nflog_i.extend(nflog_tail_args());
            nflog_i.push(NFLOG_SNAPLEN.to_string());
            nflog_i.push("--nflog-group".into());
            nflog_i.push(NFLOG_GROUP.to_string());
            cmds.push((family, nflog_i));
        }
        cmds.push((
            "v4",
            v(&["-C", "INPUT", "-i", iface, "-p", "udp", "--sport", "68", "--dport", "67", "-j", "ACCEPT"]),
        ));
        cmds.push((
            "v4",
            v(&["-I", "INPUT", "1", "-i", iface, "-p", "udp", "--sport", "68", "--dport", "67", "-j", "ACCEPT"]),
        ));
    }
    cmds
}

/// Exact inverses of build_inbound_baseline_commands (+ legacy shapes).
pub fn build_inbound_baseline_teardown_commands(cfg: &Config) -> Vec<FamilyArgv> {
    let mut cmds = Vec::new();
    let port = cfg.proxy_listen_port.to_string();
    for iface in &cfg.tether_interfaces {
        for family in ["v4", "v6"] {
            cmds.push((family, v(&["-D", "INPUT", "-i", iface, "-j", "DROP"])));
            let mut nflog = vec!["-D".to_string(), "INPUT".into(), "-i".into(), iface.clone()];
            nflog.extend(nflog_tail_args());
            nflog.push(NFLOG_SNAPLEN.to_string());
            nflog.push("--nflog-group".into());
            nflog.push(NFLOG_GROUP.to_string());
            cmds.push((family, nflog));
        }
        cmds.push((
            "v4",
            v(&["-D", "INPUT", "-i", iface, "-p", "udp", "--sport", "68", "--dport", "67", "-j", "ACCEPT"]),
        ));
        for proto in ["udp", "tcp"] {
            for subnet in &cfg.tether_subnets {
                cmds.push((
                    "v4",
                    v(&["-D", "INPUT", "-i", iface, "-s", subnet, "-p", proto, "--dport", &port, "-j", "ACCEPT"]),
                ));
            }
        }
    }
    cmds
}

/// Conntrack-scoped ACCEPTs for the resolver port on tether interfaces —
/// the DELIVERY PATH for REDIRECTed traffic. Parity: build_input_rules.
pub fn build_input_rules(cfg: &Config) -> Vec<FamilyArgv> {
    let mut cmds = Vec::new();
    let port = cfg.proxy_listen_port.to_string();
    for iface in &cfg.tether_interfaces {
        for proto in ["udp", "tcp"] {
            cmds.push((
                "v4",
                v(&[
                    "-C", "INPUT", "-i", iface,
                    "-m", "conntrack", "--ctstate", "DNAT",
                    "-p", proto, "--dport", &port, "-j", "ACCEPT",
                ]),
            ));
            cmds.push((
                "v4",
                v(&[
                    "-I", "INPUT", "1", "-i", iface,
                    "-m", "conntrack", "--ctstate", "DNAT",
                    "-p", proto, "--dport", &port, "-j", "ACCEPT",
                ]),
            ));
        }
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
            let base = vec![
                "-i".to_string(), iface.clone(),
                "-p".to_string(), proto.to_string(),
                "--dport".to_string(), "53".to_string(),
                "!".to_string(), "-d".to_string(), gw.clone(),
            ];
            let mut nflog_c = vec!["-t".to_string(), "raw".into(), "-C".to_string(), "PREROUTING".into()];
            nflog_c.extend(base.clone());
            nflog_c.extend(nflog_tail_args());
            nflog_c.push(NFLOG_SNAPLEN.to_string());
            nflog_c.push("--nflog-group".into());
            nflog_c.push(NFLOG_GROUP.to_string());
            cmds.push(("v4", nflog_c));

            let mut nflog_i = vec!["-t".to_string(), "raw".into(), "-I".to_string(), "PREROUTING".into(), "1".into()];
            nflog_i.extend(base.clone());
            nflog_i.extend(nflog_tail_args());
            nflog_i.push(NFLOG_SNAPLEN.to_string());
            nflog_i.push("--nflog-group".into());
            nflog_i.push(NFLOG_GROUP.to_string());
            cmds.push(("v4", nflog_i));

            let mut drop_c = vec!["-t".to_string(), "raw".into(), "-C".to_string(), "PREROUTING".into()];
            drop_c.extend(base.clone());
            drop_c.push("-j".into());
            drop_c.push("DROP".into());
            cmds.push(("v4", drop_c));

            let mut drop_i = vec!["-t".to_string(), "raw".into(), "-I".to_string(), "PREROUTING".into(), "1".into()];
            drop_i.extend(base);
            drop_i.push("-j".into());
            drop_i.push("DROP".into());
            cmds.push(("v4", drop_i));
        }
    }
    cmds
}

/// Per-proto pair rules. Parity: build_pair_commands.
pub fn build_pair_commands(cfg: &Config, client_ip: &str, resolved_ip: &str) -> Vec<Vec<String>> {
    let chain = &cfg.whitelist_chain;
    let mut cmds = Vec::new();
    for spec in [
        vec!["-s", client_ip, "-d", resolved_ip, "-p", "tcp", "-m", "multiport", "--dports", ALLOWED_PORTS_TCP, "-j", "ACCEPT"],
        vec!["-s", resolved_ip, "-d", client_ip, "-p", "tcp", "-m", "multiport", "--sports", ALLOWED_PORTS_TCP, "-j", "ACCEPT"],
        vec!["-s", client_ip, "-d", resolved_ip, "-p", "udp", "-m", "multiport", "--dports", ALLOWED_PORTS_UDP, "-j", "ACCEPT"],
        vec!["-s", resolved_ip, "-d", client_ip, "-p", "udp", "-m", "multiport", "--sports", ALLOWED_PORTS_UDP, "-j", "ACCEPT"],
        vec!["-s", client_ip, "-d", resolved_ip, "-p", "icmp", "-j", "ACCEPT"],
        vec!["-s", resolved_ip, "-d", client_ip, "-p", "icmp", "-j", "ACCEPT"],
    ] {
        let mut cmd = vec!["-I".to_string(), chain.clone()];
        cmd.extend(spec.iter().map(|s| s.to_string()));
        cmds.push(cmd);
    }
    cmds
}

/// Permanent IP-whitelist rules for one network, scoped to one protocol.
/// Parity: build_ipset_commands.
pub fn build_ipset_commands(cfg: &Config, network: &str, proto: &str) -> Vec<Vec<String>> {
    let chain = &cfg.whitelist_chain;
    let ports = if proto == "tcp" { ALLOWED_PORTS_TCP } else { ALLOWED_PORTS_UDP };
    let mut cmds = Vec::new();
    for spec in [
        vec!["-s", network, "-p", proto, "-m", "multiport", "--dports", ports, "-j", "ACCEPT"],
        vec!["-p", proto, "-m", "multiport", "--sports", ports, "-d", network, "-j", "ACCEPT"],
    ] {
        let mut cmd = vec!["-I".to_string(), chain.clone()];
        cmd.extend(spec.iter().map(|s| s.to_string()));
        cmds.push(cmd);
    }
    cmds
}

/// REDIRECT rules per iface/proto (nat PREROUTING). Extracted from
/// build_iptables_commands' first loop for reuse by the position check.
pub fn redirect_spec(iface: &str, proto: &str, port: &str) -> Vec<String> {
    v(&[
        "-i", iface, "-p", proto, "--dport", "53",
        "-j", "REDIRECT", "--to-ports", port,
    ])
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
pub fn build_setup_stream_v6(cfg: &Config) -> String {
    let mut filter_ops: Vec<String> = Vec::new();
    let (in_chain, _, _) = chain_names();
    // v6 baseline rules live in the v6 WHITELIST_IN chain (same 4-chain
    // layout); the jump from INPUT comes first (position 1 = topmost)
    filter_ops.push(format!("-I INPUT 1 -j {}", in_chain));
    for (family, cmd) in build_inbound_baseline_commands(cfg) {
        if family != "v6" { continue; }
        let stripped: Vec<String> = cmd.iter().skip_while(|a| *a != "-C" && *a != "-I" && *a != "-A").cloned().collect();
        if let Some(line) = restore_op_line(&stripped) {
            let mut a: Vec<String> = line.split_whitespace().map(|s| s.to_string()).collect();
            a[0] = "-A".to_string();
            a[1] = in_chain.to_string();
            filter_ops.push(a.join(" "));
        }
    }
    for (family, cmd) in build_ipv6_block_commands(cfg) {
        if family != "v6" { continue; }
        let stripped: Vec<String> = cmd.iter().skip_while(|a| *a != "-C" && *a != "-I" && *a != "-A").cloned().collect();
        if let Some(line) = restore_op_line(&stripped) {
            let mut a: Vec<String> = line.split_whitespace().map(|s| s.to_string()).collect();
            a[0] = "-A".to_string();
            // v6 REJECTs stay inline in FORWARD (they guard against
            // hardcoded-v6 resolvers escaping via FORWARD, not INPUT)
            filter_ops.push(a.join(" "));
        }
    }
    restore_block("filter", &filter_ops)
}

/// Bring-up stream (v4): everything the per-call build_iptables_commands
/// would add, grouped by table for one atomic commit each. Precondition
/// (handled per-call by the caller): -N/-F of the whitelist chain.
pub fn build_setup_stream(cfg: &Config) -> String {
    let mut nat_ops: Vec<String> = Vec::new();
    let mut filter_ops: Vec<String> = Vec::new();
    let mut raw_ops: Vec<String> = Vec::new();
    let chain = &cfg.whitelist_chain;
    let (in_chain, nat_chain, raw_chain) = chain_names();
    let port = cfg.proxy_listen_port.to_string();

    for iface in &cfg.tether_interfaces {
        for proto in ["udp", "tcp"] {
            let spec = redirect_spec(iface, proto, &port);
            let mut a = vec!["-A".to_string(), nat_chain.into()];
            a.extend(spec);
            nat_ops.push(restore_op_line(&a).unwrap());
        }
    }
    if !nat_ops.is_empty() {
        // the jump lives in the SAME table as the chain it targets:
        // nat PREROUTING → WHITELIST_NAT (position 1, above vpnhotspot)
        nat_ops.push(format!("-I PREROUTING 1 -j {}", nat_chain));
    }
    filter_ops.push(format!("-I {} 1 -j {}", cfg.main_chain, chain));

    for (family, cmd) in build_resolver_destination_rules(cfg) {
        if family != "v4" { continue; }
        // strip the leading "-t raw" pair; target the RAW chain
        let stripped: Vec<String> = cmd.iter().skip_while(|a| *a != "-C" && *a != "-I" && *a != "-A").cloned().collect();
        if let Some(line) = restore_op_line(&stripped) {
            // force -A (the builder emits -C checks and -I 1 pairs)
            let mut a: Vec<String> = line.split_whitespace().map(|s| s.to_string()).collect();
            a[0] = "-A".to_string();
            a[1] = raw_chain.to_string();
            raw_ops.push(a.join(" "));
        }
    }
    if !raw_ops.is_empty() {
        // raw PREROUTING → WHITELIST_RAW (position 1, pre-conntrack)
        raw_ops.push(format!("-I PREROUTING 1 -j {}", raw_chain));
    }

    // INPUT-baseline rules live in the WHITELIST_IN chain. Append order
    // = final layout order: DNAT accepts FIRST (topmost — the delivery
    // path for redirected :5353), then DHCP accept, then NFLOG, DROP
    // last (bottom). (Getting this backwards = 166 packets dropped at
    // position 1 while the accepts below starve — Stage 5.)
    for iface in &cfg.tether_interfaces {
        let mut ops: Vec<String> = Vec::new();
        // :5353 DNAT delivery accepts (tcp, udp) — topmost
        for proto in ["tcp", "udp"] {
            ops.push(format!(
                "-A {} -i {} -m conntrack --ctstate DNAT -p {} --dport {} -j ACCEPT",
                in_chain, iface, proto, port
            ));
        }
        // DHCP accept
        ops.push(format!(
            "-A {} -i {} -p udp --sport 68 --dport 67 -j ACCEPT",
            in_chain, iface
        ));
        // NFLOG tap
        let mut nflog = vec!["-A".to_string(), in_chain.into(), "-i".into(), iface.clone()];
        nflog.extend(nflog_tail_args());
        nflog.push(NFLOG_SNAPLEN.to_string());
        nflog.push("--nflog-group".into());
        nflog.push(NFLOG_GROUP.to_string());
        ops.push(restore_op_line(&nflog).unwrap());
        // DROP last (bottom)
        let mut drop = vec!["-A".to_string(), in_chain.into(), "-i".into(), iface.clone(), "-j".into(), "DROP".into()];
        ops.push(restore_op_line(&drop).unwrap());
        filter_ops.extend(ops);
    }
    // INPUT jump (top of INPUT, above AFWall/foreign rules)
    filter_ops.push(format!("-I INPUT 1 -j {}", in_chain));
    for afwall_chain in &cfg.afwall_return_chains {
        filter_ops.push(format!("-I {} 1 -m owner --uid-owner 0 -j RETURN", afwall_chain));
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
    for rule in tail_rules() {
        let mut a = vec!["-A".to_string(), chain.clone()];
        a.extend(rule);
        filter_ops.push(restore_op_line(&a).unwrap());
    }

    let mut out = String::new();
    out.push_str(&restore_block("raw", &raw_ops));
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

pub fn build_teardown_flush_stream_nat(cfg: &Config) -> String {
    let (_, nat_chain, _) = chain_names();
    restore_block("nat", &[format!("-F {}", nat_chain)])
}

pub fn build_teardown_flush_stream_raw(cfg: &Config) -> String {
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
            vec!["-t".into(), self.table.into(), "-D".into(), self.chain.clone()]
        };
        d.extend(self.spec.iter().cloned());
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
            norm.iter().any(|n| n.strip_suffix("/32").unwrap_or(n) == tok)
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
                "-i".into(), iface.clone(),
                "-p".into(), proto.into(),
                "--dport".into(), "53".into(),
                "!".into(), "-d".into(), gw.clone(),
            ];
            nflog.extend(nflog_tail_args());
            nflog.push(NFLOG_SNAPLEN.to_string());
            nflog.push("--nflog-group".into());
            nflog.push(NFLOG_GROUP.to_string());
            // the live -S line drops --limit-burst (kernel normalization,
            // same class whitelisted_chain_rule tolerates) — matches()
            // only needs spec⊆line, so drop it from the spec too
            if let Some(pos) = nflog.iter().position(|t| t == "--limit-burst") {
                nflog.drain(pos..=pos + 1);
            }
            out.push(RuleSpec { table: "raw", chain: "PREROUTING".into(), spec: nflog });
            out.push(RuleSpec {
                table: "raw",
                chain: "PREROUTING".into(),
                spec: vec![
                    "-i".into(), iface.clone(),
                    "-p".into(), proto.into(),
                    "--dport".into(), "53".into(),
                    "!".into(), "-d".into(), gw.clone(),
                    "-j".into(), "DROP".into(),
                ],
            });
        }
    }
    // filter: FORWARD jump only. The FORWARD -i <iface> -j DROP rules
    // belong to vpnhotspot/AFWall (NOT ours — live -S shows 5x dupes we
    // never inserted); claiming them made our dedup/teardown delete
    // THEIR fail-close rules. INPUT iface DROPs ARE ours (below).
    out.push(RuleSpec {
        table: "filter",
        chain: cfg.main_chain.clone(),
        spec: vec!["-j".into(), cfg.whitelist_chain.clone()],
    });
    out
}

fn subnet_dns_rules(subnet: &str) -> Vec<Vec<String>> {
    vec![
        v(&["-s", subnet, "-d", subnet, "-p", "udp", "--dport", "53", "-j", "ACCEPT"]),
        v(&["-d", subnet, "-p", "udp", "--sport", "53", "-j", "ACCEPT"]),
    ]
}

fn dot_rules(subnet: &str) -> Vec<Vec<String>> {
    // DoT from hardcoded-IP resolvers rejected above the chain tail
    let mut out = Vec::new();
    for proto in ["tcp", "udp"] {
        let mut nflog = vec![
            "-s".to_string(), subnet.to_string(), "-p".to_string(), proto.to_string(),
            "--dport".to_string(), "853".to_string(),
        ];
        nflog.extend(nflog_tail_args());
        nflog.push(NFLOG_SNAPLEN.to_string());
        nflog.push("--nflog-group".into());
        nflog.push(NFLOG_GROUP.to_string());
        out.push(nflog);
        out.push(vec![
            "-s".to_string(), subnet.to_string(), "-p".to_string(), proto.to_string(),
            "--dport".to_string(), "853".to_string(), "-j".to_string(), "REJECT".to_string(),
        ]);
    }
    out
}

fn tail_rules() -> Vec<Vec<String>> {
    let conntrack = v(&["-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"]);
    let mut nflog = nflog_tail_args();
    nflog.push(NFLOG_SNAPLEN.to_string());
    nflog.push("--nflog-group".into());
    nflog.push(NFLOG_GROUP.to_string());
    vec![conntrack, nflog, v(&["-j", "REJECT"])]
}

/// All iptables invocations as (family, argv) tuples. Order matters.
/// Parity: build_iptables_commands.
pub fn build_iptables_commands(cfg: &Config) -> Vec<FamilyArgv> {
    let main_chain = &cfg.main_chain;
    let chain = &cfg.whitelist_chain;
    let mut cmds: Vec<FamilyArgv> = Vec::new();

    for iface in &cfg.tether_interfaces {
        for proto in ["udp", "tcp"] {
            let spec = redirect_spec(iface, proto, &cfg.proxy_listen_port.to_string());
            cmds.push(("v4", {
                let mut c = vec!["-t".to_string(), "nat".into(), "-C".to_string(), "PREROUTING".into()];
                c.extend(spec.clone());
                c
            }));
            cmds.push(("v4", {
                let mut c = vec!["-t".to_string(), "nat".into(), "-I".to_string(), "PREROUTING".into(), "1".into()];
                c.extend(spec);
                c
            }));
        }
    }

    cmds.push(("v4", v(&["-N", chain])));
    cmds.push(("v4", v(&["-F", chain])));
    cmds.push(("v4", v(&["-C", main_chain, "-j", chain])));
    cmds.push(("v4", v(&["-I", main_chain, "1", "-j", chain])));

    // Raw-table non-gateway DNS drops: emitted FIRST (pre-conntrack)
    cmds.extend(build_resolver_destination_rules(cfg));
    // Tether-INPUT baseline, then the :5353 delivery ACCEPTs
    cmds.extend(build_inbound_baseline_commands(cfg));
    cmds.extend(build_input_rules(cfg));

    // AFWall REJECTs uid-0 LAN egress; our RETURN rules re-assert
    for afwall_chain in &cfg.afwall_return_chains {
        cmds.push((
            "v4",
            v(&["-C", afwall_chain, "-m", "owner", "--uid-owner", "0", "-j", "RETURN"]),
        ));
        cmds.push((
            "v4",
            v(&["-I", afwall_chain, "1", "-m", "owner", "--uid-owner", "0", "-j", "RETURN"]),
        ));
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

    for rule in tail_rules() {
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
    cmds.extend(build_ipv6_block_commands(cfg));
    cmds
}

/// Shared-chain teardown. Parity: build_teardown_commands.
pub fn build_teardown_commands(cfg: &Config) -> Vec<FamilyArgv> {
    let mut cmds = Vec::new();
    for (idx, iface) in cfg.tether_interfaces.iter().enumerate() {
        for proto in ["udp", "tcp"] {
            let spec = redirect_spec(iface, proto, &cfg.proxy_listen_port.to_string());
            cmds.push(("v4", {
                let mut c = vec!["-t".to_string(), "nat".into(), "-D".to_string(), "PREROUTING".into()];
                c.extend(spec);
                c
            }));
        }
        // raw-table non-gateway DNS drops (NFLOG + DROP shapes)
        let gw = gateway_from_subnet(&cfg.tether_subnets[idx]);
        for proto in ["udp", "tcp"] {
            let base = vec![
                "-D".to_string(), "PREROUTING".into(),
                "-i".to_string(), iface.clone(),
                "-p".to_string(), proto.to_string(),
                "--dport".to_string(), "53".to_string(),
                "!".to_string(), "-d".to_string(), gw.clone(),
            ];
            let mut nflog = vec!["-t".to_string(), "raw".into()];
            nflog.extend(base.clone());
            nflog.extend(nflog_tail_args());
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
            v(&["-D", afwall_chain, "-m", "owner", "--uid-owner", "0", "-j", "RETURN"]),
        ));
    }
    // INPUT baseline teardown (+ legacy shapes)
    let port = cfg.proxy_listen_port.to_string();
    for iface in &cfg.tether_interfaces {
        for family in ["v4", "v6"] {
            cmds.push((family, v(&["-D", "INPUT", "-i", iface, "-j", "DROP"])));
            let mut nflog = vec!["-D".to_string(), "INPUT".into(), "-i".into(), iface.clone()];
            nflog.extend(nflog_tail_args());
            nflog.push(NFLOG_SNAPLEN.to_string());
            nflog.push("--nflog-group".into());
            nflog.push(NFLOG_GROUP.to_string());
            cmds.push((family, nflog));
        }
        cmds.push((
            "v4",
            v(&["-D", "INPUT", "-i", iface, "-p", "udp", "--sport", "68", "--dport", "67", "-j", "ACCEPT"]),
        ));
        for proto in ["udp", "tcp"] {
            cmds.push((
                "v4",
                v(&[
                    "-D", "INPUT", "-i", iface,
                    "-m", "conntrack", "--ctstate", "DNAT",
                    "-p", proto, "--dport", &port, "-j", "ACCEPT",
                ]),
            ));
            for subnet in &cfg.tether_subnets {
                cmds.push((
                    "v4",
                    v(&["-D", "INPUT", "-i", iface, "-s", subnet, "-p", proto, "--dport", &port, "-j", "ACCEPT"]),
                ));
            }
            cmds.push((
                "v4",
                v(&["-D", "INPUT", "-i", iface, "-p", proto, "--dport", &port, "-j", "DROP"]),
            ));
        }
    }
    cmds.extend(build_ipv6_teardown_commands(cfg));
    cmds
}

/// Return the operation token (-C/-I/-A/-D/-N/-F) from an iptables argv,
/// skipping leading -t table flags. Parity: _cmd_op.
pub fn cmd_op(cmd: &[String]) -> &'static str {
    for token in cmd {
        match token.as_str() {
            "-C" => return "-C",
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
        "-j LOG", "--log-prefix", "-j DNAT", "-j SNAT", "-j MARK", "-m mark", "-j RETURN",
    ] {
        if body.contains(foreign) {
            return false;
        }
    }
    let body = body
        .replace(" --reject-with icmp-port-unreachable", "")
        .replace("--ctstate RELATED,ESTABLISHED", "--ctstate ESTABLISHED,RELATED");
    if body == "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT" {
        return true;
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
        && (body.ends_with("-j REJECT")
            || (body.contains("-j NFLOG") && body.contains("-m limit")))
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
    // icmp pair rules
    if body.contains("-p icmp") && body.ends_with("-j ACCEPT") && !body.contains("-m") {
        return true;
    }
    false
}
