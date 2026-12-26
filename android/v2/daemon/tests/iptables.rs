//! Parity tests for iptables builders — transcribed from
//! android/test_daemon_logic.py IptablesCommandTests (+ IpSetTests shapes).

use dns_whitelist_daemon::executor::prerouting_dns_owner;
use dns_whitelist_daemon::iptables::forward_jump_owner;
use dns_whitelist_daemon::iptables::*;

fn make_cfg() -> Config {
    use std::str::FromStr;
    Config {
        tether_interfaces: vec!["wlan1".into(), "eth0".into()],
        all_tether_interfaces: vec!["wlan1".into(), "eth0".into()],
        tether_subnets: vec!["192.168.43.0/24".into(), "192.168.42.0/24".into()],
        subnets_explicit: false,
        proxy_listen_port: 5353,
        upstream_dns: std::net::SocketAddr::from_str("10.64.0.1:53").unwrap(),
        whitelist_chain: "WHITELIST".into(),
        main_chain: "FORWARD".into(),
        afwall_return_chains: vec![],
        handoff_dir: String::new(),
        state_dir: String::new(),
        max_entries: 500,
        rate_limit_qps: 25,
        rate_limit_burst: 10,
        max_tcp_clients: 32,
        teardown_policy: "fail_closed".to_string(),
        comment_mark: false,
        ap_isolate: true,
        start_at_boot: true,
        block_off_tunnel_dns: true,
        dnssec_validation: true,
    }
}

#[test]
fn test_setup_commands() {
    let cfg = make_cfg();
    let cmds = build_iptables_commands(&cfg);
    let joined: Vec<String> = cmds.iter().map(|(_, c)| c.join(" ")).collect();
    // nat REDIRECT for every interface/proto
    for iface in ["wlan1", "eth0"] {
        for proto in ["udp", "tcp"] {
            assert!(joined.contains(&format!(
                "-t nat -I PREROUTING 1 -i {iface} -p {proto} --dport 53 -j REDIRECT --to-ports 5353"
            )));
        }
    }
    // forward jump inserted at position 1
    assert!(joined.iter().any(|c| c == "-I FORWARD 1 -j WHITELIST"));
    // DoT rejected
    assert!(joined
        .iter()
        .any(|c| c == "-A WHITELIST -s 192.168.43.0/24 -p tcp --dport 853 -j REJECT"));
    assert!(joined
        .iter()
        .any(|c| c == "-A WHITELIST -s 192.168.42.0/24 -p udp --dport 853 -j REJECT"));
    // chain tail — NO conntrack copy in the per-call builder: the
    // marked fast-path is stream-only (position 1); its exact-shape -C
    // loses to kernel ctstate-order normalization → dupe per cycle.
    // Mid-run existence is the fast-path re-assert's job.
    assert!(!joined
        .iter()
        .any(|c| c.contains("ESTABLISHED,RELATED") && c.starts_with("-A WHITELIST")));
    // DISARMED tail (planes_armed=false): REJECT only — the NFLOG tail
    // tap + NFQUEUE handoff are REMOVED (dead on this kernel: no
    // NF_LOG_IPV4 backend; queue-create blocked), the TEE mirror is
    // tap-gated (absent when the planes aren't armed).
    assert!(!joined
        .iter()
        .any(|c| c.contains("-j NFLOG --nflog-prefix tail")));
    assert!(!joined.iter().any(|c| c.contains("-j NFQUEUE")));
    assert!(!joined.iter().any(|c| c.contains("-j TEE")));
    assert!(joined
        .iter()
        .any(|c| c == "-A WHITELIST -j REJECT --reject-with icmp-port-unreachable"));
}

#[test]
fn test_setup_commands_armed_tee_tail() {
    // ARMED (planes_armed=true): tail = [TEE (marked, limited)] →
    // [REJECT (terminal, in-chain — the vpnhotspot fail-open gap)]
    let mut cfg = make_cfg();
    cfg.comment_mark = true; // parity: the live daemon has xt_comment
    let cmds = build_iptables_commands_with_ipsets(&cfg, &Ipsets::empty(), true);
    let joined: Vec<String> = cmds.iter().map(|(_, c)| c.join(" ")).collect();
    let pos_tee = joined
        .iter()
        .position(|c| c.starts_with("-A WHITELIST") && c.contains("-j TEE"))
        .expect("armed tail must carry the TEE mirror rule");
    let pos_rej = joined
        .iter()
        .position(|c| {
            c.starts_with("-A WHITELIST")
                && c.contains("-j REJECT --reject-with icmp-port-unreachable")
        })
        .expect("armed tail must carry the terminal REJECT");
    assert!(pos_tee < pos_rej, "TEE must precede the in-chain REJECT");
    // no NFLOG tail tap, no NFQUEUE in the trimmed tail
    assert!(!joined
        .iter()
        .any(|c| c.contains("-j NFLOG --nflog-prefix tail")));
    assert!(!joined.iter().any(|c| c.contains("-j NFQUEUE")));
    // the TEE rule is marked + rate-limited (the mirror discipline)
    let tee = &joined[pos_tee];
    assert!(tee.contains("--comment dnswhitelist"), "marked: {tee}");
    assert!(tee.contains("--limit 30/min"), "rate-limited: {tee}");
    assert!(
        tee.contains("--gateway 127.0.0.1"),
        "loopback gateway: {tee}"
    );
}

#[test]
fn test_dot_blocks_nflog_logged() {
    let cfg = make_cfg();
    let tagged = build_iptables_commands(&cfg);
    let joined: Vec<String> = tagged.iter().map(|(_, c)| c.join(" ")).collect();
    for subnet in ["192.168.43.0/24", "192.168.42.0/24"] {
        for proto in ["tcp", "udp"] {
            let nflog = format!(
                "-A WHITELIST -s {subnet} -p {proto} --dport 853 -m limit --limit 30/min --limit-burst 30 -j NFLOG --nflog-prefix dot853 --nflog-size 512 --nflog-group 1"
            );
            let reject = format!("-A WHITELIST -s {subnet} -p {proto} --dport 853 -j REJECT");
            assert!(joined.contains(&nflog), "{}", nflog);
            assert!(joined.contains(&reject), "{}", reject);
            // NFLOG rule is appended before the REJECT (chain order)
            assert!(
                joined.iter().position(|c| *c == nflog).unwrap()
                    < joined.iter().position(|c| *c == reject).unwrap()
            );
        }
    }
    // idempotent: every -A has a matching -C check emitted first
    for (f, c) in &tagged {
        if c.len() > 2 && c[0] == "-A" && c[1] == "WHITELIST" && c.join(" ").contains("--dport 853")
        {
            let check = {
                let mut v = vec!["-C".to_string()];
                v.extend(c[1..].iter().cloned());
                v
            };
            assert!(tagged.iter().any(|(f2, c2)| *f2 == *f && *c2 == check));
        }
    }
}

#[test]
fn test_pair_commands() {
    // Pair rule shape; per-proto port lists (linux organization) — SSH (22)
    // is tcp-only, udp omits it.
    let cfg = make_cfg();
    let cmds = build_pair_commands(&cfg, "192.168.43.50", "1.2.3.4");
    let joined: Vec<String> = cmds.iter().map(|c| c.join(" ")).collect();
    // PAIR_INSERT_POSITION (2): every pair insert sits directly below
    // the conntrack fast-path rule at WHITELIST position 1
    assert!(joined.iter().any(|c| c == "-I WHITELIST 2 -s 192.168.43.50 -d 1.2.3.4 -p tcp -m multiport --dports 22,80,123,443,1025:65535 -j WHITELIST_OK"));
    assert!(joined.iter().any(|c| c == "-I WHITELIST 2 -s 1.2.3.4 -d 192.168.43.50 -p tcp -m multiport --sports 22,80,123,443,1025:65535 -j WHITELIST_OK"));
    assert!(joined.iter().any(|c| c == "-I WHITELIST 2 -s 192.168.43.50 -d 1.2.3.4 -p udp -m multiport --dports 123,443,1025:65535 -j WHITELIST_OK"));
    assert!(joined.iter().any(|c| c == "-I WHITELIST 2 -s 1.2.3.4 -d 192.168.43.50 -p udp -m multiport --sports 123,443,1025:65535 -j WHITELIST_OK"));
    assert!(joined
        .iter()
        .any(|c| c == "-I WHITELIST 2 -s 192.168.43.50 -d 1.2.3.4 -p icmp -j WHITELIST_OK"));
    assert!(joined
        .iter()
        .any(|c| c == "-I WHITELIST 2 -s 1.2.3.4 -d 192.168.43.50 -p icmp -j WHITELIST_OK"));
    // 6 iptables pair rules + the mangle mirror (the unshadowable layer)
    assert_eq!(cmds.len(), 7);
}

#[test]
fn test_ssh_port_in_pair_rules() {
    // 22/SSH must stay in the TCP pair list for whitelisted pairs.
    let cfg = make_cfg();
    let joined: Vec<String> = build_pair_commands(&cfg, "192.168.43.50", "1.2.3.4")
        .iter()
        .map(|c| c.join(" "))
        .collect();
    assert!(joined
        .iter()
        .any(|c| c.contains("--dports 22,") && c.contains("-p tcp")));
}

#[test]
fn test_no_ssh_in_udp_pair_rules() {
    let cfg = make_cfg();
    let joined: Vec<String> = build_pair_commands(&cfg, "192.168.43.50", "1.2.3.4")
        .iter()
        .map(|c| c.join(" "))
        .collect();
    let udp_specs: Vec<&String> = joined.iter().filter(|c| c.contains("-p udp")).collect();
    assert!(!udp_specs.is_empty());
    assert!(!udp_specs.iter().any(|c| c.contains("22,")));
}

#[test]
fn test_853_never_in_pair_rules() {
    // :853 (DoT) must stay out of whitelisted-pair ports.
    let cfg = make_cfg();
    let joined: Vec<String> = build_pair_commands(&cfg, "192.168.43.50", "1.2.3.4")
        .iter()
        .map(|c| c.join(" "))
        .collect();
    assert!(!joined.iter().any(|c| c.contains("853")));
}

#[test]
fn test_teardown_removes_redirect_and_jump() {
    let cfg = make_cfg();
    let cmds = build_teardown_commands(&cfg);
    let joined: Vec<String> = cmds.iter().map(|(_, c)| c.join(" ")).collect();
    assert!(joined.iter().any(
        |c| c == "-t nat -D PREROUTING -i wlan1 -p udp --dport 53 -j REDIRECT --to-ports 5353"
    ));
    assert!(joined.iter().any(|c| c == "-D FORWARD -j WHITELIST"));
}

#[test]
fn test_afwall_return_rules_emitted_when_configured() {
    let mut cfg = make_cfg();
    cfg.afwall_return_chains = vec!["afwall-wifi-lan".into(), "afwall-tether".into()];
    let joined: Vec<String> = build_iptables_commands(&cfg)
        .iter()
        .map(|(_, c)| c.join(" "))
        .collect();
    for chain in ["afwall-wifi-lan", "afwall-tether"] {
        // gate is now the -S snapshot sentinel + -I insert pair (the
        // exact -C lost to kernel module-order normalization → dupes)
        assert!(joined.iter().any(|c| c == &format!("-S {chain}")));
        assert!(joined
            .iter()
            .any(|c| c == &format!("-I {chain} 1 -m owner --uid-owner 0 -j RETURN")));
    }
    // snapshot precedes add (watchdog gating contract)
    let c_pos = joined
        .iter()
        .position(|c| c == "-S afwall-wifi-lan")
        .unwrap();
    let i_pos = joined
        .iter()
        .position(|c| c == "-I afwall-wifi-lan 1 -m owner --uid-owner 0 -j RETURN")
        .unwrap();
    assert!(c_pos < i_pos);
    let tjoined: Vec<String> = build_teardown_commands(&cfg)
        .iter()
        .map(|(_, c)| c.join(" "))
        .collect();
    assert!(tjoined
        .iter()
        .any(|c| c == "-D afwall-wifi-lan -m owner --uid-owner 0 -j RETURN"));
    assert!(tjoined
        .iter()
        .any(|c| c == "-D afwall-tether -m owner --uid-owner 0 -j RETURN"));
}

#[test]
fn test_afwall_return_rules_absent_by_default() {
    let cfg = make_cfg();
    let joined: Vec<String> = build_iptables_commands(&cfg)
        .iter()
        .map(|(_, c)| c.join(" "))
        .collect();
    assert!(!joined.iter().any(|c| c.contains("afwall")));
    let tjoined: Vec<String> = build_teardown_commands(&cfg)
        .iter()
        .map(|(_, c)| c.join(" "))
        .collect();
    assert!(!tjoined.iter().any(|c| c.contains("afwall")));
}

#[test]
fn test_cmd_op() {
    assert_eq!(cmd_op(&v(&["-t", "nat", "-C", "PREROUTING"])), "-C");
    assert_eq!(cmd_op(&v(&["-I", "INPUT", "1"])), "-I");
    assert_eq!(cmd_op(&v(&["-N", "WHITELIST"])), "-N");
    assert_eq!(cmd_op(&v(&["-j", "DROP"])), "?");
}

fn v(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| s.to_string()).collect()
}

// --- ipset shapes (IpSetTests) ---

#[test]
fn test_ipset_commands_proto_scoped() {
    // A tcp-file entry never creates udp rules (linux organization).
    let cfg = make_cfg();
    let tcp_cmds: Vec<String> = build_ipset_commands(&cfg, "192.0.2.0/24", "tcp")
        .iter()
        .map(|c| c.join(" "))
        .collect();
    let udp_cmds: Vec<String> = build_ipset_commands(&cfg, "192.0.2.0/24", "udp")
        .iter()
        .map(|c| c.join(" "))
        .collect();
    assert!(tcp_cmds
        .iter()
        .any(|c| c.contains("-p tcp") && c.contains("22,80,123,443,1025:65535")));
    assert!(udp_cmds
        .iter()
        .any(|c| c.contains("-p udp") && c.contains("123,443,1025:65535")));
    assert!(!tcp_cmds.iter().any(|c| c.contains("-p udp")));
    assert!(!udp_cmds.iter().any(|c| c.contains("-p tcp")));
}

#[test]
fn test_ipset_commands_cidr() {
    let cfg = make_cfg();
    let cmds: Vec<String> = build_ipset_commands(&cfg, "198.51.100.0/24", "tcp")
        .iter()
        .map(|c| c.join(" "))
        .collect();
    assert!(cmds.iter().any(|c| c.contains("-s 198.51.100.0/24")));
    assert!(cmds.iter().any(|c| c.contains("-d 198.51.100.0/24")));
}

// --- static grant wiring (load_signed_state -> rules) ---

#[test]
fn test_ipset_reassert_pairs_in_full_command_list() {
    // build_iptables_commands_with_ipsets appends a -C + -I 2 pair per
    // rule: -I 2 (not 1) keeps the conntrack fast-path at position 1;
    // the -C gating means the watchdog cycle inserts only missing rules.
    let cfg = make_cfg();
    let mut ipsets = Ipsets::empty();
    ipsets.tcp.insert("198.51.100.0/24".to_string());
    ipsets.udp.insert("192.0.2.10/32".to_string());
    let cmds = build_iptables_commands_with_ipsets(&cfg, &ipsets, false);
    let joined: Vec<String> = cmds.iter().map(|(_, c)| c.join(" ")).collect();

    // tcp net: both directions, gated + inserted at position 2
    assert!(joined.iter().any(|c| c == "-C WHITELIST -s 198.51.100.0/24 -p tcp -m multiport --dports 22,80,123,443,1025:65535 -j WHITELIST_OK"));
    assert!(joined.iter().any(|c| c == "-I WHITELIST 2 -s 198.51.100.0/24 -p tcp -m multiport --dports 22,80,123,443,1025:65535 -j WHITELIST_OK"));
    assert!(joined.iter().any(|c| c == "-C WHITELIST -p tcp -m multiport --sports 22,80,123,443,1025:65535 -d 198.51.100.0/24 -j WHITELIST_OK"));
    // udp net: proto-scoped port list
    assert!(joined.iter().any(|c| c == "-I WHITELIST 2 -p udp -m multiport --sports 123,443,1025:65535 -d 192.0.2.10/32 -j WHITELIST_OK"));
    // no cross-proto leakage
    assert!(!joined
        .iter()
        .any(|c| c.contains("-s 198.51.100.0/24") && c.contains("-p udp")));
    // empty sets -> no ipset ops at all (multiport ACCEPT ops in the
    // WHITELIST chain are exclusively the static grants)
    let none = build_iptables_commands_with_ipsets(&cfg, &Ipsets::empty(), false);
    let ipset_ops: Vec<&Vec<String>> = none
        .iter()
        .filter(|(_, c)| {
            c.len() > 2
                && c[1] == "WHITELIST"
                && c.contains(&"multiport".to_string())
                && c.contains(&"-j".to_string())
        })
        .map(|(_, c)| c)
        .collect();
    assert!(ipset_ops.is_empty(), "empty ipsets must emit no grant ops");
}

#[test]
fn test_setup_stream_places_ipset_accepts_above_tail() {
    // Stream append order = final chain layout: fastpath FIRST, then the
    // static grants, then subnet rules, then the tail (an ipset ACCEPT
    // appended after the tail REJECT would be a dead rule).
    let cfg = make_cfg();
    let mut ipsets = Ipsets::empty();
    ipsets.tcp.insert("198.51.100.0/24".to_string());
    let stream = build_setup_stream_with_ipsets(&cfg, &ipsets, false);
    let lines: Vec<&str> = stream.lines().collect();
    let fastpath = lines
        .iter()
        .position(|l| {
            l.contains("WHITELIST") && l.contains("conntrack") && l.contains("ESTABLISHED,RELATED")
        })
        .expect("fastpath line");
    let grant = lines
        .iter()
        .position(|l| l.contains("-A WHITELIST -s 198.51.100.0/24 -p tcp -m multiport --dports"))
        .expect("grant line");
    let tail_reject = lines
        .iter()
        .position(|l| l.contains("-A WHITELIST") && l.ends_with("-j REJECT"))
        .expect("tail reject");
    let subnet = lines
        .iter()
        .position(|l| l.contains("-A WHITELIST") && l.contains("-s 192.168.43.0/24"))
        .expect("subnet rule");
    assert!(grant > fastpath, "grants below the fastpath");
    assert!(
        grant < subnet && grant < tail_reject,
        "grants above subnet + tail rules"
    );
    // empty sets -> stream byte-identical to the wrapper
    assert_eq!(
        build_setup_stream(&cfg),
        build_setup_stream_with_ipsets(&cfg, &Ipsets::empty(), false)
    );
}

// --- raw-table drops (RawTableDropTests in test_daemon_security.py) ---

#[test]
fn test_raw_table_drops_shape() {
    let cfg = make_cfg();
    let cmds = build_resolver_destination_rules(&cfg);
    let joined: Vec<String> = cmds.iter().map(|(_, c)| c.join(" ")).collect();
    for (iface, subnet) in cfg.tether_interfaces.iter().zip(cfg.tether_subnets.iter()) {
        let gw = subnet.split('/').next().unwrap();
        for proto in ["udp", "tcp"] {
            assert!(joined.iter().any(|c| c
                == &format!(
                    "-t raw -I PREROUTING 1 -i {iface} -p {proto} --dport 53 ! -d {gw} -j DROP"
                )));
            assert!(joined.iter().any(|c| c
                == &format!(
                    "-t raw -C PREROUTING -i {iface} -p {proto} --dport 53 ! -d {gw} -j DROP"
                )));
        }
    }
}

// --- baseline ordering (INPUT stack: DHCP > NFLOG > DROP) ---

#[test]
fn test_baseline_insertion_order() {
    let cfg = make_cfg();
    let cmds = build_inbound_baseline_commands(&cfg);
    let joined: Vec<String> = cmds.iter().map(|(_, c)| c.join(" ")).collect();
    // per iface the DROP is emitted first, NFLOG second, DHCP last — so at
    // -I 1 the final stack is DHCP > NFLOG > DROP
    let drop_pos = joined
        .iter()
        .position(|c| c == "-I INPUT 1 -i wlan1 -j DROP")
        .unwrap();
    let nflog_pos = joined
        .iter()
        .position(|c| c.starts_with("-I INPUT 1 -i wlan1 -m limit"))
        .unwrap();
    let dhcp_pos = joined
        .iter()
        .position(|c| c == "-I INPUT 1 -i wlan1 -p udp --sport 68 --dport 67 -j ACCEPT")
        .unwrap();
    assert!(drop_pos < nflog_pos && nflog_pos < dhcp_pos);
}

// --- v6 block/teardown symmetry ---

#[test]
fn test_ipv6_block_and_teardown_symmetric() {
    let cfg = make_cfg();
    let block: Vec<String> = build_ipv6_block_commands(
        &cfg,
        &dns_whitelist_daemon::config::V6Plane { ifaces: vec![] },
    )
    .iter()
    .filter(|(f, _)| *f == "v6")
    .map(|(_, c)| c.join(" "))
    .collect();
    let teardown: Vec<String> = build_ipv6_teardown_commands(&cfg)
        .iter()
        .filter(|(f, _)| *f == "v6")
        .map(|(_, c)| {
            let mut c = c.clone();
            c[0] = "-I".to_string(); // -D -> -I for shape comparison
            if c.len() > 2 && c[2] == "1" {
                c.remove(2);
                c.remove(1);
            }
            c.join(" ")
        })
        .collect();
    for t in &teardown {
        // each teardown -D shape has a matching -C/-I add shape
        let t_norm = t
            .replace("-I OUTPUT ", "-C OUTPUT ")
            .replace("-I FORWARD ", "-C FORWARD ");
        assert!(
            block
                .iter()
                .any(|b| *b == t_norm || b.contains(&t_norm[3..])),
            "{}",
            t
        );
    }
}

// === Atomic restore-stream tests (Stage 5 redesign) ===

#[test]
fn test_restore_block_shape() {
    let b = restore_block("nat", &["-A PREROUTING -i eth0".to_string()]);
    assert_eq!(b, "*nat\n-A PREROUTING -i eth0\nCOMMIT\n");
}

#[test]
fn test_restore_op_line_strips_table_and_position() {
    // per-call argv: ["-t","nat","-I","PREROUTING","1","-i","eth0",...]
    let argv: Vec<String> = [
        "-t",
        "nat",
        "-I",
        "PREROUTING",
        "1",
        "-i",
        "eth0",
        "-p",
        "udp",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    // restore_op_line takes the argv WITHOUT the -t pair (caller strips)
    let stripped: Vec<String> = argv.iter().skip(2).cloned().collect();
    let line = restore_op_line(&stripped).unwrap();
    assert_eq!(line, "-I PREROUTING -i eth0 -p udp");
    // a position-less -I keeps everything
    let no_pos: Vec<String> = ["-I", "PREROUTING", "-i", "eth0"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(restore_op_line(&no_pos).unwrap(), "-I PREROUTING -i eth0");
    // unsupported ops rejected
    let bad: Vec<String> = ["-Z", "FOO"].iter().map(|s| s.to_string()).collect();
    assert!(restore_op_line(&bad).is_none());
}

#[test]
fn test_setup_stream_tables_and_contents() {
    let cfg = make_cfg();
    let stream = build_setup_stream(&cfg);
    // four table blocks, each ending with COMMIT (raw, mangle, nat, filter)
    assert!(stream.starts_with("*raw\n"));
    assert!(stream.contains("*mangle\n"));
    assert!(stream.contains("*nat\n"));
    assert!(stream.contains("*filter\n"));
    assert_eq!(stream.matches("COMMIT").count(), 4);
    // nat block: REDIRECTs target WHITELIST_NAT (the dedicated chain)
    assert!(
        stream.contains("-A WHITELIST_NAT -i eth0 -p udp --dport 53 -j REDIRECT --to-ports 5353")
    );
    // filter block: both jumps (FORWARD→WHITELIST, INPUT→WHITELIST_IN)
    assert!(stream.contains("-I FORWARD 1 -j WHITELIST"));
    assert!(stream.contains("-I INPUT 1 -j WHITELIST_IN"));
    // chain tail REJECT stays in the whitelist chain
    assert!(stream.contains("-A WHITELIST -j REJECT"));
    // INPUT-baseline rules live in WHITELIST_IN with the fixed ordering
    assert!(stream.contains("-A WHITELIST_IN -i wlan1 -j DROP"));
    assert!(stream.contains("-A WHITELIST_IN -i wlan1 -p udp --sport 68 --dport 67 -j ACCEPT"));
    assert!(stream.contains(
        "-A WHITELIST_IN -i wlan1 -m conntrack --ctstate DNAT -p tcp --dport 5353 -j ACCEPT"
    ));
    // ordering invariant inside WHITELIST_IN: DROP < DHCP < DNAT (append
    // order = final layout order)
    let in_lines: Vec<usize> = stream
        .lines()
        .enumerate()
        .filter(|(_, l)| l.starts_with("-A WHITELIST_IN -i eth0"))
        .map(|(i, _)| i)
        .collect();
    let find = |pred: &dyn Fn(&&str) -> bool| {
        in_lines
            .iter()
            .position(|i| pred(&stream.lines().nth(*i).unwrap()))
            .unwrap()
    };
    let drop_i = find(&|l: &&str| l.contains("-j DROP"));
    let dhcp_i = find(&|l: &&str| l.contains("--sport 68"));
    let dnat_i = find(&|l: &&str| l.contains("DNAT"));
    assert!(dnat_i < dhcp_i && dhcp_i < drop_i);
    // raw block: :53 DROP fail-closed shapes target WHITELIST_RAW
    assert!(
        stream.contains("-A WHITELIST_RAW -i wlan1 -p udp --dport 53 ! -d 192.168.43.0 -j DROP")
    );
    // no -X/-C lines in a restore stream (unsupported). The gen-bearing
    // allow chain's -N rides the stream (init's -N/-F precondition ops
    // cannot cover it — WHITELIST_OK is stream-created; the kernel
    // tolerates the duplicate -N with an ignorable failure, executor's
    // run_restore gates per-line)
    assert!(!stream.contains("-X "));
    assert!(!stream.contains("-C "));
}

#[test]
fn test_teardown_flush_stream() {
    let cfg = make_cfg();
    let s = build_teardown_flush_stream(&cfg, "fail_open");
    // filter commit flushes BOTH filter chains atomically
    assert_eq!(s, "*filter\n-F WHITELIST\n-F WHITELIST_IN\nCOMMIT\n");
}

#[test]
fn test_delete_argv_shape() {
    let spec = vec!["-j".to_string(), "WHITELIST".to_string()];
    assert_eq!(
        delete_argv(&spec),
        vec!["-D".to_string(), "-j".to_string(), "WHITELIST".to_string()]
    );
}

// === RuleSpec sweep tests (Stage 5 thrash fixes) ===

#[test]
fn test_delete_argv_carries_table_and_chain() {
    let cfg = make_cfg();
    let specs = owned_rule_specs(&cfg);
    // nat REDIRECT: -t nat -D PREROUTING <spec>
    let nat = specs.iter().find(|s| s.table == "nat").unwrap();
    let d = nat.delete_argv();
    assert_eq!(
        d[..4],
        [
            "-t".to_string(),
            "nat".to_string(),
            "-D".to_string(),
            "PREROUTING".to_string()
        ]
    );
    assert!(d.contains(&"--dport".to_string()) && d.contains(&"53".to_string()));
    // filter FORWARD jump: -D FORWARD -j WHITELIST (no -t for filter)
    let jump = specs
        .iter()
        .find(|s| s.table == "filter" && s.spec == vec!["-j".to_string(), "WHITELIST".to_string()])
        .unwrap();
    assert_eq!(
        jump.delete_argv(),
        vec![
            "-D".to_string(),
            "FORWARD".to_string(),
            "-j".to_string(),
            "WHITELIST".to_string()
        ]
    );
}

#[test]
fn test_owned_specs_cover_all_shapes() {
    let cfg = make_cfg();
    let specs = owned_rule_specs(&cfg);
    // 2 ifaces × 2 protos = 4 nat REDIRECTs (+ the PREROUTING→WHITELIST_NAT jump)
    assert_eq!(specs.iter().filter(|s| s.table == "nat").count(), 5);
    // 2 ifaces × 2 protos × (NFLOG + DROP) = 8 raw shapes (+ the raw jump)
    assert_eq!(specs.iter().filter(|s| s.table == "raw").count(), 9);
    // filter: FORWARD + INPUT jumps + 2 AP-isolate guards (2 ifaces)
    assert_eq!(specs.iter().filter(|s| s.table == "filter").count(), 4);
    // chain always present (the thrash bug: chainless -D)
    for s in &specs {
        assert!(!s.chain.is_empty(), "{}", s.chain);
        assert_eq!(
            s.delete_argv()[if s.table == "filter" { 1 } else { 3 }],
            s.chain
        );
    }
}

#[test]
fn test_spec_matches_normalized_line() {
    let cfg = make_cfg();
    let jump = owned_rule_specs(&cfg)
        .into_iter()
        .find(|s| s.table == "filter")
        .unwrap();
    // real -S output shape (extra kernel normalization tolerated)
    assert!(jump.matches("-A FORWARD -j WHITELIST"));
    assert!(jump.matches("-A FORWARD  -j WHITELIST  extra"));
    assert!(!jump.matches("-A FORWARD -j vpnhotspot_fwd"));
    assert!(!jump.matches("-A INPUT -j WHITELIST")); // wrong chain content
}

#[test]
fn test_raw_drop_spec_matches_live_shape() {
    let cfg = make_cfg();
    let raw_drop = owned_rule_specs(&cfg)
        .into_iter()
        .find(|s| s.table == "raw" && s.spec.ends_with(&["-j".to_string(), "DROP".to_string()]))
        .unwrap();
    // the LIVE on-device -S shape: kernel normalizes host addresses with
    // a /32 suffix (observed live) — matches() must tolerate it
    let live = "-A PREROUTING ! -d 192.168.43.0/32 -i wlan1 -p udp -m udp --dport 53 -j DROP";
    assert!(raw_drop.matches(live));
}

// === INPUT-baseline ordering invariant (Stage 5 tether regression) ===

#[test]
fn test_stream_input_ordering_matches_stacked_layout() {
    let cfg = make_cfg();
    let stream = build_setup_stream(&cfg);
    let filter: Vec<&str> = stream
        .lines()
        .skip_while(|l| *l != "*filter")
        .skip(1)
        .take_while(|l| *l != "COMMIT")
        .collect();
    // Per-call -I-1 stacking ends with, top→bottom globally:
    //   e0-tcp-DNAT, e0-udp-DNAT, w1-tcp-DNAT, w1-udp-DNAT,
    //   e0-DHCP, w1-DHCP, e0-NFLOG, w1-NFLOG, e0-DROP, w1-DROP
    // The -A stream must reproduce that via reversed-emission append.
    // Per-iface invariant: append order = final layout order —
    // DNAT < DHCP < NFLOG < DROP (delivery accepts TOPMOST, DROP last).
    // Getting this backwards = packets dropped at position 1 while the
    // accepts below starve (Stage 5).
    for iface in ["wlan1", "eth0"] {
        let lines: Vec<usize> = filter
            .iter()
            .enumerate()
            .filter(|(_, l)| l.contains(&format!("-i {} ", iface)))
            .map(|(i, _)| i)
            .collect();
        assert!(lines.len() >= 4, "iface {} lines: {:?}", iface, lines.len());
        let find = |pred: &dyn Fn(&&str) -> bool| {
            lines
                .iter()
                .position(|i| pred(&filter[*i]))
                .unwrap_or_else(|| panic!("iface {} missing rule", iface))
        };
        let drop_i = find(&|l: &&str| l.contains("-j DROP"));
        let dhcp_i = find(&|l: &&str| l.contains("--sport 68"));
        let dnat_i = find(&|l: &&str| l.contains("--ctstate DNAT"));
        assert!(
            dnat_i < dhcp_i && dhcp_i < drop_i,
            "iface {} append order: dnat {} dhcp {} drop {}",
            iface,
            dnat_i,
            dhcp_i,
            drop_i
        );
    }
    // FORWARD jump exists exactly once (iface DROPs in FORWARD are
    // vpnhotspot/AFWall's — not in our stream)
    assert_eq!(
        filter
            .iter()
            .filter(|l| l.contains("-I FORWARD 1 -j WHITELIST"))
            .count(),
        1,
    );
    assert!(
        !filter
            .iter()
            .any(|l| l.contains("-A FORWARD -i ") && l.contains("-j DROP")),
        "stream must not emit FORWARD iface DROPs (foreign rules)",
    );
}

// === Stale-gateway raw :53 sweep (Stage 5 renumber fix) ===

/// The gateway-token extraction is a pure helper in daemon_loop; test
/// the matching decision through RuleSpec.matches against live shapes.
#[test]
fn test_raw_shape_gateway_extraction_parity() {
    let cfg = make_cfg();
    // live-gateway shape (current subnet 192.168.43.0/24 → gw .33)
    let live = "-A PREROUTING ! -d 192.168.43.0/32 -i wlan1 -p udp -m udp --dport 53 -j DROP";
    let stale = "-A PREROUTING ! -d 10.231.221.198/32 -i eth0 -p udp -m udp --dport 53 -j DROP";
    let raw_specs = owned_rule_specs(&cfg)
        .into_iter()
        .filter(|s| s.table == "raw")
        .collect::<Vec<_>>();
    // the current-generation raw spec matches the live-gateway line...
    assert!(
        raw_specs.iter().any(|s| s.matches(live)),
        "current gw shape must be recognized"
    );
    // ...and NOT the stale-gateway line (different -d)
    assert!(
        !raw_specs.iter().any(|s| s.matches(stale)),
        "stale-gw line must not match current-gw spec"
    );
    // the stale shape's gateway is NOT any live gateway
    let live_gws: Vec<String> = cfg
        .tether_subnets
        .iter()
        .map(|s| dns_whitelist_daemon::grammar::gateway_from_subnet(s))
        .collect();
    assert!(!live_gws.contains(&"10.231.221.198".to_string()));
    assert!(live_gws.contains(&"192.168.43.0".to_string()));
}

// === TEARDOWN_POLICY 3-mode tests (fail-closed / fail-open / keep-alive) ===

#[test]
fn flush_stream_fail_closed_keeps_reject_tail() {
    let cfg = make_cfg();
    let s = build_teardown_flush_stream(&cfg, "fail_closed");
    assert!(s.contains("-F WHITELIST"));
    assert!(s.contains("-A WHITELIST -j REJECT --reject-with icmp-port-unreachable"));
    // fail_open: no tail re-add (chain goes away entirely)
    let open = build_teardown_flush_stream(&cfg, "fail_open");
    assert!(!open.contains("-A WHITELIST"));
}

// === NFLOG rate bump (5/min -> 30/min) ===

#[test]
fn nflog_rules_carry_the_new_rate() {
    let cfg = make_cfg();
    let stream = build_setup_stream(&cfg);
    assert!(stream.contains("--limit 30/min --limit-burst 30"));
    assert!(!stream.contains("--limit 5/min"));
}

#[test]
fn legacy_5min_nflog_shape_still_recognized() {
    let cfg = make_cfg();
    // a rule inserted before the bump (kernel-normalized form) must be
    // recognized as ours so dedup/teardown sweeps still find it
    for legacy in [
        "-A WHITELIST -m limit --limit 5/min --limit-burst 5 -j NFLOG --nflog-group 1 --nflog-size 512",
        "-A WHITELIST -m limit --limit 5/min -j NFLOG --nflog-group 1",
    ] {
        assert!(whitelisted_chain_rule(legacy, &cfg), "{}", legacy);
    }
    // the new shape must be recognized too
    assert!(whitelisted_chain_rule(
        "-A WHITELIST -m limit --limit 30/min --limit-burst 30 -j NFLOG --nflog-group 1 --nflog-size 512",
        &cfg,
    ));
    // foreign NFLOG (different group) still rejected
    assert!(!whitelisted_chain_rule(
        "-A WHITELIST -m limit --limit 30/min --limit-burst 30 -j NFLOG --nflog-group 7",
        &cfg,
    ));
}

// === fail_open legacy sweep (ownership-marker based) ===

#[test]
fn marked_lines_swept_exactly() {
    let port = "5353";
    let ifaces = vec!["wlan1".to_string()];
    let snapshots = vec![(
        "raw:PREROUTING".to_string(),
        // marked current-generation rule + a foreign rule
        "-A PREROUTING -i wlan1 -p udp --dport 53 ! -d 10.0.0.1 -j DROP -m comment --comment dnswhitelist\n\
         -A PREROUTING -j idletimer_raw_PREROUTING\n".to_string(),
    )];
    let out = build_fail_open_sweep(&snapshots, port, &ifaces);
    assert_eq!(out.len(), 1, "only the marked line swept: {:?}", out);
    assert_eq!(
        out[0].1,
        vec![
            "-D",
            "PREROUTING",
            "-i",
            "wlan1",
            "-p",
            "udp",
            "--dport",
            "53",
            "!",
            "-d",
            "10.0.0.1",
            "-j",
            "DROP",
            "-m",
            "comment",
            "--comment",
            "dnswhitelist"
        ]
    );
}

#[test]
fn legacy_shapes_swept_by_unique_tokens() {
    let port = "5353";
    let ifaces = vec!["eth0".to_string()];
    let snapshots = vec![
        ("raw:PREROUTING".to_string(),
         "-A PREROUTING -i eth0 -p udp --dport 53 ! -d 10.75.238.144 -j DROP\n\
          -A PREROUTING -i eth0 -p tcp --dport 53 ! -d 10.75.238.144 -m limit --limit 5/min -j NFLOG --nflog-group 1 --nflog-size 512\n".to_string()),
        ("nat:PREROUTING".to_string(),
         "-A PREROUTING -i eth0 -p udp -m udp --dport 53 -j REDIRECT --to-ports 5353\n\
          -A PREROUTING -i eth0 -s 10.0.0.5 -j DNAT --to-destination 1.2.3.4\n".to_string()),
        ("filter:FORWARD".to_string(),
         "-A FORWARD -j WHITELIST\n\
          -A FORWARD -i eth0 -j vpnhotspot_fwd\n".to_string()),
        ("filter:INPUT".to_string(),
         "-A INPUT -i eth0 -m conntrack --ctstate DNAT -p udp --dport 5353 -j ACCEPT\n\
          -A INPUT -i eth0 -j DROP\n".to_string()),
    ];
    let out = build_fail_open_sweep(&snapshots, port, &ifaces);
    let joined: Vec<String> = out.iter().map(|(_, a)| a.join(" ")).collect();
    // raw DROP swept (dport 53 + tether iface)
    assert!(
        joined.iter().any(
            |c| c.contains("-D PREROUTING -i eth0 -p udp --dport 53") && c.ends_with("-j DROP")
        ),
        "{:?}",
        joined
    );
    // raw NFLOG swept (nflog-group 1)
    assert!(
        joined.iter().any(|c| c.contains("--nflog-group 1")),
        "{:?}",
        joined
    );
    // nat REDIRECT to OUR port swept
    assert!(
        joined
            .iter()
            .any(|c| c.contains("REDIRECT --to-ports 5353")),
        "{:?}",
        joined
    );
    // FORWARD jump to OUR chain swept
    assert!(
        joined.iter().any(|c| c == "-D FORWARD -j WHITELIST"),
        "{:?}",
        joined
    );
    // INPUT :5353 delivery shape swept
    assert!(
        joined.iter().any(|c| c.contains("--dport 5353")),
        "{:?}",
        joined
    );
    // NOT swept: foreign DNAT target, foreign FORWARD jump, bare INPUT DROP
    // (--ctstate DNAT is a MATCH condition on our delivery rule — fine;
    // only `-j DNAT` as a TARGET is foreign)
    assert!(
        !joined.iter().any(|c| c.contains("-j DNAT")),
        "{:?}",
        joined
    );
    assert!(
        !joined.iter().any(|c| c.contains("vpnhotspot")),
        "{:?}",
        joined
    );
    assert!(
        !joined.iter().any(|c| c == "-D INPUT -i eth0 -j DROP"),
        "{:?}",
        joined
    );
    assert_eq!(out.len(), 5, "{:?}", joined);
}

#[test]
fn sweep_ignores_non_tether_ifaces() {
    let port = "5353";
    let ifaces = vec!["wlan1".to_string()];
    let snapshots = vec![(
        "raw:PREROUTING".to_string(),
        "-A PREROUTING -i rmnet0 -p udp --dport 53 -j DROP\n".to_string(),
    )];
    assert!(build_fail_open_sweep(&snapshots, port, &ifaces).is_empty());
}

#[test]
fn sweep_bounded_by_cap() {
    let port = "5353";
    let ifaces = vec!["wlan1".to_string()];
    let mut snap = String::new();
    for i in 0..100 {
        snap.push_str(&format!(
            "-A PREROUTING -i wlan1 -p udp --dport 53 ! -d 10.0.0.{} -j DROP -m comment --comment dnswhitelist\n",
            i % 254
        ));
    }
    let out = build_fail_open_sweep(&[("raw:PREROUTING".to_string(), snap)], port, &ifaces);
    assert_eq!(out.len(), 64);
}

#[test]
fn setup_stream_marks_shared_chain_rules() {
    let mut cfg = make_cfg();
    cfg.comment_mark = true;
    let stream = build_setup_stream(&cfg);
    // REDIRECT, FORWARD jump, INPUT jump — all marked
    assert!(stream.contains("--comment dnswhitelist"));
    // owned-chain rules (WHITELIST etc.) — markers don't break their lines
    assert!(stream.contains("-A WHITELIST"));
    // v6 stream also marks its INPUT jump
    let v6 = build_setup_stream_v6(&cfg);
    assert!(v6.contains("--comment dnswhitelist"));
    // v4 WHITELIST_IN baseline (DROP/DHCP/DNAT accepts/NFLOG) marked too:
    // inbound_baseline_ready checks ONE shape for both families — a bare
    // v4 insert against a marked check stalled the ready gate (and vice
    // versa before the checks learned the marker)
    assert!(stream.contains("-A WHITELIST_IN -i wlan1 -m comment --comment dnswhitelist -j DROP"));
    assert!(stream.contains("-A WHITELIST_IN -i eth0 -p udp --sport 68 --dport 67 -j ACCEPT -m comment --comment dnswhitelist"));
    assert!(stream.contains("-A WHITELIST_IN -i eth0 -m conntrack --ctstate DNAT -p tcp --dport 5353 -j ACCEPT -m comment --comment dnswhitelist"));
}

#[test]
fn baseline_builder_checks_match_marked_inserts() {
    // audit F1/F2: the per-call baseline builder's -C checks must carry
    // the same marker as their -I inserts — bare checks fail against
    // marked rules, the watchdog then re-inserts every cycle
    let mut cfg = make_cfg();
    cfg.comment_mark = true;
    let cmds = build_inbound_baseline_commands(&cfg);
    let joined: Vec<String> = cmds
        .iter()
        .map(|(f, c)| format!("{f} {}", c.join(" ")))
        .collect();
    for iface in ["wlan1", "eth0"] {
        // DROP check: marked, -j DROP NOT last (marker follows it — the
        // watchdog detector keys on the "-j DROP" pair now)
        let drop4 = format!("v4 -C INPUT -i {iface} -j DROP -m comment --comment dnswhitelist");
        let drop6 = format!("v6 -C INPUT -i {iface} -j DROP -m comment --comment dnswhitelist");
        let dhcp4 = format!("v4 -C INPUT -i {iface} -p udp --sport 68 --dport 67 -j ACCEPT -m comment --comment dnswhitelist");
        assert!(joined.iter().any(|c| *c == drop4));
        assert!(joined.iter().any(|c| *c == drop6));
        assert!(joined.iter().any(|c| *c == dhcp4));
    }
    // unmarked mode: checks stay bare (no stray markers)
    let cfg = make_cfg();
    let cmds = build_inbound_baseline_commands(&cfg);
    let joined: Vec<String> = cmds.iter().map(|(_, c)| c.join(" ")).collect();
    assert!(joined.contains(&"-C INPUT -i wlan1 -j DROP".to_string()));
    assert!(
        joined.contains(&"-C INPUT -i wlan1 -p udp --sport 68 --dport 67 -j ACCEPT".to_string())
    );
    assert!(joined.iter().all(|c| !c.contains("--comment")));
}

#[test]
fn rulespec_delete_covers_marked_generations() {
    // audit F9: dedup sweeps delete marked (current) AND bare (legacy)
    let mut cfg = make_cfg();
    cfg.comment_mark = true;
    let spec = RuleSpec {
        table: "filter",
        chain: "FORWARD".into(),
        spec: vec!["-j".into(), "WHITELIST".into()],
    };
    assert_eq!(spec.delete_argv(), vec!["-D", "FORWARD", "-j", "WHITELIST"]);
    assert_eq!(
        spec.delete_argv_marked(&cfg),
        vec![
            "-D",
            "FORWARD",
            "-j",
            "WHITELIST",
            "-m",
            "comment",
            "--comment",
            "dnswhitelist"
        ]
    );
}

#[test]
fn unmarked_mode_emits_no_comments() {
    let mut cfg = make_cfg();
    cfg.comment_mark = false;
    let stream = build_setup_stream(&cfg);
    assert!(!stream.contains("--comment"));
}

#[test]
fn owner_checks_tolerate_marker_suffix() {
    // kernel prints the comment before -j in -S output; the position
    // checks must still recognize our jumps
    let marked_jump = ["-A FORWARD -m comment --comment dnswhitelist -j WHITELIST"];
    assert!(forward_jump_owner(&marked_jump, "WHITELIST"));
    let redirect = [
        "-A PREROUTING -i wlan1 -p udp -m comment --comment dnswhitelist --dport 53 -j REDIRECT --to-ports 5353",
    ];
    assert!(prerouting_dns_owner(&redirect, &["wlan1"], "5353"));
}

#[test]
fn no_forwarder_or_dnat_hole_anywhere() {
    // Guard for the whitelist-only invariant: tether clients must NEVER
    // resolve off-whitelist domains — so no builder may ever emit a hole
    // that lets displaced tether DNS reach a forwarder (e.g. vpnhotspot's
    // 127.0.0.1:38220) or any local listener other than our own :5353.
    // Any "graceful degradation" here must be a conscious, reviewed change.
    let mut cfg = make_cfg();
    cfg.comment_mark = true; // device configuration

    let all_streams = [
        build_setup_stream(&cfg),
        build_setup_stream_v6(&cfg),
        build_teardown_flush_stream(&cfg, "fail_closed"),
    ];
    let all_cmds: Vec<String> = [
        build_iptables_commands(&cfg),
        build_inbound_baseline_commands(&cfg),
        build_input_rules(&cfg),
        build_resolver_destination_rules(&cfg),
        build_ipv6_block_commands(
            &cfg,
            &dns_whitelist_daemon::config::V6Plane { ifaces: vec![] },
        ),
    ]
    .concat()
    .iter()
    .map(|(_, c)| c.join(" "))
    .collect();

    for (source, blob) in all_streams
        .iter()
        .map(|s| ("stream", s.clone()))
        .chain(all_cmds.iter().map(|c| ("cmds", c.clone())))
    {
        assert!(
            !blob.contains("38220"),
            "{}: forwarder hole leaked: {}",
            source,
            blob
        );
        assert!(
            !blob.contains("127.0.0.1"),
            "{}: loopback destination leaked: {}",
            source,
            blob
        );
        assert!(
            !blob.contains("--dport 53 -j DNAT"),
            "{}: foreign-DNAT shape leaked: {}",
            source,
            blob
        );
    }
}

#[test]
fn test_pair_inserts_below_conntrack_fastpath() {
    let cfg = make_cfg();
    let cmds = dns_whitelist_daemon::iptables::build_pair_commands(&cfg, "10.0.0.9", "1.2.3.4");
    // the -I inserts (the filter rules) sit at position 2 — the mangle
    // mirror (-A into the VET chain, the last cmd) carries no position
    for cmd in cmds.iter().filter(|c| c.first().unwrap() == "-I") {
        // position 2: directly below the ESTABLISHED,RELATED fast-path
        // rule that owns position 1 (bring-up emits it first)
        assert_eq!(cmd[2], "2", "pair insert position: {:?}", cmd);
    }
}

#[test]
fn test_setup_stream_fastpath_first_in_whitelist() {
    let cfg = make_cfg();
    let stream = dns_whitelist_daemon::iptables::build_setup_stream(&cfg);
    // find the WHITELIST chain ops in the filter block: the fast-path
    // rule must be the FIRST -A op targeting WHITELIST (streams append
    // in order → first = position 1)
    let mut first_wl_rule: Option<&str> = None;
    for line in stream.lines() {
        if let Some(rest) = line.strip_prefix("-A ") {
            let chain = rest.split_whitespace().next().unwrap_or("");
            if chain == "WHITELIST" {
                first_wl_rule = Some(line);
                break;
            }
        }
    }
    let first = first_wl_rule.expect("stream must populate WHITELIST");
    // the gen-gated fastpath (connmark match) — NOT a plain ctstate
    // ACCEPT: plain copies would shelter pre-restart conns (the
    // connmark-generation scheme; see connmark_fastpath_rule)
    assert!(
        first.contains("--ctstate ESTABLISHED,RELATED")
            && first.contains("-m connmark --mark")
            && first.ends_with("-j ACCEPT"),
        "fast-path must be WHITELIST rule #1 and gen-gated, got: {}",
        first
    );
}

#[test]
fn test_owned_specs_cover_all_four_jumps() {
    let cfg = make_cfg();
    let specs = dns_whitelist_daemon::iptables::owned_rule_specs(&cfg);
    let has_jump = |table: &str, chain: &str, target: &str| {
        specs.iter().any(|s| {
            s.table == table
                && s.chain == chain
                && s.spec.len() == 2
                && s.spec[0] == "-j"
                && s.spec[1] == target
        })
    };
    assert!(has_jump("filter", "FORWARD", "WHITELIST"));
    assert!(has_jump("filter", "INPUT", "WHITELIST_IN"));
    assert!(has_jump("nat", "PREROUTING", "WHITELIST_NAT"));
    assert!(has_jump("raw", "PREROUTING", "WHITELIST_RAW"));
}

#[test]
fn test_ap_isolate_rules_emitted_and_gated() {
    let mut cfg = make_cfg();
    // ON: one marked same-iface REJECT per tether iface, at FORWARD 2
    let joined: Vec<String> = dns_whitelist_daemon::iptables::build_ap_isolate_commands(&cfg)
        .iter()
        .map(|(_, c)| c.join(" "))
        .collect();
    assert_eq!(joined.len(), 4, "2 ifaces x (check+insert): {:?}", joined);
    for iface in ["wlan1", "eth0"] {
        assert!(joined.iter().any(|c| *c
            == format!(
                "-C {} -i {} -o {} -j REJECT --reject-with icmp-port-unreachable",
                cfg.main_chain, iface, iface
            )));
        assert!(joined.iter().any(|c| *c
            == format!(
                "-I {} 2 -i {} -o {} -j REJECT --reject-with icmp-port-unreachable",
                cfg.main_chain, iface, iface
            )));
    }
    // OFF: nothing emitted
    cfg.ap_isolate = false;
    let off = dns_whitelist_daemon::iptables::build_ap_isolate_commands(&cfg);
    assert!(off.is_empty());
    // OFF also removes the shapes from the sweep source of truth
    let specs = dns_whitelist_daemon::iptables::owned_rule_specs(&cfg);
    assert!(!specs.iter().any(|s| s.spec.contains(&"REJECT".to_string())));
    // ON puts them back (teardown sweep needs them to clear the rules)
    cfg.ap_isolate = true;
    let specs_on = dns_whitelist_daemon::iptables::owned_rule_specs(&cfg);
    assert_eq!(specs_on.iter().filter(|s| s.table == "filter").count(), 4);
}

#[test]
fn test_ap_isolate_stream_wiring() {
    let cfg = make_cfg();
    let stream = dns_whitelist_daemon::iptables::build_setup_stream(&cfg);
    let wl_jumps = stream.matches("-j WHITELIST").count();
    let guards =
        stream.matches("-o wlan1 -j REJECT").count() + stream.matches("-o eth0 -j REJECT").count();
    assert_eq!(guards, 2, "one guard per iface in the stream");
    // guards must come AFTER the jump line (append order → below it)
    let jump_pos = stream.find("-j WHITELIST").unwrap();
    let guard_pos = stream.find("-o wlan1 -j REJECT").unwrap();
    assert!(guard_pos > jump_pos, "guard below the WHITELIST jump");
    let _ = wl_jumps;
}

// === Flush-repair: marked pair inserts + pair sweep ===

#[test]
fn test_pair_inserts_marked() {
    let mut cfg = make_cfg();
    cfg.comment_mark = true;
    let cmds = build_pair_commands(&cfg, "10.0.0.9", "1.2.3.4");
    // 6 iptables pair rules + the mangle mirror
    assert_eq!(cmds.len(), 7);
    for cmd in cmds.iter().filter(|c| !c.contains(&MANGLE_VET_CHAIN.to_string())) {
        let joined = cmd.join(" ");
        assert!(
            joined.contains("-m comment --comment dnswhitelist"),
            "pair insert unmarked: {}",
            joined
        );
        // marker BEFORE the target: the kernel lists -m modules before
        // `-j <target>` (validated live), so the target stays terminal
        // and the shape predicates match without stripping
        let target = joined.rfind("-j WHITELIST_OK").unwrap();
        let marker = joined.rfind("--comment dnswhitelist").unwrap();
        assert!(marker < target, "marker before target: {}", joined);
        assert!(
            joined.ends_with("-j WHITELIST_OK"),
            "-j WHITELIST_OK terminal: {}",
            joined
        );
    }
}

#[test]
fn test_whitelisted_chain_rule_matches_marked_pair_shapes() {
    let mut cfg = make_cfg();
    cfg.comment_mark = true;
    let cmds = build_pair_commands(&cfg, "10.0.0.9", "1.2.3.4");
    // the mangle mirror (the -t mangle head) is not a WHITELIST rule —
    // the -S walk covers the filter inserts only
    for cmd in cmds.iter().filter(|c| c.first().unwrap() == "-I") {
        // what -S prints: "-A WHITELIST <spec...>" (position dropped,
        // host tokens get a /32 suffix — appends AFTER each token with
        // a space back, matching observed kernel normalization)
        let line = format!("-A WHITELIST {} ", cmd[3..].join(" "));
        let line = line
            .replace("10.0.0.9 ", "10.0.0.9/32 ")
            .replace("1.2.3.4 ", "1.2.3.4/32 ");
        let line = line.trim_end().to_string();
        assert!(
            whitelisted_chain_rule(&line, &cfg),
            "marked pair shape not recognized: {}",
            line
        );
    }
}

#[test]
fn test_whitelisted_chain_rule_still_rejects_foreign() {
    let cfg = make_cfg();
    // a marked foreign rule must NOT pass the shape checks (marker
    // before the target, as our marked inserts are shaped)
    let line = "-A WHITELIST -s 10.0.0.9 -d 1.2.3.4 -p tcp --dport 22 -m comment --comment dnswhitelist -j ACCEPT";
    assert!(!whitelisted_chain_rule(line, &cfg));
}

#[test]
fn test_pair_sweep_deletes_marked_pairs_only() {
    let mut cfg = make_cfg();
    cfg.comment_mark = true;
    // a realistic -S WHITELIST snapshot: baseline + marked pairs
    // (marker before target, as the kernel lists them) + unmarked
    // legacy pair + foreign/marked non-pair rules
    let snapshot = "\
-P WHITELIST ACCEPT
-A WHITELIST -m comment --comment dnswhitelist -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A WHITELIST -s 192.168.43.0/24 -d 192.168.43.0/24 -p udp -m udp --dport 53 -j ACCEPT
-A WHITELIST -s 10.0.0.9/32 -d 1.2.3.4/32 -p tcp -m multiport --dports 22,80,123,443,1025:65535 -m comment --comment dnswhitelist -j ACCEPT
-A WHITELIST -d 10.0.0.9/32 -s 1.2.3.4/32 -p tcp -m multiport --sports 22,80,123,443,1025:65535 -m comment --comment dnswhitelist -j ACCEPT
-A WHITELIST -s 10.0.0.9/32 -d 1.2.3.4/32 -p icmp -m comment --comment dnswhitelist -j ACCEPT
-A WHITELIST -s 10.0.0.9/32 -d 1.2.3.4/32 -p tcp -m multiport --dports 22,80,123,443,1025:65535 -j ACCEPT
-A WHITELIST -m limit --limit 30/min --limit-burst 30 -j NFLOG --nflog-prefix tail --nflog-size 512 --nflog-group 1
-A WHITELIST -j REJECT";
    let deletes = build_pair_sweep(snapshot);
    // 3 marked pair rules swept (tcp dports, tcp sports, icmp); the
    // unmarked legacy pair, the subnet DNS accept, fastpath, NFLOG and
    // REJECT tail must be untouched
    assert_eq!(deletes.len(), 3, "swept argvs: {:?}", deletes);
    for d in &deletes {
        assert_eq!(d[0], "-D");
        assert_eq!(d[1], "WHITELIST");
        assert!(
            d.iter().any(|t| t == "dnswhitelist"),
            "marked delete: {:?}",
            d
        );
    }
    let joined = deletes
        .iter()
        .map(|d| d.join(" "))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(joined.contains("--dports 22,80,123,443,1025:65535"));
    assert!(joined.contains("--sports 22,80,123,443,1025:65535"));
    assert!(joined.contains("-p icmp"));
    assert!(
        !joined.contains("--sport 53"),
        "subnet DNS rule must not be swept"
    );
    assert!(!joined.contains("REJECT"), "tail must not be swept");
    assert!(!joined.contains("NFLOG"), "nflog tail must not be swept");
}

#[test]
fn test_pair_sweep_empty_and_unmarked_snapshots() {
    let cfg = make_cfg();
    assert!(build_pair_sweep("").is_empty());
    // legacy unmarked pair: NOT swept (flush kills it anyway)
    let snap = "-A WHITELIST -s 10.0.0.9 -d 1.2.3.4 -p tcp -m multiport --dports 22,80,123,443,1025:65535 -j WHITELIST_OK";
    assert!(build_pair_sweep(snap).is_empty());
    // non-pair marked rules: not swept
    let snap2 = "-A WHITELIST -s 192.168.43.0/24 -d 192.168.43.0/24 -p udp -m udp --dport 53 -j ACCEPT -m comment --comment dnswhitelist";
    assert!(build_pair_sweep(snap2).is_empty());
    let _ = cfg;
}

// ─── connmark-generation scheme (established-flow re-judging) ───

#[test]
fn test_connmark_fastpath_rule_shape() {
    let r = connmark_fastpath_rule(5);
    let joined = r.join(" ");
    assert_eq!(
        joined,
        "-m conntrack --ctstate ESTABLISHED,RELATED -m connmark --mark 0x14000000/0x3C000000 -j ACCEPT"
            .replace("0x14000000", &format!("{}", 5 << 26))
    );
    // gen 0 = the no-shelter-yet shape (still gen-gated: old-marked
    // conns with foreign bits miss it)
    let r0 = connmark_fastpath_rule(0).join(" ");
    assert!(r0.contains("--mark 0/0x3C000000"));
}

#[test]
fn test_connmark_ok_rules_set_then_accept() {
    let rules = connmark_ok_rules(3);
    assert_eq!(rules.len(), 2);
    assert_eq!(
        rules[0].join(" "),
        format!("-j CONNMARK --set-xmark {}/{}", 3 << 26, CONNMARK_GEN_MASK)
    );
    assert_eq!(rules[1].join(" "), "-j ACCEPT");
}

#[test]
fn test_setup_stream_gen_carries_whitelist_ok_and_gated_fastpath() {
    let cfg = make_cfg();
    let stream = build_setup_stream_gen(&cfg, &Ipsets::empty(), false, 7);
    // WHITELIST_OK flushed + populated (the -N precondition lives in
    // init_firewall — restore streams cannot -N an existing chain:
    // "line 2 failed" live)
    assert!(!stream.contains("-N WHITELIST_OK"));
    assert!(stream.contains("-F WHITELIST_OK"));
    assert!(stream.contains(&format!(
        "-A WHITELIST_OK -j CONNMARK --set-xmark {}/{}",
        7 << 26,
        CONNMARK_GEN_MASK
    )));
    assert!(stream.contains("-A WHITELIST_OK -j ACCEPT"));
    // the fastpath carries the gen mark
    assert!(stream.contains(&format!("--mark {}/{}", 7 << 26, CONNMARK_GEN_MASK)));
    // allow rules JUMP to WHITELIST_OK, never plain ACCEPT (v4 rules;
    // the INPUT-baseline accepts are terminal by design and excluded)
    for line in stream.lines() {
        if !line.starts_with("-A WHITELIST ") {
            continue;
        }
        if line.contains("-m multiport")
            || (line.contains("-p udp") && line.contains("53") && !line.contains("853"))
        {
            assert!(
                line.ends_with(&format!("-j {}", CONNMARK_OK_CHAIN)),
                "allow rule must target the gen chain: {}",
                line
            );
        }
    }
}

#[test]
fn test_pair_commands_target_gen_chain() {
    let cfg = make_cfg();
    let cmds = build_pair_commands(&cfg, "10.0.0.9", "1.2.3.4");
    // the FILTER pair rules target the gen chain; the mangle mirror
    // (the last cmd) targets RETURN in the VET chain — asserted apart
    for cmd in cmds.iter().filter(|c| !c.contains(&MANGLE_VET_CHAIN.to_string())) {
        assert_eq!(
            cmd.last().unwrap(),
            CONNMARK_OK_CHAIN,
            "pair rule target: {:?}",
            cmd
        );
    }
    let mirror = cmds.last().unwrap();
    assert_eq!(mirror.first().unwrap(), "-t");
    assert!(mirror.contains(&MANGLE_VET_CHAIN.to_string()));
    assert_eq!(mirror.last().unwrap(), "ACCEPT");
    // deletes mirror the inserts exactly (same target)
    let dels = build_pair_delete_commands(&cfg, "10.0.0.9", "1.2.3.4");
    assert_eq!(cmds.len(), dels.len());
    for (c, d) in cmds.iter().zip(dels.iter()) {
        assert_eq!(c.last(), d.last());
        assert_eq!(d[0], "-D");
    }
}

#[test]
fn test_ipset_specs_target_gen_chain() {
    for spec in ipset_rule_specs("1.2.3.4/32", "tcp") {
        assert_eq!(spec.last().unwrap(), CONNMARK_OK_CHAIN);
    }
}

#[test]
fn test_subnet_dns_rules_target_gen_chain() {
    for spec in subnet_dns_rules("192.168.43.0/24") {
        assert_eq!(spec.last().unwrap(), CONNMARK_OK_CHAIN);
    }
}

#[test]
fn test_whitelisted_chain_rule_matches_gen_shapes() {
    let cfg = make_cfg();
    // gen-gated fastpath
    assert!(whitelisted_chain_rule(
        &format!("-A WHITELIST -m conntrack --ctstate ESTABLISHED,RELATED -m connmark --mark {}/{} -j ACCEPT", 7u32 << 26, CONNMARK_GEN_MASK),
        &cfg
    ));
    // pair rule jumping to the gen chain
    assert!(whitelisted_chain_rule(
        &format!("-A WHITELIST -s 10.0.0.9 -d 1.2.3.4 -p tcp -m multiport --dports {} -m comment --comment dnswhitelist -j {}", ALLOWED_PORTS_TCP, CONNMARK_OK_CHAIN),
        &cfg
    ));
    // icmp pair to gen chain
    assert!(whitelisted_chain_rule(
        &format!(
            "-A WHITELIST -s 10.0.0.9 -d 1.2.3.4 -p icmp -m comment --comment dnswhitelist -j {}",
            CONNMARK_OK_CHAIN
        ),
        &cfg
    ));
    // CONNMARK set rule (in WHITELIST_OK; foreign MARK rejected)
    assert!(whitelisted_chain_rule(
        &format!(
            "-A WHITELIST_OK -j CONNMARK --set-xmark {}/{}",
            7u32 << 26,
            CONNMARK_GEN_MASK
        ),
        &cfg
    ));
    // foreign MARK still rejected
    assert!(!whitelisted_chain_rule(
        "-A FORWARD -j MARK --set-xmark 1",
        &cfg
    ));
    // a multiport rule to an unknown chain: NOT ours
    assert!(!whitelisted_chain_rule(
        &format!(
            "-A WHITELIST -s 10.0.0.9 -d 1.2.3.4 -p tcp -m multiport --dports {} -j FOREIGN_CHAIN",
            ALLOWED_PORTS_TCP
        ),
        &cfg
    ));
}

#[test]
fn test_pair_sweep_sweeps_gen_chain_targets() {
    // current-generation marked pair (jumps to WHITELIST_OK): swept
    let snap = format!(
        "-A WHITELIST -s 10.0.0.9/32 -d 1.2.3.4/32 -p tcp -m multiport --dports {} -m comment --comment dnswhitelist -j {}",
        ALLOWED_PORTS_TCP, CONNMARK_OK_CHAIN
    );
    let deletes = build_pair_sweep(&snap);
    assert_eq!(deletes.len(), 1, "gen-chain pair must sweep: {:?}", deletes);
    assert_eq!(deletes[0][0], "-D");
    // legacy plain-ACCEPT marked pair still swept (old generations)
    let legacy = format!(
        "-A WHITELIST -s 10.0.0.9/32 -d 1.2.3.4/32 -p tcp -m multiport --dports {} -m comment --comment dnswhitelist -j ACCEPT",
        ALLOWED_PORTS_TCP
    );
    assert_eq!(build_pair_sweep(&legacy).len(), 1);
}

#[test]
fn test_bump_generation_monotonic_wraps() {
    let dir = std::env::temp_dir().join(format!("dnswbump{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let sd = dir.to_str().unwrap();
    assert_eq!(bump_generation(sd), 1); // absent file → last=0 → 1
    assert_eq!(bump_generation(sd), 2);
    for _ in 0..13 {
        bump_generation(sd);
    }
    assert_eq!(bump_generation(sd), 0); // wraps at 16
    assert_eq!(bump_generation(sd), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_restart_window_shapes_marked_inline() {
    let mut cfg = make_cfg();
    cfg.comment_mark = true;
    let drops = build_restart_window_drops(&cfg);
    assert_eq!(drops.len(), 2);
    for d in &drops {
        let j = d.join(" ");
        assert!(j.starts_with("-I FORWARD 1 -s 192.168.4"), "shape: {}", j);
        assert!(j.ends_with("-j DROP"), "target terminal: {}", j);
        // kernel-canonical order: comment BEFORE the target (validated
        // live — comment-after-target -C/-D never match their inserts;
        // the anti-spoof rules accumulated 59 copies through this bug)
        let marker = j
            .find("--comment dnswhitelist")
            .expect("window must be marked");
        let target = j.rfind("-j DROP").unwrap();
        assert!(marker < target, "comment before target: {}", j);
    }
    let removal = build_restart_window_removal(&cfg);
    assert_eq!(removal.len(), 2);
    for (check, del) in &removal {
        // CHECK-then-remove: the -C precedes the -D (keep_alive lanes
        // never arm the window — the -C fails, the -D is skipped, no
        // per-bring-up "Bad rule" noise)
        assert_eq!(check[0], "-C", "check first: {:?}", check);
        assert_eq!(del[0], "-D", "then delete: {:?}", del);
        assert_eq!(check[1..], del[1..], "-C must match the -D exactly");
        let j = del.join(" ");
        assert!(j.starts_with("-D FORWARD -s 192.168.4"), "shape: {}", j);
        assert!(j.ends_with("-j DROP"), "target terminal: {}", j);
        let marker = j
            .find("--comment dnswhitelist")
            .expect("removal must be marked");
        let target = j.rfind("-j DROP").unwrap();
        assert!(marker < target, "comment before target (exact -D): {}", j);
    }
}

// ── the supervisor's guard chains, carried by the daemon's restore ──

#[test]
fn guard_chains_ride_the_setup_stream() {
    let mut cfg = make_cfg();
    cfg.ap_isolate = false; // the loose form: configured-iface RETURNs
    let s = build_setup_stream(&cfg);
    // the three chains flushed + filled with the family-identical shapes
    assert!(s.contains("-F DNSWL_INPUT"), "{}", s);
    assert!(s.contains("-A DNSWL_INPUT -i lo -j RETURN"));
    assert!(s.contains("-A DNSWL_INPUT -j DROP"));
    // DNSWL_OUTPUT: the uid-0 tunnel exemptions (tcp/853 shown; tcp/443
    // is GONE — the all-UID :443 ACCEPT was an AFWall/fw_OUTPUT bypass)
    assert!(
        s.contains("-A DNSWL_OUTPUT -o tun+ -m owner --uid-owner 0 -p tcp --dport 853 -j ACCEPT")
    );
    assert!(!s.contains("--dport 443"));
    // the off-tunnel DNS lockdown (netd's PROTECTED_FROM_VPN probes die here)
    assert!(s.contains("-A DNSWL_OUTPUT -p udp --dport 53 -j REJECT"));
    assert!(s.contains("-A DNSWL_OUTPUT -p tcp --dport 53 -j REJECT"));
    assert!(s.contains("-A DNSWL_OUTPUT -p tcp --dport 853 -j REJECT"));
    assert!(s.contains("-A DNSWL_OUTPUT -p udp --dport 853 -j REJECT"));
    assert!(s.contains("-A DNSWL_FWD_CONFINE -o tun+ -j RETURN"));
    assert!(s.contains("-A DNSWL_FWD_CONFINE -o wlan1 -j RETURN"));
    assert!(s.contains("-A DNSWL_FWD_CONFINE -o eth0 -j RETURN"));
    // the unconfigured USB candidates: TOTAL lockdown, the iface-scoped
    // DROP before the tun RETURN (row E — nothing flows, not even
    // tunnel-bound traffic)
    assert!(s.contains("-A DNSWL_FWD_CONFINE -i usb0 -j DROP"));
    assert!(s.contains("-A DNSWL_FWD_CONFINE -i rndis0 -j DROP"));
    assert!(s.contains("-A DNSWL_FWD_CONFINE -i ncm0 -j DROP"));
    // the terminal DROP is UNCONDITIONAL (the ESTABLISHED escape is closed)
    assert!(s.contains("-A DNSWL_FWD_CONFINE -j DROP"));
    assert!(!s.contains("-A DNSWL_FWD_CONFINE -m conntrack"));
}

#[test]
fn guard_input_jump_emitted_after_whitelist_in() {
    // the later `-I INPUT 1` wins position 1: the guard's jump must be
    // emitted AFTER the daemon's own INPUT jump (DNSWL_INPUT at INPUT 1,
    // WHITELIST_IN riding at 2)
    let cfg = make_cfg();
    let s = build_setup_stream(&cfg);
    let guard_jump = s.find("-j DNSWL_INPUT").expect("guard INPUT jump present");
    let wl_in = s
        .find("-j WHITELIST_IN")
        .expect("WHITELIST_IN jump present");
    assert!(
        guard_jump > wl_in,
        "guard jump must follow the WHITELIST_IN jump in stream order"
    );
}

#[test]
fn guard_confinement_jumps_are_constant_candidates() {
    // the USB toggle is OFF (usb* absent from the config) — the jumps
    // exist anyway: an unconfigured-but-plugged iface is locked down,
    // never unruled (row E)
    let cfg = make_cfg();
    let s = build_setup_stream(&cfg);
    for (i, iface) in ["wlan1", "eth0", "usb0", "rndis0", "ncm0"]
        .iter()
        .enumerate()
    {
        let expect = format!("-I FORWARD {} -i {} -j DNSWL_FWD_CONFINE", i + 2, iface);
        assert!(s.contains(&expect), "missing confinement jump: {}", expect);
    }
}

#[test]
fn guard_confine_tight_when_isolate_on() {
    let cfg = make_cfg(); // ap_isolate: true → the tight form
    let s = build_setup_stream(&cfg);
    assert!(!s.contains("-A DNSWL_FWD_CONFINE -o wlan1 -j RETURN"));
    // the tether iface itself is still jumped (locked down, not unruled)
    assert!(s.contains("-I FORWARD 2 -i wlan1 -j DNSWL_FWD_CONFINE"));
}

#[test]
fn guard_rides_the_v6_stream() {
    let cfg = make_cfg();
    let s = build_setup_stream_v6(&cfg);
    assert!(s.contains("-A DNSWL_INPUT -i lo -j RETURN"));
    // the v6 stream carries the SAME lockdown shape: off-tunnel v6
    // :53/:853 REJECT (the connectivity probes' v6 leg dies here too)
    assert!(
        s.contains("-A DNSWL_OUTPUT -o tun+ -m owner --uid-owner 0 -p udp --dport 53 -j ACCEPT")
    );
    assert!(s.contains("-A DNSWL_OUTPUT -p udp --dport 53 -j REJECT"));
    assert!(s.contains("-A DNSWL_OUTPUT -p tcp --dport 853 -j REJECT"));
    assert!(s.contains("-j DNSWL_INPUT"));
    assert!(s.contains("-I FORWARD 2 -i wlan1 -j DNSWL_FWD_CONFINE"));
}

#[test]
fn fail_open_sweep_spares_the_guard_jumps() {
    // the guard's jumps carry OUR marker but are the supervisor's
    // surface: the daemon-down posture (INPUT baseline + confinement)
    // must survive the daemon's own teardown
    let snapshots = vec![(
        "filter:INPUT".to_string(),
        "-P INPUT ACCEPT\n\
         -A INPUT -j DNSWL_INPUT -m comment --comment dnswhitelist\n\
         -A INPUT -p udp --dport 5353 -j ACCEPT -m comment --comment dnswhitelist\n"
            .to_string(),
    )];
    let out = build_fail_open_sweep(&snapshots, "5353", &["eth0".to_string()]);
    assert_eq!(out.len(), 1, "only the daemon's own rule is swept");
    assert!(out[0].1.join(" ").contains("--dport 5353"));
    assert!(!out[0].1.join(" ").contains("DNSWL_INPUT"));
}

// ── the confinement seat's pure decision (the re-assert's brain) ──

fn seat_rules(specs: &[&str]) -> Vec<String> {
    specs.iter().map(|s| format!("-A FORWARD {s}")).collect()
}

#[test]
fn confinement_seat_ok_when_below_the_whitelist_jump() {
    let rules = seat_rules(&[
        "-j WHITELIST",
        "-i wlan1 -j DNSWL_FWD_CONFINE",
        "-i eth0 -j DNSWL_FWD_CONFINE",
        "-i usb0 -j DNSWL_FWD_CONFINE",
        "-i rndis0 -j DNSWL_FWD_CONFINE",
        "-i ncm0 -j DNSWL_FWD_CONFINE",
    ]);
    assert!(confinement_seat(
        &rules,
        "WHITELIST",
        TETHER_CANDIDATES
            .iter()
            .copied()
            .collect::<Vec<_>>()
            .as_slice()
    )
    .is_ok());
}

#[test]
fn confinement_seat_ok_when_the_whitelist_jump_is_absent() {
    // the daemon-down case: the jumps seat at the TOP of FORWARD (above
    // vpnhotspot's accept-all — the confinement must stay real)
    let rules = seat_rules(&[
        "-i wlan1 -j DNSWL_FWD_CONFINE",
        "-i eth0 -j DNSWL_FWD_CONFINE",
        "-i usb0 -j DNSWL_FWD_CONFINE",
        "-i rndis0 -j DNSWL_FWD_CONFINE",
        "-i ncm0 -j DNSWL_FWD_CONFINE",
    ]);
    assert!(confinement_seat(&rules, "WHITELIST", &TETHER_CANDIDATES).is_ok());
}

#[test]
fn confinement_seat_err_plans_reseat_when_displaced() {
    // a foreign jump landed between the whitelist jump and the first
    // confinement jump (the vpnhotspot churn)
    let rules = seat_rules(&[
        "-j WHITELIST",
        "-j ACCEPT",
        "-i wlan1 -j DNSWL_FWD_CONFINE",
        "-i eth0 -j DNSWL_FWD_CONFINE",
        "-i usb0 -j DNSWL_FWD_CONFINE",
        "-i rndis0 -j DNSWL_FWD_CONFINE",
        "-i ncm0 -j DNSWL_FWD_CONFINE",
    ]);
    let plan = confinement_seat(&rules, "WHITELIST", &TETHER_CANDIDATES).expect_err("displaced");
    assert_eq!(
        vec![
            (2, "wlan1".to_string()),
            (3, "eth0".into()),
            (4, "usb0".into()),
            (5, "rndis0".into()),
            (6, "ncm0".into())
        ],
        plan,
        "the re-seat plan: 1-based positions right below the whitelist jump",
    );
}

#[test]
fn confinement_seat_err_when_missing_or_duplicated() {
    // nothing seated yet: the plan starts at position 1 (the whitelist
    // jump is absent too)
    let plan = confinement_seat(&[], "WHITELIST", &TETHER_CANDIDATES).expect_err("missing");
    assert_eq!(plan[0], (1, "wlan1".to_string()));
    // a DUPLICATE breaks the exact candidate order at the seat → re-seat
    let rules = seat_rules(&[
        "-j WHITELIST",
        "-i wlan1 -j DNSWL_FWD_CONFINE",
        "-i wlan1 -j DNSWL_FWD_CONFINE",
        "-i eth0 -j DNSWL_FWD_CONFINE",
        "-i usb0 -j DNSWL_FWD_CONFINE",
        "-i rndis0 -j DNSWL_FWD_CONFINE",
    ]);
    assert!(
        confinement_seat(&rules, "WHITELIST", &TETHER_CANDIDATES).is_err(),
        "a duplicate breaks the order"
    );
}

#[test]
fn confinement_seat_err_when_excess_jumps() {
    // the field case (rc4's device walk): two writers both seated
    // their own set — ten jumps with the first five in perfect order —
    // and every check stayed green. The seat must demand EXACTLY the
    // candidate count and plan the collapse (delete-all + the 5
    // re-seat positions right below the whitelist jump).
    let mut specs: Vec<&str> = vec!["-j WHITELIST"];
    for _ in 0..2 {
        for iface in TETHER_CANDIDATES {
            specs.push(Box::leak(
                format!("-i {iface} -j DNSWL_FWD_CONFINE").into_boxed_str(),
            ));
        }
    }
    let rules = seat_rules(&specs);
    let plan =
        confinement_seat(&rules, "WHITELIST", &TETHER_CANDIDATES).expect_err("excess must re-seat");
    assert_eq!(
        plan.len(),
        TETHER_CANDIDATES.len(),
        "the collapse plans exactly one insert per candidate"
    );
    assert_eq!(
        plan[0],
        (2, "wlan1".to_string()),
        "the re-seat starts right below the whitelist jump"
    );
    assert_eq!(plan[4], (6, "ncm0".to_string()));
}

// ── the iface-map's renumbering guard ──
//
// The tether subnet renumbers between boots/sessions (the rc4/rc5
// field data: 10.238.179.x → 10.198.228.x → 10.89.164.x). The map is
// rebuilt at every bring-up, so the client's OLD subnet must miss the
// rebuilt map (no stale anchoring) and the NEW subnet must hit.

#[test]
fn iface_map_renumbering_old_client_misses_new_hits() {
    let mut m: Vec<(std::net::Ipv4Addr, u8, u32, String)> = vec![(
        std::net::Ipv4Addr::new(10, 198, 228, 89),
        24,
        0x6a0000,
        "eth0".to_string(),
    )];
    let client_old = std::net::Ipv4Addr::new(10, 198, 228, 186);
    assert_eq!(
        dns_whitelist_daemon::listeners::iface_for_client(&m, client_old),
        Some("eth0".to_string())
    );
    // the renumber: the map rebuilt with the NEW subnet
    m.clear();
    m.push((
        std::net::Ipv4Addr::new(10, 89, 164, 23),
        24,
        0x10067,
        "eth0".to_string(),
    ));
    assert_eq!(
        dns_whitelist_daemon::listeners::iface_for_client(&m, client_old),
        None,
        "the old client's subnet is gone from the map — no stale anchoring"
    );
    assert_eq!(
        dns_whitelist_daemon::listeners::iface_for_client(
            &m,
            std::net::Ipv4Addr::new(10, 89, 164, 186)
        ),
        Some("eth0".to_string())
    );
}

/// The mirror lock: the daemon's static guard builders must equal the
/// checked-in `guard_mirror.spec` — the same fixture the app's
/// `DnswlFirewall` suite asserts against. Either side drifting from
/// the fixture fails ITS suite, so the Rust/Kotlin mirror pair cannot
/// diverge silently again (the rc9 audit: the Rust INPUT lacked the
/// :53 RETURNs while the Kotlin had them, and both suites stayed
/// green because each only tested itself).
#[test]
fn guard_builders_match_mirror_fixture() {
    let txt = include_str!("../../guard_mirror.spec");
    let mut sections: std::collections::HashMap<&str, Vec<Vec<String>>> =
        std::collections::HashMap::new();
    let mut current: Option<&str> = None;
    for raw in txt.lines() {
        let line = raw.split('#').next().unwrap().trim();
        if line.is_empty() {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            current = Some(name);
            sections.entry(name).or_default();
            continue;
        }
        let sec = current.expect("rule line outside a [section]");
        sections
            .get_mut(sec)
            .unwrap()
            .push(line.split_whitespace().map(String::from).collect());
    }

    assert_eq!(
        guard_input_rules(),
        sections["input"],
        "the daemon's DNSWL_INPUT drifted from guard_mirror.spec — \
         update the builder AND the fixture together, never one alone"
    );
    assert_eq!(
        guard_output_rules(true),
        sections["output"],
        "the daemon's DNSWL_OUTPUT drifted from guard_mirror.spec — \
         update the builder AND the fixture together, never one alone"
    );

    let candidates: Vec<String> = sections["candidates"].iter().map(|v| v.join(" ")).collect();
    assert_eq!(
        TETHER_CANDIDATES.to_vec(),
        candidates,
        "the daemon's confinement-candidate set drifted from \
         guard_mirror.spec — update the const AND the fixture together, \
         never one alone (the app's DeviceStore must stay in lockstep)"
    );
}

#[test]
fn cs_port53_c2_intercepted_by_redirect_both_protos() {
    // RT7's daemon-side pin: an external :53 C2 (iodine-style) is
    // unreachable BY CONSTRUCTION — the REDIRECT owns udp AND tcp :53
    // on EVERY tether iface, so the client's :53 always lands on OUR
    // resolver, which refuses non-whitelisted domains (the blocked
    // qtype matrix's NODATA). A tcp-only or udp-only gap in the
    // redirect set = an unintercepted C2 channel; this test fails
    // loudly if a builder ever drops one of the two protos.
    let cfg = dns_whitelist_daemon::config::test_cfg(); // tether ifaces: wlan1, eth0
    let port = cfg.proxy_listen_port.to_string();
    assert_eq!(
        cfg.tether_interfaces.len(),
        2,
        "the fixture must cover both ifaces"
    );
    for iface in &cfg.tether_interfaces {
        for proto in ["udp", "tcp"] {
            let spec = redirect_spec_marked(&cfg, iface, proto, &port);
            let joined = spec.join(" ");
            assert!(
                joined.contains(&format!("-i {}", iface))
                    && joined.contains(&format!("-p {}", proto))
                    && joined.contains("--dport 53")
                    && joined.contains(&format!("--to-ports {}", port)),
                "the {} :53 REDIRECT must exist for iface {}: [{}]",
                proto,
                iface,
                joined
            );
        }
    }
}

// === the v6 plane's conditional demotion + the chain shapes (stage 3) ===

#[test]
fn test_v6_plane_demotes_the_forward_rejects_per_iface() {
    use dns_whitelist_daemon::config::{V6Delivery, V6Iface, V6Plane};
    let mut cfg = make_cfg();
    cfg.ap_isolate = false; // the P2P bodies exist only when isolate is off
    cfg.comment_mark = true; // production runs marked — the -C must match its own insert
    let plane = V6Plane {
        ifaces: vec![V6Iface {
            iface: "wlan1".into(),
            prefix: "2001:db8:aaaa::/64".into(),
            delivery: V6Delivery::Redirect,
        }],
    };
    let block: Vec<String> = build_ipv6_block_commands(&cfg, &plane)
        .iter()
        .filter(|(f, _)| *f == "v6")
        .map(|(_, c)| c.join(" "))
        .collect();
    // wlan1 ENABLED: its FORWARD REJECTs are GONE (the v6 whitelist
    // chain judges it)
    assert!(!block
        .iter()
        .any(|c| c.contains("-I FORWARD 1 -i wlan1") && c.contains("-j REJECT")));
    // eth0 DISABLED: its fail-closed REJECTs stay
    assert!(block
        .iter()
        .any(|c| c.contains("-I FORWARD 1 -i eth0") && c.contains("-j REJECT")));
    // the OUTPUT DNS/DoT REJECTs: BOTH ifaces, unconditional (they gate
    // the phone's own v6 DNS via the tether, not the client plane)
    for iface in ["wlan1", "eth0"] {
        for port in ["53", "853"] {
            assert!(
                block.iter().any(|c| c.contains(&format!("-o {} ", iface))
                    && c.contains(&format!("--dport {} ", port))
                    && c.contains("REJECT")),
                "the v6 egress REJECT must stay for {} :{}",
                iface,
                port
            );
        }
    }

    // the v6 WHITELIST chain's bodies (the shared declaration)
    let bodies = v6_whitelist_chain_bodies(&cfg, &plane, 7);
    let joined: Vec<String> = bodies.iter().map(|(_, b)| b.join(" ")).collect();
    // the gen-gated fastpath
    assert!(joined
        .iter()
        .any(|c| c.contains("--ctstate ESTABLISHED,RELATED") && c.contains("ACCEPT")));
    // the P2P return (isolate OFF): -i/-o scoped, at_top
    assert!(bodies.iter().any(|(top, b)| *top
        && b.join(" ").contains("-i wlan1 -o wlan1")
        && b.join(" ").contains("-j RETURN")));
    // the DoT v6 :853 in-chain REJECT scoped to the serving prefix
    assert!(joined.iter().any(|c| c.contains("-s 2001:db8:aaaa::/64")
        && c.contains("--dport 853")
        && c.contains("-j REJECT")));
    // the client→gateway :53 CONNMARK_OK marking
    assert!(joined.iter().any(|c| c.contains("-s 2001:db8:aaaa::/64")
        && c.contains("--dport 53")
        && c.contains("WHITELIST_OK")));
    // the terminal REJECT tail
    assert!(joined
        .iter()
        .any(|c| c.contains("-j REJECT --reject-with icmp-port-unreachable")));

    // the per-call re-assert: the jump -C/-I, the chain -C/-A, the nat
    // delivery (-C/-I REDIRECT into WHITELIST_NAT6)
    let re = build_v6_plane_reassert_commands(&cfg, &plane, 7);
    let v6: Vec<String> = re
        .iter()
        .filter(|(f, _)| *f == "v6")
        .map(|(_, c)| c.join(" "))
        .collect();
    // comment BEFORE target (kernel canonical — the -C must match its
    // own insert)
    assert!(v6
        .iter()
        .any(|c| c == "-C FORWARD -m comment --comment dnswhitelist -j WHITELIST"));
    assert!(v6
        .iter()
        .any(|c| c == "-I FORWARD 1 -m comment --comment dnswhitelist -j WHITELIST"));
    assert!(v6
        .iter()
        .any(|c| c.contains("-C WHITELIST") && c.contains("--dport 853")));
    assert!(v6.iter().any(|c| c.contains("-t nat")
        && c.contains("-C WHITELIST_NAT6")
        && c.contains("-i wlan1")
        && c.contains("REDIRECT --to-ports 5353")));
    assert!(v6.iter().any(|c| c.contains("-t nat")
        && c.contains("-I WHITELIST_NAT6")
        && c.contains("REDIRECT --to-ports 5353")));

    // the empty plane: the demotion returns NOTHING extra (the blanket
    // REJECT plane governs — byte-identical to the pre-v6 posture)
    let empty = V6Plane { ifaces: vec![] };
    let block_empty: Vec<String> = build_ipv6_block_commands(&cfg, &empty)
        .iter()
        .filter(|(f, _)| *f == "v6")
        .map(|(_, c)| c.join(" "))
        .collect();
    assert!(block_empty
        .iter()
        .any(|c| c.contains("-I FORWARD 1 -i wlan1") && c.contains("-j REJECT")));
    assert!(v6_whitelist_chain_bodies(&cfg, &empty, 7).is_empty());
    assert!(build_v6_plane_reassert_commands(&cfg, &empty, 7).is_empty());
}

#[test]
fn setup_stream_sets_forward_base_policy_to_drop() {
    // THE BASE-POLICY FAIL-CLOSED: an external actor wiping the FORWARD
    // jump (vpnhotspot's iface-flap chain rebuild, observed live) leaves
    // the packets falling to the KERNEL POLICY — it must be DROP, not
    // the system default ACCEPT. Both families' bring-up streams carry
    // the policy declaration, atomically with the rules.
    let cfg = make_cfg();
    let v4 = build_setup_stream(&cfg);
    assert!(
        v4.contains("\n:FORWARD DROP\n"),
        "the v4 bring-up stream must declare :FORWARD DROP"
    );
    // the teardown (the CLI's final-stop path) restores the default
    let teardown = build_teardown_commands(&cfg);
    assert!(
        teardown
            .iter()
            .any(|(fam, c)| *fam == "v4" && c.join(" ") == "-P FORWARD ACCEPT"),
        "the teardown must restore the FORWARD policy to ACCEPT"
    );
}

#[test]
fn restart_raw_drops_shape_and_ordering() {
    // THE RAW-LAYER GAP BLACKOUT: the tether subnets DROPped at the raw
    // hook (an EARLIER netfilter priority than filter — vpnhotspot's
    // filter-plane ACCEPTs cannot shadow it, and vpnhotspot never
    // writes the raw table). The DHCP RETURNs must ride ABOVE the
    // drops (the clients' renewals survive the gap); with -I 1 the
    // insertion order is inverted — the DROPs first, the RETURNs last.
    let cfg = make_cfg();
    let cmds = build_restart_raw_drops(&cfg);
    // one DROP per subnet + the four DHCP RETURNs (v4 pairs + the v6 pair)
    assert_eq!(
        cmds.len(),
        cfg.tether_subnets.len() + 4,
        "one DROP per subnet + the four DHCP RETURNs"
    );
    for c in &cmds {
        assert_eq!(c[0], "-t", "every op targets its table");
        assert_eq!(c[1], "raw", "the raw table only");
        assert_eq!(c[2], "-I");
    }
    // the LAST inserted rules (the highest positions) are the DHCP RETURNs
    let last = &cmds[cmds.len() - 1];
    assert!(
        last.contains(&"--sport".to_string()) && last.contains(&"RETURN".to_string()),
        "the DHCP RETURNs must be inserted last (they end up above the DROPs)"
    );
    // every DROP is subnet-scoped
    for c in &cmds[..cfg.tether_subnets.len()] {
        assert!(
            c.contains(&"-s".to_string()) && c.contains(&"DROP".to_string()),
            "the gap drops are subnet-scoped DROPs"
        );
    }
}

#[test]
fn mangle_confinement_stream_and_pair_mirrors() {
    // THE MANGLE CONFINEMENT (the unshadowable layer): the bring-up
    // stream declares and builds the CONFINE+VET chain pair — the DHCP
    // RETURN, the established RETURN, the local-subnet RETURNs, the
    // VET jump, the tail DROP, and the per-iface PREROUTING jumps.
    // The pair commands carry the mangle mirrors (-s client -d ip into
    // the VET chain — the pair's BOTH legs), and the delete derives the
    // exact -D. A shadow window cannot let a client ride another's
    // grant: the cross-client packet misses the mirror and dies at the
    // tail, before any filter rule.
    let cfg = make_cfg();
    let stream = build_setup_stream(&cfg);
    for frag in [
        ":WHITELIST_MANGLE - [0:0]",
        ":WHITELIST_MVET - [0:0]",
        "--dport 67",
        "--ctstate ESTABLISHED,RELATED",
        "-j WHITELIST_MVET",
        "-j DROP",
    ] {
        assert!(stream.contains(frag), "the mangle stream must carry: {frag}");
    }
    for iface in ["wlan1", "eth0"] {
        assert!(
            stream.contains(&format!("-I PREROUTING 1 -i {iface}")),
            "the mangle confinement must be jumped per tether iface"
        );
    }
    // the pair mirror: the insert
    let inserts = build_pair_commands(&cfg, "192.168.43.50", "93.184.216.34");
    let mirror = inserts
        .iter()
        .find(|c| c.iter().any(|s| s == "WHITELIST_MVET"))
        .expect("the pair commands must carry the mangle mirror");
    assert!(mirror.contains(&"-s".to_string()) && mirror.contains(&"192.168.43.50".to_string()));
    assert!(mirror.contains(&"-d".to_string()) && mirror.contains(&"93.184.216.34".to_string()));
    assert!(mirror.contains(&"-j".to_string()) && mirror.contains(&"ACCEPT".to_string()),
        "the mirror must ACCEPT (pass the confinement) — a RETURN dies at the caller's tail DROP");
    // the delete derives the exact -D
    let deletes = build_pair_delete_commands(&cfg, "192.168.43.50", "93.184.216.34");
    let dmirror = deletes
        .iter()
        .find(|c| c.iter().any(|s| s == "WHITELIST_MVET"))
        .expect("the pair deletes must derive the mangle -D");
    assert_eq!(dmirror[0], "-D");
    assert!(dmirror.contains(&"192.168.43.50".to_string()));
    // the OFF teardown: the jumps deleted, the chains flushed+deleted
    let teardown = build_teardown_commands(&cfg);
    let tjoined: Vec<String> = teardown.iter().map(|(_, c)| c.join(" ")).collect();
    for iface in ["wlan1", "eth0"] {
        assert!(
            tjoined.iter().any(|c| {
                c.contains("-t mangle -D PREROUTING")
                    && c.contains(&format!("-i {iface}"))
                    && c.contains("-j WHITELIST_MANGLE")
            }),
            "the OFF teardown must remove the mangle jump for {iface}"
        );
    }
    for chain in ["WHITELIST_MANGLE", "WHITELIST_MVET"] {
        assert!(
            tjoined.iter().any(|c| c.contains(&format!("-t mangle -X {chain}"))),
            "the OFF teardown must delete {chain}"
        );
    }
}

#[test]
fn pair_stream_batches_filter_and_mangle_blocks() {
    // THE BATCHED PAIR ARM: one restore stream per pair — the filter
    // block (the pair rules) + the mangle block (the confinement
    // mirror, the -t stripped since the block declares the table). The
    // v6 pair carries the filter block only (the mangle confinement is
    // v4). This is what lets an 8-pair burst arm inside the reply's
    // 250ms arm-wait.
    let cfg = make_cfg();
    let stream = build_pair_stream(&cfg, "192.168.43.50", "93.184.216.34", false)
        .expect("a pair stream must exist");
    assert!(stream.contains("*filter\n"), "the filter block");
    assert!(stream.contains("*mangle\n"), "the mangle block");
    assert!(stream.contains("-A WHITELIST_MVET -s 192.168.43.50 -d 93.184.216.34"));
    assert!(stream.contains("-j ACCEPT"), "the mirror ACCEPTs");
    assert!(!stream.contains("-t mangle"), "the block declares the table — no -t inside");
    assert!(stream.ends_with("COMMIT\n"), "the blocks commit");
    // the v6 shape: the filter block only
    let v6 = build_pair_stream(&cfg, "fd00::2", "2606:4700::1", true)
        .expect("a v6 pair stream must exist");
    assert!(v6.contains("*filter\n"));
    assert!(!v6.contains("*mangle\n"), "the v6 pair carries no mangle block");
}

#[test]
fn mangle_confinement_admits_the_static_ip_grants() {
    // THE LIVE REGRESSION (2026-12-25): the static grant 151.101.3.42
    // (whitelist_cidrs, loaded v63) was raw-blocked — the mangle
    // confinement (the unshadowable layer added 2026-12-24) had NO
    // path for the static ipset grants: only the DHCP/established/local
    // RETURNs and the DNS-learned MVET pair mirrors. A static grant is
    // not a learned pair → no MVET mirror → the tail DROP ate it before
    // the filter's ipset rule ran. The confinement must admit the
    // signed whitelist_cidrs networks (the filter's ipset rules do the
    // port adjudication).
    let cfg = make_cfg();
    let mut sets = Ipsets::empty();
    sets.tcp.insert("151.101.3.42/32".to_string());
    sets.udp.insert("192.0.2.10/32".to_string());
    let stream = build_setup_stream_with_ipsets(&cfg, &sets, false);
    // the confinement admits BOTH static networks, per protocol
    assert!(
        stream.contains("-A WHITELIST_MANGLE -d 151.101.3.42/32 -p tcp")
            && stream.contains("-j ACCEPT"),
        "the confinement must admit the tcp static grant\n{stream}"
    );
    assert!(
        stream.contains("-A WHITELIST_MANGLE -d 192.0.2.10/32 -p udp"),
        "the confinement must admit the udp static grant"
    );
    // the admits come BEFORE the tail DROP in the confinement (the
    // stream's append order = the chain's final order)
    let lines: Vec<&str> = stream.lines().collect();
    let admit = lines
        .iter()
        .position(|l| l.contains("WHITELIST_MANGLE -d 151.101.3.42/32"))
        .expect("the tcp admit line");
    let tail = lines
        .iter()
        .position(|l| l.contains("WHITELIST_MANGLE") && l.ends_with("-j DROP"))
        .expect("the confinement tail");
    assert!(admit < tail, "the static admits must precede the tail DROP");
    // and the empty-set case still builds (no admits, unchanged)
    let empty = build_setup_stream(&cfg);
    assert!(!empty.contains("WHITELIST_MANGLE -s "));
}

/// THE CROSS-LAYER INVARIANT PIN (the "don't regress again" test): every
/// rule family the FILTER table uses to grant traffic must also have a
/// path through the MANGLE confinement. The confinement runs BEFORE the
/// filter — a grant that exists only in filter is unreachable when the
/// confinement's tail DROP fires first. This test enumerates the filter's
/// grant kinds and asserts the confinement's shape covers each:
///   - the learned pairs (the MVET mirrors — build_pair_commands adds them)
///   - the static IP grants (the whitelist_cidrs networks — admitted in
///     the confinement body)
///   - the local subnets (the RETURN)
/// A NEW grant kind added to the filter without its confinement path
/// fails here (the 2026-12-25 regression was exactly this: the static
/// grants' confinement path was missing).
#[test]
fn confinement_covers_every_filter_grant_kind() {
    let cfg = make_cfg();
    let mut sets = Ipsets::empty();
    sets.tcp.insert("151.101.3.42/32".to_string());
    let stream = build_setup_stream_with_ipsets(&cfg, &sets, false);

    // 1. the static grant: its network appears in the confinement
    assert!(
        stream.contains("-A WHITELIST_MANGLE -d 151.101.3.42/32"),
        "the filter's static ipset grant must have a confinement path"
    );

    // 2. the learned pair: the pair command's mangle mirror lands in MVET
    let pairs = build_pair_commands(&cfg, "172.19.203.248", "140.82.114.4");
    assert!(
        pairs.iter().any(|c| c.iter().any(|a| a == "WHITELIST_MVET")),
        "the filter's pair grant must have a confinement mirror (MVET)"
    );

    // 3. the local subnets: the confinement RETURNs them
    for sub in &cfg.tether_subnets {
        assert!(
            stream.contains(&format!("-A WHITELIST_MANGLE -d {} ", sub))
                || stream.contains(&format!("-A WHITELIST_MANGLE -d {}", sub)),
            "the filter's local-subnet grants must have a confinement RETURN"
        );
    }

    // the confinement terminates in the tail DROP (the never-vetted case)
    assert!(
        stream.lines().any(|l| l.contains("WHITELIST_MANGLE") && l.ends_with("-j DROP")),
        "the confinement must keep its tail DROP"
    );
}
