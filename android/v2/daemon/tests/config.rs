//! Config validation tests — parity with ConfigValidationTests in
//! android/test_daemon_security.py + v2 key handling.

use dns_whitelist_daemon::minijson::{parse, Json};

fn base_pairs() -> Vec<(String, Json)> {
    let raw = r#"{
        "dns_whitelist_daemon": {
            "TETHER_INTERFACES": ["wlan1", "eth0"],
            "TETHER_SUBNETS": ["10.30.241.33/24", "10.231.221.198/24"],
            "PROXY_LISTEN_PORT": 5353,
            "UPSTREAM_DNS": "10.64.0.1",
            "WHITELIST_CHAIN": "WHITELIST",
            "MAIN_CHAIN": "FORWARD",
            "AFWALL_RETURN_CHAINS": ["afwall-wifi-lan", "afwall-tether", "afwall-wifi-postcustom"]
        }
    }"#;
    match parse(raw).unwrap() {
        Json::Obj(pairs) => pairs
            .into_iter()
            .find(|(k, _)| k == "dns_whitelist_daemon")
            .map(|(_, v)| match v {
                Json::Obj(p) => p,
                _ => panic!(),
            })
            .unwrap(),
        _ => panic!(),
    }
}

#[test]
fn test_valid_config_no_errors() {
    let pairs = base_pairs();
    assert!(dns_whitelist_daemon::config::validate(&pairs).is_empty());
}

#[test]
fn test_invalid_port_named() {
    let mut pairs = base_pairs();
    pairs.retain(|(k, _)| k != "PROXY_LISTEN_PORT");
    pairs.push(("PROXY_LISTEN_PORT".into(), Json::Str("abc".into())));
    let errors = dns_whitelist_daemon::config::validate(&pairs);
    assert!(
        errors.iter().any(|e| e.contains("PROXY_LISTEN_PORT")),
        "{:?}",
        errors
    );
}

#[test]
fn test_port_out_of_range() {
    let mut pairs = base_pairs();
    pairs.retain(|(k, _)| k != "PROXY_LISTEN_PORT");
    pairs.push(("PROXY_LISTEN_PORT".into(), Json::Num(99999.0)));
    let errors = dns_whitelist_daemon::config::validate(&pairs);
    assert!(errors.iter().any(|e| e.contains("PROXY_LISTEN_PORT")));
}

#[test]
fn test_malformed_subnet_named() {
    let mut pairs = base_pairs();
    pairs.retain(|(k, _)| k != "TETHER_SUBNETS");
    pairs.push((
        "TETHER_SUBNETS".into(),
        Json::Arr(vec![
            Json::Str("10.0.0.0/24".into()),
            Json::Str("not-a-subnet".into()),
        ]),
    ));
    let errors = dns_whitelist_daemon::config::validate(&pairs);
    assert!(errors.iter().any(|e| e.contains("TETHER_SUBNETS")));
}

#[test]
fn test_subnet_count_mismatch() {
    let mut pairs = base_pairs();
    pairs.retain(|(k, _)| k != "TETHER_SUBNETS");
    pairs.push((
        "TETHER_SUBNETS".into(),
        Json::Arr(vec![Json::Str("10.0.0.0/24".into())]),
    ));
    let errors = dns_whitelist_daemon::config::validate(&pairs);
    assert!(errors.iter().any(|e| e.contains("TETHER_SUBNETS")));
}

#[test]
fn test_subnet_interface_address_form_required() {
    // network-address form (no gateway address) is the documented footgun
    let mut pairs = base_pairs();
    pairs.retain(|(k, _)| k != "TETHER_SUBNETS");
    pairs.push((
        "TETHER_SUBNETS".into(),
        Json::Arr(vec![
            Json::Str("10.0.0.0/24".into()),
            Json::Str("10.0.1.0/24".into()),
        ]),
    ));
    let errors = dns_whitelist_daemon::config::validate(&pairs);
    assert!(errors
        .iter()
        .any(|e| e.contains("network-address form") || e.contains("interface ADDRESS form")));
}

#[test]
fn test_invalid_upstream_named() {
    let mut pairs = base_pairs();
    pairs.retain(|(k, _)| k != "UPSTREAM_DNS");
    pairs.push(("UPSTREAM_DNS".into(), Json::Str("gateway.local".into())));
    let errors = dns_whitelist_daemon::config::validate(&pairs);
    assert!(errors.iter().any(|e| e.contains("UPSTREAM_DNS")));
}

#[test]
fn test_invalid_iface_name_named() {
    let mut pairs = base_pairs();
    pairs.retain(|(k, _)| k != "TETHER_INTERFACES");
    pairs.push((
        "TETHER_INTERFACES".into(),
        Json::Arr(vec![
            Json::Str("eth0".into()),
            Json::Str("bad iface;name".into()),
        ]),
    ));
    let errors = dns_whitelist_daemon::config::validate(&pairs);
    assert!(errors.iter().any(|e| e.contains("TETHER_INTERFACES")));
}

#[test]
fn test_bad_chain_name_named() {
    let mut pairs = base_pairs();
    pairs.retain(|(k, _)| k != "MAIN_CHAIN");
    pairs.push(("MAIN_CHAIN".into(), Json::Str("FOR;WARD".into())));
    let errors = dns_whitelist_daemon::config::validate(&pairs);
    assert!(errors.iter().any(|e| e.contains("MAIN_CHAIN")));
}

#[test]
fn test_missing_required_key_named() {
    let mut pairs = base_pairs();
    pairs.retain(|(k, _)| k != "WHITELIST_CHAIN");
    let errors = dns_whitelist_daemon::config::validate(&pairs);
    assert!(errors.iter().any(|e| e.contains("WHITELIST_CHAIN")));
}

#[test]
fn test_load_full_config() {
    let cfg = dns_whitelist_daemon::config::load("config.json").unwrap();
    // the dev fixture carries the full 4-iface set (base pair + the USB
    // tether names) — exercises multi-interface parsing
    assert_eq!(
        cfg.tether_interfaces,
        vec!["wlan1", "eth0", "usb0", "rndis0"]
    );
    assert_eq!(cfg.proxy_listen_port, 5353);
    assert_eq!(cfg.upstream_dns.to_string(), "10.64.0.1:53");
    assert_eq!(cfg.rate_limit_qps, 25);
    assert_eq!(cfg.rate_limit_burst, 10);
    assert_eq!(
        cfg.afwall_return_chains,
        vec!["afwall-wifi-lan", "afwall-tether", "afwall-wifi-postcustom"]
    );
}

#[test]
fn test_minijson_roundtrip() {
    let raw = r#"{"a": [1, 2, "x"], "b": {"c": "d"}, "e": true, "f": -3}"#;
    let v = parse(raw).unwrap();
    match v {
        Json::Obj(pairs) => {
            assert_eq!(pairs.len(), 4);
            assert!(matches!(pairs[3].1, Json::Num(n) if n == -3.0));
        }
        _ => panic!(),
    }
}

// === Tether subnet auto-detect (Stage 5: vpnhotspot renumbering) ===

use dns_whitelist_daemon::config::{
    parse_default_route_ifaces, parse_ip_addr_output, resolve_tether_subnets,
    resolve_tether_subnets_core, test_cfg,
};

#[test]
fn test_parse_ip_addr_output_extracts_v4() {
    let lines = vec![
        "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500",
        "    link/ether 4c:ea:41:6a:d4:cb brd ff:ff:ff:ff:ff:ff",
        "    inet 10.27.41.66/24 brd 10.27.41.255 scope global eth0",
        "       valid_lft forever preferred_lft forever",
        "    inet6 fe80::1/64 scope link",
    ];
    assert_eq!(parse_ip_addr_output(&lines), vec!["10.27.41.66/24"]);
}

#[test]
fn test_parse_skips_loopback_and_lists_all_global() {
    let lines = vec![
        "1: lo: <LOOPBACK,UP,LOWER_UP>",
        "    inet 127.0.0.1/8 scope host lo",
        "3: eth0: <UP>",
        "    inet 172.16.0.9/24 scope global eth0",
        "    inet 10.9.8.7/24 secondary label eth0:1",
    ];
    // all global v4 addrs in order; loopback excluded; the caller takes
    // the first (detect_iface_subnet)
    assert_eq!(
        parse_ip_addr_output(&lines),
        vec!["172.16.0.9/24", "10.9.8.7/24"]
    );
}

#[test]
fn test_parse_no_address_yields_empty() {
    let lines = vec!["3: wlan1: <BROADCAST,MULTICAST> mtu 1500"];
    assert!(parse_ip_addr_output(&lines).is_empty());
}

#[test]
fn test_parse_default_route_ifaces_dedupes_in_order() {
    let text = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
wlan0\t00000000\t00000000\t0003\t0\t0\t0\t00000000\t0\t0\t0
rmnet0\t00000000\t00000000\t0003\t0\t0\t0\t00000000\t0\t0\t0
wlan1\t00AA00A0\t00000000\t0001\t0\t0\t0\t000FFFF8\t0\t0\t0
wlan0\t00000000\t00000000\t0003\t0\t0\t0\t00000000\t0\t0\t0
";
    // every 00000000 row, deduped, first-wins order (wlan1's row is a
    // gateway route, not a default route)
    assert_eq!(parse_default_route_ifaces(text), vec!["wlan0", "rmnet0"]);
}

#[test]
fn test_parse_default_route_ifaces_empty_on_bare_table() {
    let text = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\nwlan1\t00AA00A0\t00000000\t0001\t0\t0\t0\t000FFFF8\t0\t0\t0\n";
    assert!(parse_default_route_ifaces(text).is_empty());
}

#[test]
fn test_resolve_core_explicit_excludes_upstream() {
    // THE BOTH-ENDS REGRESSION: an explicit config on a client-mode
    // phone (its usb iface IS the default route) must not tether-
    // classify the upstream — the pre-fix explicit early-return
    // bypassed the role check and the daemon's inline INPUT block-drop
    // on the upstream iface ate the phone's own inbound DNS replies
    // (server sent, client never received, BOTH daemon states).
    let mut cfg = test_cfg();
    cfg.tether_interfaces = vec!["usb0".into(), "wlan1".into()];
    cfg.tether_subnets = vec!["192.168.42.1/24".into(), "192.168.43.33/24".into()];
    cfg.subnets_explicit = true;
    let lines = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
    resolve_tether_subnets_core(
        &mut cfg,
        Some("usb0"),
        &["usb0".to_string()],
        &|_i| Vec::new(),
        &{
            let l = lines.clone();
            move |m: String| l.borrow_mut().push(m)
        },
    );
    // the upstream is out; the lists stay parallel
    assert_eq!(cfg.tether_interfaces, vec!["wlan1"]);
    assert_eq!(cfg.tether_subnets, vec!["192.168.43.33/24"]);
    let joined = lines.borrow().join("\n");
    assert!(
        joined.contains("iface verdict: usb0 = UPSTREAM"),
        "{}",
        joined
    );
    assert!(!joined.contains("usb0 = TETHER"), "{}", joined);
    assert!(
        joined.contains(
            "final tether config: upstream=usb0 tether=[wlan1:192.168.43.33/24] excluded=[usb0]"
        ),
        "{}",
        joined
    );
}

#[test]
fn test_resolve_core_explicit_without_upstream_collision_untouched() {
    // a server-mode phone: its upstream (rmnet0) is not a tether
    // candidate — the explicit lists pass through verbatim
    let mut cfg = test_cfg();
    let lines = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
    resolve_tether_subnets_core(
        &mut cfg,
        Some("rmnet0"),
        &["rmnet0".to_string()],
        &|_i| Vec::new(),
        &{
            let l = lines.clone();
            move |m: String| l.borrow_mut().push(m)
        },
    );
    assert_eq!(cfg.tether_interfaces, vec!["wlan1", "eth0"]);
    assert_eq!(
        cfg.tether_subnets,
        vec!["192.168.43.33/24", "192.168.42.1/24"]
    );
    let joined = lines.borrow().join("\n");
    assert!(
        joined.contains("wlan1 = TETHER 192.168.43.33/24 (explicit)"),
        "{}",
        joined
    );
    assert!(
        joined.contains("eth0 = TETHER 192.168.42.1/24 (explicit)"),
        "{}",
        joined
    );
    assert!(
        !joined.contains("UPSTREAM (the default route's device) — excluded"),
        "{}",
        joined
    );
}

#[test]
fn test_resolve_core_auto_skips_unaddressed_and_logs_verdicts() {
    let mut cfg = test_cfg();
    cfg.subnets_explicit = false;
    cfg.tether_subnets = vec![];
    let lines = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
    resolve_tether_subnets_core(
        &mut cfg,
        None,
        &[],
        &|i| {
            if i == "wlan1" {
                vec!["192.168.43.33/24".to_string()]
            } else {
                Vec::new()
            }
        },
        &{
            let l = lines.clone();
            move |m: String| l.borrow_mut().push(m)
        },
    );
    // iface/subnet lists stay parallel and every subnet is addr-form
    assert_eq!(cfg.tether_interfaces, vec!["wlan1"]);
    assert_eq!(cfg.tether_subnets, vec!["192.168.43.33/24"]);
    let joined = lines.borrow().join("\n");
    assert!(joined.contains("no default route"), "{}", joined);
    assert!(
        joined.contains("wlan1 = TETHER 192.168.43.33/24"),
        "{}",
        joined
    );
    assert!(joined.contains("eth0 = SKIPPED"), "{}", joined);
    assert!(
        joined.contains(
            "final tether config: upstream=none tether=[wlan1:192.168.43.33/24] skipped=[eth0]"
        ),
        "{}",
        joined
    );
}

#[test]
fn test_resolve_drops_unaddressed_ifaces() {
    let mut cfg = test_cfg();
    cfg.tether_subnets = vec![]; // auto mode
    cfg.subnets_explicit = false;
    resolve_tether_subnets(&mut cfg, &|_m: String| {});
    // iface/subnet lists stay parallel and every subnet is addr-form
    assert_eq!(cfg.tether_interfaces.len(), cfg.tether_subnets.len());
    for s in &cfg.tether_subnets {
        assert!(s.contains('/'));
    }
}

#[test]
fn test_validate_allows_empty_subnets_for_autodetect() {
    use dns_whitelist_daemon::minijson::{parse, Json};
    let raw = r#"{"dns_whitelist_daemon": {
        "TETHER_INTERFACES": ["eth0"],
        "TETHER_SUBNETS": [],
        "PROXY_LISTEN_PORT": 5353,
        "UPSTREAM_DNS": "10.64.0.1",
        "WHITELIST_CHAIN": "WHITELIST",
        "MAIN_CHAIN": "FORWARD"
    }}"#;
    let inner = match parse(raw).unwrap() {
        Json::Obj(pairs) => pairs
            .into_iter()
            .find(|(k, _)| k == "dns_whitelist_daemon")
            .map(|(_, v)| match v {
                Json::Obj(p) => p,
                _ => panic!(),
            })
            .unwrap(),
        _ => panic!(),
    };
    let errors = dns_whitelist_daemon::config::validate(&inner);
    assert!(
        !errors.iter().any(|e| e.contains("TETHER_SUBNETS")),
        "{:?}",
        errors
    );
}

#[test]
fn subnet_change_empty_to_appeared() {
    // live bug: daemon started tether-down (empty set), tether came up
    // empty→appeared via the PURE core (live `ip` needs root):
    // daemon started tether-down (empty set), tether came up
    assert!(dns_whitelist_daemon::config::iface_subnet_sets_differ(
        &[("eth0".to_string(), "10.75.238.144/24".to_string())],
        &[],
        &[],
    ));
}

#[test]
fn subnet_change_same_set_is_false() {
    // same set (order-insensitive) via the PURE core
    assert!(!dns_whitelist_daemon::config::iface_subnet_sets_differ(
        &[
            ("wlan1".to_string(), "10.30.241.33/24".to_string()),
            ("eth0".to_string(), "10.75.238.144/24".to_string()),
        ],
        &["eth0".to_string(), "wlan1".to_string()],
        &[
            "10.75.238.144/24".to_string(),
            "10.30.241.33/24".to_string()
        ],
    ));
    // renumber detected
    assert!(dns_whitelist_daemon::config::iface_subnet_sets_differ(
        &[("eth0".to_string(), "10.9.0.1/24".to_string())],
        &["eth0".to_string()],
        &["10.75.238.144/24".to_string()],
    ));
    // iface dropped detected
    assert!(dns_whitelist_daemon::config::iface_subnet_sets_differ(
        &[("wlan1".to_string(), "10.30.241.33/24".to_string())],
        &["wlan1".to_string(), "eth0".to_string()],
        &[
            "10.30.241.33/24".to_string(),
            "10.75.238.144/24".to_string()
        ],
    ));
    // explicit mode never changes regardless of inputs
    let mut explicit = test_cfg();
    explicit.tether_subnets = vec!["10.0.0.1/24".into()];
    assert!(!dns_whitelist_daemon::config::subnet_set_changed(
        &explicit,
        &[],
        &[]
    ));
}

/// REGRESSION (observed live, wlan1 17:04 / eth0 17:43 incidents): the
/// watchdog's mid-run self-heal read `tether_subnets.is_empty()` as its
/// explicit-config signal — but resolve_tether_subnets FILLS that list
/// with detected values at startup, so auto-detect mode looked explicit
/// and the self-heal was permanently disarmed. An iface coming up
/// mid-run never triggered the restart; the daemon stayed on its
/// startup interface set until manually restarted. The arm/disarm
/// decision must read the parse-time fact (subnets_explicit).
#[test]
fn test_selfheal_survives_startup_fill() {
    // auto-detect mode: parse-time fact says NOT explicit
    let mut cfg = test_cfg();
    cfg.tether_subnets = vec![];
    cfg.subnets_explicit = false;
    // simulate the startup fill (what resolve_tether_subnets produces
    // when the interfaces have live addresses) — deterministic, no `ip`
    cfg.tether_interfaces = vec!["wlan1".into()];
    cfg.tether_subnets = vec!["10.98.195.138/24".into()];
    assert!(!cfg.tether_subnets.is_empty(), "fill happened");
    // the self-heal MUST still be armed: iface-set changed mid-run
    assert!(dns_whitelist_daemon::config::subnet_set_changed(
        &cfg,
        &["wlan1".to_string()],
        &["10.98.195.138/24".to_string()],
    ));
    // and pure iface-swap (wlan1 gone, eth0 appeared) differs too
    assert!(dns_whitelist_daemon::config::iface_subnet_sets_differ(
        &[("eth0".to_string(), "10.13.79.221/24".to_string())],
        &["wlan1".to_string()],
        &["10.98.195.138/24".to_string()],
    ));
    // explicit mode stays disarmed even after a (hypothetical) fill
    let mut explicit = test_cfg();
    explicit.subnets_explicit = true;
    explicit.tether_subnets = vec![];
    assert!(!dns_whitelist_daemon::config::subnet_set_changed(
        &explicit,
        &["wlan1".to_string()],
        &["10.98.195.138/24".to_string()],
    ));
}

/// A minimal VALID config body (all REQUIRED_KEYS + optional keys) —
/// used by the signed-config tests and from_slice checks.
pub fn valid_config_body() -> String {
    r#"{
  "dns_whitelist_daemon": {
    "TETHER_INTERFACES": ["wlan1", "eth0"],
    "TETHER_SUBNETS": [],
    "PROXY_LISTEN_PORT": 5353,
    "UPSTREAM_DNS": "10.64.0.1",
    "WHITELIST_CHAIN": "WHITELIST",
    "MAIN_CHAIN": "FORWARD",
    "AFWALL_RETURN_CHAINS": ["afwall-wifi-lan", "afwall-tether", "afwall-wifi-postcustom"],
    "HANDOFF_DIR": "/data/x/servers/s1",
    "STATE_DIR": "/data/x/servers/s1",
    "TEARDOWN_POLICY": "fail_closed"
  }
}"#
    .to_string()
}

#[test]
fn test_from_slice_parses_and_validates() {
    let cfg = dns_whitelist_daemon::config::from_slice(valid_config_body().as_bytes())
        .expect("valid body must parse");
    assert_eq!(cfg.tether_interfaces, vec!["wlan1", "eth0"]);
    assert_eq!(cfg.teardown_policy, "fail_closed");
    assert_eq!(cfg.proxy_listen_port, 5353);
}

#[test]
fn test_from_slice_rejects_garbage() {
    assert!(dns_whitelist_daemon::config::from_slice(b"not json").is_err());
    assert!(dns_whitelist_daemon::config::from_slice(b"{}").is_err()); // missing keys
    let mut bad = valid_config_body();
    bad = bad.replace("10.64.0.1", "not-an-ip");
    assert!(dns_whitelist_daemon::config::from_slice(bad.as_bytes()).is_err());
}

#[test]
fn test_embedded_defaults_match_app_defaults() {
    let cfg = dns_whitelist_daemon::config::embedded("/h", "/s");
    // identical to the app's hardcoded defaults (DeviceStore): interfaces
    // fixed, subnets auto-detect, upstream the in-tunnel resolver
    assert_eq!(cfg.all_tether_interfaces, vec!["wlan1", "eth0"]);
    assert!(cfg.tether_subnets.is_empty());
    assert_eq!(cfg.proxy_listen_port, 5353);
    assert_eq!(cfg.upstream_dns.to_string(), "10.64.0.1:53");
    assert_eq!(cfg.teardown_policy, "fail_closed");
    assert_eq!(cfg.handoff_dir, "/h");
    assert_eq!(cfg.state_dir, "/s");
}

#[test]
fn test_same_except_policy() {
    use dns_whitelist_daemon::config::{embedded, same_except_policy};
    let mut a = embedded("/h", "/s");
    let mut b = a.clone();
    assert!(same_except_policy(&a, &b));
    // policy-only diff: hot-swappable
    b.teardown_policy = "keep_alive".into();
    assert!(same_except_policy(&a, &b));
    // shape diff: restart — a REAL interface edit changes the DESIRED
    // list (all_tether_interfaces; from_slice sets both fields from
    // TETHER_INTERFACES — an inconsistent tether_interfaces-only edit
    // can't exist from a real parse)
    b.all_tether_interfaces = vec!["wlan1".into()];
    b.tether_interfaces = vec!["wlan1".into()];
    assert!(!same_except_policy(&a, &b));
    // auto-detected subnets (recomputed per run) must not count as a shape
    // diff: same everything else, different detected subnets
    a.tether_subnets = vec!["10.1.2.3/24".into()];
    b = a.clone();
    b.teardown_policy = "fail_open".into();
    b.tether_subnets = vec!["10.9.8.7/24".into()];
    assert!(same_except_policy(&a, &b));
}

#[test]
fn test_same_except_policy_resolve_divergence() {
    // THE RESTART-LOOP REGRESSION: the running cfg's tether_interfaces
    // is resolve_tether_subnets' OUTPUT (down ifaces dropped: wlan1 no
    // IPv4 → [eth0]) while a fresh parse of the SAME config file yields
    // the DESIRED list ([wlan1, eth0]) — the same-version reload must
    // compare EQUAL (no restart), else every daemon's first watchdog
    // tick restarts forever (observed: 36 restarts on the same v557).
    use dns_whitelist_daemon::config::{embedded, same_except_policy};
    let mut running = embedded("/h", "/s"); // the daemon's cfg post-resolve
    running.tether_interfaces = vec!["eth0".into()]; // wlan1 dropped (down)
    let fresh = embedded("/h", "/s"); // the file's re-parse: both ifaces
    assert!(
        same_except_policy(&running, &fresh),
        "the resolve-mutated iface list must not count as a shape change"
    );
    // a GENUINE shape edit still restarts: a new interface added
    let mut genuinely_new = fresh.clone();
    genuinely_new.all_tether_interfaces = vec!["wlan1".into(), "eth0".into(), "usb0".into()];
    assert!(
        !same_except_policy(&running, &genuinely_new),
        "a real interface addition must fire the restart lane"
    );
}

/// AP_ISOLATE parse semantics: absent → true (whitelist-only default),
/// explicit false → off, explicit true → on. Non-bool garbage → default.
#[test]
fn test_ap_isolate_parse() {
    use dns_whitelist_daemon::config::from_slice;
    let body = |ap: &str| {
        format!(
            r#"{{"dns_whitelist_daemon": {{
        "TETHER_INTERFACES": ["wlan1"],
        "TETHER_SUBNETS": [],
        "PROXY_LISTEN_PORT": 5353,
        "UPSTREAM_DNS": "10.64.0.1",
        "WHITELIST_CHAIN": "WHITELIST",
        "MAIN_CHAIN": "FORWARD",
        "AP_ISOLATE": {ap}
    }}
}}"#
        )
    };
    let cfg_absent = from_slice(
        body("true")
            .replace(" \"AP_ISOLATE\": true,", "")
            .as_bytes(),
    )
    .unwrap();
    assert!(cfg_absent.ap_isolate, "absent key defaults ON");
    assert!(from_slice(body("true").as_bytes()).unwrap().ap_isolate);
    assert!(!from_slice(body("false").as_bytes()).unwrap().ap_isolate);
    // non-bool value: the key lookup only matches Json::Bool(false), so a
    // string "false" still defaults ON (same lenient pattern as
    // RESOURCE_LIMITS)
    assert!(from_slice(body("\"false\"").as_bytes()).unwrap().ap_isolate);
}

// === the v6 plane's capability signals (stage 1: detection + logging) ===

use dns_whitelist_daemon::config::{parse_default_v6_route_ifaces, v6_plane_verdict};

#[test]
fn parse_v6_default_routes_dedupes_in_order() {
    // /proc/net/ipv6_route: dst(32) dstlen src srclen nexthop metric
    // refcnt use flags dev — the default route = all-zero dst /00
    let text = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 \
00000000000000000000000000000000 000003e8 00000000 00000000 00000002 wlan0
fe800000000000000000000000000000 40 00000000000000000000000000000000 00 \
00000000000000000000000000000000 00000102 00000000 00000000 00000000 wlan1
00000000000000000000000000000000 00 00000000000000000000000000000000 00 \
fe80000000000000000000000000020a 000003e8 00000000 00000000 00000003 rmnet0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 \
00000000000000000000000000000000 000003e8 00000000 00000000 00000002 wlan0
";
    // the two default routes, deduped (wlan0's second row), in order;
    // the fe80 subnets and the link route are NOT defaults
    assert_eq!(parse_default_v6_route_ifaces(text), vec!["wlan0", "rmnet0"]);
}

#[test]
fn parse_v6_default_routes_empty_on_bare_table() {
    let text = "\
fe800000000000000000000000000000 40 00000000000000000000000000000000 00 \
00000000000000000000000000000000 00000102 00000000 00000000 00000000 wlan1
";
    assert!(parse_default_v6_route_ifaces(text).is_empty());
}

#[test]
fn v6_plane_verdict_requires_both_legs() {
    // the ladder's core: BOTH legs or the fail-closed REJECT plane
    assert!(v6_plane_verdict(true, true));
    assert!(!v6_plane_verdict(true, false));
    assert!(!v6_plane_verdict(false, true));
    assert!(!v6_plane_verdict(false, false));
}

// === the wlan0/wlan1 topology: the route table decides the roles, never the name ===

#[test]
fn topology_wlan0_upstream_wlan1_tether() {
    // the canonical two-wlan topology: wlan0 = the station (the default
    // route), wlan1 = the AP (the tether). The code never assumes
    // 0=upstream/1=tether — the route table decides.
    let mut cfg = test_cfg(); // all_tether_interfaces = [wlan1, eth0]
    cfg.subnets_explicit = false;
    cfg.tether_subnets = vec![];
    let lines = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
    let l2 = lines.clone();
    resolve_tether_subnets_core(
        &mut cfg,
        Some("wlan0"),
        &["wlan0".to_string()],
        &|i| {
            if i == "wlan1" {
                vec!["192.168.43.1/24".to_string()]
            } else {
                Vec::new()
            }
        },
        &move |m: String| l2.borrow_mut().push(m),
    );
    assert_eq!(cfg.tether_interfaces, vec!["wlan1"]);
    assert_eq!(cfg.tether_subnets, vec!["192.168.43.1/24"]);
    let joined = lines.borrow().join("\n");
    assert!(joined.contains("wlan1 = TETHER"), "{}", joined);
    // wlan0 is not a candidate → no per-iface verdict line for it; the
    // upstream determination logs through the header line instead.
    assert!(joined.contains("upstream iface: wlan0"), "{}", joined);
    assert!(!joined.contains("wlan0 = TETHER"), "{}", joined);
}

#[test]
fn topology_config_listed_upstream_still_excluded() {
    // the reversal case: a config that LISTS wlan0 as a tether iface
    // (a single-radio device where wlan0 doubles as the AP). The route
    // table wins: wlan0 is the upstream → excluded despite the config.
    let mut cfg = test_cfg();
    cfg.all_tether_interfaces = vec!["wlan0".into(), "wlan1".into()];
    cfg.subnets_explicit = false;
    cfg.tether_subnets = vec![];
    let lines = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
    let l2 = lines.clone();
    resolve_tether_subnets_core(
        &mut cfg,
        Some("wlan0"),
        &["wlan0".to_string()],
        &|i| {
            if i == "wlan1" {
                vec!["192.168.43.1/24".to_string()]
            } else {
                Vec::new()
            }
        },
        &move |m: String| l2.borrow_mut().push(m),
    );
    assert_eq!(cfg.tether_interfaces, vec!["wlan1"]);
    let joined = lines.borrow().join("\n");
    assert!(joined.contains("wlan0 = UPSTREAM"), "{}", joined);
}

#[test]
fn topology_numbering_inverted_roles_follow_the_route() {
    // the numbering INVERTED: wlan1 is the upstream (the default route)
    // and wlan0 is the AP. If any code assumed 0=upstream/1=tether this
    // would misbehave — assert the roles follow the route, not the name.
    let mut cfg = test_cfg();
    cfg.all_tether_interfaces = vec!["wlan0".into(), "wlan1".into()];
    cfg.subnets_explicit = false;
    cfg.tether_subnets = vec![];
    let lines = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
    let l2 = lines.clone();
    resolve_tether_subnets_core(
        &mut cfg,
        Some("wlan1"),
        &["wlan1".to_string()],
        &|i| {
            if i == "wlan0" {
                vec!["192.168.43.1/24".to_string()]
            } else {
                Vec::new()
            }
        },
        &move |m: String| l2.borrow_mut().push(m),
    );
    assert_eq!(cfg.tether_interfaces, vec!["wlan0"]);
    assert_eq!(cfg.tether_subnets, vec!["192.168.43.1/24"]);
    let joined = lines.borrow().join("\n");
    assert!(joined.contains("wlan1 = UPSTREAM"), "{}", joined);
    assert!(joined.contains("wlan0 = TETHER"), "{}", joined);
}

#[test]
fn topology_explicit_config_wlan0_upstream_excluded() {
    // the c766964 regression, re-pinned for this topology: explicit
    // subnets + a config-listed wlan0 + wlan0 IS the default route →
    // the role exclusion still fires (the both-ends fix).
    let mut cfg = test_cfg();
    cfg.all_tether_interfaces = vec!["wlan0".into(), "wlan1".into()];
    cfg.tether_interfaces = vec!["wlan0".into(), "wlan1".into()];
    cfg.tether_subnets = vec!["192.168.42.1/24".into(), "192.168.43.1/24".into()];
    cfg.subnets_explicit = true;
    let lines = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
    let l2 = lines.clone();
    resolve_tether_subnets_core(
        &mut cfg,
        Some("wlan0"),
        &["wlan0".to_string()],
        &|_i| Vec::new(),
        &move |m: String| l2.borrow_mut().push(m),
    );
    assert_eq!(cfg.tether_interfaces, vec!["wlan1"]);
    assert_eq!(cfg.tether_subnets, vec!["192.168.43.1/24"]);
    let joined = lines.borrow().join("\n");
    assert!(joined.contains("wlan0 = UPSTREAM"), "{}", joined);
}
