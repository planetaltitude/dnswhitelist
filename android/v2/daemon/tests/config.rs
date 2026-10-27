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
            "AFWALL_RETURN_CHAINS": ["afwall-wifi-lan"]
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
    assert!(errors.iter().any(|e| e.contains("PROXY_LISTEN_PORT")), "{:?}", errors);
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
        Json::Arr(vec![Json::Str("10.0.0.0/24".into()), Json::Str("not-a-subnet".into())]),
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
        Json::Arr(vec![Json::Str("10.0.0.0/24".into()), Json::Str("10.0.1.0/24".into())]),
    ));
    let errors = dns_whitelist_daemon::config::validate(&pairs);
    assert!(errors.iter().any(|e| e.contains("network-address form") || e.contains("interface ADDRESS form")));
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
        Json::Arr(vec![Json::Str("eth0".into()), Json::Str("bad iface;name".into())]),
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
    assert_eq!(cfg.tether_interfaces, vec!["wlan1", "eth0"]);
    assert_eq!(cfg.proxy_listen_port, 5353);
    assert_eq!(cfg.upstream_dns.to_string(), "10.64.0.1:53");
    assert_eq!(cfg.rate_limit_qps, 25);
    assert_eq!(cfg.rate_limit_burst, 10);
    assert_eq!(cfg.afwall_return_chains, vec!["afwall-wifi-lan", "afwall-tether"]);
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
