//! Config loading + validation — Rust port of load_config/_validate_config
//! with the v2 keys added (signed handoff files, state dir). Fail-fast
//! with named-key errors.

pub const REQUIRED_KEYS: &[&str] = &[
    "TETHER_INTERFACES",
    "TETHER_SUBNETS",
    "PROXY_LISTEN_PORT",
    "UPSTREAM_DNS",
    "WHITELIST_CHAIN",
    "MAIN_CHAIN",
];

/// The daemon's runtime configuration. Values are pre-validated.
#[derive(Clone, Debug)]
pub struct Config {
    pub tether_interfaces: Vec<String>,
    pub tether_subnets: Vec<String>,
    pub proxy_listen_port: u16,
    pub upstream_dns: std::net::SocketAddr,
    pub whitelist_chain: String,
    pub main_chain: String,
    pub afwall_return_chains: Vec<String>,
    /// signed handoff dir (app filesDir via root); empty = file mode off
    /// (then whitelist files come from HANDOFF_DIR-agnostic plain paths)
    pub handoff_dir: String,
    /// root-owned state dir (pinned pubkey, version counters)
    pub state_dir: String,
    pub max_entries: usize,
    pub rate_limit_qps: u64,
    pub rate_limit_burst: u64,
    pub max_tcp_clients: usize,
    pub reply_fwmark: u32,
    pub resource_limits: bool,
}

fn jstr(v: &crate::minijson::Json) -> Option<String> {
    match v {
        crate::minijson::Json::Str(s) => Some(s.clone()),
        crate::minijson::Json::Num(n) => Some(format!("{}", *n as u64)),
        _ => None,
    }
}

fn jarr_strings(v: &crate::minijson::Json) -> Option<Vec<String>> {
    match v {
        crate::minijson::Json::Arr(items) => items.iter().map(jstr).collect(),
        _ => None,
    }
}

pub fn load(path: &str) -> Result<Config, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read config {}: {}", path, e))?;
    let root = crate::minijson::parse(&raw)?;
    let section = match &root {
        crate::minijson::Json::Obj(pairs) => pairs
            .iter()
            .find(|(k, _)| k == "dns_whitelist_daemon")
            .map(|(_, v)| v.clone())
            .unwrap_or(root.clone()),
        _ => root,
    };
    let pairs = match &section {
        crate::minijson::Json::Obj(pairs) => pairs.clone(),
        _ => return Err("config is not an object".into()),
    };
    let get = |key: &str| pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone());
    let missing: Vec<&str> = REQUIRED_KEYS
        .iter()
        .filter(|k| get(k).is_none())
        .copied()
        .collect();
    if !missing.is_empty() {
        return Err(format!("config missing keys: {}", missing.join(", ")));
    }
    let errors = validate(&pairs);
    if !errors.is_empty() {
        return Err(format!("config invalid:\n  {}", errors.join("\n  ")));
    }
    Ok(Config {
        tether_interfaces: jarr_strings(&get("TETHER_INTERFACES").unwrap()).unwrap_or_default(),
        tether_subnets: jarr_strings(&get("TETHER_SUBNETS").unwrap()).unwrap_or_default(),
        proxy_listen_port: get("PROXY_LISTEN_PORT").and_then(|v| jstr(&v)).and_then(|s| s.parse().ok()).unwrap_or(5353),
        upstream_dns: get("UPSTREAM_DNS")
            .and_then(|v| jstr(&v))
            .and_then(|s| {
                use std::str::FromStr;
                std::net::SocketAddr::from_str(&format!("{}:53", s)).ok()
            })
            .unwrap(),
        whitelist_chain: jstr(&get("WHITELIST_CHAIN").unwrap()).unwrap(),
        main_chain: jstr(&get("MAIN_CHAIN").unwrap()).unwrap(),
        afwall_return_chains: get("AFWALL_RETURN_CHAINS").and_then(|v| jarr_strings(&v)).unwrap_or_default(),
        handoff_dir: get("HANDOFF_DIR").and_then(|v| jstr(&v)).unwrap_or_default(),
        state_dir: get("STATE_DIR").and_then(|v| jstr(&v)).unwrap_or_default(),
        max_entries: get("MAX_ENTRIES").and_then(|v| jstr(&v)).and_then(|s| s.parse().ok()).unwrap_or(100000),
        rate_limit_qps: get("RATE_LIMIT_QPS").and_then(|v| jstr(&v)).and_then(|s| s.parse().ok()).unwrap_or(25),
        rate_limit_burst: get("RATE_LIMIT_BURST").and_then(|v| jstr(&v)).and_then(|s| s.parse().ok()).unwrap_or(10),
        max_tcp_clients: get("MAX_TCP_CLIENTS").and_then(|v| jstr(&v)).and_then(|s| s.parse().ok()).unwrap_or(32),
        reply_fwmark: get("REPLY_FWMARK").and_then(|v| jstr(&v)).and_then(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok()).unwrap_or(0x20000),
        resource_limits: get("RESOURCE_LIMITS").map(|v| matches!(v, crate::minijson::Json::Bool(true))).unwrap_or(false),
    })
}

/// Validate a raw key/value list; returns named-key errors (empty = valid).
pub fn validate(pairs: &[(String, crate::minijson::Json)]) -> Vec<String> {
    let mut errors = Vec::new();
    let get = |key: &str| pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone());
    for key in REQUIRED_KEYS {
        if get(key).is_none() {
            errors.push(format!("{}: missing", key));
        }
    }

    fn int_check(get: &dyn Fn(&str) -> Option<crate::minijson::Json>, key: &str, lo: i64, hi: i64, errors: &mut Vec<String>) {
        if let Some(v) = get(key) {
            let s = match &v {
                crate::minijson::Json::Str(s) => Some(s.clone()),
                crate::minijson::Json::Num(n) => Some(format!("{}", *n as i64)),
                _ => None,
            };
            match s.and_then(|s| s.parse::<i64>().ok()) {
                Some(n) if lo <= n && n <= hi => {}
                Some(n) => errors.push(format!("{}: {} out of range [{}, {}]", key, n, lo, hi)),
                None => errors.push(format!("{}: not an integer", key)),
            }
        }
    }
    int_check(&get, "PROXY_LISTEN_PORT", 1, 65535, &mut errors);
    int_check(&get, "MAX_ENTRIES", 1, 1_000_000, &mut errors);
    int_check(&get, "RATE_LIMIT_QPS", 0, 10000, &mut errors);
    int_check(&get, "RATE_LIMIT_BURST", 1, 10000, &mut errors);
    int_check(&get, "MAX_TCP_CLIENTS", 1, 4096, &mut errors);

    match get("TETHER_INTERFACES").and_then(|v| jarr_strings(&v)) {
        None => errors.push("TETHER_INTERFACES: missing".into()),
        Some(list) if list.is_empty() => {
            errors.push("TETHER_INTERFACES: must be a non-empty list of interface names".into())
        }
        Some(list) => {
            for i in &list {
                if i.is_empty() || !i.chars().all(|c| c.is_alphanumeric() || c == '-' || c == '.') {
                    errors.push(format!("TETHER_INTERFACES: invalid interface name ({:?})", i));
                }
            }
        }
    }

    let ifaces = get("TETHER_INTERFACES").and_then(|v| jarr_strings(&v));
    match get("TETHER_SUBNETS").and_then(|v| jarr_strings(&v)) {
        None => errors.push("TETHER_SUBNETS: missing".into()),
        Some(subnets) => match &ifaces {
            Some(ifaces) if ifaces.len() == subnets.len() => {
                for s in &subnets {
                    if crate::grammar::valid_ipv4_or_cidr(s).is_none() {
                        errors.push(format!("TETHER_SUBNETS: not a valid network ({:?})", s));
                    } else {
                        if !s.contains('/') {
                            errors.push(format!(
                                "TETHER_SUBNETS: entries must be the interface ADDRESS form (ip/prefix), got {:?}",
                                s
                            ));
                            continue;
                        }
                        // gateway derivation strips the prefix: a network-
                        // address entry ("10.0.0.0/24") yields the wrong
                        // gateway (the documented footgun)
                        let (addr, prefix) = s.split_once('/').unwrap();
                        let octets: Vec<u8> = addr
                            .split('.')
                            .filter_map(|o| o.parse().ok())
                            .collect();
                        if octets.len() == 4 {
                            let host =
                                u32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]]);
                            let plen: u32 = prefix.parse().unwrap_or(32);
                            let mask = if plen == 0 { 0 } else { u32::MAX << (32 - plen) };
                            if host & !mask == 0 {
                                errors.push(format!(
                                    "TETHER_SUBNETS: network-address form ({:?}) yields the wrong gateway; use the interface address",
                                    s
                                ));
                            }
                        }
                    }
                }
            }
            _ => errors.push("TETHER_SUBNETS: must be a list parallel to TETHER_INTERFACES".into()),
        },
    }

    if let Some(up) = get("UPSTREAM_DNS").and_then(|v| jstr(&v)) {
        if !crate::grammar::valid_ipv4(&up) {
            errors.push(format!("UPSTREAM_DNS: must be an IPv4 address ({:?})", up));
        }
    }

    for key in ["WHITELIST_CHAIN", "MAIN_CHAIN"] {
        if let Some(c) = get(key).and_then(|v| jstr(&v)) {
            if c.is_empty() || !c.chars().all(|ch| ch.is_alphanumeric() || ch == '_' || ch == '-') {
                errors.push(format!("{}: invalid chain name ({:?})", key, c));
            }
        }
    }

    errors
}
