//! CLI: `--check` prints iptables commands without executing (dry-run),
//! byte-compatible with the python daemon's --check for the parity diff.

use dns_whitelist_daemon::iptables::{self, Config};
use dns_whitelist_daemon::minijson;
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!("usage: dns_whitelist_daemon --check <config.json>");
    ExitCode::FAILURE
}

pub fn run(args: &[String]) -> Result<(), ExitCode> {
    let mut check = false;
    let mut config_path: Option<&str> = None;
    for a in args.iter().skip(1) {
        match a.as_str() {
            "--check" => check = true,
            _ => config_path = Some(a),
        }
    }
    if !check || config_path.is_none() {
        return Err(usage());
    }
    let raw = match std::fs::read_to_string(config_path.unwrap()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cannot read config: {}", e);
            return Err(ExitCode::FAILURE);
        }
    };
    let cfg = parse_config(&raw).map_err(|e| {
        eprintln!("config invalid: {}", e);
        ExitCode::FAILURE
    })?;
    println!("# --- chain setup ---");
    for (family, cmd) in iptables::build_iptables_commands(&cfg) {
        println!("{} {}", if family == "v6" { "ip6tables -w 5" } else { "iptables -w 5" }, cmd.join(" "));
    }
    println!("# --- per-pair rules (example) ---");
    for cmd in iptables::build_pair_commands(&cfg, "192.168.43.100", "1.2.3.4") {
        println!("iptables -w 5 {}", cmd.join(" "));
    }
    println!("# --- teardown ---");
    for (family, cmd) in iptables::build_teardown_commands(&cfg) {
        println!("{} {}", if family == "v6" { "ip6tables -w 5" } else { "iptables -w 5" }, cmd.join(" "));
    }
    println!("# whitelist: (app filesDir via config)");
    println!("# upstream: {} port 53", cfg.upstream_dns);
    println!("# listen: 0.0.0.0:{} (udp+tcp)", cfg.proxy_listen_port);
    Ok(())
}

fn jstr(v: &minijson::Json) -> Option<String> {
    match v {
        minijson::Json::Str(s) => Some(s.clone()),
        minijson::Json::Num(n) => Some(format!("{}", *n as u64)),
        _ => None,
    }
}

fn jarr_strings(v: &minijson::Json) -> Option<Vec<String>> {
    match v {
        minijson::Json::Arr(items) => items.iter().map(jstr).collect(),
        _ => None,
    }
}

fn parse_config(raw: &str) -> Result<Config, String> {
    let root = minijson::parse(raw)?;
    // root object -> "dns_whitelist_daemon" object (fall back to root itself)
    let section = match &root {
        minijson::Json::Obj(pairs) => pairs
            .iter()
            .find(|(k, _)| k == "dns_whitelist_daemon")
            .map(|(_, v)| v.clone())
            .unwrap_or(root.clone()),
        _ => root,
    };
    let pairs = match &section {
        minijson::Json::Obj(pairs) => pairs,
        _ => return Err("config is not an object".into()),
    };
    let get = |key: &str| pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v);
    Ok(Config {
        tether_interfaces: jarr_strings(get("TETHER_INTERFACES").ok_or("TETHER_INTERFACES missing")?)
            .ok_or("TETHER_INTERFACES not a string array")?,
        tether_subnets: jarr_strings(get("TETHER_SUBNETS").ok_or("TETHER_SUBNETS missing")?)
            .ok_or("TETHER_SUBNETS not a string array")?,
        proxy_listen_port: jstr(get("PROXY_LISTEN_PORT").ok_or("PROXY_LISTEN_PORT missing")?)
            .ok_or("PROXY_LISTEN_PORT not a value")?,
        upstream_dns: jstr(get("UPSTREAM_DNS").ok_or("UPSTREAM_DNS missing")?)
            .ok_or("UPSTREAM_DNS not a value")?,
        whitelist_chain: jstr(get("WHITELIST_CHAIN").ok_or("WHITELIST_CHAIN missing")?)
            .ok_or("WHITELIST_CHAIN not a value")?,
        main_chain: jstr(get("MAIN_CHAIN").ok_or("MAIN_CHAIN missing")?)
            .ok_or("MAIN_CHAIN not a value")?,
        afwall_return_chains: get("AFWALL_RETURN_CHAINS")
            .and_then(jarr_strings)
            .unwrap_or_default(),
    })
}
