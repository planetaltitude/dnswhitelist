//! CLI: `--check` prints iptables commands without executing (dry-run),
//! byte-compatible with the python daemon's --check for the parity diff.

use dns_whitelist_daemon::iptables::{self, Config};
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

/// Minimal JSON value tree (objects, arrays, strings, numbers, bools) —
/// enough for our flat config; no serde dependency.
mod minijson {
    #[derive(Debug, Clone)]
    pub enum Json {
        Str(String),
        Num(f64),
        Bool(bool),
        Arr(Vec<Json>),
        Obj(Vec<(String, Json)>),
    }

    pub fn parse(input: &str) -> Result<Json, String> {
        let bytes: Vec<char> = input.chars().collect();
        let (v, _) = parse_value(&bytes, skip_ws(&bytes, 0))?;
        Ok(v)
    }

    fn skip_ws(b: &[char], mut i: usize) -> usize {
        while i < b.len() && b[i].is_whitespace() {
            i += 1;
        }
        i
    }

    fn parse_value(b: &[char], i: usize) -> Result<(Json, usize), String> {
        if i >= b.len() {
            return Err("unexpected end".into());
        }
        match b[i] {
            '{' => return parse_obj(b, i),
            '[' => return parse_arr(b, i),
            '"' => {
                let (s, ni) = parse_str(b, i)?;
                return Ok((Json::Str(s), ni));
            }
            't' if b[i..].starts_with(&['t', 'r', 'u', 'e']) => Ok((Json::Bool(true), i + 4)),
            'f' if b[i..].starts_with(&['f', 'a', 'l', 's', 'e']) => Ok((Json::Bool(false), i + 5)),
            _ => parse_num(b, i),
        }
    }

    fn parse_obj(b: &[char], mut i: usize) -> Result<(Json, usize), String> {
        i += 1; // {
        let mut pairs = Vec::new();
        i = skip_ws(b, i);
        if i < b.len() && b[i] == '}' {
            return Ok((Json::Obj(pairs), i + 1));
        }
        loop {
            i = skip_ws(b, i);
            let (key, ni) = parse_str(b, i)?;
            i = skip_ws(b, ni);
            if b[i] != ':' {
                return Err("expected ':'".into());
            }
            i = skip_ws(b, i + 1);
            let (val, ni) = parse_value(b, i)?;
            pairs.push((key, val));
            i = skip_ws(b, ni);
            match b.get(i) {
                Some(',') => i += 1,
                Some('}') => return Ok((Json::Obj(pairs), i + 1)),
                _ => return Err("expected ',' or '}'".into()),
            }
        }
    }

    fn parse_arr(b: &[char], mut i: usize) -> Result<(Json, usize), String> {
        i += 1; // [
        let mut items = Vec::new();
        i = skip_ws(b, i);
        if i < b.len() && b[i] == ']' {
            return Ok((Json::Arr(items), i + 1));
        }
        loop {
            i = skip_ws(b, i);
            let (val, ni) = parse_value(b, i)?;
            items.push(val);
            i = skip_ws(b, ni);
            match b.get(i) {
                Some(',') => i += 1,
                Some(']') => return Ok((Json::Arr(items), i + 1)),
                _ => return Err("expected ',' or ']'".into()),
            }
        }
    }

    fn parse_str(b: &[char], mut i: usize) -> Result<(String, usize), String> {
        if b[i] != '"' {
            return Err("expected string".into());
        }
        i += 1;
        let mut s = String::new();
        while i < b.len() {
            match b[i] {
                '"' => return Ok((s, i + 1)),
                '\\' if i + 1 < b.len() => {
                    s.push(b[i + 1]);
                    i += 2;
                }
                c => {
                    s.push(c);
                    i += 1;
                }
            }
        }
        Err("unterminated string".into())
    }

    fn parse_num(b: &[char], i: usize) -> Result<(Json, usize), String> {
        let start = i;
        let mut j = i;
        while j < b.len() && (b[j].is_ascii_digit() || b[j] == '.' || b[j] == '-') {
            j += 1;
        }
        let text: String = b[start..j].iter().collect();
        text.parse::<f64>()
            .map(|n| (Json::Num(n), j))
            .map_err(|_| "bad number".to_string())
    }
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
