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
#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    pub tether_interfaces: Vec<String>,
    pub tether_subnets: Vec<String>,
    /// The FULL interface list (pre-resolution) — the watchdog's subnet
    /// change detector re-checks these EVERY cycle. resolve_tether_
    /// subnets drops unaddressed ifaces from tether_interfaces/tether_
    /// subnets (rules aren't generated for a down iface), but a iface
    /// that gains an address MID-RUN must be re-detected (Stage 5:
    /// startup-down → tether-up left the daemon blind for hours).
    pub all_tether_interfaces: Vec<String>,
    /// Whether TETHER_SUBNETS was non-empty in the JSON (set at parse
    /// time, BEFORE resolve_tether_subnets fills the list). The
    /// watchdog's self-heal arm/disarm decision reads THIS, never
    /// tether_subnets: the startup fill makes the detected values
    /// indistinguishable from an explicit config and would otherwise
    /// permanently disable mid-run detection (observed live: an iface
    /// coming up mid-run never triggered the restart — daemon stuck on
    /// its startup interface set until manually restarted, 17:04 wlan1
    /// and 17:43 eth0 incidents).
    pub subnets_explicit: bool,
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
    /// What happens to the firewall when the app closes (re-read from
    /// the config FILE at teardown time so Settings changes apply on
    /// the next close without a daemon restart):
    /// - fail_closed: keep FORWARD→WHITELIST jump; replace chain
    ///   contents with the REJECT tail only (all new traffic blocked)
    /// - fail_open: full teardown (traffic per afwall/vpnhotspot)
    /// - keep_alive: no teardown (daemon keeps serving)
    pub teardown_policy: String,
    /// Ownership markers (`-m comment --comment dnswhitelist`) on rules
    /// we insert into SHARED built-in chains — the fail_open sweep
    /// deletes by marker (provably ours, zero foreign-deletion risk).
    /// Probed at startup (xt_comment availability); false = kernels
    /// without the module keep today's unmarked rules.
    pub comment_mark: bool,
    /// AP isolation: REJECT same-interface client-to-client FORWARD
    /// traffic (`-i <if> -o <if>` per tether iface, below our WHITELIST
    /// jump). Default TRUE — whitelist-only semantics: pair rules can
    /// never name a client IP as a resolved IP, so inter-client is
    /// already unreachable; the guard is defense-in-depth against
    /// RFC1918-style upstream answers leaking client↔client paths
    /// (e.g. a VPN route for private space) and future pair-rule
    /// shape changes. Gateway↔client traffic is untouched: it lives
    /// in INPUT/OUTPUT, not FORWARD. NOTE: same-AP (wlan1↔wlan1)
    /// client traffic is bridged inside the Wi-Fi driver and NEVER
    /// traverses netfilter — ap_isolate=1 in hostapd is the only real
    /// same-BSS isolation; this guard covers cross-subnet and any
    /// routed path. Set the comment marker for dedup/reassert.
    pub ap_isolate: bool,
    /// The off-tunnel DNS lockdown (DNSWL_OUTPUT's `:53`/`:853` REJECTs
    /// for ANY uid, v4+v6): REJECT the phone's OWN dns egress over any
    /// non-loopback, non-tunnel iface — netd/NetworkStack's
    /// PROTECTED_FROM_VPN connectivity probes bypass VpnService even
    /// under Always-on + block-without-VPN, so only an iptables layer
    /// stops them. Default TRUE (the server posture). Toggle OFF for
    /// the CLIENT-without-VPN role: the phone's own DNS then rides its
    /// upstream (eth0/wlan0) through the tether server's whitelist
    /// resolver. Firewall SHAPE: toggling clean-restarts the daemon
    /// (NOT normalized in same_except_policy — the DNSWL_OUTPUT
    /// contents change). Default ON; only an explicit JSON false turns
    /// it off (mirrors ap_isolate's default-on shape).
    pub block_off_tunnel_dns: bool,
    /// App-lifecycle fact recorded in the signed config (the
    /// Gatekeeper-gated boot-start toggle); the daemon takes no action
    /// on it (it cannot start its own app). Default ON — only an
    /// explicit JSON false turns it off (mirrors ap_isolate's
    /// default-on shape); pre-feature signed configs keep parsing
    /// unchanged.
    pub start_at_boot: bool,
    /// DNSSEC validation on the pair-learn path (dnssec.rs): answers
    /// carrying RRSIGs are cryptographically verified against the root
    /// anchor; a known-signed zone answering without signatures has
    /// its pair REFUSED. Default ON (the user-approved posture: run
    /// DNSSEC on the tether by default — steady-state cost is a cache
    /// hit; first-seen zones pay 2-4 extra upstream queries). Only an
    /// explicit JSON false turns it off. Pure query-policy: normalized
    /// in same_except_policy (a toggle hot-swaps, no daemon restart).
    pub dnssec_validation: bool,
}

/// The marker string on every shared-chain rule we own.
pub const COMMENT_MARK: &str = "dnswhitelist";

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
    let raw =
        std::fs::read_to_string(path).map_err(|e| format!("cannot read config {}: {}", path, e))?;
    from_slice(raw.as_bytes())
}

pub fn from_slice(body: &[u8]) -> Result<Config, String> {
    let raw = String::from_utf8(body.to_vec()).map_err(|_| "config is not UTF-8".to_string())?;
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
        all_tether_interfaces: jarr_strings(&get("TETHER_INTERFACES").unwrap()).unwrap_or_default(),
        tether_subnets: jarr_strings(&get("TETHER_SUBNETS").unwrap()).unwrap_or_default(),
        // from the RAW JSON value, pre-fill: resolve_tether_subnets
        // overwrites tether_subnets with detected values at startup
        subnets_explicit: !jarr_strings(&get("TETHER_SUBNETS").unwrap())
            .unwrap_or_default()
            .is_empty(),
        proxy_listen_port: get("PROXY_LISTEN_PORT")
            .and_then(|v| jstr(&v))
            .and_then(|s| s.parse().ok())
            .unwrap_or(5353),
        upstream_dns: get("UPSTREAM_DNS")
            .and_then(|v| jstr(&v))
            .and_then(|s| {
                use std::str::FromStr;
                std::net::SocketAddr::from_str(&format!("{}:53", s)).ok()
            })
            .unwrap(),
        whitelist_chain: jstr(&get("WHITELIST_CHAIN").unwrap()).unwrap(),
        main_chain: jstr(&get("MAIN_CHAIN").unwrap()).unwrap(),
        afwall_return_chains: get("AFWALL_RETURN_CHAINS")
            .and_then(|v| jarr_strings(&v))
            .unwrap_or_default(),
        handoff_dir: get("HANDOFF_DIR")
            .and_then(|v| jstr(&v))
            .unwrap_or_default(),
        state_dir: get("STATE_DIR").and_then(|v| jstr(&v)).unwrap_or_default(),
        max_entries: get("MAX_ENTRIES")
            .and_then(|v| jstr(&v))
            .and_then(|s| s.parse().ok())
            .unwrap_or(500),
        rate_limit_qps: get("RATE_LIMIT_QPS")
            .and_then(|v| jstr(&v))
            .and_then(|s| s.parse().ok())
            .unwrap_or(25),
        rate_limit_burst: get("RATE_LIMIT_BURST")
            .and_then(|v| jstr(&v))
            .and_then(|s| s.parse().ok())
            .unwrap_or(10),
        max_tcp_clients: get("MAX_TCP_CLIENTS")
            .and_then(|v| jstr(&v))
            .and_then(|s| s.parse().ok())
            .unwrap_or(32),
        // fail_closed default (safer posture); invalid values → default
        teardown_policy: {
            let v = get("TEARDOWN_POLICY")
                .and_then(|v| jstr(&v))
                .unwrap_or_else(|| "fail_closed".to_string());
            match v.as_str() {
                "fail_open" | "keep_alive" => v,
                _ => "fail_closed".to_string(),
            }
        },
        // not config-driven: probed at startup (xt_comment availability)
        comment_mark: true,
        // AP isolation: default ON (whitelist-only posture). Only an
        // explicit JSON false turns it off.
        ap_isolate: !matches!(get("AP_ISOLATE"), Some(crate::minijson::Json::Bool(false))),
        // The off-tunnel DNS lockdown: default ON (the server posture).
        // Only an explicit JSON false turns it off (the client-without-
        // VPN role: the phone's own DNS rides its upstream through the
        // server's whitelist resolver).
        block_off_tunnel_dns: !matches!(
            get("BLOCK_OFF_TUNNEL_DNS"),
            Some(crate::minijson::Json::Bool(false))
        ),
        // START_AT_BOOT: an APP-lifecycle fact recorded in the signed config
        // for auditability (the Gatekeeper-gated boot-start toggle); the
        // daemon itself takes no action on it. Default ON (the safe
        // posture: whitelist enforcement resumes after a reboot instead
        // of silently staying off) — only an explicit JSON false turns
        // it off, mirroring ap_isolate. Not in REQUIRED_KEYS: absent =
        // this default, so pre-feature signed configs keep parsing
        // unchanged (required-izing would fail-close every existing
        // install to embedded defaults on upgrade).
        start_at_boot: !matches!(
            get("START_AT_BOOT"),
            Some(crate::minijson::Json::Bool(false))
        ),
        // DNSSEC_VALIDATION: pair-learn-path signature verification.
        // Default ON — only an explicit JSON false turns it off, mirroring
        // ap_isolate. Not in REQUIRED_KEYS: absent = this default, so
        // pre-feature signed configs keep parsing unchanged.
        dnssec_validation: !matches!(
            get("DNSSEC_VALIDATION"),
            Some(crate::minijson::Json::Bool(false))
        ),
    })
}

/// The UNPAIRED bootstrap config: no signed config verified (no pinned
/// key yet — fresh install), so the daemon runs on constants baked into
/// the binary. Identical to the app's defaults; a compromised app
/// process cannot change them (they are not runtime-writable state).
/// The tether is still dark until a whitelist is imported (unpaired).
pub fn embedded(handoff: &str, state: &str) -> Config {
    use std::str::FromStr;
    Config {
        tether_interfaces: vec!["wlan1".into(), "eth0".into()],
        all_tether_interfaces: vec!["wlan1".into(), "eth0".into()],
        tether_subnets: vec![], // auto-detect
        subnets_explicit: false,
        proxy_listen_port: 5353,
        upstream_dns: std::net::SocketAddr::from_str("10.64.0.1:53").unwrap(),
        whitelist_chain: "WHITELIST".into(),
        main_chain: "FORWARD".into(),
        afwall_return_chains: vec![
            "afwall-wifi-lan".into(),
            "afwall-tether".into(),
            "afwall-wifi-postcustom".into(),
        ],
        handoff_dir: handoff.into(),
        state_dir: state.into(),
        max_entries: 500,
        // raised from 25/10: a real browser-class client fires parallel
        // A/AAAA bursts that blew the old burst instantly (the observed
        // 'rate limited 13 queries in the last 60s' + the slow-tether
        // report); the spoof-flood defense remains the udp_workers cap
        // + the pair-table caps — the limiter is for runaway clients
        rate_limit_qps: 100,
        rate_limit_burst: 100,
        max_tcp_clients: 32,
        teardown_policy: "fail_closed".to_string(),
        comment_mark: true, // probed at startup anyway
        ap_isolate: true,
        start_at_boot: true,
        block_off_tunnel_dns: true,
        dnssec_validation: true,
    }
}

/// True when two configs differ ONLY in teardown_policy — a hot-swappable
/// diff (the policy is read at teardown from the latest verified config).
/// Anything else (interfaces, upstream, ports, chains) changes the
/// firewall shape → the daemon must clean-restart for fresh rules.
pub fn same_except_policy(a: &Config, b: &Config) -> bool {
    let mut x = a.clone();
    let mut y = b.clone();
    x.teardown_policy = String::new();
    y.teardown_policy = String::new();
    // normalize the RESOLVED divergences: the running cfg's
    // tether_interfaces is resolve_tether_subnets' OUTPUT (down ifaces
    // dropped) while a fresh parse yields the DESIRED list — the
    // same-version reload must not restart over the iface-state
    // divergence (the restart-loop bug: 36 restarts on the same v557
    // while wlan1 was down). Compare DESIRED-to-DESIRED: the full
    // interface list is carried in all_tether_interfaces (never
    // resolved); tether_subnets is already cleared (auto-detect).
    x.tether_interfaces = x.all_tether_interfaces.clone();
    y.tether_interfaces = y.all_tether_interfaces.clone();
    x.tether_subnets.clear();
    y.tether_subnets.clear();
    // START_AT_BOOT is app-lifecycle, not firewall shape — a toggle must
    // hot-swap (the daemon takes no action on it), never clean-restart.
    x.start_at_boot = y.start_at_boot;
    // DNSSEC_VALIDATION is pure query-policy (the pair-learn gate reads
    // it per query) — a toggle hot-swaps; no firewall shape changes.
    x.dnssec_validation = y.dnssec_validation;
    x == y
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

    fn int_check(
        get: &dyn Fn(&str) -> Option<crate::minijson::Json>,
        key: &str,
        lo: i64,
        hi: i64,
        errors: &mut Vec<String>,
    ) {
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

    // START_AT_BOOT: optional bool (default ON — only an explicit false
    // turns it off). A wrong-typed value is rejected rather than silently
    // defaulted — the signed config is the audit surface; garbage in it
    // should be named, not ignored.
    if let Some(v) = get("START_AT_BOOT") {
        if !matches!(v, crate::minijson::Json::Bool(_)) {
            errors.push("START_AT_BOOT: must be a bool".into());
        }
    }

    match get("TETHER_INTERFACES").and_then(|v| jarr_strings(&v)) {
        None => errors.push("TETHER_INTERFACES: missing".into()),
        Some(list) if list.is_empty() => {
            errors.push("TETHER_INTERFACES: must be a non-empty list of interface names".into())
        }
        Some(list) => {
            for i in &list {
                if i.is_empty()
                    || !i
                        .chars()
                        .all(|c| c.is_alphanumeric() || c == '-' || c == '.')
                {
                    errors.push(format!(
                        "TETHER_INTERFACES: invalid interface name ({:?})",
                        i
                    ));
                }
            }
        }
    }

    let ifaces = get("TETHER_INTERFACES").and_then(|v| jarr_strings(&v));
    match get("TETHER_SUBNETS").and_then(|v| jarr_strings(&v)) {
        None => errors.push("TETHER_SUBNETS: missing".into()),
        Some(subnets)
            if subnets.is_empty() && !ifaces.as_ref().map(|i| i.is_empty()).unwrap_or(true) =>
        {
            // auto-detect mode: empty list = subnets resolved from the
            // live interface addresses at startup (Stage 5 — vpnhotspot
            // renumbers the tether network; static subnets broke DNS)
        }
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
                        let octets: Vec<u8> =
                            addr.split('.').filter_map(|o| o.parse().ok()).collect();
                        if octets.len() == 4 {
                            let host =
                                u32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]]);
                            let plen: u32 = prefix.parse().unwrap_or(32);
                            let mask = if plen == 0 {
                                0
                            } else {
                                u32::MAX << (32 - plen)
                            };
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
            if c.is_empty()
                || !c
                    .chars()
                    .all(|ch| ch.is_alphanumeric() || ch == '_' || ch == '-')
            {
                errors.push(format!("{}: invalid chain name ({:?})", key, c));
            }
        }
    }

    errors
}

/// Resolve TETHER_SUBNETS from the live interface addresses (`ip -4
/// addr show dev <iface>`). One subnet per interface, first global IPv4
/// address wins; an interface with no address yields NO entry — its
/// rules are simply skipped this generation (hotspot down).
///
/// Auto-detect mode (Stage 5): vpnhotspot renumbers the tether network
/// between runs; static subnets blackholed client DNS (the raw :53
/// drops carried the stale gateway). Detected values overwrite the
/// empty config list — everything downstream keeps reading
/// cfg.tether_subnets unchanged.
///
/// Testability: `addr_lines` is the pre-parsed `ip addr` output so the
/// parsing logic is unit-testable without spawning `ip`.
pub fn parse_ip_addr_output(lines: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for line in lines {
        let line = line.trim();
        // "inet 10.27.41.66/24 brd ..." — take the first global v4 addr
        if let Some(rest) = line.strip_prefix("inet ") {
            let token = rest.split_whitespace().next().unwrap_or("");
            // exclude 127.x (lo) — first token must parse as addr/prefix
            if let Some((addr, prefix)) = token.split_once('/') {
                let ok = addr.split('.').count() == 4
                    && addr.split('.').all(|o| o.parse::<u8>().is_ok())
                    && prefix.parse::<u8>().map(|p| p <= 32).unwrap_or(false)
                    && !addr.starts_with("127.");
                if ok && !out.iter().any(|t| t == token) {
                    out.push(token.to_string());
                }
            }
        }
    }
    out
}

/// Detect the subnet for ONE interface; None when the iface has no
/// global IPv4 address (down or not yet configured).
pub fn detect_iface_subnet(iface: &str) -> Option<String> {
    detect_iface_addresses(iface).into_iter().next()
}

/// ALL global IPv4 addresses on ONE interface (first global v4 wins at
/// the caller). Exposed for the multi-address log: an interface carrying
/// more than one address makes "which one is the gateway clients use?"
/// ambiguous — silently taking the first has bitten us before.
pub fn detect_iface_addresses(iface: &str) -> Vec<String> {
    let out = match std::process::Command::new("ip")
        .arg("-4")
        .arg("addr")
        .arg("show")
        .arg("dev")
        .arg(iface)
        .output()
    {
        Ok(o) => o,
        Err(_) => return Vec::new(),
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_ip_addr_output(&text.lines().collect::<Vec<_>>())
}

/// The /proc/net/route parse core (unit-testable): the deduped iface
/// names of every destination-00000000 row, in table order. The
/// upstream-side candidates — the WAN face(s) toward the internet,
/// whatever they are: rmnet for cellular, wlan0 for a wifi upstream,
/// eth0/usb for a tether upstream.
pub fn parse_default_route_ifaces(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        // Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
        if f.len() >= 8 && f[1] == "00000000" {
            let iface = f[0].to_string();
            if !out.contains(&iface) {
                out.push(iface);
            }
        }
    }
    out
}

/// ALL interfaces carrying an IPv4 default route, in table order,
/// deduped. Empty when nothing has a default route (the phone is
/// offline or the routing tables are bare). Pure procfs — no shell,
/// no root.
pub fn detect_upstream_ifaces() -> Vec<String> {
    match std::fs::read_to_string("/proc/net/route") {
        Ok(text) => parse_default_route_ifaces(&text),
        Err(_) => Vec::new(),
    }
}

/// The interface carrying the IPv4 default route — the FIRST default-
/// route row's device (the singular form the role exclusion acts on;
/// the plural list is the logging surface: multi-default-route phones
/// are exactly where a silent first-wins guess has bitten us). None
/// when the phone is offline.
pub fn detect_upstream_iface() -> Option<String> {
    detect_upstream_ifaces().into_iter().next()
}

/// The per-candidate role determination + the tether-set fill, BOTH
/// config modes, with every determination logged per iface (the walk
/// greps this: "which iface got tether-plane rules and why" must be
/// reconstructible from the log alone).
///
/// THE UPSTREAM EXCLUSION APPLIES IN BOTH MODES. The tether-plane rules
/// (the inline INPUT block-drop, the REDIRECT, the raw :53 drops, the
/// confinement) are downstream-scoped by design; aimed at the uplink
/// they blackhole the phone's OWN inbound DNS replies — the both-ends
/// interaction: a client-mode phone (tethered upstream over a candidate
/// iface, its wifi down) whose config is EXPLICIT used to skip this
/// check entirely (the explicit early-return preceded it), tether-
/// classified its own upstream, and its inbound `sport :53` replies
/// died at the daemon's inline `-i <iface> -j DROP` — one rule below
/// the static chain's ESTABLISHED,RELATED RETURN, structurally
/// defeating it (the server sent; the client's conntrack even showed
/// the flow established — conntrack attaches pre-INPUT — while the
/// socket never saw the reply). The explicit early-return now precedes
/// only the SUBNET probing; the role classification runs first,
/// unconditionally.
///
/// Pure: the upstream value and the per-iface address probe are
/// injected (the wrapper reads /proc/net/route and shells `ip`), so the
/// determination is unit-testable without the device's iface set.
pub fn resolve_tether_subnets_core(
    cfg: &mut Config,
    upstream: Option<&str>,
    upstream_candidates: &[String],
    addrs_of: &dyn Fn(&str) -> Vec<String>,
    log: &dyn Fn(String),
) {
    match upstream {
        Some(up) => {
            (log)(format!(
                "[*] upstream iface: {} (the default route's device)",
                up
            ));
            if upstream_candidates.len() > 1 {
                (log)(format!(
                    "[*] default-route ifaces: {} (upstream = {})",
                    upstream_candidates.join(", "),
                    up
                ));
            }
        }
        None => (log)("[*] no default route: no upstream iface detected".to_string()),
    }
    let is_upstream = |iface: &str| -> bool { upstream == Some(iface) };

    let mut excluded: Vec<String> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();

    if cfg.subnets_explicit {
        // explicit config wins on the SUBNET VALUES — but the role
        // classification is not the operator's to override (see the
        // both-ends note above): the upstream iface is still excluded,
        // and the iface/subnet lists stay parallel. No address probing
        // in this mode (the config's values are used verbatim).
        (log)(
            "[*] explicit TETHER_SUBNETS: watchdog self-heal disabled — ensure they match live addresses"
                .to_string(),
        );
        let mut ifaces = Vec::new();
        let mut subnets = Vec::new();
        for (iface, subnet) in cfg
            .tether_interfaces
            .clone()
            .into_iter()
            .zip(cfg.tether_subnets.clone())
        {
            if is_upstream(&iface) {
                (log)(format!(
                    "[*] iface verdict: {} = UPSTREAM (the default route's device) — excluded from the tether set (the client-side role)",
                    iface
                ));
                excluded.push(iface);
                continue;
            }
            (log)(format!(
                "[*] iface verdict: {} = TETHER {} (explicit)",
                iface, subnet
            ));
            ifaces.push(iface);
            subnets.push(subnet);
        }
        cfg.tether_interfaces = ifaces;
        cfg.tether_subnets = subnets;
        log_final_config(cfg, upstream, &excluded, &skipped, log);
        return;
    }

    // auto-detect mode: fill in cfg.tether_subnets from the live
    // addresses. Interfaces without an IPv4 address are DROPPED from
    // the working set (no rules generated for a down iface;
    // iface/subnet lists stay parallel). Config-provided subnets are
    // never overwritten.
    let mut ifaces = Vec::new();
    let mut subnets = Vec::new();
    for iface in &cfg.all_tether_interfaces.clone() {
        if is_upstream(iface) {
            (log)(format!(
                "[*] iface verdict: {} = UPSTREAM (the default route's device) — excluded from the tether set (the client-side role)",
                iface
            ));
            excluded.push(iface.clone());
            continue;
        }
        let addrs = addrs_of(iface);
        match addrs.first() {
            Some(sub) => {
                (log)(format!("[*] iface verdict: {} = TETHER {}", iface, sub));
                if addrs.len() > 1 {
                    (log)(format!(
                        "[*] {} has multiple addresses; using {} (candidates: {})",
                        iface,
                        sub,
                        addrs.join(", ")
                    ));
                }
                ifaces.push(iface.clone());
                subnets.push(sub.clone());
            }
            None => {
                (log)(format!(
                    "[*] iface verdict: {} = SKIPPED (no IPv4 address; its rules are skipped this run)",
                    iface
                ));
                skipped.push(iface.clone());
            }
        }
    }
    cfg.tether_interfaces = ifaces;
    cfg.tether_subnets = subnets;
    log_final_config(cfg, upstream, &excluded, &skipped, log);
}

/// The consolidated one-line summary — the bring-up's "final tether
/// config" and the teardown's companion line share the formatter.
/// `upstream` = the already-determined value (bring-up) or a fresh
/// re-detection (teardown: the routing table at exit is the truth,
/// not the bring-up's guess).
pub fn final_tether_config_line(cfg: &Config, upstream: Option<&str>) -> String {
    let tether = cfg
        .tether_interfaces
        .iter()
        .zip(cfg.tether_subnets.iter())
        .map(|(i, s)| format!("{}:{}", i, s))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "upstream={} tether=[{}]",
        upstream.unwrap_or("none"),
        tether
    )
}

fn log_final_config(
    cfg: &Config,
    upstream: Option<&str>,
    excluded: &[String],
    skipped: &[String],
    log: &dyn Fn(String),
) {
    let mut line = format!(
        "[*] final tether config: {}",
        final_tether_config_line(cfg, upstream)
    );
    if !excluded.is_empty() {
        line.push_str(&format!(" excluded=[{}]", excluded.join(", ")));
    }
    if !skipped.is_empty() {
        line.push_str(&format!(" skipped=[{}]", skipped.join(", ")));
    }
    (log)(line);
}

pub fn resolve_tether_subnets(cfg: &mut Config, log: &dyn Fn(String)) {
    let candidates = detect_upstream_ifaces();
    let upstream = candidates.first().cloned();
    resolve_tether_subnets_core(
        cfg,
        upstream.as_deref(),
        &candidates,
        &detect_iface_addresses,
        log,
    );
    // the family visibility: whether the tun* ifaces and the upstream
    // carry v4/v6 — the client-v6 cases (the client's VPN endpoint
    // resolves AAAA, the tunnel carries no v6, the v6 egress dies at the
    // confinement tail) are only explicable with this fact in the log.
    log_iface_families(upstream.as_deref(), log);
}
/// Watchdog change detection (Stage 5): in auto-detect mode (empty
/// configured subnets), re-resolve the interface/subnet set and report
/// whether it DIFFERS from the running daemon's set — empty→appeared,
/// renumbering, interface drop. Explicit-config mode never changes.
pub fn subnet_set_changed(
    cfg: &Config,
    current_ifaces: &[String],
    current_subnets: &[String],
) -> bool {
    // explicit-config detection must read the PARSE-TIME fact, not the
    // current list: resolve_tether_subnets fills tether_subnets with
    // detected values at startup, making auto-detect mode look explicit
    // and permanently disarming the mid-run self-heal
    if cfg.subnets_explicit {
        return false; // explicit config: operator's choice, no detection
    }
    // Re-check the FULL interface list: an iface with no address at
    // startup (dropped from tether_interfaces) may gain one mid-run —
    // iterating only tether_interfaces is the blind spot that left the
    // daemon DNS-dead for hours (Stage 5).
    let mut now: Vec<(String, String)> = Vec::new();
    for iface in &cfg.all_tether_interfaces {
        if let Some(sub) = detect_iface_subnet(iface) {
            now.push((iface.clone(), sub));
        }
    }
    iface_subnet_sets_differ(&now, current_ifaces, current_subnets)
}

/// The pure comparison core (unit-testable without `ip`): sets are
/// equal iff same (iface, subnet) pairs in any order.
pub fn iface_subnet_sets_differ(
    now: &[(String, String)],
    current_ifaces: &[String],
    current_subnets: &[String],
) -> bool {
    let mut old: Vec<(String, String)> = current_ifaces
        .iter()
        .cloned()
        .zip(current_subnets.iter().cloned())
        .collect();
    let mut now = now.to_vec();
    now.sort();
    old.sort();
    now != old
}

/// The CONFIGURED tether interface names (all_tether_interfaces) —
/// the anti-spoof egress builder's exclusion list. Static: reads the
/// last-parsed config's intent (the daemon sets this at parse time);
/// empty in fresh processes until the first config parse. The tether
/// ifaces must never appear as uplinks regardless of their up/down
/// state.
static TETHER_IFACES: std::sync::OnceLock<std::sync::Mutex<Vec<String>>> =
    std::sync::OnceLock::new();

pub fn tether_iface_names() -> Vec<String> {
    TETHER_IFACES
        .get_or_init(|| std::sync::Mutex::new(Vec::new()))
        .lock()
        .unwrap()
        .clone()
}

pub fn set_tether_iface_names(ifaces: &[String]) {
    TETHER_IFACES
        .get_or_init(|| std::sync::Mutex::new(Vec::new()))
        .lock()
        .unwrap()
        .clone_from(&ifaces.to_vec());
}

/// The interface names from /proc/net/dev — the kernel's live iface
/// list, in name order. Empty when procfs is unreadable.
pub fn list_ifaces() -> Vec<String> {
    match std::fs::read_to_string("/proc/net/dev") {
        Ok(text) => text
            .lines()
            .skip(2)
            .filter_map(|l| l.split(':').next().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// Whether ONE iface carries a global v4 address and/or a
/// non-link-local v6 address (link-local `fe80::` is present on every
/// up iface and answers nothing). Log-grade classification only —
/// nothing branches on it.
pub fn iface_families(iface: &str) -> (bool, bool) {
    let v4 = !detect_iface_addresses(iface).is_empty();
    let v6 = iface_has_global_v6(iface);
    (v4, v6)
}

/// Whether ONE iface carries a non-link-local v6 address. The v6
/// plane's per-iface capability signal (`ip -6 addr show dev`): a
/// global/ULA address means the tether handed this iface a prefix the
/// plane could serve. Link-local `fe80::` is present on every up iface
/// and answers nothing — never counted.
pub fn iface_has_global_v6(iface: &str) -> bool {
    match std::process::Command::new("ip")
        .args(["-6", "addr", "show", "dev", iface])
        .output()
    {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .lines()
            .any(|l| l.contains("inet6") && !l.contains("fe80")),
        _ => false,
    }
}

/// The /proc/net/ipv6_route parse core (unit-testable): the ifaces of
/// every DEFAULT v6 route (destination = all-zeros /0), in table order,
/// deduped. The v6 plane's tunnel-leg signal: a default route on a
/// NON-tether iface means the phone can route v6 somewhere upstream
/// (wlan0/rmnet0/tailscale0 — the name is not assumed to be `tun*`).
pub fn parse_default_v6_route_ifaces(text: &str) -> Vec<String> {
    const ZERO_DEST: &str = "00000000000000000000000000000000";
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        // dst(32hex) dstlen src srclen nexthop metric refcnt use flags dev
        if f.len() >= 10 && f[0] == ZERO_DEST && f[1] == "00" {
            let iface = f[9].to_string();
            if !out.contains(&iface) {
                out.push(iface);
            }
        }
    }
    out
}

pub fn v6_default_route_ifaces() -> Vec<String> {
    match std::fs::read_to_string("/proc/net/ipv6_route") {
        Ok(text) => parse_default_v6_route_ifaces(&text),
        Err(_) => Vec::new(),
    }
}

/// The v6 plane's verdict for ONE tether iface (pure — the shell reads
/// live above it). Both legs must hold: the tether iface carries a v6
/// prefix the client can source from, AND the phone can route v6
/// upstream (a default v6 route on a non-tether iface). Either leg
/// missing → the fail-closed REJECT plane stays for that iface.
pub fn v6_plane_verdict(tether_v6: bool, upstream_v6: bool) -> bool {
    tether_v6 && upstream_v6
}

/// The bring-up v6-plane verdict line, per DETECTED tether iface (down
/// ifaces are already skipped by the subnet resolver — they have no v6
/// to serve either). Stage 1: LOGGING ONLY — no iptables behavior
/// changes; the verdict becomes a control input in the v6 stages.
pub fn log_v6_plane(cfg: &Config, log: &dyn Fn(String)) {
    let routes = v6_default_route_ifaces();
    let tether_set: std::collections::HashSet<&String> = cfg.tether_interfaces.iter().collect();
    let upstream_v6 = routes.iter().any(|i| !tether_set.contains(i));
    (log)(format!(
        "[*] v6 upstream: {}",
        if routes.is_empty() {
            "none (no default v6 route)".to_string()
        } else {
            format!("default route via {}", routes.join(", "))
        }
    ));
    let mut enabled: Vec<String> = Vec::new();
    for iface in &cfg.tether_interfaces {
        let iface_v6 = iface_has_global_v6(iface);
        let verdict = v6_plane_verdict(iface_v6, upstream_v6);
        if verdict {
            enabled.push(iface.clone());
        }
        (log)(format!(
            "[*] v6 plane: {} {} (tunnel/upstream v6 {}, iface v6 {})",
            iface,
            if verdict { "ENABLED" } else { "disabled" },
            if upstream_v6 { "✓" } else { "✗" },
            if iface_v6 { "✓" } else { "✗" },
        ));
    }
    (log)(format!(
        "[*] v6 plane summary: {} (logging only — the fail-closed REJECT plane governs)",
        if enabled.is_empty() {
            "no iface enabled".to_string()
        } else {
            format!("enabled on {}", enabled.join(", "))
        }
    ));
}

/// The family-visibility line: the tun* ifaces plus the upstream, each
/// with its v4/v6 address families — the client-v6 cases (the client's
/// VPN endpoint resolves AAAA, the tunnel carries no v6, the v6 egress
/// dies at the confinement tail) are only explicable with this fact in
/// the log. Emitted once per bring-up.
pub fn log_iface_families(upstream: Option<&str>, log: &dyn Fn(String)) {
    let mut subjects: Vec<String> = Vec::new();
    for iface in list_ifaces() {
        if iface.starts_with("tun") && !subjects.contains(&iface) {
            subjects.push(iface);
        }
    }
    if let Some(up) = upstream {
        if !subjects.iter().any(|s| s == up) {
            subjects.push(up.to_string());
        }
    }
    if subjects.is_empty() {
        return;
    }
    let parts: Vec<String> = subjects
        .iter()
        .map(|i| match iface_families(i) {
            (true, true) => format!("{} (v4, v6)", i),
            (true, false) => format!("{} (v4)", i),
            (false, true) => format!("{} (v6)", i),
            (false, false) => format!("{} (none)", i),
        })
        .collect();
    (log)(format!("[*] iface families: {}", parts.join(", ")));
}

/// Test helper: a well-formed Config for unit tests (cfg(test) gated,
/// exported for integration tests in tests/).
#[doc(hidden)]
pub fn test_cfg() -> Config {
    use std::str::FromStr;
    Config {
        tether_interfaces: vec!["wlan1".into(), "eth0".into()],
        all_tether_interfaces: vec!["wlan1".into(), "eth0".into()],
        tether_subnets: vec!["192.168.43.33/24".into(), "192.168.42.1/24".into()],
        subnets_explicit: true,
        proxy_listen_port: 5353,
        upstream_dns: std::net::SocketAddr::from_str("10.64.0.1:53").unwrap(),
        whitelist_chain: "WHITELIST".into(),
        main_chain: "FORWARD".into(),
        afwall_return_chains: vec![],
        handoff_dir: String::new(),
        state_dir: String::new(),
        max_entries: 500,
        // raised from 25/10: a real browser-class client fires parallel
        // A/AAAA bursts that blew the old burst instantly (the observed
        // 'rate limited 13 queries in the last 60s' + the slow-tether
        // report); the spoof-flood defense remains the udp_workers cap
        // + the pair-table caps — the limiter is for runaway clients
        rate_limit_qps: 100,
        rate_limit_burst: 100,
        max_tcp_clients: 32,
        teardown_policy: "fail_closed".to_string(),
        comment_mark: true,
        ap_isolate: true,
        start_at_boot: true,
        block_off_tunnel_dns: true,
        dnssec_validation: true,
    }
}

/// Watchdog change detection (Stage 5): in auto-detect mode (empty
/// configured subnets), re-resolve the interface/subnet set and report
/// whether it DIFFERS from the running daemon's set — empty→appeared,
/// renumbering, interface drop. Explicit-config mode never changes.
/// The pure comparison core (unit-testable without `ip`): sets are
/// equal iff same (iface, subnet) pairs in any order.
/// The CONFIGURED tether interface names (all_tether_interfaces) —
/// the anti-spoof egress builder's exclusion list. Static: reads the
/// last-parsed config's intent (the daemon sets this at parse time);
/// empty in fresh processes until the first config parse. The tether
/// ifaces must never appear as uplinks regardless of their up/down
/// state.
/// The interface names from /proc/net/dev — the kernel's live iface
/// list, in name order. Empty when procfs is unreadable.
/// Whether ONE iface carries a global v4 address and/or a
/// non-link-local v6 address (link-local `fe80::` is present on every
/// up iface and answers nothing). The v6 half is the plane's per-iface
/// capability signal.
/// Whether ONE iface carries a non-link-local v6 address. The v6
/// plane's per-iface capability signal (`ip -6 addr show dev`): a
/// global/ULA address means the tether handed this iface a prefix the
/// plane could serve. Link-local `fe80::` is present on every up iface
/// and answers nothing — never counted.
/// The /proc/net/ipv6_route parse core (unit-testable): the ifaces of
/// every DEFAULT v6 route (destination = all-zeros /0), in table order,
/// deduped. The v6 plane's tunnel-leg signal: a default route on a
/// NON-tether iface means the phone can route v6 somewhere upstream
/// (wlan0/rmnet0/tailscale0 — the name is not assumed to be `tun*`).
/// The v6 plane's verdict for ONE tether iface (pure — the shell reads
/// live above it). Both legs must hold: the tether iface carries a v6
/// prefix the client can source from, AND the phone can route v6
/// upstream (a default v6 route on a non-tether iface). Either leg
/// missing → the fail-closed REJECT plane stays for that iface.
/// The v6 delivery mechanism the probe settled on for one iface.
#[derive(Clone, Debug, PartialEq)]
pub enum V6Delivery {
    /// ip6tables nat REDIRECT (NAT66) — the preferred shape
    Redirect,
    /// DNAT to the resolver's v6 listener address ([gw6]:5353)
    Dnat(String),
}

/// One ENABLED tether iface: its serving prefix + the probed delivery.
#[derive(Clone, Debug, PartialEq)]
pub struct V6Iface {
    pub iface: String,
    pub prefix: String,
    pub delivery: V6Delivery,
}

/// The v6 plane: the ENABLED tether ifaces (the capability ladder's
/// output — `evaluate_v6_plane`, refined by the delivery probe).
#[derive(Clone, Debug)]
pub struct V6Plane {
    pub ifaces: Vec<V6Iface>,
}

impl V6Plane {
    pub fn is_empty(&self) -> bool {
        self.ifaces.is_empty()
    }
    pub fn enabled(&self, iface: &str) -> bool {
        self.ifaces.iter().any(|e| e.iface == iface)
    }
}

/// The iface's serving v6 prefix: its first global (non-link-local)
/// address, masked to its own advertised prefix length. Pure (the
/// shell read lives in the caller).
pub fn v6_prefix_from(addr_with_len: &str) -> Option<String> {
    let (addr, len) = addr_with_len.split_once('/')?;
    if !crate::grammar::valid_ipv6(addr) {
        return None;
    }
    let len = len.parse::<u8>().ok()?;
    if len > 128 {
        return None;
    }
    // reuse the CIDR canonicalization (mask + canonical form)
    crate::grammar::valid_ipv6_or_cidr(&format!("{}/{}", addr, len))
}

/// The iface's first global v6 address with its prefix length
/// ("2001:db8::1/64" shape) — `ip -6 addr show dev` parsed. None when
/// the iface has no global v6.
pub fn iface_global_v6(iface: &str) -> Option<String> {
    match std::process::Command::new("ip")
        .args(["-6", "addr", "show", "dev", iface])
        .output()
    {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .lines()
            .filter(|l| l.contains("inet6") && !l.contains("fe80"))
            .filter_map(|l| {
                let tok = l.split_whitespace().nth(1)?;
                (tok.contains('/') && !tok.starts_with("fe80")).then_some(tok.to_string())
            })
            .next(),
        _ => None,
    }
}

/// The quiet core (the watchdog's re-eval: logging every 10s tick
/// would spam the log — the change itself is what gets logged).
pub fn evaluate_v6_plane_quiet(cfg: &Config) -> V6Plane {
    let routes = v6_default_route_ifaces();
    let tether_set: std::collections::HashSet<&String> = cfg.tether_interfaces.iter().collect();
    let upstream_v6 = routes.iter().any(|i| !tether_set.contains(i));
    let mut ifaces = Vec::new();
    for iface in &cfg.tether_interfaces {
        let prefix = if upstream_v6 {
            iface_global_v6(iface)
        } else {
            None
        };
        if let Some(p) = prefix {
            if let Some(prefix_cidr) = v6_prefix_from(&p) {
                ifaces.push(V6Iface {
                    iface: iface.clone(),
                    prefix: prefix_cidr,
                    delivery: V6Delivery::Redirect,
                });
            }
        }
    }
    V6Plane { ifaces }
}

/// The bring-up evaluation: the quiet core + the full verdict log
/// (per iface + the summary — the walk greps these).
pub fn evaluate_v6_plane(cfg: &Config, log: &dyn Fn(String)) -> V6Plane {
    let routes = v6_default_route_ifaces();
    let tether_set: std::collections::HashSet<&String> = cfg.tether_interfaces.iter().collect();
    let upstream_v6 = routes.iter().any(|i| !tether_set.contains(i));
    (log)(format!(
        "[*] v6 upstream: {}",
        if routes.is_empty() {
            "none (no default v6 route)".to_string()
        } else {
            format!("default route via {}", routes.join(", "))
        }
    ));
    let mut ifaces = Vec::new();
    for iface in &cfg.tether_interfaces {
        let prefix = if upstream_v6 {
            iface_global_v6(iface)
        } else {
            None
        };
        match prefix {
            Some(p) => match v6_prefix_from(&p) {
                Some(prefix_cidr) => {
                    (log)(format!(
                        "[*] v6 plane: {} ENABLED (tunnel/upstream v6 ✓, iface v6 ✓ — serving {})",
                        iface, prefix_cidr
                    ));
                    ifaces.push(V6Iface {
                        iface: iface.clone(),
                        prefix: prefix_cidr,
                        delivery: V6Delivery::Redirect,
                    });
                }
                None => {
                    (log)(format!(
                        "[*] v6 plane: {} disabled (iface v6 address unparsable)",
                        iface
                    ));
                }
            },
            None => {
                (log)(format!(
                    "[*] v6 plane: {} disabled (tunnel/upstream v6 {}, iface v6 {})",
                    iface,
                    if upstream_v6 { "✓" } else { "✗" },
                    if iface_has_global_v6(iface) {
                        "✓"
                    } else {
                        "✗"
                    },
                ));
            }
        }
    }
    let plane = V6Plane { ifaces };
    (log)(format!(
        "[*] v6 plane summary: {}",
        if plane.is_empty() {
            "no iface enabled — the fail-closed REJECT plane governs (AAAA stripped)".to_string()
        } else {
            format!(
                "enabled on {} — the v6 whitelist plane governs (AAAA served over v6 transport)",
                plane
                    .ifaces
                    .iter()
                    .map(|e| e.iface.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
    ));
    plane
}
