//! CLI: `--check` prints iptables commands without executing (dry-run),
//! byte-compatible with the python daemon's --check for the parity diff.

use dns_whitelist_daemon::config;
use dns_whitelist_daemon::iptables;
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!("usage: dns_whitelist_daemon <handoff_dir> <state_dir>");
    eprintln!("       dns_whitelist_daemon --check <config.json>");
    eprintln!("       dns_whitelist_daemon --dev-hold-handoff-lock <dir> <seconds>  (test seam)");
    ExitCode::FAILURE
}

pub fn run(args: &[String]) -> Result<(), ExitCode> {
    let mut check = false;
    let mut hold_lock: Option<(String, u64)> = None;
    let mut rest: Vec<&str> = Vec::new();
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--check" => check = true,
            "--dev-hold-handoff-lock" => {
                // the lock-contention test's seam (NOT a production
                // surface): acquire the handoff lock in <dir>, touch
                // <dir>/.held as the readiness signal, hold for <secs>,
                // exit — fcntl locks release with the process.
                let dir = it.next().cloned();
                let secs = it.next().and_then(|s| s.parse::<u64>().ok());
                match (dir, secs) {
                    (Some(d), Some(s)) => hold_lock = Some((d, s)),
                    _ => return Err(usage()),
                }
            }
            _ => rest.push(a),
        }
    }
    if let Some((dir, secs)) = hold_lock {
        let path = std::path::Path::new(&dir);
        let _file = dns_whitelist_daemon::daemon_loop::acquire_handoff_lock(path).map_err(|e| {
            eprintln!("dev-hold-handoff-lock: acquire failed: {e}");
            ExitCode::FAILURE
        })?;
        std::fs::write(path.join(".held"), "1").map_err(|e| {
            eprintln!("dev-hold-handoff-lock: marker failed: {e}");
            ExitCode::FAILURE
        })?;
        std::thread::sleep(std::time::Duration::from_secs(secs));
        drop(_file); // release (also implicit on exit)
        return Ok(());
    }
    if !check {
        // full daemon mode (FLOWS F1): the runtime config is the SIGNED
        // handoff file (`config` + `config.sig`, verified against the
        // TOFU-pinned key); the CLI passes the two dirs only. Unpaired /
        // rejected → embedded defaults baked into the binary.
        let (handoff_dir, state_dir) = match (rest.first(), rest.get(1)) {
            (Some(h), Some(s)) => (h.to_string(), s.to_string()),
            _ => return Err(usage()),
        };
        let log: std::sync::Arc<dyn Fn(String) + Send + Sync> =
            std::sync::Arc::new(|msg: String| {
                println!("{}", msg);
                // stdout is captured by the supervisor into daemon.log
            });
        dns_whitelist_daemon::daemon_loop::run(&handoff_dir, &state_dir, log);
        return Ok(());
    }
    // --check stays a DEV tool over a plain config path (no signature
    // verification — it never touches the firewall)
    let config_path = match rest.first() {
        Some(p) => p.to_string(),
        None => return Err(usage()),
    };
    let cfg = match config::load(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}", e);
            return Err(ExitCode::FAILURE);
        }
    };
    println!("# --- chain setup ---");
    for (family, cmd) in iptables::build_iptables_commands(&cfg) {
        println!(
            "{} {}",
            if family == "v6" {
                "ip6tables -w 5"
            } else {
                "iptables -w 5"
            },
            cmd.join(" ")
        );
    }
    println!("# --- per-pair rules (example) ---");
    for cmd in iptables::build_pair_commands(&cfg, "192.168.43.100", "1.2.3.4") {
        println!("iptables -w 5 {}", cmd.join(" "));
    }
    println!("# --- teardown ---");
    for (family, cmd) in iptables::build_teardown_commands(&cfg) {
        println!(
            "{} {}",
            if family == "v6" {
                "ip6tables -w 5"
            } else {
                "iptables -w 5"
            },
            cmd.join(" ")
        );
    }
    println!("# whitelist: (app filesDir handoff via HANDOFF_DIR)");
    println!("# upstream: {} port 53", cfg.upstream_dns.ip());
    println!("# listen: 0.0.0.0:{} (udp+tcp)", cfg.proxy_listen_port);
    Ok(())
}
