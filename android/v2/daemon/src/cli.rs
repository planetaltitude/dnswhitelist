//! CLI: `--check` prints iptables commands without executing (dry-run),
//! byte-compatible with the python daemon's --check for the parity diff.

use dns_whitelist_daemon::config;
use dns_whitelist_daemon::iptables;
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!("usage: dns_whitelist_daemon [--check] <config.json>");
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
    let config_path = match config_path {
        Some(p) => p,
        None => return Err(usage()),
    };
    if !check {
        // full daemon mode (FLOWS F1): block until stop + fail-closed teardown
        let cfg = match dns_whitelist_daemon::config::load(config_path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("{}", e);
                return Err(ExitCode::FAILURE);
            }
        };
        let log: std::sync::Arc<dyn Fn(String) + Send + Sync> =
            std::sync::Arc::new(|msg: String| {
                println!("{}", msg);
                // stdout is captured by the supervisor into daemon.log
            });
        dns_whitelist_daemon::daemon_loop::run(cfg, config_path, log);
        return Ok(());
    }
    let cfg = match config::load(config_path) {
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
            if family == "v6" { "ip6tables -w 5" } else { "iptables -w 5" },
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
            if family == "v6" { "ip6tables -w 5" } else { "iptables -w 5" },
            cmd.join(" ")
        );
    }
    println!("# whitelist: (app filesDir handoff via HANDOFF_DIR)");
    println!("# upstream: {} port 53", cfg.upstream_dns.ip());
    println!("# listen: 0.0.0.0:{} (udp+tcp)", cfg.proxy_listen_port);
    Ok(())
}
