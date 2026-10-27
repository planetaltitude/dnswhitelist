use dns_whitelist_daemon::iptables;
use std::process::ExitCode;

mod cli;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match cli::run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => code,
    }
}
