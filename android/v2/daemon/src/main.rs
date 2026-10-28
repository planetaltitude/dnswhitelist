use std::process::ExitCode;

mod cli;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version") {
        println!("dns_whitelist_daemon v{}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    match cli::run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => code,
    }
}
