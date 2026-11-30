//! Minimal standalone Native Messaging proxy binary (`mykeepass-proxy`).
//!
//! Bridges 4-byte length-prefixed JSON on `stdin`/`stdout` to `mykeepass` over
//! user-private local IPC. Kept free of GUI dependencies.

use std::process::ExitCode;

/// Resolved application version string (`MYKEEPASS_VERSION` or `git describe`).
pub const VERSION: &str = env!("MYKEEPASS_APP_VERSION");

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    run(&args)
}

fn run(args: &[String]) -> ExitCode {
    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        println!("mykeepass-proxy {VERSION}");
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("mykeepass-proxy {VERSION}");
        println!("Browser Native Messaging proxy for MyKeePass.");
        return ExitCode::SUCCESS;
    }
    eprintln!("mykeepass-proxy {VERSION}: native messaging relay is scheduled for Phase 4");
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_flag_succeeds() {
        let code = run(&["--version".to_owned()]);
        assert_eq!(code, ExitCode::SUCCESS);
        assert_ne!(VERSION, "");
    }
}
