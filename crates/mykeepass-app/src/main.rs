//! MyKeePass desktop application entry point (`iced` with `tiny-skia` software renderer).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process::ExitCode;

use mykeepass_app::{CliCommand, VERSION, help_text, parse_args, run_gui};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    run(&args)
}

fn run(args: &[String]) -> ExitCode {
    let command = match parse_args(args) {
        Ok(cmd) => cmd,
        Err(err) => {
            eprintln!("error: {err}\n");
            eprintln!("{}", help_text());
            return ExitCode::from(2);
        }
    };

    match command {
        CliCommand::Version => {
            println!("mykeepass {VERSION}");
            ExitCode::SUCCESS
        }
        CliCommand::Help => {
            println!("{}", help_text());
            ExitCode::SUCCESS
        }
        CliCommand::RunGui(launch) => {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
                )
                .try_init();

            if let Err(err) = run_gui(launch) {
                eprintln!("mykeepass failed to start GUI: {err}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
    }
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

    #[test]
    fn help_flag_succeeds() {
        let code = run(&["--help".to_owned()]);
        assert_eq!(code, ExitCode::SUCCESS);
    }

    #[test]
    fn unknown_flag_returns_usage_error() {
        let code = run(&["--not-a-real-flag".to_owned()]);
        assert_eq!(code, ExitCode::from(2));
    }
}
