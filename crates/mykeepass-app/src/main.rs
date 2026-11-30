//! MyKeePass desktop application entry point.
//!
//! Phase 0 placeholder binary; Phase 3 introduces the Iced (`tiny-skia`) GUI,
//! system tray, auto-lock, and clipboard manager.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process::ExitCode;

use mykeepass_browser::NATIVE_MESSAGING_HOST_NAME;
use mykeepass_core::{APP_ID, BiometricGate};
use mykeepass_platform_desktop::UnavailableBiometricGate;
use mykeepass_sync::SyncStatus;
use mykeepass_sync_webdav::WebDavEndpoint;

/// Resolved application version string (`MYKEEPASS_VERSION` or `git describe`).
pub const VERSION: &str = env!("MYKEEPASS_APP_VERSION");

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    run(&args)
}

fn run(args: &[String]) -> ExitCode {
    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        println!("mykeepass {VERSION}");
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("mykeepass {VERSION} ({APP_ID})");
        println!("Cross-platform pure-Rust KeePass password manager.");
        return ExitCode::SUCCESS;
    }

    let biometric_ready = UnavailableBiometricGate.is_available();
    let sync_status = SyncStatus::default();
    let sample_endpoint = WebDavEndpoint {
        url: "https://example.invalid/vault.kdbx".to_owned(),
        username: None,
    };
    let endpoint_valid = sample_endpoint.validate().is_ok();
    println!(
        "MyKeePass {VERSION} ({APP_ID}) — host={NATIVE_MESSAGING_HOST_NAME}, \
         biometrics={biometric_ready}, sync={sync_status:?}, webdav_ready={endpoint_valid}"
    );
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

    #[test]
    fn default_invocation_succeeds() {
        assert_eq!(run(&[]), ExitCode::SUCCESS);
    }
}
