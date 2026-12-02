//! Command-line argument parsing for `mykeepass`.

use std::path::PathBuf;

use mykeepass_browser::NATIVE_MESSAGING_HOST_NAME;
use mykeepass_core::APP_ID;

/// Resolved application version string (`MYKEEPASS_VERSION` or `git describe`).
pub const VERSION: &str = env!("MYKEEPASS_APP_VERSION");

/// Parsed CLI launch options for the desktop GUI.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LaunchOptions {
    /// Optional isolated data directory (`--data-dir <PATH>`) for config, backups, and secrets.
    pub data_dir: Option<PathBuf>,
    /// Optional initial `.kdbx` vault file path (`--vault <PATH>` or positional argument).
    pub vault_path: Option<PathBuf>,
    /// Start hidden / without grabbing focus (optional helper for tray-autostart).
    pub start_minimized: bool,
}

/// Top-level CLI command parsed from command-line arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// Print version string and exit `0`.
    Version,
    /// Print help text and exit `0`.
    Help,
    /// Launch the Slint desktop GUI with resolved options.
    RunGui(LaunchOptions),
}

/// Parses CLI arguments (excluding `argv[0]`).
///
/// # Errors
/// Returns a human-readable error message when a required option value is missing
/// or an unknown flag is passed.
pub fn parse_args(args: &[String]) -> Result<CliCommand, String> {
    let mut opts = LaunchOptions::default();
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--version" | "-V" => return Ok(CliCommand::Version),
            "--help" | "-h" => return Ok(CliCommand::Help),
            "--data-dir" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "--data-dir requires a directory path".to_owned())?;
                opts.data_dir = Some(PathBuf::from(value));
            }
            "--vault" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "--vault requires a .kdbx file path".to_owned())?;
                opts.vault_path = Some(PathBuf::from(value));
            }
            "--minimized" => {
                opts.start_minimized = true;
            }
            other if other.starts_with("--data-dir=") => {
                let value = other.trim_start_matches("--data-dir=");
                if value.is_empty() {
                    return Err("--data-dir requires a directory path".to_owned());
                }
                opts.data_dir = Some(PathBuf::from(value));
            }
            other if other.starts_with("--vault=") => {
                let value = other.trim_start_matches("--vault=");
                if value.is_empty() {
                    return Err("--vault requires a .kdbx file path".to_owned());
                }
                opts.vault_path = Some(PathBuf::from(value));
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option: {other}"));
            }
            positional => {
                if opts.vault_path.is_none() {
                    opts.vault_path = Some(PathBuf::from(positional));
                } else {
                    return Err(format!("unexpected positional argument: {positional}"));
                }
            }
        }
        i += 1;
    }

    Ok(CliCommand::RunGui(opts))
}

/// Formats `--help` usage text.
#[must_use]
pub fn help_text() -> String {
    format!(
        "mykeepass {VERSION} ({APP_ID}, native-messaging={NATIVE_MESSAGING_HOST_NAME})\n\
         Cross-platform pure-Rust KeePass password manager.\n\n\
         USAGE:\n\
             mykeepass [OPTIONS] [VAULT_PATH]\n\n\
         OPTIONS:\n\
             --data-dir <DIR>    Use an isolated config, backup, and secret directory\n\
             --vault <FILE>      Pre-select a .kdbx vault file on the unlock screen\n\
             --minimized         Start minimized\n\
             -V, --version       Print version information and exit\n\
             -h, --help          Print this help message and exit"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_version_and_help() {
        assert_eq!(
            parse_args(&["--version".to_owned()]),
            Ok(CliCommand::Version)
        );
        assert_eq!(parse_args(&["-h".to_owned()]), Ok(CliCommand::Help));
    }

    #[test]
    fn parses_data_dir_and_vault_flags() {
        let cmd = parse_args(&[
            "--data-dir".to_owned(),
            "/tmp/mkp-test".to_owned(),
            "--vault=/tmp/demo.kdbx".to_owned(),
        ]);
        assert_eq!(
            cmd,
            Ok(CliCommand::RunGui(LaunchOptions {
                data_dir: Some(PathBuf::from("/tmp/mkp-test")),
                vault_path: Some(PathBuf::from("/tmp/demo.kdbx")),
                start_minimized: false,
            }))
        );
    }

    #[test]
    fn rejects_unknown_flag_and_missing_value() {
        assert!(parse_args(&["--unknown".to_owned()]).is_err());
        assert!(parse_args(&["--data-dir".to_owned()]).is_err());
    }
}
