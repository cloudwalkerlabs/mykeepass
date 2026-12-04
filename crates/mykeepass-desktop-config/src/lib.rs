//! Desktop OS directory resolution (`dirs`) plus re-exports of [`mykeepass_app_config`].

use std::path::PathBuf;

pub use mykeepass_app_config::*;

/// Resolves desktop [`AppPaths`] from an optional `--data-dir` override.
///
/// When `data_dir` is `Some`, ALL state (config, backups, managed copies, and secrets)
/// is strictly isolated inside `data_dir` so tests and development runs never touch
/// real user config or OS Keychain entries.
#[must_use]
pub fn resolve_desktop_paths(data_dir: Option<PathBuf>) -> AppPaths {
    if let Some(dir) = data_dir {
        return AppPaths::from_data_dir(dir);
    }

    let config_dir = dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("mykeepass");
    let data_dir = dirs::data_local_dir()
        .unwrap_or_else(|| config_dir.clone())
        .join("mykeepass");
    AppPaths::from_app_dirs(config_dir, &data_dir)
}

#[cfg(test)]
mod tests {
    use rand::RngCore;

    use super::*;

    fn temp_dir(prefix: &str) -> PathBuf {
        let mut r = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut r);
        std::env::temp_dir().join(format!(
            "{prefix}-{:02x}{:02x}{:02x}{:02x}",
            r[0], r[1], r[2], r[3]
        ))
    }

    #[test]
    fn resolve_desktop_paths_isolates_everything_under_data_dir() {
        let dir = temp_dir("mkp-desktop-paths");
        let paths = resolve_desktop_paths(Some(dir.clone()));
        assert!(paths.is_isolated());
        assert_eq!(paths.config_dir, dir);
        assert_eq!(paths.config_file, dir.join("config.json"));
        assert_eq!(paths.backup_dir, dir.join("backups"));
        assert_eq!(paths.managed_dir, dir.join("vaults"));
        assert_eq!(paths.isolated_secrets_file, Some(dir.join("secrets.json")));
    }
}
