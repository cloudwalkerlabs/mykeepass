//! Opt-in desktop composition. Vault operations arrive in later migration steps.

use std::path::PathBuf;

use mykeepass_core::managed::{ManagedVaultStore, StorageBinding};
use mykeepass_platform_desktop::{AppConfig, AppPaths, ThemePreference};

/// Maximum registry rows sent in one event-loop update during S0.
pub const REGISTRY_PAGE_SIZE: usize = 200;

/// Non-secret startup projection. Created on a worker, never in a UI callback.
#[derive(Debug)]
pub struct StartupSnapshot {
    /// Configured dark theme (system-theme integration follows in S3).
    pub dark: bool,
    /// Vault name and provider label; private working paths never reach the view.
    pub vaults: Vec<(String, String)>,
}

/// Load the same configuration and registry as Iced without opening vaults or
/// contacting providers, clipboard, biometrics, or the keychain.
///
/// # Errors
/// Reports invalid config/registry and filesystem errors for explicit retry.
pub fn load_startup(data_dir: PathBuf) -> Result<StartupSnapshot, String> {
    let paths = AppPaths::resolve(Some(data_dir));
    let config = AppConfig::load(&paths.config_file).map_err(|e| e.to_string())?;
    let store = ManagedVaultStore::open(paths.managed_dir).map_err(|e| e.to_string())?;
    let records = store.list().map_err(|e| e.to_string())?;
    if records.len() > REGISTRY_PAGE_SIZE {
        return Err("Registry exceeds the preview's 200-vault page. Use the default desktop app until registry pagination is available.".into());
    }
    Ok(StartupSnapshot {
        dark: config.theme == ThemePreference::Dark,
        vaults: records
            .into_iter()
            .map(|record| {
                let provider = match record.storage {
                    StorageBinding::LocalFile(_) => "Local file · offline copy",
                    StorageBinding::WebDav { .. } => "WebDAV · offline copy",
                };
                (record.name, provider.into())
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_uses_only_disposable_state_and_reports_corruption()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let snapshot = load_startup(dir.path().to_owned())?;
        assert!(snapshot.vaults.is_empty());
        assert!(!snapshot.dark);
        std::fs::write(dir.path().join("config.json"), b"invalid config")?;
        assert!(load_startup(dir.path().to_owned()).is_err());
        Ok(())
    }

    #[test]
    fn registry_projection_needs_neither_provider_nor_private_copy()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let paths = AppPaths::resolve(Some(dir.path().to_owned()));
        let store = ManagedVaultStore::open(paths.managed_dir)?;
        let record = store.allocate(
            "Disposable vault".into(),
            StorageBinding::LocalFile(dir.path().join("absent-user-storage.kdbx")),
        )?;
        let private = store.working_path(&record.id)?;
        std::fs::write(&private, b"encrypted placeholder; never opened by startup")?;
        store.save(&record)?;
        std::fs::remove_file(private)?;
        let snapshot = load_startup(dir.path().to_owned())?;
        assert_eq!(
            snapshot.vaults,
            [(
                "Disposable vault".into(),
                "Local file · offline copy".into()
            )]
        );
        Ok(())
    }
}
