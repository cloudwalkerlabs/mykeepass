//! Opt-in desktop composition. Vault operations arrive in later migration steps.

use std::path::PathBuf;

use mykeepass_core::managed::{ManagedVaultStore, StorageBinding};
use mykeepass_desktop_config::{AppConfig, AppPaths, ThemePreference};

/// Create the real native software window with the existing desktop identity.
/// Must be called on the native event-loop thread.
///
/// # Errors
/// Reports backend/window initialization failures.
pub fn native_window() -> Result<mykeepass_slint_view::AppWindow, slint::PlatformError> {
    slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name("software".into())
        .select()?;
    slint::set_xdg_app_id(mykeepass_core::APP_ID)?;
    mykeepass_slint_view::AppWindow::new()
}

/// Apply the non-secret, bounded worker snapshot on the UI thread.
pub fn apply_startup(ui: &mykeepass_slint_view::AppWindow, snapshot: StartupSnapshot) {
    ui.set_busy(false);
    ui.set_error("".into());
    ui.set_dark(snapshot.dark);
    ui.set_registry_page(snapshot.page);
    ui.set_registry_pages(snapshot.pages);
    let rows: Vec<_> = snapshot
        .vaults
        .into_iter()
        .map(|(name, provider)| mykeepass_slint_view::VaultRow {
            name: name.into(),
            provider: provider.into(),
        })
        .collect();
    ui.set_vaults(std::rc::Rc::new(slint::VecModel::from(rows)).into());
}

/// Maximum registry rows sent in one event-loop update.
pub const REGISTRY_PAGE_SIZE: usize = 200;

/// Non-secret startup projection. Created on a worker, never in a UI callback.
#[derive(Debug)]
pub struct StartupSnapshot {
    /// Configured dark theme (system-theme integration follows in S3).
    pub dark: bool,
    /// Zero-based page, clamped after registry changes.
    pub page: i32,
    /// Number of pages (one even for an empty registry).
    pub pages: i32,
    /// Vault name and provider label; private working paths never reach the view.
    pub vaults: Vec<(String, String)>,
}

/// Load the same configuration and registry as Iced without opening vaults or
/// contacting providers, clipboard, biometrics, or the keychain.
///
/// # Errors
/// Reports invalid config/registry and filesystem errors for explicit retry.
pub fn load_startup(data_dir: PathBuf) -> Result<StartupSnapshot, String> {
    load_startup_page(data_dir, 0)
}

/// Load a bounded registry page on the startup worker.
///
/// # Errors
/// Reports invalid state, negative pages and registries too large to address.
pub fn load_startup_page(data_dir: PathBuf, page: i32) -> Result<StartupSnapshot, String> {
    let page = usize::try_from(page).map_err(|_| "Invalid registry page")?;
    let paths = AppPaths::resolve(Some(data_dir));
    let config = AppConfig::load(&paths.config_file).map_err(|e| e.to_string())?;
    let store = ManagedVaultStore::open(paths.managed_dir).map_err(|e| e.to_string())?;
    let records = store.list().map_err(|e| e.to_string())?;
    let pages = records.len().div_ceil(REGISTRY_PAGE_SIZE).max(1);
    let page = page.min(pages - 1);
    let page_number = i32::try_from(page).map_err(|_| "Registry has too many pages")?;
    let page_count = i32::try_from(pages).map_err(|_| "Registry has too many pages")?;
    Ok(StartupSnapshot {
        dark: config.theme == ThemePreference::Dark,
        page: page_number,
        pages: page_count,
        vaults: records
            .into_iter()
            .skip(page * REGISTRY_PAGE_SIZE)
            .take(REGISTRY_PAGE_SIZE)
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
        assert_eq!(snapshot.vaults.len(), 0);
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

    #[test]
    fn registry_pages_are_bounded_and_clamp_after_removal() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = tempfile::tempdir()?;
        let paths = AppPaths::resolve(Some(dir.path().to_owned()));
        let store = ManagedVaultStore::open(paths.managed_dir)?;
        let mut ids = Vec::new();
        for index in 0..=REGISTRY_PAGE_SIZE {
            let record = store.allocate(
                format!("Vault {index:03}"),
                StorageBinding::LocalFile(dir.path().join("unavailable.kdbx")),
            )?;
            std::fs::write(store.working_path(&record.id)?, b"unopened test bytes")?;
            store.save(&record)?;
            ids.push(record.id);
        }
        let first = load_startup(dir.path().to_owned())?;
        assert_eq!((first.page, first.pages, first.vaults.len()), (0, 2, 200));
        assert_eq!(first.vaults[0].0, "Vault 000");
        let last = load_startup_page(dir.path().to_owned(), i32::MAX)?;
        assert_eq!((last.page, last.pages, last.vaults.len()), (1, 2, 1));
        assert_eq!(last.vaults[0].0, "Vault 200");
        assert!(load_startup_page(dir.path().to_owned(), -1).is_err());
        store.remove(&ids[REGISTRY_PAGE_SIZE])?;
        let clamped = load_startup_page(dir.path().to_owned(), 1)?;
        assert_eq!(
            (clamped.page, clamped.pages, clamped.vaults.len()),
            (0, 1, 200)
        );
        for id in ids.iter().take(REGISTRY_PAGE_SIZE) {
            store.remove(id)?;
        }
        let empty = load_startup_page(dir.path().to_owned(), 1)?;
        assert_eq!((empty.page, empty.pages, empty.vaults.len()), (0, 1, 0));
        Ok(())
    }
}
