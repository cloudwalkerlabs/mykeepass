//! Safe Rust mobile shell wiring between `MobileAppWindow` and `AppController`.
//!
//! This module forbids FFI and raw pointers so its controller orchestration can
//! be unit-tested on any host platform.

use std::path::Path;
use std::sync::{Arc, OnceLock, Weak};

use mykeepass_app_config::AppPaths;
use mykeepass_app_model::{
    AppCommand, AppController, AppEvent, AutoSyncConfig, ControllerConfig, RegistryVaultSummary,
    StorageDestination,
};
use mykeepass_slint_mobile_view::{MobileAppWindow, MobileVaultItem};
use secrecy::SecretString;
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

/// Resolves [`AppPaths`] from the platform's internal app-private data directory
/// (`Context.getFilesDir()` on Android).
#[must_use]
pub fn mobile_app_paths(internal_data_dir: &Path) -> AppPaths {
    AppPaths::from_app_dirs(internal_data_dir.join("config"), internal_data_dir)
}

/// Converts a non-secret [`RegistryVaultSummary`] into a Slint [`MobileVaultItem`].
#[must_use]
pub fn to_mobile_vault_item(summary: &RegistryVaultSummary) -> MobileVaultItem {
    let status = if !summary.offline_copy_present {
        "Recovery needed"
    } else if summary.has_pending_changes {
        "Saved on device · sync pending"
    } else {
        "Synced to storage"
    };
    MobileVaultItem {
        id: SharedString::from(summary.id.as_str()),
        name: SharedString::from(summary.name.as_str()),
        provider: SharedString::from(summary.provider_label.as_str()),
        status: SharedString::from(status),
    }
}

/// Builds a configured [`AppController`] for the mobile shell and binds it to `window`.
///
/// # Errors
/// Returns an error if the controller's Tokio runtime fails to start.
pub fn wire_mobile_window(
    window: &MobileAppWindow,
    mut config: ControllerConfig,
    renderer_label: &'static str,
) -> Result<Arc<AppController>, String> {
    window.set_renderer_label(SharedString::from(renderer_label));
    window.set_status_text(SharedString::from("Loading vaults…"));

    let weak = window.as_weak();
    config.auto_sync = AutoSyncConfig {
        enabled: false,
        ..AutoSyncConfig::default()
    };

    let demo_dir = config.paths.config_dir.join("demo-vaults");
    let controller_ref = Arc::new(OnceLock::<Weak<AppController>>::new());
    let event_controller = controller_ref.clone();
    let controller = Arc::new(AppController::new(
        config,
        Arc::new(move |event| {
            let weak_for_ui = weak.clone();
            let controller = event_controller.clone();
            let _ = slint::invoke_from_event_loop(move || {
                let Some(win) = weak_for_ui.upgrade() else {
                    return;
                };
                let Some(controller) = controller.get().and_then(Weak::upgrade) else {
                    return;
                };
                apply_event_to_window(&win, event, controller.session_epoch());
            });
        }),
    )?);
    let _ = controller_ref.set(Arc::downgrade(&controller));

    let ctrl_refresh = Arc::clone(&controller);
    window.on_refresh_vaults(move || {
        ctrl_refresh.submit(AppCommand::LoadStartup { page: 0 });
    });

    let ctrl_create = Arc::clone(&controller);
    let weak_create = window.as_weak();
    window.on_create_local_demo_vault(move |password| {
        let pw_text = password.to_string();
        if pw_text.is_empty() {
            if let Some(win) = weak_create.upgrade() {
                win.set_status_text(SharedString::from("Enter a master password first"));
            }
            return;
        }
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let file_path = demo_dir.join(format!("mobile-demo-{stamp}.kdbx"));
        if let Some(win) = weak_create.upgrade() {
            win.set_status_text(SharedString::from("Creating KDBX 4.1 vault…"));
        }
        ctrl_create.submit(AppCommand::CreateManagedVault {
            name: format!("Mobile Vault {stamp}"),
            destination: StorageDestination::LocalFile(file_path),
            password: SecretString::from(pw_text),
            keyfile: None,
            webdav_secret: SecretString::from(String::new()),
        });
    });

    let weak_back = window.as_weak();
    window.on_back_requested(move || {
        if let Some(win) = weak_back.upgrade() {
            win.set_status_text(SharedString::from("Back navigation received"));
        }
    });

    controller.submit(AppCommand::LoadStartup { page: 0 });
    Ok(controller)
}

fn apply_event_to_window(window: &MobileAppWindow, event: AppEvent, current_epoch: u64) {
    match event {
        AppEvent::StartupLoaded {
            result: Ok(snapshot),
            ..
        } => {
            window.set_dark_mode(snapshot.dark);
            let items: Vec<MobileVaultItem> =
                snapshot.vaults.iter().map(to_mobile_vault_item).collect();
            let count = i32::try_from(items.len()).unwrap_or(i32::MAX);
            window.set_vault_count(count);
            window.set_vaults(ModelRc::new(VecModel::from(items)));
            window.set_status_text(SharedString::from(if count == 0 {
                "Ready — create a vault to test AppController"
            } else {
                "Vault registry loaded"
            }));
        }
        AppEvent::StartupLoaded {
            result: Err(err), ..
        } => {
            window.set_status_text(SharedString::from(format!("Load error: {err}")));
        }
        AppEvent::VaultOpened {
            epoch,
            result: Ok(summary),
            ..
        } if epoch == current_epoch => {
            window.set_status_text(SharedString::from(format!(
                "Opened {} ({})",
                summary.vault_name, summary.notice
            )));
            window.invoke_refresh_vaults();
        }
        AppEvent::VaultOpened {
            epoch,
            result: Err(err),
            ..
        } if epoch == current_epoch => {
            window.set_status_text(SharedString::from(format!("Vault error: {err}")));
        }
        AppEvent::VaultLocked { epoch, result } if epoch == current_epoch => {
            let status = result.unwrap_or_else(|error| error);
            window.set_status_text(SharedString::from(status));
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn mobile_app_paths_maps_subdirs_under_internal_data() {
        let dir = PathBuf::from("/data/user/0/dev.fanchao.mykeepass/files");
        let paths = mobile_app_paths(&dir);
        assert!(!paths.is_isolated());
        assert_eq!(paths.config_dir, dir.join("config"));
        assert_eq!(paths.config_file, dir.join("config").join("config.json"));
        assert_eq!(paths.backup_dir, dir.join("backups"));
        assert_eq!(paths.managed_dir, dir.join("vaults"));
    }

    #[test]
    fn to_mobile_vault_item_maps_statuses() {
        let synced = RegistryVaultSummary {
            id: "v1".into(),
            name: "Personal".into(),
            provider_label: "WebDAV".into(),
            is_webdav: true,
            offline_copy_present: true,
            has_pending_changes: false,
        };
        assert_eq!(to_mobile_vault_item(&synced).status, "Synced to storage");

        let pending = RegistryVaultSummary {
            has_pending_changes: true,
            ..synced.clone()
        };
        assert_eq!(
            to_mobile_vault_item(&pending).status,
            "Saved on device · sync pending"
        );

        let missing = RegistryVaultSummary {
            offline_copy_present: false,
            ..synced
        };
        assert_eq!(to_mobile_vault_item(&missing).status, "Recovery needed");
    }
}
