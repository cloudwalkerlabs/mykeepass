//! Mobile storage settings and locked vault removal.

use super::{MobileUi, State, clear_detail, count_usize, is_workspace};
use mykeepass_app_config::{AppConfig, WebDavAuthKind, WebDavSyncSettings};
use mykeepass_app_model::{
    AppCommand, AppEvent, StorageDestination, SyncStatusInfo, SyncStatusKind,
    provider::restore_webdav_config,
};
use mykeepass_core::managed::StorageBinding;
use mykeepass_slint_mobile_view::MobileAppWindow;
use secrecy::{ExposeSecret, SecretString};
use slint::SharedString;
use uuid::Uuid;

#[derive(Default)]
pub(super) struct Storage {
    binding: Option<StorageBinding>,
    sync_op: u64,
    change_op: u64,
    remove_op: u64,
    existing_document: bool,
}

impl MobileUi {
    pub(super) fn bind_storage(&self, window: &MobileAppWindow) {
        let ui = self.clone();
        window.on_sync_now(move || ui.update(Self::sync_now));
        let ui = self.clone();
        window.on_storage_target(move |webdav| {
            ui.update(|_, win, state| reset_target(win, state, webdav));
        });
        let ui = self.clone();
        window.on_pick_storage(move |creating| {
            ui.update(|ui, win, state| {
                if win.get_picker_busy() || win.get_storage_busy() {
                    return;
                }
                state.document = None;
                win.set_document_name(SharedString::default());
                state.storage.existing_document = !creating;
                ui.pick(win, state, false, creating);
            });
        });
        let ui = self.clone();
        window.on_apply_storage(move || ui.update(Self::apply_storage));
        let ui = self.clone();
        window.on_remove_vault(move || ui.update(Self::remove_vault));
    }

    fn sync_now(&self, win: &MobileAppWindow, state: &mut State) {
        if state.storage.sync_op != 0
            || win.get_storage_busy()
            || win.get_editing_busy()
            || win.get_save_retry()
            || win.get_sync_state() == "syncing"
        {
            return;
        }
        set_status(win, &SyncStatusInfo::syncing("Connecting to storage…"));
        state.storage.sync_op = self.controller.submit(AppCommand::SyncNow {
            webdav_secret: SecretString::default(),
        });
    }

    fn apply_storage(&self, win: &MobileAppWindow, state: &mut State) {
        if win.get_storage_busy() || win.get_picker_busy() || win.get_save_retry() {
            return;
        }
        let secret = SecretString::from(win.get_webdav_secret().to_string());
        let destination = if win.get_webdav() {
            match webdav_settings(win, state, &secret) {
                Ok(settings) => StorageDestination::WebDav(settings),
                Err(error) => {
                    win.set_status_text(error.into());
                    return;
                }
            }
        } else {
            let Some(document) = &state.document else {
                return;
            };
            StorageDestination::PlatformDocument {
                id: document.id.clone(),
                display_name: document.display_name.clone(),
                provider_hint: document.provider_hint.clone(),
            }
        };
        win.set_webdav_secret(SharedString::default());
        win.set_status_text("Checking destination…".into());
        win.set_storage_busy(true);
        state.storage.change_op = self.controller.submit(AppCommand::UpdateScopedStorage {
            destination,
            webdav_secret: secret,
            existing_document: !win.get_webdav() && state.storage.existing_document,
        });
    }

    fn remove_vault(&self, win: &MobileAppWindow, state: &mut State) {
        if win.get_busy() || win.get_screen() != "remove" {
            return;
        }
        let Some(vault) = &state.chosen else {
            return;
        };
        win.set_busy(true);
        state.storage.remove_op = self.controller.submit(AppCommand::RemoveRegisteredVault {
            vault_id: vault.id.clone(),
            force_unsynced: win.get_remove_pending(),
        });
    }

    pub(super) fn apply_storage_event(
        &self,
        win: &MobileAppWindow,
        state: &mut State,
        event: AppEvent,
    ) -> Option<AppEvent> {
        let current = self.controller.session_epoch();
        match event {
            AppEvent::SyncStatusChanged { epoch, status, .. }
                if epoch == current && is_workspace(win) =>
            {
                set_status(win, &status);
            }
            AppEvent::StorageSynced {
                epoch,
                op_id,
                is_background,
                sync_status,
                workspace_changed,
                ..
            } if epoch == current
                && is_workspace(win)
                && (is_background || op_id == state.storage.sync_op) =>
            {
                if !is_background {
                    state.storage.sync_op = 0;
                }
                set_status(win, &sync_status);
                if workspace_changed {
                    self.refresh_synced_workspace(win, state);
                }
            }
            AppEvent::StorageChanged {
                epoch,
                op_id,
                storage,
                result,
                last_success,
            } if epoch == current && op_id == state.storage.change_op && is_workspace(win) => {
                state.storage.change_op = 0;
                win.set_storage_busy(false);
                if let Some(binding) = storage {
                    let fallback = if matches!(binding, StorageBinding::WebDav { .. }) {
                        "WebDAV"
                    } else {
                        "Device / cloud file"
                    };
                    let provider = result
                        .as_ref()
                        .map_or(fallback, |(provider, _, _)| provider);
                    set_binding(win, state, binding, provider);
                    if let Some(time) = last_success {
                        win.set_last_sync(time.into());
                    }
                    set_status(win, &SyncStatusInfo::synced("Storage settings saved"));
                    reset_target(win, state, false);
                    win.set_screen("storage".into());
                    self.refresh_synced_workspace(win, state);
                }
                win.set_status_text(match result {
                    Ok(_) => SharedString::default(),
                    Err(error) => {
                        set_status(
                            win,
                            &SyncStatusInfo::error("Check the storage destination and try again."),
                        );
                        error.into()
                    }
                });
            }
            AppEvent::VaultRemoved { op_id, result } if op_id == state.storage.remove_op => {
                state.storage.remove_op = 0;
                win.set_busy(false);
                match result {
                    Ok(_) => {
                        super::reset_form(win, state);
                        win.set_screen("chooser".into());
                        self.load_registry(win, state, win.get_registry_page());
                    }
                    Err(error) => {
                        if error.contains("unsynced private changes") {
                            win.set_remove_pending(true);
                        }
                        win.set_status_text(error.into());
                    }
                }
            }
            other => return Some(other),
        }
        None
    }

    fn refresh_synced_workspace(&self, win: &MobileAppWindow, state: &mut State) {
        let selected = match win.get_screen().as_str() {
            "detail" | "files" | "history" => {
                let selected = state.detail.as_ref().map(|entry| entry.uuid);
                clear_detail(win, state);
                win.set_screen("entries".into());
                selected
            }
            _ => None,
        };
        self.query(win, state, count_usize(win.get_entry_page()), selected);
    }
}

pub(super) fn set_status(win: &MobileAppWindow, status: &SyncStatusInfo) {
    win.set_sync_state(status.kind.as_str().into());
    win.set_sync_label(if status.kind == SyncStatusKind::Synced {
        "Synced to storage".into()
    } else {
        status.label.as_str().into()
    });
    win.set_sync_detail(status.detail.as_str().into());
    if let Some(time) = &status.last_success {
        win.set_last_sync(time.as_str().into());
    }
}

pub(super) fn set_binding(
    win: &MobileAppWindow,
    state: &mut State,
    binding: StorageBinding,
    provider: &str,
) {
    let location = match &binding {
        StorageBinding::PlatformDocument { display_name, .. } => display_name.clone(),
        StorageBinding::WebDav {
            base_url, resource, ..
        } => {
            format!("{}/{resource}", base_url.trim_end_matches('/'))
        }
        StorageBinding::LocalFile(path) => path.display().to_string(),
    };
    win.set_provider_label(provider.into());
    win.set_storage_location(location.into());
    state.storage.binding = Some(binding);
}

pub(super) fn start_target(win: &MobileAppWindow, state: &mut State) {
    let webdav = matches!(state.storage.binding, Some(StorageBinding::WebDav { .. }));
    reset_target(win, state, webdav);
    win.set_screen("storage-target".into());
}

pub(super) fn reset_target(win: &MobileAppWindow, state: &mut State, webdav: bool) {
    state.form_generation += 1;
    state.document = None;
    win.set_picker_busy(false);
    win.set_document_name(SharedString::default());
    win.set_webdav_secret(SharedString::default());
    win.set_webdav(webdav);
    win.set_status_text(SharedString::default());
    let settings = stored_webdav(state).unwrap_or_default();
    win.set_webdav_url(settings.base_url.into());
    win.set_webdav_path(settings.remote_path.into());
    win.set_webdav_user(settings.username.into());
}

fn stored_webdav(state: &State) -> Option<WebDavSyncSettings> {
    let binding = state.storage.binding.as_ref()?;
    let mut config = AppConfig::default();
    restore_webdav_config(binding, &mut config).ok()?;
    config.webdav.enabled.then_some(config.webdav)
}

fn webdav_settings(
    win: &MobileAppWindow,
    state: &State,
    secret: &SecretString,
) -> Result<WebDavSyncSettings, &'static str> {
    let base_url = win.get_webdav_url().trim().to_owned();
    let remote_path = win.get_webdav_path().trim().to_owned();
    let username = win.get_webdav_user().trim().to_owned();
    if base_url.is_empty() || remote_path.is_empty() {
        return Err("Enter a WebDAV server URL and remote vault path");
    }
    let mut settings = stored_webdav(state)
        .filter(|settings| {
            settings.base_url.trim_end_matches('/') == base_url.trim_end_matches('/')
                && settings.remote_path == remote_path
        })
        .unwrap_or_else(|| WebDavSyncSettings {
            credential_key: String::new(),
            ..WebDavSyncSettings::default()
        });
    let has_secret = !secret.expose_secret().is_empty();
    if settings.username != username
        || settings.credential_key.is_empty()
        || (settings.auth_kind == WebDavAuthKind::None && has_secret)
    {
        settings.auth_kind = if !username.is_empty() {
            WebDavAuthKind::Auto
        } else if has_secret {
            WebDavAuthKind::Bearer
        } else {
            WebDavAuthKind::None
        };
        if settings.auth_kind != WebDavAuthKind::None && !has_secret {
            return Err("Enter the password for this WebDAV account");
        }
        settings.credential_key.clear();
    }
    // Stage changed credentials under a fresh key. A failed repair leaves the
    // previous binding and its credentials available for the next unlock.
    if has_secret || settings.credential_key.is_empty() {
        settings.credential_key = format!("webdav:{}", Uuid::new_v4());
    }
    settings.base_url = base_url;
    settings.remote_path = remote_path;
    settings.username = username;
    Ok(settings)
}
