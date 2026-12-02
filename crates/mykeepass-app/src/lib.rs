//! MyKeePass desktop composition root (Slint).
//!
//! All vault, KDF, filesystem, provider, and projection work runs on
//! [`mykeepass_app_model::AppController`]'s worker pool; Slint callbacks submit
//! typed Rust commands and apply small, epoch-guarded snapshots on the UI thread.

pub mod browser_ui;
pub mod cli;

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use mykeepass_app_model::{
    AppCommand, AppController, AppEvent, EntryDraftInput, EntryFilter, OpenedVaultSummary,
    StartupSnapshot, StorageDestination, WorkspacePage,
};
use mykeepass_core::{PassphraseConfig, PasswordConfig, PlatformError, SecretStore};
use mykeepass_desktop_config::{
    AppConfig, AppPaths, ThemePreference, WebDavAuthKind, WebDavSyncSettings,
};
use mykeepass_slint_view::{
    AppWindow, AttachmentRow, CustomFieldRow, EntryRow, GroupRow, HistoryRow, VaultRow,
};
use secrecy::{ExposeSecret, SecretString};
use slint::{ComponentHandle, VecModel};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Maximum registry rows sent in one event-loop update.
pub const REGISTRY_PAGE_SIZE: usize = mykeepass_app_model::REGISTRY_PAGE_SIZE;

/// Isolated in-memory secret store for disposable preview sessions so the
/// opt-in launcher never touches the owner's real OS Keychain.
#[derive(Default)]
pub struct IsolatedMemorySecrets {
    map: Mutex<HashMap<String, Vec<u8>>>,
}

impl SecretStore for IsolatedMemorySecrets {
    fn get_secret(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> {
        let guard = self
            .map
            .lock()
            .map_err(|_| PlatformError::Unavailable("Secret store lock poisoned".into()))?;
        Ok(guard.get(key).cloned().map(Zeroizing::new))
    }

    fn set_secret(&self, key: &str, value: &[u8]) -> Result<(), PlatformError> {
        let mut guard = self
            .map
            .lock()
            .map_err(|_| PlatformError::Unavailable("Secret store lock poisoned".into()))?;
        guard.insert(key.to_owned(), value.to_vec());
        Ok(())
    }

    fn delete_secret(&self, key: &str) -> Result<(), PlatformError> {
        let mut guard = self
            .map
            .lock()
            .map_err(|_| PlatformError::Unavailable("Secret store lock poisoned".into()))?;
        guard.remove(key);
        Ok(())
    }
}

/// Create the real native software window with the existing desktop identity.
/// Must be called on the native event-loop thread.
///
/// # Errors
/// Reports backend/window initialization failures.
pub fn native_window() -> Result<AppWindow, slint::PlatformError> {
    slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name("software".into())
        .select()?;
    slint::set_xdg_app_id(mykeepass_core::APP_ID)?;
    AppWindow::new()
}

/// Apply a non-secret, bounded startup snapshot on the UI thread.
pub fn apply_startup(ui: &AppWindow, snapshot: StartupSnapshot) {
    ui.set_busy(false);
    ui.set_error("".into());
    ui.set_dark(snapshot.dark);
    ui.set_registry_page(snapshot.page);
    ui.set_registry_pages(snapshot.pages);
    let rows: Vec<_> = snapshot
        .vaults
        .into_iter()
        .map(|v| VaultRow {
            id: v.id.into(),
            name: v.name.into(),
            provider: v.provider_label.into(),
            offline_present: v.offline_copy_present,
            pending: v.has_pending_changes,
        })
        .collect();
    ui.set_vaults(Rc::new(VecModel::from(rows)).into());
}

/// Apply a bounded workspace projection page on the UI thread.
#[allow(clippy::too_many_lines)]
pub fn apply_workspace_page(ui: &AppWindow, page: &WorkspacePage) {
    ui.set_busy(false);
    ui.set_error("".into());
    ui.set_vault_name(page.vault_name.clone().into());
    ui.set_vault_format(page.format_label.clone().into());
    ui.set_vault_is_legacy(page.is_legacy_v3);
    ui.set_active_filter(page.filter.to_index());
    ui.set_total_entry_count(i32::try_from(page.total_entry_count).unwrap_or(i32::MAX));
    ui.set_passkey_count(i32::try_from(page.passkey_count).unwrap_or(i32::MAX));
    ui.set_attachment_count(i32::try_from(page.attachment_count).unwrap_or(i32::MAX));
    ui.set_recycle_bin_count(i32::try_from(page.recycle_bin_count).unwrap_or(i32::MAX));
    ui.set_matching_count(i32::try_from(page.total_matching).unwrap_or(i32::MAX));
    ui.set_entry_page(i32::try_from(page.page).unwrap_or(0));
    ui.set_entry_pages(i32::try_from(page.pages).unwrap_or(1));

    let groups: Vec<GroupRow> = page
        .groups
        .iter()
        .map(|g| GroupRow {
            uuid: g.uuid.to_string().into(),
            name: g.name.clone().into(),
            depth: i32::try_from(g.depth).unwrap_or(0),
            count: i32::try_from(g.total_entries).unwrap_or(i32::MAX),
            is_recycle_bin: g.is_recycle_bin,
            selected: page.active_group == Some(g.uuid),
        })
        .collect();
    ui.set_groups(Rc::new(VecModel::from(groups)).into());

    let selected_uuid = page.selected_entry.as_ref().map(|e| e.uuid);
    let entries: Vec<EntryRow> = page
        .entries
        .iter()
        .map(|e| EntryRow {
            uuid: e.uuid.to_string().into(),
            title: e.title.clone().into(),
            username: e.username.clone().into(),
            url: e.url.clone().into(),
            has_passkey: e.has_passkey,
            attachment_count: i32::try_from(e.attachment_count).unwrap_or(i32::MAX),
            selected: selected_uuid == Some(e.uuid),
        })
        .collect();
    ui.set_entries(Rc::new(VecModel::from(entries)).into());

    // Reset reveal state whenever the selected entry changes or updates.
    ui.set_detail_password_revealed(false);
    if let Some(detail) = &page.selected_entry {
        ui.set_has_selected_entry(true);
        ui.set_detail_title(detail.title.clone().into());
        ui.set_detail_group_path(detail.group_path.clone().into());
        ui.set_detail_username(detail.username.clone().into());
        ui.set_detail_password(detail.password.expose_secret().into());
        ui.set_detail_url(detail.url.clone().into());
        ui.set_detail_tags(detail.tags.clone().into());
        ui.set_detail_notes(detail.notes.clone().into());
        ui.set_detail_history_count(i32::try_from(detail.history.len()).unwrap_or(i32::MAX));

        if let Some(pk) = &detail.passkey {
            ui.set_detail_has_passkey(true);
            ui.set_detail_passkey_rp(pk.relying_party.clone().into());
            ui.set_detail_passkey_user(pk.username.clone().into());
            ui.set_detail_passkey_cred(pk.credential_id_preview.clone().into());
        } else {
            ui.set_detail_has_passkey(false);
            ui.set_detail_passkey_rp("".into());
            ui.set_detail_passkey_user("".into());
            ui.set_detail_passkey_cred("".into());
        }

        let custom_rows: Vec<CustomFieldRow> = detail
            .custom_fields
            .iter()
            .map(|cf| CustomFieldRow {
                key: cf.key.clone().into(),
                value: if cf.protected {
                    "".into()
                } else {
                    cf.value.expose_secret().into()
                },
                is_protected: cf.protected,
            })
            .collect();
        ui.set_detail_custom_fields(Rc::new(VecModel::from(custom_rows)).into());

        let att_rows: Vec<AttachmentRow> = detail
            .attachments
            .iter()
            .map(|a| AttachmentRow {
                name: a.name.clone().into(),
                size_label: format_bytes(a.size_bytes).into(),
            })
            .collect();
        ui.set_detail_attachments(Rc::new(VecModel::from(att_rows)).into());

        let hist_rows: Vec<HistoryRow> = detail
            .history
            .iter()
            .rev()
            .map(|h| HistoryRow {
                index: i32::try_from(h.index).unwrap_or(0),
                title: h.title.clone().into(),
                username: h.username.clone().into(),
                modified: h
                    .modified_at
                    .map_or_else(
                        || "Unknown date".into(),
                        |dt| dt.format("%Y-%m-%d %H:%M UTC").to_string(),
                    )
                    .into(),
                password_differs: h.password_differs,
            })
            .collect();
        ui.set_detail_history(Rc::new(VecModel::from(hist_rows)).into());
    } else {
        clear_entry_detail(ui);
    }
}

/// Clears all secret inputs, revealed passwords, and decrypted workspace models
/// from the Slint view on lock or session reset.
pub fn clear_workspace_secrets(ui: &AppWindow) {
    ui.set_form_password("".into());
    ui.set_form_webdav_secret("".into());
    ui.set_form_show_password(false);
    ui.set_unlock_password("".into());
    ui.set_unlock_webdav_secret("".into());
    ui.set_unlock_show_password(false);
    ui.set_search_query("".into());
    ui.set_active_filter(0);
    ui.set_groups(Rc::new(VecModel::<GroupRow>::default()).into());
    ui.set_entries(Rc::new(VecModel::<EntryRow>::default()).into());
    ui.set_editing_entry(false);
    ui.set_editor_title("".into());
    ui.set_editor_username("".into());
    ui.set_editor_password("".into());
    ui.set_editor_show_password(false);
    ui.set_editor_url("".into());
    ui.set_editor_tags("".into());
    ui.set_editor_notes("".into());
    ui.set_new_group_name("".into());
    ui.set_generator_visible(false);
    ui.set_generator_output("".into());
    ui.set_generator_entropy("".into());
    ui.set_settings_visible(false);
    ui.set_settings_show_advanced(false);
    clear_entry_detail(ui);
}

fn clear_entry_detail(ui: &AppWindow) {
    ui.set_has_selected_entry(false);
    ui.set_detail_title("".into());
    ui.set_detail_group_path("".into());
    ui.set_detail_username("".into());
    ui.set_detail_password("".into());
    ui.set_detail_password_revealed(false);
    ui.set_detail_url("".into());
    ui.set_detail_tags("".into());
    ui.set_detail_notes("".into());
    ui.set_detail_has_passkey(false);
    ui.set_detail_passkey_rp("".into());
    ui.set_detail_passkey_user("".into());
    ui.set_detail_passkey_cred("".into());
    ui.set_detail_custom_fields(Rc::new(VecModel::<CustomFieldRow>::default()).into());
    ui.set_detail_attachments(Rc::new(VecModel::<AttachmentRow>::default()).into());
    ui.set_detail_history(Rc::new(VecModel::<HistoryRow>::default()).into());
    ui.set_detail_history_count(0);
}

fn format_bytes(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        let whole = bytes / 1024;
        let tenths = ((bytes % 1024) * 10) / 1024;
        format!("{whole}.{tenths} KiB")
    } else {
        let whole = bytes / (1024 * 1024);
        let tenths = ((bytes % (1024 * 1024)) * 10) / (1024 * 1024);
        format!("{whole}.{tenths} MiB")
    }
}

/// Applies an [`OpenedVaultSummary`] onto the Slint UI and transitions to the workspace screen.
pub fn apply_opened_vault(ui: &AppWindow, summary: &OpenedVaultSummary) {
    ui.set_form_password("".into());
    ui.set_form_webdav_secret("".into());
    ui.set_unlock_password("".into());
    ui.set_unlock_webdav_secret("".into());
    ui.set_vault_provider_label(summary.provider_label.clone().into());
    ui.set_notice(summary.notice.clone().into());
    apply_workspace_page(ui, &summary.workspace);
    ui.set_screen("workspace".into());
}

/// Load the first startup registry page on a worker.
///
/// # Errors
/// Reports invalid config/registry and filesystem errors for explicit retry.
pub fn load_startup(data_dir: PathBuf) -> Result<StartupSnapshot, String> {
    load_startup_page(data_dir, 0)
}

/// Load a bounded registry page on a worker.
///
/// # Errors
/// Reports invalid state, negative pages, and registries too large to address.
pub fn load_startup_page(data_dir: PathBuf, page: i32) -> Result<StartupSnapshot, String> {
    let paths = AppPaths::resolve(Some(data_dir));
    mykeepass_app_model::load_startup_page(&paths, page)
}

#[derive(Default)]
struct QueryState {
    root_group: Option<Uuid>,
    group: Option<Uuid>,
    selected: Option<Uuid>,
    query: String,
    filter: EntryFilter,
    page: usize,
}

/// Wires all Slint UI callbacks directly to [`AppController`] without blocking
/// the event loop.
#[allow(clippy::too_many_lines)]
pub fn wire_callbacks(ui: &AppWindow, controller: &Arc<AppController>) {
    let query_state = Rc::new(RefCell::new(QueryState::default()));

    // Startup retry
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        ui.on_retry(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_error("".into());
                ui.set_busy_message("Loading your vault registry…".into());
                ui.set_busy(true);
                ctrl.submit(AppCommand::LoadStartup {
                    page: ui.get_registry_page(),
                });
            }
        });
    }

    // Startup registry pagination
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        ui.on_change_page(move |page| {
            if let Some(ui) = weak.upgrade()
                && !ui.get_busy()
            {
                ui.set_error("".into());
                ui.set_busy_message("Loading registry page…".into());
                ui.set_busy(true);
                ctrl.submit(AppCommand::LoadStartup { page });
            }
        });
    }

    // Enter Create / Open onboarding
    {
        let weak = ui.as_weak();
        ui.on_start_onboarding(move |create| {
            if let Some(ui) = weak.upgrade() {
                ui.set_error("".into());
                ui.set_notice("".into());
                ui.set_onboarding_create(create);
                ui.set_form_password("".into());
                ui.set_form_webdav_secret("".into());
                ui.set_form_show_password(false);
                ui.set_screen("onboarding".into());
            }
        });
    }

    // Back to startup chooser
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        ui.on_cancel_to_startup(move || {
            if let Some(ui) = weak.upgrade() {
                clear_workspace_secrets(&ui);
                ui.set_error("".into());
                ui.set_screen("startup".into());
                ui.set_busy(true);
                ctrl.submit(AppCommand::LoadStartup {
                    page: ui.get_registry_page(),
                });
            }
        });
    }

    // Submit Create / Open onboarding
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        ui.on_submit_onboarding(move || {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_busy() {
                return;
            }
            ui.set_error("".into());
            let destination = if ui.get_onboarding_webdav() {
                let mut dav = WebDavSyncSettings::default();
                dav.base_url = ui.get_form_webdav_url().to_string();
                dav.remote_path = ui.get_form_webdav_path().to_string();
                dav.username = ui.get_form_webdav_user().to_string();
                dav.auth_kind =
                    if dav.username.trim().is_empty() && ui.get_form_webdav_secret().is_empty() {
                        WebDavAuthKind::None
                    } else {
                        WebDavAuthKind::Auto
                    };
                StorageDestination::WebDav(dav)
            } else {
                StorageDestination::LocalFile(PathBuf::from(ui.get_form_local_path().as_str()))
            };

            let password = SecretString::from(ui.get_form_password().to_string());
            let webdav_secret = SecretString::from(ui.get_form_webdav_secret().to_string());
            let keyfile_raw = ui.get_form_keyfile().to_string();
            let keyfile = if keyfile_raw.trim().is_empty() {
                None
            } else {
                Some(PathBuf::from(keyfile_raw.trim()))
            };

            ui.set_busy(true);
            if ui.get_onboarding_create() {
                ui.set_busy_message("Creating encrypted KDBX 4.1 vault…".into());
                ctrl.submit(AppCommand::CreateManagedVault {
                    name: ui.get_form_vault_name().to_string(),
                    destination,
                    password,
                    keyfile,
                    webdav_secret,
                });
            } else {
                ui.set_busy_message("Opening and decrypting vault…".into());
                ctrl.submit(AppCommand::OpenManagedVault {
                    destination,
                    password,
                    keyfile,
                    webdav_secret,
                });
            }
        });
    }

    // Choose returning vault from registry
    {
        let weak = ui.as_weak();
        ui.on_choose_vault(move |id, name, provider, offline_present| {
            if let Some(ui) = weak.upgrade() {
                ui.set_error("".into());
                ui.set_notice("".into());
                ui.set_selected_vault_id(id);
                ui.set_selected_vault_name(name);
                ui.set_selected_vault_provider(provider);
                ui.set_selected_vault_missing_copy(!offline_present);
                ui.set_unlock_recover(!offline_present);
                ui.set_unlock_password("".into());
                ui.set_unlock_show_password(false);
                ui.set_screen("unlock".into());
            }
        });
    }

    // Submit returning vault unlock
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        ui.on_submit_unlock(move || {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_busy() {
                return;
            }
            ui.set_error("".into());
            ui.set_busy_message("Decrypting vault…".into());
            ui.set_busy(true);
            let keyfile_raw = ui.get_unlock_keyfile().to_string();
            let keyfile = if keyfile_raw.trim().is_empty() {
                None
            } else {
                Some(PathBuf::from(keyfile_raw.trim()))
            };
            ctrl.submit(AppCommand::UnlockRegisteredVault {
                vault_id: ui.get_selected_vault_id().to_string(),
                password: SecretString::from(ui.get_unlock_password().to_string()),
                keyfile,
                webdav_secret: SecretString::from(ui.get_unlock_webdav_secret().to_string()),
                recover: ui.get_unlock_recover(),
            });
        });
    }

    // Workspace: group selection
    {
        let ctrl = Arc::clone(controller);
        let qs = Rc::clone(&query_state);
        ui.on_select_group(move |uuid_str| {
            let mut st = qs.borrow_mut();
            let parsed = Uuid::parse_str(uuid_str.as_str()).ok();
            st.group = if st.group == parsed { None } else { parsed };
            st.filter = EntryFilter::All;
            st.page = 0;
            ctrl.submit(AppCommand::QueryWorkspace {
                group: st.group,
                selected: st.selected,
                query: st.query.clone(),
                filter: st.filter,
                page: st.page,
            });
        });
    }

    // Workspace: search input
    {
        let ctrl = Arc::clone(controller);
        let qs = Rc::clone(&query_state);
        ui.on_search_changed(move |text| {
            let mut st = qs.borrow_mut();
            st.query = text.to_string();
            st.page = 0;
            ctrl.submit(AppCommand::QueryWorkspace {
                group: st.group,
                selected: st.selected,
                query: st.query.clone(),
                filter: st.filter,
                page: st.page,
            });
        });
    }

    // Workspace: quick filter
    {
        let ctrl = Arc::clone(controller);
        let qs = Rc::clone(&query_state);
        ui.on_select_filter(move |idx| {
            let mut st = qs.borrow_mut();
            st.filter = EntryFilter::from_index(idx);
            st.page = 0;
            ctrl.submit(AppCommand::QueryWorkspace {
                group: st.group,
                selected: st.selected,
                query: st.query.clone(),
                filter: st.filter,
                page: st.page,
            });
        });
    }

    // Workspace: entry page navigation
    {
        let ctrl = Arc::clone(controller);
        let qs = Rc::clone(&query_state);
        ui.on_change_entry_page(move |page| {
            let mut st = qs.borrow_mut();
            st.page = usize::try_from(page).unwrap_or(0);
            ctrl.submit(AppCommand::QueryWorkspace {
                group: st.group,
                selected: st.selected,
                query: st.query.clone(),
                filter: st.filter,
                page: st.page,
            });
        });
    }

    // Workspace: entry selection
    {
        let ctrl = Arc::clone(controller);
        let qs = Rc::clone(&query_state);
        ui.on_select_entry(move |uuid_str| {
            let mut st = qs.borrow_mut();
            st.selected = Uuid::parse_str(uuid_str.as_str()).ok();
            ctrl.submit(AppCommand::QueryWorkspace {
                group: st.group,
                selected: st.selected,
                query: st.query.clone(),
                filter: st.filter,
                page: st.page,
            });
        });
    }

    // Lock vault
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        let qs = Rc::clone(&query_state);
        ui.on_lock_vault(move || {
            *qs.borrow_mut() = QueryState::default();
            if let Some(ui) = weak.upgrade() {
                clear_workspace_secrets(&ui);
                ui.set_screen("startup".into());
                ui.set_busy_message("Locking vault…".into());
                ui.set_busy(true);
            }
            ctrl.submit(AppCommand::LockVault);
        });
    }

    // S2: Create group
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        let qs = Rc::clone(&query_state);
        ui.on_create_group(move |name| {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return;
            }
            let Some(ui) = weak.upgrade() else { return };
            let parent = qs.borrow().group.or(qs.borrow().root_group).or_else(|| {
                let groups = ui.get_groups();
                (slint::Model::row_count(&groups) > 0)
                    .then(|| slint::Model::row_data(&groups, 0))
                    .flatten()
                    .and_then(|g| Uuid::parse_str(g.uuid.as_str()).ok())
            });
            if let Some(parent_uuid) = parent {
                ui.set_new_group_name("".into());
                ctrl.submit(AppCommand::CreateGroup {
                    parent_uuid,
                    name: trimmed.to_owned(),
                });
            }
        });
    }

    // S2: Start new entry
    {
        let weak = ui.as_weak();
        ui.on_start_new_entry(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_error("".into());
                ui.set_editor_is_new(true);
                ui.set_editor_title("".into());
                ui.set_editor_username("".into());
                ui.set_editor_password("".into());
                ui.set_editor_show_password(false);
                ui.set_editor_url("".into());
                ui.set_editor_tags("".into());
                ui.set_editor_notes("".into());
                ui.set_editing_entry(true);
            }
        });
    }

    // S2: Start edit selected entry
    {
        let weak = ui.as_weak();
        ui.on_start_edit_entry(move || {
            if let Some(ui) = weak.upgrade()
                && ui.get_has_selected_entry()
            {
                ui.set_error("".into());
                ui.set_editor_is_new(false);
                ui.set_editor_title(ui.get_detail_title());
                ui.set_editor_username(ui.get_detail_username());
                ui.set_editor_password(ui.get_detail_password());
                ui.set_editor_show_password(false);
                ui.set_editor_url(ui.get_detail_url());
                ui.set_editor_tags(ui.get_detail_tags());
                ui.set_editor_notes(ui.get_detail_notes());
                ui.set_editing_entry(true);
            }
        });
    }

    // S2: Cancel edit entry
    {
        let weak = ui.as_weak();
        ui.on_cancel_edit_entry(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_editing_entry(false);
                ui.set_editor_password("".into());
                ui.set_editor_show_password(false);
                ui.set_error("".into());
            }
        });
    }

    // S2: Save entry draft
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        let qs = Rc::clone(&query_state);
        ui.on_save_entry_draft(move || {
            let Some(ui) = weak.upgrade() else { return };
            let st = qs.borrow();
            let group_uuid = st.group.or(st.root_group).or_else(|| {
                let groups = ui.get_groups();
                (slint::Model::row_count(&groups) > 0)
                    .then(|| slint::Model::row_data(&groups, 0))
                    .flatten()
                    .and_then(|g| Uuid::parse_str(g.uuid.as_str()).ok())
            });
            let Some(group_uuid) = group_uuid else {
                ui.set_error("No group available to store entry".into());
                return;
            };
            let editing_uuid = if ui.get_editor_is_new() {
                None
            } else {
                st.selected
            };
            ctrl.submit(AppCommand::SaveEntry(EntryDraftInput {
                editing_uuid,
                group_uuid,
                title: ui.get_editor_title().to_string(),
                username: ui.get_editor_username().to_string(),
                password: SecretString::from(ui.get_editor_password().to_string()),
                url: ui.get_editor_url().to_string(),
                tags: ui.get_editor_tags().to_string(),
                notes: ui.get_editor_notes().to_string(),
                custom_fields: Vec::new(),
            }));
        });
    }

    // S2: Delete selected entry
    {
        let ctrl = Arc::clone(controller);
        let qs = Rc::clone(&query_state);
        ui.on_delete_selected_entry(move || {
            if let Some(entry_uuid) = qs.borrow().selected {
                ctrl.submit(AppCommand::DeleteEntry {
                    entry_uuid,
                    permanent: false,
                });
            }
        });
    }

    // S2: Upgrade KDBX 3.1 -> 4.1
    {
        let ctrl = Arc::clone(controller);
        ui.on_upgrade_vault_v4(move || {
            ctrl.submit(AppCommand::UpgradeVaultToV4_1);
        });
    }

    // S2: Remove attachment
    {
        let ctrl = Arc::clone(controller);
        let qs = Rc::clone(&query_state);
        ui.on_remove_attachment(move |name| {
            if let Some(entry_uuid) = qs.borrow().selected {
                ctrl.submit(AppCommand::RemoveAttachment {
                    entry_uuid,
                    name: name.to_string(),
                });
            }
        });
    }

    // S2: Restore history snapshot
    {
        let ctrl = Arc::clone(controller);
        let qs = Rc::clone(&query_state);
        ui.on_restore_history(move |idx| {
            if let (Some(entry_uuid), Ok(history_index)) =
                (qs.borrow().selected, usize::try_from(idx))
            {
                ctrl.submit(AppCommand::RestoreEntryHistory {
                    entry_uuid,
                    history_index,
                });
            }
        });
    }

    // S2: Generator modal
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        ui.on_open_generator(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_generator_visible(true);
                if ui.get_generator_passphrase() {
                    ctrl.submit(AppCommand::GeneratePassphrase(PassphraseConfig::default()));
                } else {
                    ctrl.submit(AppCommand::GeneratePassword(PasswordConfig::default()));
                }
            }
        });
    }
    {
        let ctrl = Arc::clone(controller);
        ui.on_regenerate_secret(move |passphrase| {
            if passphrase {
                ctrl.submit(AppCommand::GeneratePassphrase(PassphraseConfig::default()));
            } else {
                ctrl.submit(AppCommand::GeneratePassword(PasswordConfig::default()));
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_apply_generated_secret(move || {
            if let Some(ui) = weak.upgrade() {
                let generated = ui.get_generator_output();
                if !generated.is_empty() {
                    ui.set_editor_password(generated);
                }
                ui.set_generator_visible(false);
            }
        });
    }

    // S3: Sync Now
    {
        let ctrl = Arc::clone(controller);
        ui.on_sync_now(move || {
            ctrl.submit(AppCommand::SyncNow {
                webdav_secret: SecretString::from(String::new()),
            });
        });
    }

    // S3: Copy username / password & Clear clipboard
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        ui.on_copy_username(move || {
            if let Some(ui) = weak.upgrade() {
                let ttl = ui
                    .get_settings_clipboard_secs()
                    .as_str()
                    .trim()
                    .parse::<u64>()
                    .unwrap_or(30);
                ctrl.submit(AppCommand::CopyToClipboard {
                    label: "Username".into(),
                    secret: SecretString::from(ui.get_detail_username().to_string()),
                    ttl_secs: ttl,
                });
            }
        });
    }
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        ui.on_copy_password(move || {
            if let Some(ui) = weak.upgrade() {
                let ttl = ui
                    .get_settings_clipboard_secs()
                    .as_str()
                    .trim()
                    .parse::<u64>()
                    .unwrap_or(30);
                ctrl.submit(AppCommand::CopyToClipboard {
                    label: "Password".into(),
                    secret: SecretString::from(ui.get_detail_password().to_string()),
                    ttl_secs: ttl,
                });
            }
        });
    }
    {
        let ctrl = Arc::clone(controller);
        ui.on_clear_clipboard(move || {
            ctrl.submit(AppCommand::ClearClipboard);
        });
    }

    // S3: Settings modal open / save / cancel / switch storage / biometrics
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        ui.on_open_settings(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_settings_tab(0);
                ui.set_settings_show_advanced(false);
                ui.set_settings_visible(true);
            }
            ctrl.submit(AppCommand::LoadSettings);
            ctrl.submit(AppCommand::CheckBiometricStatus);
        });
    }
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        ui.on_save_settings(move || {
            if let Some(ui) = weak.upgrade() {
                let clipboard_clear_seconds = ui
                    .get_settings_clipboard_secs()
                    .as_str()
                    .trim()
                    .parse::<u64>()
                    .unwrap_or(30)
                    .clamp(5, 300);
                let auto_lock_minutes = ui
                    .get_settings_idle_mins()
                    .as_str()
                    .trim()
                    .parse::<u64>()
                    .unwrap_or(15)
                    .clamp(1, 240);
                let cfg = AppConfig {
                    theme: if ui.get_dark() {
                        ThemePreference::Dark
                    } else {
                        ThemePreference::Light
                    },
                    clipboard_clear_seconds,
                    auto_lock_minutes,
                    browser_integration_enabled: ui.get_settings_browser_enabled(),
                    ..AppConfig::default()
                };
                ctrl.submit(AppCommand::SaveSettings(cfg));
                ui.set_settings_visible(false);
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_cancel_settings(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_settings_visible(false);
                ui.set_settings_show_advanced(false);
            }
        });
    }
    {
        let ctrl = Arc::clone(controller);
        ui.on_switch_storage_local(move |path| {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                ctrl.submit(AppCommand::ChangeStorageBinding {
                    destination: StorageDestination::LocalFile(PathBuf::from(trimmed)),
                    webdav_secret: SecretString::from(String::new()),
                });
            }
        });
    }
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        ui.on_toggle_biometric_enrollment(move || {
            if let Some(ui) = weak.upgrade() {
                if ui.get_biometric_enrolled() {
                    ctrl.submit(AppCommand::RevokeBiometric);
                } else {
                    ctrl.submit(AppCommand::CheckBiometricStatus);
                }
            }
        });
    }
}

/// Wires Phase 4 browser manifest installer and approval modal callbacks on `ui`.
///
/// Manifest inspection and installation run on background worker threads so Slint
/// callbacks never perform filesystem I/O.
pub fn wire_browser_callbacks(
    ui: &AppWindow,
    paths: &AppPaths,
    approvals: &Rc<RefCell<browser_ui::BrowserApprovalQueue>>,
) {
    let installer = browser_ui::manifest_installer_for_paths(paths);
    browser_ui::spawn_inspect_manifests(ui, installer.clone());

    {
        let weak = ui.as_weak();
        ui.on_browser_manifest_action(move |idx| {
            if let Some(ui) = weak.upgrade() {
                browser_ui::spawn_toggle_manifest(&ui, installer.clone(), idx);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let queue = Rc::clone(approvals);
        ui.on_approve_browser_request(move || {
            if let Some(ui) = weak.upgrade() {
                queue.borrow_mut().approve_active(&ui);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let queue = Rc::clone(approvals);
        ui.on_deny_browser_request(move || {
            if let Some(ui) = weak.upgrade() {
                queue.borrow_mut().deny_active(&ui);
            }
        });
    }
}

/// Applies an [`AppEvent`] on the Slint UI thread, enforcing `session_epoch` guards
/// so late completions from a locked session can never reopen the workspace.
#[allow(clippy::too_many_lines)]
pub fn handle_event(ui: &AppWindow, controller: &AppController, event: AppEvent) {
    match event {
        AppEvent::StartupLoaded { result, .. } => {
            ui.set_busy(false);
            match result {
                Ok(snapshot) => apply_startup(ui, snapshot),
                Err(error) => ui.set_error(error.into()),
            }
        }
        AppEvent::VaultOpened { epoch, result, .. } => {
            if epoch != controller.session_epoch() {
                return;
            }
            ui.set_busy(false);
            match result {
                Ok(summary) => apply_opened_vault(ui, &summary),
                Err(error) => ui.set_error(error.into()),
            }
        }
        AppEvent::WorkspaceProjected { epoch, page, .. } => {
            if epoch != controller.session_epoch() || ui.get_screen() != "workspace" {
                return;
            }
            apply_workspace_page(ui, &page);
        }
        AppEvent::VaultLocked { result, .. } => {
            clear_workspace_secrets(ui);
            ui.set_screen("startup".into());
            match result {
                Ok(msg) => ui.set_notice(msg.into()),
                Err(err) => ui.set_error(err.into()),
            }
            ui.set_busy(true);
            controller.submit(AppCommand::LoadStartup { page: 0 });
        }
        AppEvent::MutationApplied {
            epoch,
            notice,
            page,
            ..
        } => {
            if epoch != controller.session_epoch() || ui.get_screen() != "workspace" {
                return;
            }
            ui.set_editing_entry(false);
            ui.set_editor_password("".into());
            ui.set_notice(notice.into());
            apply_workspace_page(ui, &page);
        }
        AppEvent::MutationFailed { epoch, error, .. } => {
            if epoch != controller.session_epoch() {
                return;
            }
            ui.set_error(error.into());
        }
        AppEvent::SecretGenerated { result, .. } => match result {
            Ok(generated) => {
                ui.set_generator_output(generated.secret.expose_secret().into());
                ui.set_generator_entropy(
                    format!("{:.0} bits entropy", generated.entropy_bits).into(),
                );
            }
            Err(error) => ui.set_error(error.into()),
        },
        AppEvent::KeyFileGenerated { result, .. } => match result {
            Ok(path) => ui.set_notice(format!("Keyfile saved to {}", path.display()).into()),
            Err(error) => ui.set_error(error.into()),
        },
        AppEvent::AttachmentExported { epoch, result, .. } => {
            if epoch != controller.session_epoch() {
                return;
            }
            match result {
                Ok(path) => {
                    ui.set_notice(format!("Exported attachment to {}", path.display()).into());
                }
                Err(error) => ui.set_error(error.into()),
            }
        }
        AppEvent::StorageSynced { epoch, result, .. } => {
            if epoch != controller.session_epoch() || ui.get_screen() != "workspace" {
                return;
            }
            match result {
                Ok((notice, page)) => {
                    ui.set_notice(notice.into());
                    apply_workspace_page(ui, &page);
                }
                Err(error) => ui.set_error(error.into()),
            }
        }
        AppEvent::StorageChanged { epoch, result, .. } => {
            if epoch != controller.session_epoch() || ui.get_screen() != "workspace" {
                return;
            }
            match result {
                Ok((label, notice, page)) => {
                    ui.set_vault_provider_label(label.into());
                    ui.set_notice(notice.into());
                    apply_workspace_page(ui, &page);
                }
                Err(error) => ui.set_error(error.into()),
            }
        }
        AppEvent::VaultRemoved { result, .. } => match result {
            Ok(_) => {
                ui.set_notice("Vault removed from this device (external storage preserved)".into());
                controller.submit(AppCommand::LoadStartup { page: 0 });
            }
            Err(error) => ui.set_error(error.into()),
        },
        AppEvent::ClipboardUpdated { status } => {
            ui.set_clipboard_owned(status.owned);
            ui.set_clipboard_error(status.error.unwrap_or_default().into());
            let banner = if status.owned {
                format!(
                    "{} copied · auto-clears in {}s",
                    status.label, status.remaining_secs
                )
            } else {
                String::new()
            };
            ui.set_clipboard_banner(banner.into());
        }
        AppEvent::SettingsLoaded { result, .. } | AppEvent::SettingsSaved { result, .. } => {
            match result {
                Ok(cfg) => {
                    ui.set_dark(cfg.theme == ThemePreference::Dark);
                    ui.set_settings_clipboard_secs(cfg.clipboard_clear_seconds.to_string().into());
                    ui.set_settings_idle_mins(cfg.auto_lock_minutes.to_string().into());
                    ui.set_settings_browser_enabled(cfg.browser_integration_enabled);
                }
                Err(error) => ui.set_error(error.into()),
            }
        }
        AppEvent::BiometricStatusUpdated { epoch, result, .. } => {
            if epoch != controller.session_epoch() {
                return;
            }
            match result {
                Ok(status) => {
                    ui.set_biometric_available(status.available);
                    ui.set_biometric_enrolled(status.enrolled);
                    ui.set_biometric_status(status.detail.into());
                }
                Err(error) => ui.set_biometric_status(error.into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mykeepass_core::managed::{ManagedVaultStore, StorageBinding};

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
        assert_eq!(snapshot.vaults.len(), 1);
        assert_eq!(snapshot.vaults[0].name, "Disposable vault");
        assert_eq!(
            snapshot.vaults[0].provider_label,
            "Local file · offline copy"
        );
        assert!(!snapshot.vaults[0].offline_copy_present);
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
        assert_eq!(first.vaults[0].name, "Vault 000");
        let last = load_startup_page(dir.path().to_owned(), i32::MAX)?;
        assert_eq!((last.page, last.pages, last.vaults.len()), (1, 2, 1));
        assert_eq!(last.vaults[0].name, "Vault 200");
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
