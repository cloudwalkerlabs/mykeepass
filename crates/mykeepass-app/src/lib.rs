//! MyKeePass desktop composition root (Slint).
//!
//! All vault, KDF, filesystem, provider, and projection work runs on
//! [`mykeepass_app_model::AppController`]'s worker pool; Slint callbacks submit
//! typed Rust commands and apply small, epoch-guarded snapshots on the UI thread.

pub mod browser_ui;
pub mod cli;
pub mod merge_ui;

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use i_slint_backend_winit::{EventResult, WinitWindowAccessor, winit::event::WindowEvent};
use mykeepass_app_model::{
    AppCommand, AppController, AppEvent, CustomFieldInput, CustomFieldView, EntryDraftInput,
    EntryFilter, OpenedVaultSummary, StartupSnapshot, StorageDestination, SyncStatusInfo,
    WorkspacePage,
};
use mykeepass_core::managed::StorageBinding;
use mykeepass_core::{PassphraseConfig, PasswordConfig, PlatformError, SearchHit, SecretStore};
use mykeepass_desktop_config::{
    AppConfig, AppPaths, ThemePreference, WebDavAuthKind, WebDavSyncSettings,
};
use mykeepass_platform_desktop::{DesktopFileDialog, TrayAction, TrayStatus};
use mykeepass_slint_view::{
    AboutDialog, AppWindow, AttachmentRow, CustomFieldRow, EntryRow, GeneratorDialog, GroupRow,
    HistoryRow, SettingsDialog, VaultRow,
};
use secrecy::{ExposeSecret, SecretString};
use slint::{ComponentHandle, Model, ModelNotify, ModelTracker, VecModel};
use uuid::Uuid;
use zeroize::Zeroizing;

thread_local! {
    static LAST_ACTIVITY: std::cell::Cell<std::time::Instant> =
        std::cell::Cell::new(std::time::Instant::now());
    static WAS_MACOS_ACTIVE: Cell<bool> = const { Cell::new(false) };
}

/// Hides the macOS application to the background and immediately resets the
/// tracked activation state so a Dock click occurring before the next timer
/// tick still registers as a fresh activation edge.
pub fn hide_macos_app_for_background() {
    mykeepass_platform_desktop::hide_macos_app();
    WAS_MACOS_ACTIVE.set(false);
}

/// Polls whether the macOS application just transitioned from inactive to active.
#[must_use]
pub fn poll_macos_activation_edge() -> bool {
    let is_active = mykeepass_platform_desktop::is_macos_app_active();
    !WAS_MACOS_ACTIVE.replace(is_active) && is_active
}

/// Initializes the tracked macOS activation state from the current app state.
pub fn sync_macos_activation_state() {
    WAS_MACOS_ACTIVE.set(mykeepass_platform_desktop::is_macos_app_active());
}

/// Tracks keyboard and pointer activity on a native app window.
pub fn track_idle_activity(window: &slint::Window) {
    window.on_winit_window_event(|_, event| {
        if matches!(
            event,
            WindowEvent::KeyboardInput { .. }
                | WindowEvent::MouseInput { .. }
                | WindowEvent::CursorMoved { .. }
                | WindowEvent::MouseWheel { .. }
                | WindowEvent::Touch(_)
                | WindowEvent::Ime(_)
        ) {
            reset_idle_activity();
        }
        EventResult::Propagate
    });
}

/// Starts a fresh idle interval.
pub fn reset_idle_activity() {
    LAST_ACTIVITY.set(std::time::Instant::now());
}

/// Returns whether `elapsed` has reached the configured auto-lock interval in minutes.
/// A `minutes` value of `0` disables idle auto-lock.
#[must_use]
pub fn idle_lock_elapsed(minutes: u64, elapsed: std::time::Duration) -> bool {
    minutes != 0 && elapsed >= std::time::Duration::from_secs(minutes.saturating_mul(60))
}

/// Returns whether the configured auto-lock interval has elapsed.
#[must_use]
pub fn idle_lock_due(minutes: u64) -> bool {
    idle_lock_elapsed(minutes, LAST_ACTIVITY.get().elapsed())
}

/// Maximum registry rows sent in one event-loop update.
pub const REGISTRY_PAGE_SIZE: usize = mykeepass_app_model::REGISTRY_PAGE_SIZE;

/// Duration before transient workspace completion notices auto-dismiss.
pub const FEEDBACK_AUTO_DISMISS_DURATION: std::time::Duration = std::time::Duration::from_secs(4);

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

/// Lazily virtualized Slint [`slint::Model`] over non-secret [`SearchHit`] metadata.
///
/// Slint's `ListView` only queries [`slint::Model::row_data`] for currently visible
/// viewport rows, allowing smooth continuous scrolling across 10,000+ entries without
/// copying the database into Slint or forcing Prev/Next pagination.
struct VirtualEntryModel {
    hits: Arc<Vec<SearchHit>>,
    selected: Option<Uuid>,
    notify: ModelNotify,
}

impl VirtualEntryModel {
    fn new(hits: Arc<Vec<SearchHit>>, selected: Option<Uuid>) -> Self {
        Self {
            hits,
            selected,
            notify: ModelNotify::default(),
        }
    }
}

impl slint::Model for VirtualEntryModel {
    type Data = EntryRow;

    fn row_count(&self) -> usize {
        self.hits.len()
    }

    fn row_data(&self, row: usize) -> Option<Self::Data> {
        let hit = self.hits.get(row)?;
        Some(EntryRow {
            uuid: hit.entry_uuid.to_string().into(),
            title: hit.title.as_str().into(),
            username: hit.username.as_str().into(),
            url: hit.url.as_str().into(),
            has_passkey: hit.has_passkey,
            attachment_count: i32::try_from(hit.attachment_count).unwrap_or(i32::MAX),
            selected: self.selected == Some(hit.entry_uuid),
        })
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

struct DetailSecrets {
    epoch: u64,
    entry_id: Uuid,
    password: SecretString,
    custom_fields: Vec<CustomFieldView>,
}

/// Native secondary OS dialog windows owned on the UI thread.
#[derive(Default)]
pub struct DialogWindows {
    merge: RefCell<Option<mykeepass_slint_view::MergeDialog>>,
    merge_request: Cell<Option<u64>>,
    settings: RefCell<Option<SettingsDialog>>,
    generator: RefCell<Option<GeneratorDialog>>,
    about: RefCell<Option<AboutDialog>>,
    active_storage: RefCell<Option<StorageBinding>>,
    browser_bridge: RefCell<Option<Rc<browser_ui::BrowserBridge>>>,
    feedback_timer: slint::Timer,
    quit_pending: std::cell::Cell<bool>,
    lock_failed: std::cell::Cell<bool>,
    detail_secrets: RefCell<Option<DetailSecrets>>,
    query_state: Rc<RefCell<QueryState>>,
}

impl DialogWindows {
    /// Creates [`DialogWindows`] configured with a live [`browser_ui::BrowserBridge`]
    /// bound to the appropriate local IPC socket path for `paths`.
    #[must_use]
    pub fn for_paths(paths: &AppPaths) -> Self {
        Self {
            browser_bridge: RefCell::new(Some(Rc::new(browser_ui::BrowserBridge::new(
                browser_ui::socket_path_for_paths(paths),
            )))),
            ..Self::default()
        }
    }

    /// Starts or stops the live browser IPC server according to `enabled`.
    pub fn set_browser_enabled(
        &self,
        enabled: bool,
        ui: &AppWindow,
        controller: &Arc<AppController>,
    ) {
        if let Some(bridge) = self.browser_bridge.borrow().as_ref() {
            bridge.set_enabled(enabled, ui, controller);
        }
    }

    /// Denies all active and queued browser approval dialogs (e.g. on vault lock).
    pub fn deny_browser_approvals(&self) {
        if let Some(bridge) = self.browser_bridge.borrow().as_ref() {
            bridge.deny_pending_approvals();
        }
    }

    /// Dismisses any timed-out or disconnected browser approval dialogs.
    pub fn prune_closed_browser_approvals(&self) {
        if let Some(bridge) = self.browser_bridge.borrow().as_ref() {
            bridge.prune_closed_approvals();
        }
    }

    /// Returns `true` if a browser approval dialog is currently active.
    #[must_use]
    pub fn has_active_browser_approval(&self) -> bool {
        self.browser_bridge
            .borrow()
            .as_ref()
            .is_some_and(|bridge| bridge.has_active_approval())
    }

    /// Stops the live browser IPC server and cleans up its socket file.
    pub fn shutdown_browser_bridge(&self) {
        if let Some(bridge) = self.browser_bridge.borrow_mut().take() {
            bridge.shutdown();
        }
    }

    fn bind_detail_secrets(&self, epoch: u64, page: &WorkspacePage) {
        *self.detail_secrets.borrow_mut() =
            page.selected_entry.as_ref().map(|detail| DetailSecrets {
                epoch,
                entry_id: detail.uuid,
                password: detail.password.clone(),
                custom_fields: detail.custom_fields.clone(),
            });
    }

    fn with_detail_secrets(
        &self,
        ui: &AppWindow,
        controller: &AppController,
        use_secrets: impl FnOnce(&SecretString, &[CustomFieldView]),
    ) {
        let detail = self.detail_secrets.borrow();
        if let Some(secrets) = detail.as_ref()
            && secrets.epoch == controller.session_epoch()
            && controller.active_vault().is_some()
            && ui.get_screen().as_str() == "workspace"
            && Uuid::parse_str(ui.get_detail_entry_uuid().as_str()) == Ok(secrets.entry_id)
        {
            use_secrets(&secrets.password, &secrets.custom_fields);
        }
    }

    fn with_detail_password(
        &self,
        ui: &AppWindow,
        controller: &AppController,
        use_secret: impl FnOnce(&SecretString),
    ) {
        self.with_detail_secrets(ui, controller, |password, _| use_secret(password));
    }

    fn clear_for_lock(&self, ui: &AppWindow) {
        *self.query_state.borrow_mut() = QueryState::default();
        self.deny_browser_approvals();
        self.hide_all();
        clear_workspace_secrets(ui);
        ui.set_screen("startup".into());
    }

    /// Hide decrypted data immediately while the controller finishes locking.
    pub fn show_locking(&self, ui: &AppWindow) {
        self.clear_for_lock(ui);
        ui.set_busy_message("Locking vault…".into());
        ui.set_busy(true);
    }

    /// Hides all open secondary dialog windows and clears any generated secret text.
    pub fn hide_all(&self) {
        self.merge_request.set(None);
        if let Some(dialog) = self.merge.take() {
            let _ = dialog.hide();
        }
        self.feedback_timer.stop();
        self.detail_secrets.borrow_mut().take();
        if let Some(settings) = self.settings.borrow().as_ref() {
            settings.set_settings_webdav_secret("".into());
            settings.set_settings_webdav_show_secret(false);
            let _ = settings.hide();
        }
        if let Some(generator) = self.generator.borrow().as_ref() {
            generator.set_generator_output("".into());
            generator.set_generator_entropy("".into());
            let _ = generator.hide();
        }
        if let Some(about) = self.about.borrow().as_ref() {
            let _ = about.hide();
        }
    }
}

/// Displays a transient workspace completion banner that automatically clears
/// after [`FEEDBACK_AUTO_DISMISS_DURATION`].
pub fn show_transient_feedback(
    ui: &AppWindow,
    dialogs: &DialogWindows,
    message: impl Into<slint::SharedString>,
) {
    let text = message.into();
    ui.set_workspace_feedback(text.clone());
    if text.is_empty() {
        dialogs.feedback_timer.stop();
        return;
    }
    let weak = ui.as_weak();
    dialogs.feedback_timer.start(
        slint::TimerMode::SingleShot,
        FEEDBACK_AUTO_DISMISS_DURATION,
        move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_workspace_feedback("".into());
            }
        },
    );
}

fn apply_storage_to_settings_dialog(dialog: &SettingsDialog, storage: Option<&StorageBinding>) {
    dialog.set_settings_webdav_secret("".into());
    dialog.set_settings_webdav_show_secret(false);
    dialog.set_settings_webdav_ca_path("".into());
    match storage {
        Some(StorageBinding::WebDav {
            base_url,
            resource,
            options,
            ..
        }) => {
            let mut cfg = AppConfig::default();
            let _ = mykeepass_app_model::provider::restore_webdav_config(
                &StorageBinding::WebDav {
                    base_url: base_url.clone(),
                    resource: resource.clone(),
                    options: options.clone(),
                    credential_key: String::new(),
                },
                &mut cfg,
            );
            dialog.set_settings_active_is_webdav(true);
            dialog.set_settings_webdav_url(base_url.as_str().into());
            dialog.set_settings_webdav_path(resource.as_str().into());
            dialog.set_settings_webdav_user(cfg.webdav.username.as_str().into());
            dialog.set_settings_webdav_ca_path(
                cfg.webdav
                    .custom_ca_path
                    .as_ref()
                    .map_or_else(slint::SharedString::default, |path| {
                        path.display().to_string().into()
                    }),
            );
        }
        Some(StorageBinding::LocalFile(path)) => {
            dialog.set_settings_active_is_webdav(false);
            dialog.set_settings_new_storage_path(path.display().to_string().into());
        }
        Some(StorageBinding::PlatformDocument { display_name, .. }) => {
            dialog.set_settings_active_is_webdav(false);
            dialog.set_settings_new_storage_path(display_name.as_str().into());
        }
        None => {
            dialog.set_settings_active_is_webdav(false);
        }
    }
}

/// Create the real native software window with the existing desktop identity.
/// Must be called on the native event-loop thread.
///
/// # Errors
/// Reports backend/window initialization failures.
pub fn native_window() -> Result<AppWindow, slint::PlatformError> {
    let is_main_window = Arc::new(AtomicBool::new(true));
    let backend = i_slint_backend_winit::Backend::builder()
        .with_renderer_name("software")
        .with_window_attributes_hook(move |attrs| {
            // Slint's winit backend enables `with_transparent(true)` by default,
            // which makes macOS's native titlebar background transparent while
            // leaving the titlebar visible. Keep all windows opaque; give the
            // primary window a proper macOS full-size content view with titlebar
            // dragging, while secondary Dialog windows keep standard OS chrome.
            let attrs = attrs.with_transparent(false);
            let first = is_main_window.swap(false, Ordering::AcqRel);
            #[cfg(target_os = "macos")]
            let attrs = if first {
                use i_slint_backend_winit::winit::platform::macos::WindowAttributesExtMacOS;
                attrs
                    .with_titlebar_transparent(true)
                    .with_title_hidden(true)
                    .with_fullsize_content_view(true)
            } else {
                attrs
            };
            #[cfg(not(target_os = "macos"))]
            let _ = first;
            attrs
        })
        .build()?;
    slint::platform::set_platform(Box::new(backend))
        .map_err(|err| slint::PlatformError::Other(err.to_string()))?;
    slint::set_xdg_app_id(mykeepass_core::APP_ID)?;
    let ui = AppWindow::new()?;
    ui.set_macos_titlebar(cfg!(target_os = "macos"));
    Ok(ui)
}

/// Apply a non-secret, bounded startup snapshot on the UI thread.
pub fn apply_startup(ui: &AppWindow, snapshot: StartupSnapshot) {
    ui.set_busy(false);
    ui.set_error("".into());
    ui.set_dark(snapshot.dark);
    ui.set_settings_browser_enabled(snapshot.browser_integration_enabled);
    ui.set_settings_idle_mins(snapshot.auto_lock_minutes.to_string().into());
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

/// Apply a workspace projection on the UI thread.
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
    ui.set_entries(
        Rc::new(VirtualEntryModel::new(
            Arc::clone(&page.all_hits),
            selected_uuid,
        ))
        .into(),
    );

    // A focused draft refers to a row in this specific projection.
    if ui.get_editing_field() >= 0 {
        ui.invoke_cancel_edit_entry();
    }
    hide_custom_field(ui);
    // Reset reveal state whenever the selected entry changes or updates.
    ui.set_detail_password_revealed(false);
    ui.set_detail_password("".into());
    if let Some(detail) = &page.selected_entry {
        ui.set_has_selected_entry(true);
        ui.set_detail_entry_uuid(detail.uuid.to_string().into());
        ui.set_detail_title(detail.title.clone().into());
        ui.set_detail_group_path(detail.group_path.clone().into());
        ui.set_detail_username(detail.username.clone().into());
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
                        |dt| dt.as_utc().strftime("%Y-%m-%d %H:%M UTC").to_string(),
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
    ui.set_merge_target("".into());
    ui.set_merge_title("".into());
    ui.set_form_password("".into());
    ui.set_form_webdav_secret("".into());
    ui.set_form_webdav_ca_path("".into());
    ui.set_form_show_password(false);
    ui.set_unlock_password("".into());
    ui.set_unlock_use_keyfile(false);
    ui.set_unlock_keyfile("".into());
    ui.set_unlock_webdav_secret("".into());
    ui.set_unlock_show_password(false);
    ui.set_search_query("".into());
    ui.set_active_filter(0);
    ui.set_groups(Rc::new(VecModel::<GroupRow>::default()).into());
    ui.set_entries(Rc::new(VecModel::<EntryRow>::default()).into());
    ui.set_mutating(false);
    ui.set_mutating_label("".into());
    ui.set_workspace_feedback("".into());
    ui.set_editing_entry(false);
    ui.set_editor_title("".into());
    ui.set_editor_username("".into());
    ui.set_editor_password("".into());
    ui.set_editor_show_password(false);
    ui.set_editor_url("".into());
    ui.set_editor_tags("".into());
    ui.set_editor_notes("".into());
    clear_editor_custom_fields(ui);
    ui.set_new_group_name("".into());
    ui.set_show_new_group_input(false);
    ui.set_sync_state("synced".into());
    ui.set_sync_label("".into());
    ui.set_sync_detail("".into());
    ui.set_sidebar_drawer_open(false);
    ui.set_compact_show_detail(false);
    clear_entry_detail(ui);
}

fn hide_custom_field(ui: &AppWindow) {
    ui.set_revealed_field(-1);
    ui.set_revealed_value("".into());
}

fn clear_editor_custom_fields(ui: &AppWindow) {
    ui.set_editing_field(-1);
    ui.set_deleting_field(false);
    ui.set_editor_custom_fields(Rc::new(VecModel::<CustomFieldRow>::default()).into());
}

fn with_editor_custom_fields(ui: &AppWindow, apply: impl FnOnce(&VecModel<CustomFieldRow>)) {
    let model = ui.get_editor_custom_fields();
    if let Some(fields) = model.as_any().downcast_ref::<VecModel<CustomFieldRow>>() {
        apply(fields);
    } else {
        let fields = Rc::new(VecModel::<CustomFieldRow>::default());
        apply(&fields);
        ui.set_editor_custom_fields(fields.into());
    }
}

fn clear_entry_detail(ui: &AppWindow) {
    hide_custom_field(ui);
    ui.set_has_selected_entry(false);
    ui.set_detail_entry_uuid("".into());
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

/// Applies a [`SyncStatusInfo`] onto the main window and, if open, the Settings dialog.
pub fn apply_sync_status(ui: &AppWindow, dialogs: Option<&DialogWindows>, status: &SyncStatusInfo) {
    let state = status.kind.as_str();
    ui.set_sync_state(state.into());
    ui.set_sync_label(status.label.clone().into());
    ui.set_sync_detail(status.detail.clone().into());
    if let Some(dialogs) = dialogs
        && let Some(settings) = dialogs.settings.borrow().as_ref()
    {
        settings.set_sync_state(state.into());
        settings.set_sync_label(status.label.clone().into());
        settings.set_sync_detail(status.detail.clone().into());
    }
}

/// Applies an [`OpenedVaultSummary`] onto the Slint UI and transitions to the workspace screen.
pub fn apply_opened_vault(ui: &AppWindow, summary: &OpenedVaultSummary) {
    ui.set_form_password("".into());
    ui.set_form_webdav_secret("".into());
    ui.set_unlock_password("".into());
    ui.set_unlock_webdav_secret("".into());
    ui.set_selected_vault_id(summary.vault_id.clone().into());
    ui.set_selected_vault_name(summary.vault_name.clone().into());
    ui.set_selected_vault_provider(summary.provider_label.clone().into());
    ui.set_unlock_recover(false);
    ui.set_selected_vault_missing_copy(false);
    ui.set_unlock_keyfile("".into());
    ui.set_unlock_use_keyfile(false);
    ui.set_unlock_show_password(false);
    ui.set_error("".into());
    ui.set_vault_provider_label(summary.provider_label.clone().into());
    ui.set_notice(summary.notice.clone().into());
    apply_sync_status(ui, None, &summary.sync_status);
    apply_workspace_page(ui, &summary.workspace);
    ui.set_screen("workspace".into());
}

fn try_session_unlock(ui: &AppWindow, controller: &AppController) {
    let vault_id = ui.get_selected_vault_id().to_string();
    if !ui.get_busy() && !ui.get_unlock_recover() && controller.has_session_key(&vault_id) {
        ui.set_busy_message("Decrypting vault…".into());
        ui.set_busy(true);
        controller.submit(AppCommand::UnlockWithSessionKey { vault_id });
    }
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
    let paths = AppPaths::from_data_dir(data_dir);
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

fn active_entry_uuid(ui: &AppWindow, qs: &QueryState) -> Option<Uuid> {
    Uuid::parse_str(ui.get_detail_entry_uuid().as_str())
        .ok()
        .or(qs.selected)
}

/// Wires all Slint UI callbacks directly to [`AppController`] and native secondary
/// [`DialogWindows`] without blocking the event loop.
#[allow(clippy::too_many_lines)]
pub fn wire_callbacks(
    ui: &AppWindow,
    controller: &Arc<AppController>,
    dialogs: &Rc<DialogWindows>,
    paths: &AppPaths,
) {
    let query_state = Rc::clone(&dialogs.query_state);
    let onboarding_generation = Rc::new(Cell::new(0_u64));
    let manifest_installer = browser_ui::manifest_installer_for_paths(paths);

    // Native titlebar dragging / zoom (used by unified macOS titlebar)
    {
        let weak = ui.as_weak();
        ui.on_start_window_drag(move || {
            if let Some(ui) = weak.upgrade() {
                let _ = ui.window().with_winit_window(|window| {
                    let _ = window.drag_window();
                });
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_toggle_window_maximize(move || {
            if let Some(ui) = weak.upgrade() {
                let _ = ui.window().with_winit_window(|window| {
                    window.set_maximized(!window.is_maximized());
                });
            }
        });
    }

    // Native About dialog window
    {
        let weak = ui.as_weak();
        let dialogs = Rc::clone(dialogs);
        ui.on_open_about(move || {
            let Some(ui) = weak.upgrade() else { return };
            let mut slot = dialogs.about.borrow_mut();
            if slot.is_none() {
                let Ok(dlg) = AboutDialog::new() else {
                    return;
                };
                track_idle_activity(dlg.window());
                let dlg_weak = dlg.as_weak();
                dlg.on_close_about(move || {
                    if let Some(dlg) = dlg_weak.upgrade() {
                        let _ = dlg.hide();
                    }
                });
                dlg.window()
                    .on_close_requested(|| slint::CloseRequestResponse::HideWindow);
                *slot = Some(dlg);
            }
            if let Some(dialog) = slot.as_ref() {
                dialog.set_dark(ui.get_dark());
                let _ = dialog.show();
            }
        });
    }

    // Startup retry
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        let dialogs = Rc::clone(dialogs);
        ui.on_retry(move || {
            if let Some(ui) = weak.upgrade() {
                if dialogs.lock_failed.get() {
                    ui.invoke_lock_vault();
                    return;
                }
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
        let generation = Rc::clone(&onboarding_generation);
        ui.on_start_onboarding(move |create| {
            if let Some(ui) = weak.upgrade() {
                generation.set(generation.get().wrapping_add(1));
                ui.set_error("".into());
                ui.set_notice("".into());
                ui.set_onboarding_create(create);
                ui.set_form_password("".into());
                ui.set_form_webdav_secret("".into());
                ui.set_form_webdav_ca_path("".into());
                ui.set_form_show_password(false);
                ui.set_screen("onboarding".into());
            }
        });
    }

    {
        let weak = ui.as_weak();
        let runtime = controller.runtime_handle();
        ui.on_pick_onboarding_vault(move || {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_busy() || ui.get_vault_picker_open() || ui.get_onboarding_webdav() {
                return;
            }
            let Some(runtime) = &runtime else {
                ui.set_error("Unable to open the file picker.".into());
                return;
            };
            let creating = ui.get_onboarding_create();
            let generation = onboarding_generation.get();
            let current_path = ui.get_form_local_path();
            let start_dir = Path::new(current_path.as_str())
                .parent()
                .map(Path::to_path_buf);
            ui.set_vault_picker_open(true);
            let weak = ui.as_weak();
            let onboarding_generation = Rc::clone(&onboarding_generation);
            let runtime = runtime.clone();
            if slint::spawn_local(async move {
                let result = runtime
                    .spawn(async move {
                        if creating {
                            DesktopFileDialog::pick_vault_save(start_dir.as_deref(), "vault.kdbx")
                                .await
                        } else {
                            DesktopFileDialog::pick_vault_open(start_dir.as_deref()).await
                        }
                    })
                    .await;
                let Some(ui) = weak.upgrade() else { return };
                ui.set_vault_picker_open(false);
                if ui.get_screen() != "onboarding"
                    || generation != onboarding_generation.get()
                    || ui.get_onboarding_webdav()
                {
                    return;
                }
                match result {
                    Ok(Some(path)) => {
                        if let Some(path) = path.to_str() {
                            ui.set_form_local_path(path.into());
                            ui.set_error("".into());
                        } else {
                            ui.set_error("The selected path is not valid Unicode.".into());
                        }
                    }
                    Ok(None) => {}
                    Err(_) => ui.set_error("Unable to open the file picker.".into()),
                }
            })
            .is_err()
            {
                ui.set_vault_picker_open(false);
                ui.set_error("Unable to open the file picker.".into());
            }
        });
    }

    // Back to startup chooser
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        let dialogs = Rc::clone(dialogs);
        ui.on_cancel_to_startup(move || {
            dialogs.hide_all();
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
            if ui.get_busy() || ui.get_vault_picker_open() {
                return;
            }
            ui.set_error("".into());
            let destination = if ui.get_onboarding_webdav() {
                let ca_path = ui.get_form_webdav_ca_path();
                let username = ui.get_form_webdav_user().to_string();
                let auth_kind =
                    if username.trim().is_empty() && ui.get_form_webdav_secret().is_empty() {
                        WebDavAuthKind::None
                    } else {
                        WebDavAuthKind::Auto
                    };
                StorageDestination::WebDav(WebDavSyncSettings {
                    base_url: ui.get_form_webdav_url().to_string(),
                    remote_path: ui.get_form_webdav_path().to_string(),
                    username,
                    auth_kind,
                    custom_ca_path: (!ca_path.trim().is_empty())
                        .then(|| PathBuf::from(ca_path.trim())),
                    ..WebDavSyncSettings::default()
                })
            } else {
                let path = ui.get_form_local_path();
                if path.is_empty() {
                    ui.set_error("Choose a local vault file.".into());
                    return;
                }
                StorageDestination::LocalFile(PathBuf::from(path.as_str()))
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
        let ctrl = Arc::clone(controller);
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
                ui.set_unlock_use_keyfile(false);
                ui.set_unlock_keyfile("".into());
                ui.set_unlock_show_password(false);
                ui.set_screen("unlock".into());
                try_session_unlock(&ui, &ctrl);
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

    // Workspace: search input (debounced to avoid spamming projections while typing)
    {
        let ctrl = Arc::clone(controller);
        let qs = Rc::clone(&query_state);
        let search_timer = Rc::new(slint::Timer::default());
        ui.on_search_changed(move |text| {
            let query_str = text.to_string();
            let is_empty = query_str.is_empty();
            {
                let mut st = qs.borrow_mut();
                st.query = query_str;
                st.page = 0;
            }
            search_timer.stop();
            if is_empty {
                let st = qs.borrow();
                ctrl.submit(AppCommand::QueryWorkspace {
                    group: st.group,
                    selected: st.selected,
                    query: st.query.clone(),
                    filter: st.filter,
                    page: st.page,
                });
            } else {
                let ctrl_debounced = Arc::clone(&ctrl);
                let qs_debounced = Rc::clone(&qs);
                search_timer.start(
                    slint::TimerMode::SingleShot,
                    std::time::Duration::from_millis(100),
                    move || {
                        let st = qs_debounced.borrow();
                        ctrl_debounced.submit(AppCommand::QueryWorkspace {
                            group: st.group,
                            selected: st.selected,
                            query: st.query.clone(),
                            filter: st.filter,
                            page: st.page,
                        });
                    },
                );
            }
        });
    }

    // Workspace: quick filter
    {
        let ctrl = Arc::clone(controller);
        let qs = Rc::clone(&query_state);
        ui.on_select_filter(move |idx| {
            let mut st = qs.borrow_mut();
            st.group = None;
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
        let dialogs = Rc::clone(dialogs);
        ui.on_lock_vault(move || {
            if let Some(ui) = weak.upgrade() {
                dialogs.show_locking(&ui);
            }
            ctrl.submit(AppCommand::LockVault);
        });
    }

    // S2: Create group (defer hiding input to MutationApplied so Slint/macOS never destroys a focused LineEdit mid-callback)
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
            if ui.get_mutating() {
                return;
            }
            let parent = qs.borrow().group.or(qs.borrow().root_group).or_else(|| {
                let groups = ui.get_groups();
                (slint::Model::row_count(&groups) > 0)
                    .then(|| slint::Model::row_data(&groups, 0))
                    .flatten()
                    .and_then(|g| Uuid::parse_str(g.uuid.as_str()).ok())
            });
            if let Some(parent_uuid) = parent {
                ui.set_error("".into());
                ui.set_workspace_feedback("".into());
                ui.set_mutating_label(format!("Creating group '{trimmed}'…").into());
                ui.set_mutating(true);
                ctrl.submit(AppCommand::CreateGroup {
                    parent_uuid,
                    name: trimmed.to_owned(),
                });
            }
        });
    }

    // Defer hiding inline new-group form, error banner, and feedback banner to next event-loop tick
    // so buttons/inputs are never destroyed synchronously inside their own clicked/accepted handler.
    {
        let weak = ui.as_weak();
        ui.on_cancel_new_group(move || {
            let weak = weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade() {
                    ui.set_new_group_name("".into());
                    ui.set_show_new_group_input(false);
                }
            });
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_dismiss_error(move || {
            let weak = weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade() {
                    ui.set_error("".into());
                }
            });
        });
    }
    {
        let weak = ui.as_weak();
        let dialogs_ref = Rc::clone(dialogs);
        ui.on_dismiss_feedback(move || {
            dialogs_ref.feedback_timer.stop();
            let weak = weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade() {
                    ui.set_workspace_feedback("".into());
                }
            });
        });
    }

    // S2: Start new entry
    {
        let weak = ui.as_weak();
        ui.on_start_new_entry(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_error("".into());
                hide_custom_field(&ui);
                ui.set_editor_is_new(true);
                ui.set_editor_title("".into());
                ui.set_editor_username("".into());
                ui.set_editor_password("".into());
                ui.set_editor_show_password(false);
                ui.set_editor_url("".into());
                ui.set_editor_tags("".into());
                ui.set_editor_notes("".into());
                clear_editor_custom_fields(&ui);
                ui.set_editing_entry(true);
            }
        });
    }

    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        let dialogs = Rc::clone(dialogs);
        ui.on_toggle_field_reveal(move |index| {
            let Some(ui) = weak.upgrade() else { return };
            let hide = ui.get_revealed_field() == index;
            hide_custom_field(&ui);
            if hide || ui.get_editing_entry() {
                return;
            }
            dialogs.with_detail_secrets(&ui, &ctrl, |_, fields| {
                if let Ok(idx) = usize::try_from(index)
                    && let Some(field) = fields.get(idx)
                    && field.protected
                {
                    ui.set_revealed_value(field.value.expose_secret().into());
                    ui.set_revealed_field(index);
                }
            });
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_start_field_edit(move |index, delete| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_mutating() || ui.get_editing_entry()
                || !matches!(usize::try_from(index), Ok(i) if i < ui.get_detail_custom_fields().row_count())
            {
                return;
            }
            // Reuse the full draft so validation, history and autosave stay identical.
            ui.invoke_start_edit_entry();
            if ui.get_editing_entry() {
                ui.set_editing_field(index);
                ui.set_deleting_field(delete);
                if delete {
                    ui.invoke_remove_editor_custom_field(index);
                }
            }
        });
    }

    // Transfer the selected password and custom field secrets into the editor only when editing starts.
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        let dialogs = Rc::clone(dialogs);
        ui.on_start_edit_entry(move || {
            let Some(ui) = weak.upgrade() else { return };
            dialogs.with_detail_secrets(&ui, &ctrl, |password, custom_fields| {
                ui.set_error("".into());
                hide_custom_field(&ui);
                ui.set_editor_is_new(false);
                ui.set_editor_title(ui.get_detail_title());
                ui.set_editor_username(ui.get_detail_username());
                ui.set_editor_password(password.expose_secret().into());
                ui.set_editor_show_password(false);
                ui.set_editor_url(ui.get_detail_url());
                ui.set_editor_tags(ui.get_detail_tags());
                ui.set_editor_notes(ui.get_detail_notes());
                let editor_fields: Vec<CustomFieldRow> = custom_fields
                    .iter()
                    .map(|cf| CustomFieldRow {
                        key: cf.key.clone().into(),
                        value: cf.value.expose_secret().into(),
                        is_protected: cf.protected,
                    })
                    .collect();
                ui.set_editor_custom_fields(Rc::new(VecModel::from(editor_fields)).into());
                ui.set_editing_entry(true);
            });
        });
    }
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        let dialogs = Rc::clone(dialogs);
        ui.on_toggle_password_reveal(move || {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_detail_password_revealed() {
                ui.set_detail_password_revealed(false);
                ui.set_detail_password("".into());
            } else {
                dialogs.with_detail_password(&ui, &ctrl, |password| {
                    ui.set_detail_password(password.expose_secret().into());
                    ui.set_detail_password_revealed(true);
                });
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
                clear_editor_custom_fields(&ui);
                ui.set_error("".into());
            }
        });
    }

    // S2: Custom attribute editor mutations
    {
        let weak = ui.as_weak();
        ui.on_add_editor_custom_field(move || {
            let Some(ui) = weak.upgrade() else { return };
            if !ui.get_mutating() {
                with_editor_custom_fields(&ui, |fields| {
                    fields.push(CustomFieldRow::default());
                });
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_remove_editor_custom_field(move |index| {
            let Some(ui) = weak.upgrade() else { return };
            if !ui.get_mutating()
                && let Ok(idx) = usize::try_from(index)
            {
                with_editor_custom_fields(&ui, |fields| {
                    if idx < fields.row_count() {
                        fields.remove(idx);
                    }
                });
            }
        });
    }
    {
        let weak = ui.as_weak();
        ui.on_change_editor_custom_field(move |index, key, value, is_protected| {
            let Some(ui) = weak.upgrade() else { return };
            if !ui.get_mutating()
                && let Ok(idx) = usize::try_from(index)
            {
                with_editor_custom_fields(&ui, |fields| {
                    if idx < fields.row_count() {
                        fields.set_row_data(
                            idx,
                            CustomFieldRow {
                                key,
                                value,
                                is_protected,
                            },
                        );
                    }
                });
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
            if ui.get_mutating() {
                return;
            }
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
                active_entry_uuid(&ui, &st)
            };
            ui.set_error("".into());
            ui.set_workspace_feedback("".into());
            ui.set_mutating_label("Saving entry…".into());
            ui.set_mutating(true);
            let custom_fields_model = ui.get_editor_custom_fields();
            let custom_fields = (0..custom_fields_model.row_count())
                .filter_map(|i| custom_fields_model.row_data(i))
                .map(|field| CustomFieldInput {
                    key: field.key.to_string(),
                    value: SecretString::from(field.value.to_string()),
                    protected: field.is_protected,
                })
                .collect();
            ctrl.submit(AppCommand::SaveEntry(EntryDraftInput {
                editing_uuid,
                group_uuid,
                title: ui.get_editor_title().to_string(),
                username: ui.get_editor_username().to_string(),
                password: SecretString::from(ui.get_editor_password().to_string()),
                url: ui.get_editor_url().to_string(),
                tags: ui.get_editor_tags().to_string(),
                notes: ui.get_editor_notes().to_string(),
                custom_fields,
            }));
        });
    }

    merge_ui::wire(ui, controller, dialogs);

    // S2: Delete selected entry
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        let qs = Rc::clone(&query_state);
        ui.on_delete_selected_entry(move || {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_mutating() {
                return;
            }
            let entry_uuid = {
                let mut st = qs.borrow_mut();
                let uuid = active_entry_uuid(&ui, &st);
                if uuid.is_some() {
                    st.selected = None;
                }
                uuid
            };
            if let Some(entry_uuid) = entry_uuid {
                ui.set_error("".into());
                ui.set_workspace_feedback("".into());
                ui.set_mutating_label("Deleting entry…".into());
                ui.set_mutating(true);
                ctrl.submit(AppCommand::DeleteEntry {
                    entry_uuid,
                    permanent: false,
                });
            }
        });
    }

    // S2: Upgrade KDBX 3.1 -> 4.1
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        ui.on_upgrade_vault_v4(move || {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_mutating() {
                return;
            }
            ui.set_error("".into());
            ui.set_workspace_feedback("".into());
            ui.set_mutating_label("Upgrading vault to KDBX 4.1…".into());
            ui.set_mutating(true);
            ctrl.submit(AppCommand::UpgradeVaultToV4_1);
        });
    }

    // S2: Remove attachment
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        let qs = Rc::clone(&query_state);
        ui.on_remove_attachment(move |name| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_mutating() {
                return;
            }
            if let Some(entry_uuid) = active_entry_uuid(&ui, &qs.borrow()) {
                ui.set_error("".into());
                ui.set_workspace_feedback("".into());
                ui.set_mutating_label(format!("Removing attachment '{name}'…").into());
                ui.set_mutating(true);
                ctrl.submit(AppCommand::RemoveAttachment {
                    entry_uuid,
                    name: name.to_string(),
                });
            }
        });
    }

    // S2: Restore history snapshot
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        let qs = Rc::clone(&query_state);
        ui.on_restore_history(move |idx| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.get_mutating() {
                return;
            }
            if let (Some(entry_uuid), Ok(history_index)) =
                (active_entry_uuid(&ui, &qs.borrow()), usize::try_from(idx))
            {
                ui.set_error("".into());
                ui.set_workspace_feedback("".into());
                ui.set_mutating_label("Restoring history snapshot…".into());
                ui.set_mutating(true);
                ctrl.submit(AppCommand::RestoreEntryHistory {
                    entry_uuid,
                    history_index,
                });
            }
        });
    }

    // S2: Native Generator dialog window
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        let dialogs = Rc::clone(dialogs);
        ui.on_open_generator(move || {
            let Some(ui) = weak.upgrade() else { return };
            let mut slot = dialogs.generator.borrow_mut();
            if slot.is_none() {
                let Ok(dlg) = GeneratorDialog::new() else {
                    return;
                };
                track_idle_activity(dlg.window());
                {
                    let ctrl_regen = Arc::clone(&ctrl);
                    dlg.on_regenerate_secret(move |passphrase| {
                        if passphrase {
                            ctrl_regen.submit(AppCommand::GeneratePassphrase(
                                PassphraseConfig::default(),
                            ));
                        } else {
                            ctrl_regen
                                .submit(AppCommand::GeneratePassword(PasswordConfig::default()));
                        }
                    });
                }
                {
                    let main_weak = ui.as_weak();
                    let dlg_weak = dlg.as_weak();
                    dlg.on_apply_generated_secret(move || {
                        if let (Some(main_ui), Some(dlg)) =
                            (main_weak.upgrade(), dlg_weak.upgrade())
                        {
                            let generated = dlg.get_generator_output();
                            if !generated.is_empty() {
                                main_ui.set_editor_password(generated);
                            }
                            dlg.set_generator_output("".into());
                            let _ = dlg.hide();
                        }
                    });
                }
                {
                    let dlg_weak = dlg.as_weak();
                    dlg.on_close_generator(move || {
                        if let Some(dlg) = dlg_weak.upgrade() {
                            dlg.set_generator_output("".into());
                            let _ = dlg.hide();
                        }
                    });
                }
                let dlg_weak = dlg.as_weak();
                dlg.window().on_close_requested(move || {
                    if let Some(dlg) = dlg_weak.upgrade() {
                        dlg.set_generator_output("".into());
                    }
                    slint::CloseRequestResponse::HideWindow
                });
                *slot = Some(dlg);
            }
            if let Some(dialog) = slot.as_ref() {
                dialog.set_dark(ui.get_dark());
                let _ = dialog.show();
                if dialog.get_generator_passphrase() {
                    ctrl.submit(AppCommand::GeneratePassphrase(PassphraseConfig::default()));
                } else {
                    ctrl.submit(AppCommand::GeneratePassword(PasswordConfig::default()));
                }
            }
        });
    }

    // S3: Sync Now
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        ui.on_sync_now(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_error("".into());
            }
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
        let dialogs = Rc::clone(dialogs);
        ui.on_copy_password(move || {
            let Some(ui) = weak.upgrade() else { return };
            let ttl = ui
                .get_settings_clipboard_secs()
                .trim()
                .parse::<u64>()
                .unwrap_or(30);
            dialogs.with_detail_password(&ui, &ctrl, |password| {
                ctrl.submit(AppCommand::CopyToClipboard {
                    label: "Password".into(),
                    secret: password.clone(),
                    ttl_secs: ttl,
                });
            });
        });
    }
    {
        let ctrl = Arc::clone(controller);
        ui.on_clear_clipboard(move || {
            ctrl.submit(AppCommand::ClearClipboard);
        });
    }

    // S3 + P4: Native Settings dialog window
    {
        let weak = ui.as_weak();
        let ctrl = Arc::clone(controller);
        let dialogs = Rc::clone(dialogs);
        ui.on_open_settings(move || {
            let Some(ui) = weak.upgrade() else { return };
            let mut slot = dialogs.settings.borrow_mut();
            if slot.is_none() {
                let Ok(dlg) = SettingsDialog::new() else {
                    return;
                };
                track_idle_activity(dlg.window());
                {
                    let main_weak = ui.as_weak();
                    dlg.on_dark_toggled(move |dark| {
                        if let Some(main_ui) = main_weak.upgrade() {
                            main_ui.set_dark(dark);
                        }
                    });
                }
                {
                    let main_weak = ui.as_weak();
                    let dlg_weak = dlg.as_weak();
                    let ctrl_save = Arc::clone(&ctrl);
                    dlg.on_save_settings(move || {
                        let Some(dlg) = dlg_weak.upgrade() else {
                            return;
                        };
                        let clipboard_clear_seconds = dlg
                            .get_settings_clipboard_secs()
                            .as_str()
                            .trim()
                            .parse::<u64>()
                            .unwrap_or(30)
                            .clamp(5, 300);
                        let auto_lock_minutes = dlg
                            .get_settings_idle_mins()
                            .as_str()
                            .trim()
                            .parse::<u64>()
                            .unwrap_or(15)
                            .min(240);
                        let dark = dlg.get_dark();
                        let browser_enabled = dlg.get_settings_browser_enabled();
                        if let Some(main_ui) = main_weak.upgrade() {
                            main_ui.set_dark(dark);
                            main_ui.set_settings_clipboard_secs(
                                clipboard_clear_seconds.to_string().into(),
                            );
                            main_ui.set_settings_idle_mins(auto_lock_minutes.to_string().into());
                            main_ui.set_settings_browser_enabled(browser_enabled);
                        }
                        let cfg = AppConfig {
                            theme: if dark {
                                ThemePreference::Dark
                            } else {
                                ThemePreference::Light
                            },
                            clipboard_clear_seconds,
                            auto_lock_minutes,
                            browser_integration_enabled: browser_enabled,
                            ..AppConfig::default()
                        };
                        ctrl_save.submit(AppCommand::SaveSettings(cfg));
                        let _ = dlg.hide();
                    });
                }
                {
                    let dlg_weak = dlg.as_weak();
                    dlg.on_cancel_settings(move || {
                        if let Some(dlg) = dlg_weak.upgrade() {
                            dlg.set_settings_webdav_secret("".into());
                            dlg.set_settings_webdav_show_secret(false);
                            let _ = dlg.hide();
                        }
                    });
                }
                {
                    let ctrl_sync = Arc::clone(&ctrl);
                    dlg.on_sync_now(move || {
                        ctrl_sync.submit(AppCommand::SyncNow {
                            webdav_secret: SecretString::from(String::new()),
                        });
                    });
                }
                {
                    let ctrl_switch = Arc::clone(&ctrl);
                    dlg.on_switch_storage_local(move |path| {
                        let trimmed = path.trim();
                        if !trimmed.is_empty() {
                            ctrl_switch.submit(AppCommand::ChangeStorageBinding {
                                destination: StorageDestination::LocalFile(PathBuf::from(trimmed)),
                                webdav_secret: SecretString::from(String::new()),
                            });
                        }
                    });
                }
                {
                    let ctrl_switch = Arc::clone(&ctrl);
                    let dialogs_for_dav = Rc::clone(&dialogs);
                    dlg.on_switch_storage_webdav(move |url, path, user, secret, ca_path| {
                        let mut dav = WebDavSyncSettings::default();
                        let existing_was_webdav =
                            if let Some(binding @ StorageBinding::WebDav { .. }) =
                                dialogs_for_dav.active_storage.borrow().as_ref()
                            {
                                let mut tmp_cfg = AppConfig::default();
                                if mykeepass_app_model::provider::restore_webdav_config(
                                    binding,
                                    &mut tmp_cfg,
                                )
                                .is_ok()
                                {
                                    dav = tmp_cfg.webdav;
                                }
                                true
                            } else {
                                false
                            };
                        url.trim().clone_into(&mut dav.base_url);
                        path.trim().clone_into(&mut dav.remote_path);
                        user.trim().clone_into(&mut dav.username);
                        dav.accept_invalid_certs = false;
                        dav.custom_ca_path =
                            (!ca_path.trim().is_empty()).then(|| PathBuf::from(ca_path.trim()));
                        dav.pin_custom_ca_only &= dav.custom_ca_path.is_some();
                        dav.auth_kind = if dav.username.is_empty()
                            && secret.is_empty()
                            && (!existing_was_webdav || dav.auth_kind == WebDavAuthKind::None)
                        {
                            WebDavAuthKind::None
                        } else if dav.auth_kind == WebDavAuthKind::None {
                            WebDavAuthKind::Auto
                        } else {
                            dav.auth_kind
                        };
                        ctrl_switch.submit(AppCommand::ChangeStorageBinding {
                            destination: StorageDestination::WebDav(dav),
                            webdav_secret: SecretString::from(secret.to_string()),
                        });
                    });
                }
                {
                    let dlg_weak = dlg.as_weak();
                    let ctrl_bio = Arc::clone(&ctrl);
                    dlg.on_toggle_biometric_enrollment(move || {
                        if let Some(dlg) = dlg_weak.upgrade() {
                            if dlg.get_biometric_enrolled() {
                                ctrl_bio.submit(AppCommand::RevokeBiometric);
                            } else {
                                ctrl_bio.submit(AppCommand::CheckBiometricStatus);
                            }
                        }
                    });
                }
                {
                    let dlg_weak = dlg.as_weak();
                    let installer = manifest_installer.clone();
                    dlg.on_browser_manifest_action(move |idx| {
                        if let Some(dlg) = dlg_weak.upgrade() {
                            browser_ui::spawn_toggle_manifest(&dlg, installer.clone(), idx);
                        }
                    });
                }
                dlg.window()
                    .on_close_requested(|| slint::CloseRequestResponse::HideWindow);
                *slot = Some(dlg);
            }
            if let Some(dialog) = slot.as_ref() {
                dialog.set_dark(ui.get_dark());
                dialog.set_settings_tab(0);
                dialog.set_vault_provider_label(ui.get_vault_provider_label());
                dialog.set_sync_state(ui.get_sync_state());
                dialog.set_sync_label(ui.get_sync_label());
                dialog.set_sync_detail(ui.get_sync_detail());
                dialog.set_settings_clipboard_secs(ui.get_settings_clipboard_secs());
                dialog.set_settings_idle_mins(ui.get_settings_idle_mins());
                dialog.set_settings_browser_enabled(ui.get_settings_browser_enabled());
                dialog.set_biometric_available(ui.get_biometric_available());
                dialog.set_biometric_enrolled(ui.get_biometric_enrolled());
                dialog.set_biometric_status(ui.get_biometric_status());
                apply_storage_to_settings_dialog(dialog, dialogs.active_storage.borrow().as_ref());
                browser_ui::spawn_inspect_manifests(dialog, manifest_installer.clone());
                let _ = dialog.show();
            }

            ctrl.submit(AppCommand::LoadSettings);
            ctrl.submit(AppCommand::CheckBiometricStatus);
        });
    }

    // Explicit quit from the More menu or macOS menu bar bypasses close-to-tray.
    let weak = ui.as_weak();
    let dialogs = Rc::clone(dialogs);
    let ctrl = Arc::clone(controller);
    ui.on_quit_app(move || {
        if let Some(ui) = weak.upgrade() {
            dialogs.quit_pending.set(true);
            dialogs.set_browser_enabled(false, &ui, &ctrl);
            ui.invoke_lock_vault();
            ui.set_busy_message("Finishing shutdown…".into());
        }
    });
}

/// Derives the current [`TrayStatus`] from the live Slint view state.
#[must_use]
pub fn tray_status_from_ui(ui: &AppWindow) -> TrayStatus {
    let unlocked = ui.get_screen().as_str() == "workspace";
    let sync_label = if unlocked {
        let label = ui.get_sync_label();
        if label.is_empty() {
            "Synced".to_owned()
        } else {
            label.to_string()
        }
    } else {
        "Locked".to_owned()
    };
    TrayStatus {
        unlocked,
        sync_label,
    }
}

/// Shows, unminimizes, and focuses the main Slint window.
pub fn show_and_focus_window(ui: &AppWindow) {
    mykeepass_platform_desktop::activate_macos_app();
    let _ = ui.show();
    let _ = ui.window().with_winit_window(|window| {
        window.set_visible(true);
        window.set_minimized(false);
        window.focus_window();
    });
    // On macOS, AppKit deminiaturize/orderFront transitions can finish
    // asynchronously, causing an immediate focus_window() check on
    // isMiniaturized()/isVisible() to be skipped. Re-focus after a brief tick
    // so the window reliably activates to the foreground.
    let weak = ui.as_weak();
    slint::Timer::single_shot(std::time::Duration::from_millis(60), move || {
        if let Some(ui) = weak.upgrade() {
            let _ = ui.window().with_winit_window(|window| {
                window.focus_window();
            });
        }
    });
}

/// Toggles the main window from a system tray tap: hides it to the tray when
/// already visible and frontmost, otherwise shows, unminimizes, and focuses it.
pub fn toggle_window_visibility(ui: &AppWindow) {
    let is_frontmost = ui.window().is_visible()
        && ui
            .window()
            .with_winit_window(|window| {
                let minimized = window.is_minimized().unwrap_or(false);
                let visible = window.is_visible().unwrap_or(true);
                visible && !minimized && window.has_focus()
            })
            .unwrap_or(false);
    if is_frontmost {
        let _ = ui.hide();
    } else {
        show_and_focus_window(ui);
    }
}

/// Dispatches a [`TrayAction`] on the UI thread.
pub fn handle_tray_action(ui: &AppWindow, controller: &AppController, action: TrayAction) {
    match action {
        TrayAction::ShowWindow => show_and_focus_window(ui),
        TrayAction::ToggleWindow => toggle_window_visibility(ui),
        TrayAction::LockVault => {
            if ui.get_screen().as_str() == "workspace" {
                ui.invoke_lock_vault();
            }
        }
        TrayAction::SyncNow => {
            if ui.get_screen().as_str() == "workspace" && ui.get_sync_state().as_str() != "syncing"
            {
                controller.submit(AppCommand::SyncNow {
                    webdav_secret: SecretString::from(String::new()),
                });
            }
        }
        TrayAction::Quit => ui.invoke_quit_app(),
    }
}

/// Applies an [`AppEvent`] on the Slint UI thread, enforcing `session_epoch` guards
/// so late completions from a locked session can never reopen the workspace.
#[allow(clippy::too_many_lines)]
pub fn handle_event(
    ui: &AppWindow,
    controller: &Arc<AppController>,
    dialogs: &DialogWindows,
    event: AppEvent,
) {
    match event {
        AppEvent::StartupLoaded { result, .. } => {
            if dialogs.quit_pending.get() || dialogs.lock_failed.get() {
                return;
            }
            ui.set_busy(false);
            match result {
                Ok(snapshot) => {
                    let browser_enabled = snapshot.browser_integration_enabled;
                    apply_startup(ui, snapshot);
                    dialogs.set_browser_enabled(browser_enabled, ui, controller);
                }
                Err(error) => ui.set_error(error.into()),
            }
        }
        AppEvent::VaultOpened { epoch, result, .. } => {
            if dialogs.quit_pending.get()
                || dialogs.lock_failed.get()
                || epoch != controller.session_epoch()
            {
                return;
            }
            ui.set_busy(false);
            match result {
                Ok(summary) => {
                    reset_idle_activity();
                    *dialogs.active_storage.borrow_mut() = Some(summary.storage.clone());
                    dialogs.bind_detail_secrets(epoch, &summary.workspace);
                    apply_opened_vault(ui, &summary);
                    if let Some(bridge) = dialogs.browser_bridge.borrow().as_ref() {
                        bridge.notify_vault_status(true);
                    }
                }
                Err(error) => ui.set_error(error.into()),
            }
        }
        AppEvent::MergeReviewed {
            epoch,
            op_id,
            result,
        } => {
            if epoch == controller.session_epoch()
                && ui.get_screen() == "workspace"
                && dialogs.merge_request.get() == Some(op_id)
            {
                dialogs.merge_request.set(None);
                if let Err(error) = result
                    .and_then(|preview| merge_ui::show(ui, controller, dialogs, preview, epoch))
                {
                    ui.set_error(error.into());
                }
            }
        }
        AppEvent::WorkspaceProjected { epoch, page, .. } => {
            if epoch != controller.session_epoch() || ui.get_screen() != "workspace" {
                return;
            }
            dialogs.bind_detail_secrets(epoch, &page);
            apply_workspace_page(ui, &page);
        }
        AppEvent::VaultLocked { epoch, result } => {
            if epoch != controller.session_epoch() {
                return;
            }
            *dialogs.active_storage.borrow_mut() = None;
            if let Some(bridge) = dialogs.browser_bridge.borrow().as_ref() {
                bridge.notify_vault_status(false);
            }
            dialogs.clear_for_lock(ui);
            let quitting = dialogs.quit_pending.replace(false);
            dialogs.lock_failed.set(result.is_err());
            ui.set_lock_cleanup_failed(result.is_err());
            match result {
                Ok(_) if quitting => {
                    let _ = slint::quit_event_loop();
                }
                Ok(message) => {
                    ui.set_notice(message.into());
                    ui.set_busy(true);
                    controller.submit(AppCommand::LoadStartup { page: 0 });
                }
                Err(error) => {
                    ui.set_busy(false);
                    ui.set_error(error.into());
                    if quitting {
                        show_and_focus_window(ui);
                    }
                }
            }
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
            ui.set_mutating(false);
            ui.set_mutating_label("".into());
            ui.set_show_new_group_input(false);
            ui.set_new_group_name("".into());
            ui.set_editing_entry(false);
            ui.set_editor_password("".into());
            clear_editor_custom_fields(ui);
            ui.set_error("".into());
            show_transient_feedback(ui, dialogs, notice.clone());
            ui.set_notice(notice.into());
            apply_sync_status(
                ui,
                Some(dialogs),
                &SyncStatusInfo::pending("Local changes waiting to sync"),
            );
            dialogs.bind_detail_secrets(epoch, &page);
            apply_workspace_page(ui, &page);
        }
        AppEvent::MutationFailed { epoch, error, .. } => {
            if epoch != controller.session_epoch() {
                return;
            }
            ui.set_mutating(false);
            ui.set_mutating_label("".into());
            dialogs.feedback_timer.stop();
            ui.set_workspace_feedback("".into());
            ui.set_error(error.into());
        }
        AppEvent::SecretGenerated { epoch, result, .. } => {
            if epoch != controller.session_epoch() || ui.get_screen() != "workspace" {
                return;
            }
            match result {
                Ok(generated) => {
                    if let Some(gen_dlg) = dialogs.generator.borrow().as_ref()
                        && gen_dlg.window().is_visible()
                    {
                        gen_dlg.set_generator_output(generated.secret.expose_secret().into());
                        gen_dlg.set_generator_entropy(
                            format!("{:.0} bits entropy", generated.entropy_bits).into(),
                        );
                    }
                }
                Err(error) => ui.set_error(error.into()),
            }
        }
        AppEvent::ScopedOutputWritten { .. } => {}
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
        AppEvent::SyncStatusChanged { epoch, status, .. } => {
            if epoch != controller.session_epoch() || ui.get_screen() != "workspace" {
                return;
            }
            apply_sync_status(ui, Some(dialogs), &status);
        }
        AppEvent::StorageSynced {
            epoch,
            is_background,
            workspace_changed,
            sync_status,
            result,
            ..
        } => {
            if epoch != controller.session_epoch() || ui.get_screen() != "workspace" {
                return;
            }
            apply_sync_status(ui, Some(dialogs), &sync_status);
            match result {
                Ok((notice, page)) => {
                    if !is_background {
                        ui.set_error("".into());
                        show_transient_feedback(ui, dialogs, notice.clone());
                        ui.set_notice(notice.into());
                    } else if workspace_changed {
                        show_transient_feedback(ui, dialogs, notice.clone());
                        ui.set_notice(notice.into());
                    }
                    if !is_background || workspace_changed {
                        dialogs.bind_detail_secrets(epoch, &page);
                        apply_workspace_page(ui, &page);
                    }
                }
                Err(error) => {
                    if !is_background {
                        ui.set_error(error.into());
                    }
                }
            }
        }
        AppEvent::StorageChanged {
            epoch,
            storage,
            result,
            ..
        } => {
            if epoch != controller.session_epoch() || ui.get_screen() != "workspace" {
                return;
            }
            match result {
                Ok((label, notice, page)) => {
                    if let Some(binding) = storage {
                        *dialogs.active_storage.borrow_mut() = Some(binding);
                    }
                    ui.set_error("".into());
                    ui.set_vault_provider_label(label.clone().into());
                    if let Some(settings) = dialogs.settings.borrow().as_ref() {
                        settings.set_vault_provider_label(label.into());
                        apply_storage_to_settings_dialog(
                            settings,
                            dialogs.active_storage.borrow().as_ref(),
                        );
                    }
                    apply_sync_status(
                        ui,
                        Some(dialogs),
                        &SyncStatusInfo::synced("Switched & synchronized"),
                    );
                    ui.set_notice(notice.into());
                    dialogs.bind_detail_secrets(epoch, &page);
                    apply_workspace_page(ui, &page);
                }
                Err(error) => {
                    apply_sync_status(ui, Some(dialogs), &SyncStatusInfo::error(error.clone()));
                    ui.set_error(error.into());
                }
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
            if dialogs.quit_pending.get() || dialogs.lock_failed.get() {
                return;
            }
            match result {
                Ok(cfg) => {
                    let dark = cfg.theme == ThemePreference::Dark;
                    ui.set_dark(dark);
                    ui.set_settings_clipboard_secs(cfg.clipboard_clear_seconds.to_string().into());
                    ui.set_settings_idle_mins(cfg.auto_lock_minutes.to_string().into());
                    ui.set_settings_browser_enabled(cfg.browser_integration_enabled);
                    if let Some(settings) = dialogs.settings.borrow().as_ref() {
                        settings.set_dark(dark);
                        settings.set_settings_clipboard_secs(
                            cfg.clipboard_clear_seconds.to_string().into(),
                        );
                        settings.set_settings_idle_mins(cfg.auto_lock_minutes.to_string().into());
                        settings.set_settings_browser_enabled(cfg.browser_integration_enabled);
                    }
                    dialogs.set_browser_enabled(cfg.browser_integration_enabled, ui, controller);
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
                    ui.set_biometric_status(status.detail.clone().into());
                    if let Some(settings) = dialogs.settings.borrow().as_ref() {
                        settings.set_biometric_available(status.available);
                        settings.set_biometric_enrolled(status.enrolled);
                        settings.set_biometric_status(status.detail.into());
                    }
                }
                Err(error) => {
                    ui.set_biometric_status(error.clone().into());
                    if let Some(settings) = dialogs.settings.borrow().as_ref() {
                        settings.set_biometric_status(error.into());
                    }
                }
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
        let paths = AppPaths::from_data_dir(dir.path().to_owned());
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
        assert_eq!(snapshot.vaults[0].provider_label, "Local file");
        assert!(!snapshot.vaults[0].offline_copy_present);
        Ok(())
    }

    #[test]
    fn registry_pages_are_bounded_and_clamp_after_removal() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = tempfile::tempdir()?;
        let paths = AppPaths::from_data_dir(dir.path().to_owned());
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
