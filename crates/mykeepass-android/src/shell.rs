//! Safe Rust wiring from the mobile view to the shared application controller.

mod editing;
mod storage;

use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use mykeepass_app_config::{AppPaths, ThemePreference, WebDavAuthKind, WebDavSyncSettings};
use mykeepass_app_model::{
    AppCommand, AppController, AppEvent, ClipboardStatus, ControllerConfig, EntryDetailView,
    EntryFilter, ManagedVaultTarget, PickedBytes, PickedDocument, RegistryVaultSummary,
    StorageDestination, SyncStatusInfo, WorkspacePage,
};
use mykeepass_slint_mobile_view::{
    AttachmentRow, CustomFieldRow, EntryRow, HistoryRow, MobileAppWindow, VaultRow,
};
use secrecy::{ExposeSecret, SecretString};
use slint::{ComponentHandle, ModelRc, SharedString, Timer, VecModel};
use uuid::Uuid;

pub(crate) const DOCUMENT_PICKER_GRACE: Duration = Duration::from_secs(120);

type OpenUrl = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

/// Resolves app paths beneath the platform's private data directory.
#[must_use]
pub fn mobile_app_paths(internal_data_dir: &Path) -> AppPaths {
    AppPaths::from_app_dirs(internal_data_dir.join("config"), internal_data_dir)
}

#[derive(Default)]
struct State {
    editing: editing::Editing,
    storage: storage::Storage,
    registry_op: u64,
    vaults: Vec<RegistryVaultSummary>,
    chosen: Option<RegistryVaultSummary>,
    document: Option<PickedDocument>,
    keyfile: Option<Arc<PickedBytes>>,
    form_generation: u64,
    open_op: u64,
    biometric_op: u64,
    query_op: u64,
    query_entry: Option<Uuid>,
    search_generation: u64,

    group: Option<Uuid>,
    detail: Option<Arc<EntryDetailView>>,
    detail_revision: u64,
    clipboard_ttl: u64,
    clipboard_generation: u64,
}

// State is accessed only in the Slint event loop. The Arc makes the owner
// transferable through invoke_from_event_loop for worker completions.
#[derive(Clone)]
struct MobileUi {
    window: slint::Weak<MobileAppWindow>,
    controller: Arc<AppController>,
    state: Arc<Mutex<State>>,
    open_url: OpenUrl,
}

/// Builds an application controller and connects the mobile UI.
///
/// # Errors
/// Returns an error when the application controller cannot start its runtime.
pub fn wire_mobile_window(
    window: &MobileAppWindow,
    config: ControllerConfig,
    open_url: OpenUrl,
) -> Result<Arc<AppController>, String> {
    let state = Arc::new(Mutex::new(State::default()));
    let controller_ref = Arc::new(OnceLock::<Weak<AppController>>::new());
    let event_controller = controller_ref.clone();
    let event_window = window.as_weak();
    let event_state = state.clone();
    let event_url = open_url.clone();
    let controller = Arc::new(AppController::new(
        config,
        Arc::new(move |event| {
            let (window, state, open_url, controller) = (
                event_window.clone(),
                event_state.clone(),
                event_url.clone(),
                event_controller.clone(),
            );
            let _ = slint::invoke_from_event_loop(move || {
                let Some(controller) = controller.get().and_then(Weak::upgrade) else {
                    return;
                };
                MobileUi {
                    window,
                    controller,
                    state,
                    open_url,
                }
                .update(|ui, win, state| ui.apply_event(win, state, event));
            });
        }),
    )?);
    let _ = controller_ref.set(Arc::downgrade(&controller));
    let ui = MobileUi {
        window: window.as_weak(),
        controller: controller.clone(),
        state,
        open_url,
    };
    ui.bind(window);
    ui.bind_editing(window);
    ui.bind_storage(window);
    ui.update(|ui, win, state| ui.load_registry(win, state, 0));
    Ok(controller)
}

impl MobileUi {
    fn update(&self, action: impl FnOnce(&Self, &MobileAppWindow, &mut State)) {
        if let (Some(window), Ok(mut state)) = (self.window.upgrade(), self.state.lock()) {
            action(self, &window, &mut state);
        }
    }

    #[allow(clippy::too_many_lines)]
    fn bind(&self, window: &MobileAppWindow) {
        macro_rules! bind {
            ($callback:ident, |$ui:ident, $win:ident, $state:ident $(, $arg:ident)*| $body:expr) => {{
                let ui = self.clone();
                window.$callback(move |$($arg),*| ui.update(|$ui, $win, $state| $body));
            }};
        }

        bind!(on_registry_page_changed, |ui, win, state, page| ui
            .load_registry(win, state, page));
        bind!(on_navigate, |_ui, win, state, screen| Self::navigate(
            win, state, &screen
        ));
        bind!(on_back_requested, |ui, win, state| ui.back(win, state));
        bind!(on_choose_vault, |ui, win, state, id| ui
            .choose_vault(win, state, &id));
        bind!(on_choose_storage, |_ui, win, state, webdav| {
            state.document = None;
            win.set_document_name(SharedString::default());
            win.set_webdav_secret(SharedString::default());
            win.set_webdav(webdav);
            win.set_status_text(SharedString::default());
        });
        bind!(on_pick_document, |ui, win, state| ui.pick(
            win,
            state,
            false,
            win.get_creating()
        ));
        bind!(on_pick_keyfile, |ui, win, state| ui
            .pick(win, state, true, false));
        bind!(on_clear_keyfile, |_ui, win, state| {
            state.keyfile = None;
            win.set_keyfile_name(SharedString::default());
        });
        bind!(on_submit_credentials, |ui, win, state| ui
            .submit_credentials(win, state));
        bind!(on_unlock_biometric, |ui, win, state| {
            if let Some(vault) = &state.chosen {
                ui.submit_open(
                    win,
                    state,
                    AppCommand::UnlockWithBiometric {
                        vault_id: vault.id.clone(),
                    },
                );
            }
        });
        bind!(on_toggle_biometric, |ui, win, state| {
            let command = if win.get_biometric_enrolled() {
                AppCommand::RevokeBiometric
            } else {
                AppCommand::EnrollVerifiedBiometric
            };
            win.set_status_text(SharedString::default());
            win.set_biometric_busy(true);
            state.biometric_op = ui.controller.submit(command);
        });
        bind!(on_search_changed, |ui, win, state| ui.search(win, state));
        bind!(on_select_group, |ui, win, state, id, label| {
            state.group = Uuid::parse_str(&id).ok();
            win.set_group_label(label);
            win.set_filter(0);
            win.set_screen("entries".into());
            ui.query(win, state, 0, None);
        });
        bind!(on_select_filter, |ui, win, state, index| {
            state.group = None;
            win.set_group_label(SharedString::from(match index {
                1 => "Passkeys",
                2 => "Attachments",
                3 => "Recycle Bin",
                _ => "All groups",
            }));
            win.set_filter(index);
            win.set_screen("entries".into());
            ui.query(win, state, 0, None);
        });
        bind!(on_entry_page_changed, |ui, win, state, page| {
            ui.query(win, state, usize::try_from(page).unwrap_or_default(), None);
        });
        bind!(on_select_entry, |ui, win, state, id| {
            if let Ok(entry) = Uuid::parse_str(&id) {
                ui.query(win, state, count_usize(win.get_entry_page()), Some(entry));
            }
        });
        bind!(on_copy_field, |ui, win, state, field, key| ui
            .copy(win, state, &field, &key));
        bind!(on_toggle_password, |_ui, win, state| {
            let revealed = !win.get_password_revealed();
            win.set_password_revealed(revealed);
            win.set_entry_password(if revealed {
                state
                    .detail
                    .as_ref()
                    .map_or_else(SharedString::default, |entry| {
                        entry.password.expose_secret().into()
                    })
            } else {
                SharedString::default()
            });
        });
        bind!(on_open_entry_url, |ui, win, state| ui
            .launch_url(win, state));
        bind!(on_lock_vault, |ui, win, state| {
            if !editing::confirm_lock(win, state) {
                ui.lock(win, state);
            }
        });
        bind!(on_retry_lock, |ui, win, state| ui.lock(win, state));
        bind!(on_backgrounded, |ui, win, state| {
            clear_inputs(win);
            if is_workspace(win)
                || win.get_busy() && matches!(win.get_screen().as_str(), "unlock" | "onboarding")
            {
                ui.lock(win, state);
            } else if !win.get_picker_busy() {
                state.keyfile = None;
                win.set_keyfile_name(SharedString::default());
            }
        });
    }

    fn load_registry(&self, win: &MobileAppWindow, state: &mut State, page: i32) {
        state.registry_op = self.controller.submit(AppCommand::LoadStartup { page });
        win.set_busy(true);
        win.set_status_text("Loading vaults…".into());
    }

    fn navigate(win: &MobileAppWindow, state: &mut State, screen: &str) {
        match screen {
            "create" | "open" if !win.get_busy() && !win.get_lock_retry() => {
                reset_form(win, state);
                win.set_creating(screen == "create");
                win.set_screen("onboarding".into());
            }
            "about"
                if matches!(win.get_screen().as_str(), "chooser" | "storage")
                    && !win.get_busy()
                    && !win.get_lock_retry() =>
            {
                win.set_status_text(SharedString::default());
                win.set_screen(screen.into());
            }
            "remove" if win.get_screen() == "unlock" && !win.get_busy() => {
                clear_inputs(win);
                state.keyfile = None;
                win.set_keyfile_name(SharedString::default());
                win.set_remove_pending(
                    state
                        .chosen
                        .as_ref()
                        .is_some_and(|vault| vault.has_pending_changes),
                );
                win.set_status_text(SharedString::default());
                win.set_screen(screen.into());
            }
            "storage-target" if win.get_screen() == "storage" && !win.get_storage_busy() => {
                storage::start_target(win, state);
            }
            "groups" | "quick-unlock" | "storage" if win.get_screen() == "entries" => {
                win.set_status_text(SharedString::default());
                win.set_screen(screen.into());
            }
            _ => {}
        }
    }

    fn choose_vault(&self, win: &MobileAppWindow, state: &mut State, id: &str) {
        if win.get_busy() || win.get_lock_retry() {
            return;
        }
        let Some(vault) = state.vaults.iter().find(|vault| vault.id == id).cloned() else {
            return;
        };
        reset_form(win, state);
        win.set_vault_name(vault.name.as_str().into());
        win.set_provider_label(vault.provider_label.as_str().into());
        win.set_recovery(!vault.offline_copy_present);
        win.set_webdav(vault.is_webdav);
        if vault.offline_copy_present {
            state.biometric_op = self
                .controller
                .submit(AppCommand::CheckRegisteredBiometrics {
                    vault_id: vault.id.clone(),
                });
        }
        state.chosen = Some(vault);
        win.set_screen("unlock".into());
    }

    fn back(&self, win: &MobileAppWindow, state: &mut State) {
        if editing::back(win, state) {
            return;
        }
        match win.get_screen().as_str() {
            "about" => {
                win.set_screen(if win.get_vault_active() {
                    "storage".into()
                } else {
                    "chooser".into()
                });
            }
            "remove" if !win.get_busy() => {
                win.set_status_text(SharedString::default());
                win.set_screen("unlock".into());
            }
            "storage-target" if !win.get_storage_busy() => {
                storage::reset_target(win, state, false);
                win.set_screen("storage".into());
            }
            "detail" | "groups" | "quick-unlock" | "storage" => {
                clear_detail(win, state);
                win.set_status_text(SharedString::default());
                win.set_screen("entries".into());
            }
            "entries" => self.lock(win, state),
            "unlock" | "onboarding" if win.get_busy() => self.lock(win, state),
            "unlock" | "onboarding" => {
                let refresh = win.get_screen() == "unlock";
                reset_form(win, state);
                win.set_screen("chooser".into());
                if refresh {
                    self.load_registry(win, state, win.get_registry_page());
                }
            }
            _ => {}
        }
    }

    fn lock(&self, win: &MobileAppWindow, state: &mut State) {
        self.controller.submit(AppCommand::LockVault);
        editing::reset(win, state);
        reset_form(win, state);
        clear_detail(win, state);
        state.search_generation += 1;
        state.query_op = 0;
        state.query_entry = None;
        state.group = None;
        state.clipboard_generation += 1;
        win.set_entries(ModelRc::default());
        win.set_search_query(SharedString::default());
        win.set_clipboard_banner(SharedString::default());
        win.set_group_label("All groups".into());
        win.set_filter(0);
        win.set_vault_active(false);
        win.set_sync_state(SharedString::default());
        win.set_sync_label(SharedString::default());
        win.set_sync_detail(SharedString::default());
        win.set_last_sync(SharedString::default());
        win.set_storage_location(SharedString::default());
        win.set_storage_busy(false);
        state.storage = storage::Storage::default();
        win.set_lock_retry(false);
        win.set_busy(true);
        win.set_screen("chooser".into());
        win.set_status_text("Locking vault…".into());
    }

    fn pick(&self, win: &MobileAppWindow, state: &State, keyfile: bool, creating: bool) {
        if win.get_picker_busy() || win.get_busy() {
            return;
        }
        let Some(picker) = self.controller.file_picker() else {
            win.set_status_text("File picker unavailable".into());
            return;
        };
        let Some(runtime) = self.controller.runtime_handle() else {
            return;
        };
        let name = if win.get_screen() == "storage-target" {
            win.get_vault_name()
        } else {
            win.get_name_input()
        };
        let suggested_name = if name.trim().is_empty() {
            "Vault.kdbx".to_owned()
        } else {
            format!("{}.kdbx", name.trim().trim_end_matches(".kdbx"))
        };
        let generation = state.form_generation;
        let ui = self.clone();
        win.set_picker_busy(true);
        clear_inputs(win);
        win.set_status_text("Waiting for file picker…".into());
        runtime.spawn_blocking(move || {
            let result = if keyfile {
                picker
                    .pick_keyfile_bytes()
                    .map(|item| item.map(Picked::Keyfile))
            } else if creating {
                picker
                    .pick_create_vault(&suggested_name)
                    .map(|item| item.map(Picked::Vault))
            } else {
                picker.pick_open_vault().map(|item| item.map(Picked::Vault))
            };
            let _ = slint::invoke_from_event_loop(move || {
                ui.update(|_, win, state| {
                    if state.form_generation != generation {
                        return;
                    }
                    win.set_picker_busy(false);
                    win.set_status_text(SharedString::default());
                    match result {
                        Ok(Some(Picked::Vault(document))) => {
                            win.set_document_name(document.display_name.as_str().into());
                            state.document = Some(document);
                        }
                        Ok(Some(Picked::Keyfile(keyfile))) => {
                            win.set_keyfile_name(keyfile.display_name.as_str().into());
                            state.keyfile = Some(Arc::new(keyfile));
                        }
                        Ok(None) => {}
                        Err(error) => win.set_status_text(error.into()),
                    }
                });
            });
        });
    }

    fn submit_credentials(&self, win: &MobileAppWindow, state: &mut State) {
        if win.get_busy() || win.get_picker_busy() || win.get_editing_busy() {
            return;
        }
        let name = win.get_name_input().trim().to_owned();
        let target = if let Some(vault) = &state.chosen {
            ManagedVaultTarget::UnlockRegistered {
                vault_id: vault.id.clone(),
                recover: !vault.offline_copy_present,
            }
        } else {
            if win.get_creating() && name.is_empty() {
                win.set_status_text("Enter a vault name".into());
                return;
            }
            let destination = if win.get_webdav() {
                let base_url = win.get_webdav_url().trim().to_owned();
                let remote_path = win.get_webdav_path().trim().to_owned();
                if base_url.is_empty() || remote_path.is_empty() {
                    win.set_status_text("Enter a WebDAV server URL and remote vault path".into());
                    return;
                }
                let username = win.get_webdav_user().trim().to_owned();
                let auth_kind = if username.is_empty() {
                    if win.get_webdav_secret().is_empty() {
                        WebDavAuthKind::None
                    } else {
                        WebDavAuthKind::Bearer
                    }
                } else {
                    WebDavAuthKind::Auto
                };
                StorageDestination::WebDav(WebDavSyncSettings {
                    base_url,
                    remote_path,
                    username,
                    auth_kind,
                    credential_key: format!("webdav:{}", Uuid::new_v4()),
                    ..WebDavSyncSettings::default()
                })
            } else {
                let Some(document) = &state.document else {
                    win.set_status_text("Choose a vault file first".into());
                    return;
                };
                StorageDestination::PlatformDocument {
                    id: document.id.clone(),
                    display_name: document.display_name.clone(),
                    provider_hint: document.provider_hint.clone(),
                }
            };
            if win.get_creating() {
                ManagedVaultTarget::Create { name, destination }
            } else {
                ManagedVaultTarget::OpenExternal { destination }
            }
        };
        let password = SecretString::from(win.get_password_input().to_string());
        if password.expose_secret().is_empty() && state.keyfile.is_none() {
            win.set_status_text("Enter the master password or add a keyfile".into());
            return;
        }
        let command = AppCommand::OpenScopedVault {
            target,
            password,
            keyfile: state.keyfile.clone(),
            webdav_secret: SecretString::from(win.get_webdav_secret().to_string()),
        };
        self.submit_open(win, state, command);
    }

    fn submit_open(&self, win: &MobileAppWindow, state: &mut State, command: AppCommand) {
        if !win.get_busy() && !win.get_picker_busy() {
            clear_inputs(win);
            win.set_busy(true);
            win.set_status_text("Opening vault…".into());
            state.open_op = self.controller.submit(command);
        }
    }

    fn search(&self, win: &MobileAppWindow, state: &mut State) {
        state.search_generation += 1;
        state.query_op = 0;
        state.query_entry = None;
        let generation = state.search_generation;
        let ui = self.clone();
        win.set_status_text(SharedString::default());
        Timer::single_shot(Duration::from_millis(120), move || {
            ui.update(|ui, win, state| {
                if generation == state.search_generation && is_workspace(win) {
                    ui.query(win, state, 0, None);
                }
            });
        });
    }

    fn query(&self, win: &MobileAppWindow, state: &mut State, page: usize, selected: Option<Uuid>) {
        state.search_generation += 1;
        state.query_entry = selected;
        state.query_op = self.controller.submit(AppCommand::QueryWorkspace {
            group: state.group,
            selected,
            query: win.get_search_query().to_string(),
            filter: EntryFilter::from_index(win.get_filter()),
            page,
        });
    }

    fn copy(&self, win: &MobileAppWindow, state: &State, field: &str, key: &str) {
        let Some(entry) = &state.detail else {
            return;
        };
        let (label, secret) = match field {
            "password" => ("Password", entry.password.clone()),
            "username" => ("Username", SecretString::from(entry.username.clone())),
            "custom" => {
                let Some(value) = entry.custom_fields.iter().find(|field| field.key == key) else {
                    return;
                };
                (key, value.value.clone())
            }
            _ => return,
        };
        if !secret.expose_secret().is_empty() {
            win.set_clipboard_banner(SharedString::default());
            self.controller.submit(AppCommand::CopyToClipboard {
                label: label.into(),
                secret,
                ttl_secs: state.clipboard_ttl,
            });
        }
    }

    fn launch_url(&self, win: &MobileAppWindow, state: &State) {
        let Some(entry) = &state.detail else {
            return;
        };
        let Ok(url) = url::Url::parse(&entry.url) else {
            win.set_status_text("This entry has an invalid URL".into());
            return;
        };
        if !matches!(url.scheme(), "http" | "https") {
            win.set_status_text("Only HTTP and HTTPS links can be opened".into());
            return;
        }
        if let Some(runtime) = self.controller.runtime_handle() {
            let ui = self.clone();
            let epoch = self.controller.session_epoch();
            runtime.spawn_blocking(move || {
                if ui.controller.session_epoch() != epoch {
                    return;
                }
                if let Err(error) = (ui.open_url)(url.as_str()) {
                    let _ = slint::invoke_from_event_loop(move || {
                        ui.update(|ui, win, _| {
                            if ui.controller.session_epoch() == epoch
                                && win.get_screen() == "detail"
                            {
                                win.set_status_text(error.into());
                            }
                        });
                    });
                }
            });
        }
    }

    fn apply_event(&self, win: &MobileAppWindow, state: &mut State, event: AppEvent) {
        let current = self.controller.session_epoch();
        match event {
            AppEvent::StartupLoaded { op_id, result } if op_id == state.registry_op => {
                win.set_busy(false);
                match result {
                    Ok(snapshot) => {
                        win.set_theme(match snapshot.theme {
                            ThemePreference::System => "system".into(),
                            ThemePreference::Light => "light".into(),
                            ThemePreference::Dark => "dark".into(),
                        });
                        state.clipboard_ttl = if snapshot.clipboard_clear_seconds == 0 {
                            mykeepass_app_config::DEFAULT_CLIPBOARD_CLEAR_SECONDS
                        } else {
                            snapshot.clipboard_clear_seconds
                        };
                        state.vaults = snapshot.vaults;
                        win.set_vaults(model(state.vaults.iter().map(vault_row)));
                        win.set_registry_page(snapshot.page);
                        win.set_registry_pages(snapshot.pages);
                        win.set_status_text(SharedString::default());
                    }
                    Err(error) => win.set_status_text(error.into()),
                }
            }
            AppEvent::VaultOpened {
                epoch,
                op_id,
                result,
            } if epoch == current && op_id == state.open_op => {
                win.set_busy(false);
                match result {
                    Ok(opened) => {
                        reset_form(win, state);
                        win.set_vault_name(opened.vault_name.into());
                        win.set_vault_active(true);
                        storage::set_binding(win, state, opened.storage, &opened.provider_label);
                        storage::set_status(win, &opened.sync_status);
                        win.set_screen("entries".into());
                        apply_workspace(win, state, opened.workspace, false);
                        state.biometric_op =
                            self.controller.submit(AppCommand::CheckBiometricStatus);
                    }
                    Err(error) => win.set_status_text(error.into()),
                }
            }
            AppEvent::VaultLocked { epoch, result }
                if epoch == current && win.get_screen() == "chooser" =>
            {
                if let Err(error) = result {
                    win.set_busy(false);
                    win.set_lock_retry(true);
                    win.set_status_text(error.into());
                } else {
                    self.load_registry(win, state, win.get_registry_page());
                }
            }
            AppEvent::WorkspaceProjected { epoch, op_id, page }
                if epoch == current && op_id == state.query_op =>
            {
                apply_workspace(win, state, page, win.get_screen() == "entries");
            }
            AppEvent::ClipboardUpdated { status } if is_workspace(win) => {
                self.show_clipboard(win, state, status);
            }
            AppEvent::BiometricStatusUpdated {
                epoch,
                op_id,
                result,
            } if epoch == current && op_id == state.biometric_op => {
                win.set_biometric_busy(false);
                match result {
                    Ok(status) => {
                        win.set_biometric_available(status.available);
                        win.set_biometric_enrolled(status.enrolled);
                    }
                    Err(error) => win.set_status_text(error.into()),
                }
            }
            event => {
                if let Some(event) = self.apply_storage_event(win, state, event) {
                    self.apply_edit_event(win, state, event);
                }
            }
        }
    }

    fn show_clipboard(&self, win: &MobileAppWindow, state: &mut State, status: ClipboardStatus) {
        state.clipboard_generation += 1;
        if let Some(error) = status.error {
            win.set_clipboard_banner(error.into());
        } else if status.owned {
            let expires = Instant::now() + Duration::from_secs(status.remaining_secs);
            self.countdown(win, state.clipboard_generation, status.label, expires);
        } else {
            win.set_clipboard_banner(SharedString::default());
        }
    }

    fn countdown(&self, win: &MobileAppWindow, generation: u64, label: String, expires: Instant) {
        let seconds = expires
            .saturating_duration_since(Instant::now())
            .as_secs_f64()
            .ceil();
        if seconds > 0.0 {
            win.set_clipboard_banner(format!("{label} copied · clears in {seconds:.0}s").into());
            let ui = self.clone();
            Timer::single_shot(Duration::from_secs(1), move || {
                ui.update(|ui, win, state| {
                    if generation == state.clipboard_generation {
                        ui.countdown(win, generation, label, expires);
                    }
                });
            });
        } else {
            win.set_clipboard_banner(SharedString::default());
        }
    }
}

enum Picked {
    Keyfile(PickedBytes),
    Vault(PickedDocument),
}

fn count(value: usize) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

fn count_usize(value: i32) -> usize {
    usize::try_from(value).unwrap_or_default()
}

fn model<T: Clone + 'static>(rows: impl Iterator<Item = T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(rows.collect::<Vec<_>>()))
}

fn is_workspace(win: &MobileAppWindow) -> bool {
    win.get_vault_active()
        || matches!(
            win.get_screen().as_str(),
            "entries"
                | "detail"
                | "groups"
                | "quick-unlock"
                | "entry-editor"
                | "group-actions"
                | "group-editor"
                | "move"
                | "history"
                | "files"
                | "generator"
                | "confirm"
        )
}

fn vault_row(vault: &RegistryVaultSummary) -> VaultRow {
    VaultRow {
        id: vault.id.as_str().into(),
        name: vault.name.as_str().into(),
        provider: vault.provider_label.as_str().into(),
        offline_present: vault.offline_copy_present,
        pending: vault.has_pending_changes,
    }
}

fn show_pending_publication(win: &MobileAppWindow) {
    if win.get_sync_state() == "synced" {
        storage::set_status(
            win,
            &SyncStatusInfo::pending("Local changes waiting to sync"),
        );
    }
}

fn clear_inputs(win: &MobileAppWindow) {
    win.set_password_input(SharedString::default());
    win.set_webdav_secret(SharedString::default());
    win.set_show_password(false);
}

fn reset_form(win: &MobileAppWindow, state: &mut State) {
    clear_inputs(win);
    state.form_generation += 1;
    state.chosen = None;
    state.keyfile = None;
    state.document = None;
    state.open_op = 0;
    state.biometric_op = 0;
    win.set_picker_busy(false);
    win.set_webdav(false);
    win.set_recovery(false);
    win.set_biometric_available(false);
    win.set_biometric_enrolled(false);
    win.set_biometric_busy(false);
    win.set_name_input(SharedString::default());
    win.set_document_name(SharedString::default());
    win.set_keyfile_name(SharedString::default());
    win.set_webdav_url(SharedString::default());
    win.set_webdav_path("vault.kdbx".into());
    win.set_webdav_user(SharedString::default());
    win.set_status_text(SharedString::default());
}

fn clear_detail(win: &MobileAppWindow, state: &mut State) {
    state.detail = None;
    win.set_entry_title(SharedString::default());
    win.set_entry_path(SharedString::default());
    win.set_entry_username(SharedString::default());
    win.set_entry_url(SharedString::default());
    win.set_entry_notes(SharedString::default());
    win.set_entry_tags(SharedString::default());
    win.set_entry_password(SharedString::default());
    win.set_has_entry_password(false);
    win.set_password_revealed(false);
    win.set_custom_fields(ModelRc::default());
    win.set_attachments(ModelRc::default());
    win.set_history(ModelRc::default());
    win.set_passkey_rp(SharedString::default());
    win.set_passkey_user(SharedString::default());
    win.set_passkey_id(SharedString::default());
}

fn apply_workspace(win: &MobileAppWindow, state: &mut State, page: WorkspacePage, select: bool) {
    win.set_entries(model(page.entries.iter().map(|row| EntryRow {
        uuid: row.uuid.to_string().into(),
        title: row.title.as_str().into(),
        username: row.username.as_str().into(),
        url: row.url.as_str().into(),
        has_passkey: row.has_passkey,
        attachment_count: count(row.attachment_count),
        selected: false,
    })));
    win.set_legacy_format(page.is_legacy_v3);
    if !Arc::ptr_eq(&state.editing.groups, &page.groups) {
        state.editing.groups = page.groups.clone();
        state.editing.group_index = page.group_index;
        win.set_edit_groups(ModelRc::new(editing::EditGroups(page.groups.clone())));
    }
    win.set_matching_count(count(page.total_matching));
    win.set_entry_page(count(page.page));
    win.set_entry_pages(count(page.pages));
    win.set_recycle_bin_count(count(page.recycle_bin_count));
    if select
        && let Some(entry) = page
            .selected_entry
            .filter(|entry| state.query_entry == Some(entry.uuid))
    {
        show_detail(win, state, entry, page.revision);
    }
}

fn show_detail(
    win: &MobileAppWindow,
    state: &mut State,
    entry: Arc<EntryDetailView>,
    revision: u64,
) {
    clear_detail(win, state);
    win.set_entry_title(if entry.title.is_empty() {
        "(Untitled)".into()
    } else {
        entry.title.as_str().into()
    });
    win.set_entry_path(entry.group_path.as_str().into());
    win.set_entry_username(entry.username.as_str().into());
    win.set_entry_url(entry.url.as_str().into());
    win.set_entry_notes(entry.notes.as_str().into());
    win.set_entry_tags(entry.tags.as_str().into());
    win.set_has_entry_password(!entry.password.expose_secret().is_empty());
    win.set_custom_fields(model(entry.custom_fields.iter().map(|field| {
        CustomFieldRow {
            key: field.key.as_str().into(),
            value: if field.protected {
                SharedString::default()
            } else {
                field.value.expose_secret().into()
            },
            is_protected: field.protected,
        }
    })));
    win.set_attachments(model(entry.attachments.iter().map(|attachment| {
        AttachmentRow {
            name: attachment.name.as_str().into(),
            size_label: format!("{} bytes", attachment.size_bytes).into(),
        }
    })));
    win.set_entry_in_bin(
        editing::group(state, entry.group_uuid).is_some_and(|row| row.in_recycle_bin),
    );
    win.set_history(model(entry.history.iter().rev().map(|snapshot| {
        HistoryRow {
            index: count(snapshot.index),
            title: snapshot.title.as_str().into(),
            username: snapshot.username.as_str().into(),
            modified: snapshot.modified_at.map_or_else(
                || "Unknown date".into(),
                |dt| {
                    dt.as_utc()
                        .strftime("%Y-%m-%d %H:%M UTC")
                        .to_string()
                        .into()
                },
            ),
            password_differs: snapshot.password_differs,
        }
    })));
    if let Some(passkey) = &entry.passkey {
        win.set_passkey_rp(passkey.relying_party.as_str().into());
        win.set_passkey_user(passkey.username.as_str().into());
        win.set_passkey_id(passkey.credential_id_preview.as_str().into());
    }
    state.detail = Some(entry);
    state.detail_revision = revision;
    win.set_screen("detail".into());
}
