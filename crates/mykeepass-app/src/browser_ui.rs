//! Non-blocking Slint UI integration for browser Native Messaging manifests and
//! explicit pairing/credential/passkey approval dialogs.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash as _, Hasher as _};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, Weak};

use async_trait::async_trait;
use i_slint_backend_winit::WinitWindowAccessor as _;
use mykeepass_app_model::{AppCommand, AppController};
use mykeepass_browser::{
    ApprovalDecision, ApprovalRequest, BrowserAssociation, BrowserError, BrowserGroupNode,
    BrowserIpcServer, BrowserKind, BrowserLoginEntry, BrowserManifestStatus,
    BrowserProtocolHandler, BrowserVaultPort, ChannelApprovalGate, ManifestInstaller,
    ManifestState, PendingApprovalEnvelope, SetLoginRequest, VaultWorkerBrowserPort,
    default_socket_path, display_site_for_url,
};
use mykeepass_core::{VaultService, VaultWorker};
use mykeepass_desktop_config::AppPaths;
use mykeepass_passkey::PasskeyRecord;
use mykeepass_slint_view::{
    AppWindow, BrowserApprovalDialog, BrowserApprovalOption, BrowserManifestRow, SettingsDialog,
};
use slint::{ComponentHandle as _, ModelExt as _, VecModel};
use uuid::Uuid;

thread_local! {
    static ACTIVE_APPROVAL_QUEUE: RefCell<Option<Rc<RefCell<BrowserApprovalQueue>>>> =
        const { RefCell::new(None) };
}

/// Resolves the `mykeepass-proxy` binary path adjacent to the current executable.
#[must_use]
pub fn resolve_proxy_binary() -> PathBuf {
    let exe_name = if cfg!(windows) {
        "mykeepass-proxy.exe"
    } else {
        "mykeepass-proxy"
    };
    if let Ok(current) = std::env::current_exe()
        && let Some(dir) = current.parent()
    {
        return dir.join(exe_name);
    }
    PathBuf::from(exe_name)
}

/// Builds a [`ManifestInstaller`] that strictly isolates browser manifest directories
/// inside `paths.config_dir` whenever `--data-dir` isolation mode is active.
#[must_use]
pub fn manifest_installer_for_paths(paths: &AppPaths) -> ManifestInstaller {
    let proxy_bin = resolve_proxy_binary();
    if paths.is_isolated() {
        let base = paths.config_dir.join("isolated-manifests");
        ManifestInstaller::with_dirs(base.join("home"), base.join("config"), proxy_bin)
    } else {
        ManifestInstaller::system_default(proxy_bin)
    }
}

/// Resolves the local IPC endpoint for `paths`.
///
/// In `--data-dir` isolation mode, uses a data-directory-specific endpoint:
/// a named pipe on Windows or a short filesystem socket path on Unix.
#[must_use]
pub fn socket_path_for_paths(paths: &AppPaths) -> PathBuf {
    if !paths.is_isolated() {
        return default_socket_path();
    }

    #[cfg(unix)]
    {
        let candidate = paths.config_dir.join("ipc").join("browser.sock");
        if candidate.as_os_str().len() < 96 {
            return candidate;
        }
    }

    let mut hasher = DefaultHasher::new();
    paths.config_dir.hash(&mut hasher);
    let id = hasher.finish();

    #[cfg(unix)]
    {
        std::env::temp_dir()
            .join(format!("mkp-b-{id:016x}"))
            .join("browser.sock")
    }
    #[cfg(windows)]
    {
        PathBuf::from(format!(r"\\.\pipe\mykeepass-browser-isolated-{id:016x}"))
    }
}

/// Live [`BrowserVaultPort`] that delegates to [`AppController`]'s currently unlocked
/// vault session and notifies background sync + UI projection on browser mutations.
pub struct ControllerBrowserVaultPort {
    controller: Arc<AppController>,
    session: Option<(u64, Weak<tokio::sync::Mutex<VaultService>>)>,
}

impl ControllerBrowserVaultPort {
    /// Wraps `controller` for browser IPC handling across lock/unlock transitions.
    #[must_use]
    pub const fn new(controller: Arc<AppController>) -> Self {
        Self {
            controller,
            session: None,
        }
    }

    fn active_port(&self) -> Result<VaultWorkerBrowserPort, BrowserError> {
        let (epoch, vault) = self.session.clone().ok_or(BrowserError::VaultLocked)?;
        let active = vault.upgrade().ok_or(BrowserError::VaultLocked)?;
        let ctrl = Arc::clone(&self.controller);
        let guard_ctrl = Arc::clone(&ctrl);
        Ok(
            VaultWorkerBrowserPort::new(Arc::new(VaultWorker::new(active)))
                .with_session_guard(Arc::new(move || {
                    session_is_current(&guard_ctrl, epoch, &vault)
                }))
                .with_lock_callback(Arc::new(move || {
                    ctrl.submit(AppCommand::LockVault);
                })),
        )
    }
}

fn session_is_current(
    controller: &AppController,
    epoch: u64,
    vault: &Weak<tokio::sync::Mutex<VaultService>>,
) -> bool {
    controller.session_epoch() == epoch
        && controller
            .active_vault()
            .is_some_and(|current| Weak::ptr_eq(&Arc::downgrade(&current), vault))
}

#[async_trait]
impl BrowserVaultPort for ControllerBrowserVaultPort {
    fn pin_session(&self) -> Option<Arc<dyn BrowserVaultPort>> {
        let epoch = self.controller.session_epoch();
        let vault = self.controller.active_vault()?;
        Some(Arc::new(Self {
            controller: Arc::clone(&self.controller),
            session: Some((epoch, Arc::downgrade(&vault))),
        }))
    }

    fn is_current(&self) -> bool {
        self.session
            .as_ref()
            .is_some_and(|(epoch, vault)| session_is_current(&self.controller, *epoch, vault))
    }

    async fn is_unlocked(&self) -> bool {
        let Ok(port) = self.active_port() else {
            return false;
        };
        port.is_unlocked().await
    }

    async fn database_hash(&self) -> Result<String, BrowserError> {
        self.active_port()?.database_hash().await
    }

    async fn list_associations(&self) -> Result<Vec<BrowserAssociation>, BrowserError> {
        self.active_port()?.list_associations().await
    }

    async fn save_association(&self, assoc: BrowserAssociation) -> Result<(), BrowserError> {
        self.active_port()?.save_association(assoc).await?;
        if self.is_current() {
            self.controller.notify_external_vault_change();
        }
        Ok(())
    }

    async fn find_logins(&self, url: &str) -> Result<Vec<BrowserLoginEntry>, BrowserError> {
        self.active_port()?.find_logins(url).await
    }

    async fn save_login(&self, req: SetLoginRequest) -> Result<Uuid, BrowserError> {
        let uuid = self.active_port()?.save_login(req).await?;
        if self.is_current() {
            self.controller.notify_external_vault_change();
        }
        Ok(uuid)
    }

    async fn list_groups(&self) -> Result<(String, Vec<BrowserGroupNode>), BrowserError> {
        self.active_port()?.list_groups().await
    }

    async fn create_group(&self, name: &str) -> Result<(String, Uuid), BrowserError> {
        let created = self.active_port()?.create_group(name).await?;
        if self.is_current() {
            self.controller.notify_external_vault_change();
        }
        Ok(created)
    }

    async fn lock_database(&self) -> Result<(), BrowserError> {
        self.active_port()?.lock_database().await
    }

    async fn find_passkeys(
        &self,
        rp_id: &str,
        allow_credential_ids: &[Vec<u8>],
    ) -> Result<Vec<(Uuid, String, PasskeyRecord)>, BrowserError> {
        self.active_port()?
            .find_passkeys(rp_id, allow_credential_ids)
            .await
    }

    async fn passkey_destinations(
        &self,
        rp_id: &str,
    ) -> Result<(u64, Vec<mykeepass_browser::PasskeyDestination>), BrowserError> {
        self.active_port()?.passkey_destinations(rp_id).await
    }

    async fn save_passkey(
        &self,
        destination: Option<(Uuid, u64)>,
        record: PasskeyRecord,
        title: String,
        url: String,
        group_name: Option<String>,
    ) -> Result<Uuid, BrowserError> {
        let uuid = self
            .active_port()?
            .save_passkey(destination, record, title, url, group_name)
            .await?;
        if self.is_current() {
            self.controller.notify_external_vault_change();
        }
        Ok(uuid)
    }
}

/// Manages the live [`BrowserIpcServer`] listener and its Slint approval-dialog bridge
/// on the UI thread without blocking the event loop.
pub struct BrowserBridge {
    socket_path: PathBuf,
    approval_queue: Rc<RefCell<BrowserApprovalQueue>>,
    server: RefCell<Option<BrowserIpcServer>>,
    enabled: Cell<bool>,
    binding: Cell<bool>,
    bridge_task: RefCell<Option<tokio::task::JoinHandle<()>>>,
}

impl BrowserBridge {
    /// Creates a stopped [`BrowserBridge`] targeting `socket_path`.
    #[must_use]
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            approval_queue: Rc::new(RefCell::new(BrowserApprovalQueue::default())),
            server: RefCell::new(None),
            enabled: Cell::new(false),
            binding: Cell::new(false),
            bridge_task: RefCell::new(None),
        }
    }

    /// Returns the configured local IPC socket path.
    #[must_use]
    pub fn socket_path(&self) -> &std::path::Path {
        &self.socket_path
    }

    /// Returns `true` if the local IPC listener is currently running.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.server.borrow().is_some()
    }

    /// Starts or stops the local browser IPC server according to `enabled`.
    pub fn set_enabled(
        self: &Rc<Self>,
        enabled: bool,
        ui: &AppWindow,
        controller: &Arc<AppController>,
    ) {
        self.enabled.set(enabled);
        if !enabled {
            self.shutdown();
            return;
        }
        if self.server.borrow().is_some() || self.binding.get() {
            return;
        }
        let Some(handle) = controller.runtime_handle() else {
            return;
        };

        let (gate, rx) = ChannelApprovalGate::channel(16);
        let vault_port = Arc::new(ControllerBrowserVaultPort::new(Arc::clone(controller)));
        let unlock_ui = ui.as_weak();
        let unlock_controller = Arc::downgrade(controller);
        let handler = Arc::new(
            BrowserProtocolHandler::new(vault_port, Arc::new(gate)).with_unlock_request(Arc::new(
                move || {
                    let unlock_controller = unlock_controller.clone();
                    let _ = unlock_ui.upgrade_in_event_loop(move |ui| {
                        if ui.get_screen().as_str() == "workspace" {
                            return;
                        }
                        if let Some(controller) = unlock_controller.upgrade()
                            && !ui.get_busy()
                            && !ui.get_lock_cleanup_failed()
                            && !ui.get_selected_vault_id().is_empty()
                            && matches!(ui.get_screen().as_str(), "startup" | "unlock")
                        {
                            ui.set_screen("unlock".into());
                            crate::try_session_unlock(&ui, &controller);
                        }
                        crate::show_and_focus_window(&ui);
                    });
                },
            )),
        );

        let socket_path = self.socket_path.clone();
        let weak_bridge = Rc::downgrade(self);
        let weak_ui = ui.as_weak();
        self.binding.set(true);
        let bind = handle.spawn_blocking(move || BrowserIpcServer::bind(socket_path, handler));
        let task = slint::spawn_local(async move {
            let bind_result = bind.await;
            if let Some(bridge) = weak_bridge.upgrade() {
                bridge.binding.set(false);
                if bridge.enabled.get()
                    && let Some(ui) = weak_ui.upgrade()
                {
                    if let Ok(Ok(server)) = bind_result {
                        bridge.install(server, &ui, &handle, rx);
                    } else {
                        if let Ok(Err(error)) = bind_result {
                            tracing::warn!(%error, "failed to start browser integration IPC server");
                        }
                        ui.set_notice("Browser integration could not start".into());
                    }
                }
            }
        });
        if task.is_err() {
            self.binding.set(false);
        }
    }

    fn install(
        &self,
        server: BrowserIpcServer,
        ui: &AppWindow,
        handle: &tokio::runtime::Handle,
        mut rx: tokio::sync::mpsc::Receiver<PendingApprovalEnvelope>,
    ) {
        ACTIVE_APPROVAL_QUEUE.with(|slot| {
            *slot.borrow_mut() = Some(Rc::clone(&self.approval_queue));
        });
        let weak_ui = ui.as_weak();
        let task = handle.spawn(async move {
            while let Some(envelope) = rx.recv().await {
                let weak = weak_ui.clone();
                let res = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = weak.upgrade() {
                        ACTIVE_APPROVAL_QUEUE.with(|slot| {
                            if let Some(queue) = slot.borrow().as_ref() {
                                BrowserApprovalQueue::enqueue(queue, &ui, envelope);
                            } else {
                                let _ = envelope.respond.send(ApprovalDecision::Denied);
                            }
                        });
                    } else {
                        let _ = envelope.respond.send(ApprovalDecision::Denied);
                    }
                });
                if res.is_err() {
                    break;
                }
            }
        });
        *self.server.borrow_mut() = Some(server);
        *self.bridge_task.borrow_mut() = Some(task);
    }

    /// Sends the active vault status to connected browser extensions.
    pub fn notify_vault_status(&self, unlocked: bool) {
        if let Some(server) = self.server.borrow().as_ref() {
            server.notify_vault_status(unlocked);
        }
    }

    /// Denies all active and queued browser approval requests (e.g. when the vault locks).
    pub fn deny_pending_approvals(&self) {
        self.approval_queue.borrow_mut().deny_all();
    }

    /// Dismisses any timed-out or disconnected browser approval requests.
    pub fn prune_closed_approvals(&self) {
        self.approval_queue.borrow_mut().prune_closed();
    }

    /// Returns `true` if a browser approval dialog is currently awaiting user input.
    #[must_use]
    pub fn has_active_approval(&self) -> bool {
        self.approval_queue.borrow().has_active()
    }

    /// Stops the IPC server, aborts the approval bridge task, and denies any pending prompts.
    pub fn shutdown(&self) {
        self.enabled.set(false);
        if let Some(task) = self.bridge_task.borrow_mut().take() {
            task.abort();
        }
        drop(self.server.borrow_mut().take());
        self.approval_queue.borrow_mut().deny_all();
        ACTIVE_APPROVAL_QUEUE.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

impl Drop for BrowserBridge {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Converts [`BrowserManifestStatus`] snapshots into Slint [`BrowserManifestRow`] items
/// and applies them to `settings`.
pub fn apply_manifest_statuses(settings: &SettingsDialog, statuses: &[BrowserManifestStatus]) {
    let rows: Vec<BrowserManifestRow> = statuses
        .iter()
        .map(|st| {
            let (status_text, action_label, installed, has_backup) = match &st.state {
                ManifestState::NotInstalled => (
                    "Not installed".to_owned(),
                    "Install".to_owned(),
                    false,
                    false,
                ),
                ManifestState::InstalledMyKeePass { has_backup: true } => (
                    "Installed (MyKeePass · KeePassXC backup saved)".to_owned(),
                    "Restore KeePassXC".to_owned(),
                    true,
                    true,
                ),
                ManifestState::InstalledMyKeePass { has_backup: false } => (
                    "Installed (MyKeePass)".to_owned(),
                    "Uninstall".to_owned(),
                    true,
                    false,
                ),
                ManifestState::InstalledOther {
                    is_keepassxc: true, ..
                } => (
                    "KeePassXC detected · will back up before installing".to_owned(),
                    "Install (Backup KeePassXC)".to_owned(),
                    false,
                    false,
                ),
                ManifestState::InstalledOther { existing_path, .. } => (
                    format!("Other host configured ({existing_path}) · will back up"),
                    "Install (Backup)".to_owned(),
                    false,
                    false,
                ),
            };
            BrowserManifestRow {
                browser: st.browser.display_name().into(),
                status: status_text.into(),
                action_label: action_label.into(),
                installed,
                has_backup,
            }
        })
        .collect();
    settings.set_browser_manifests(Rc::new(VecModel::from(rows)).into());
}

/// Inspects all browser manifests on a background worker thread and updates `settings`.
pub fn spawn_inspect_manifests(settings: &SettingsDialog, installer: ManifestInstaller) {
    let weak = settings.as_weak();
    std::thread::spawn(move || {
        let statuses = installer.inspect_all();
        let _ = weak.upgrade_in_event_loop(move |settings| {
            apply_manifest_statuses(&settings, &statuses);
        });
    });
}

/// Installs or uninstalls/restores the manifest for `browser_index` on a background worker thread.
pub fn spawn_toggle_manifest(
    settings: &SettingsDialog,
    installer: ManifestInstaller,
    browser_index: i32,
) {
    let Ok(idx) = usize::try_from(browser_index) else {
        return;
    };
    let Some(&browser) = BrowserKind::ALL.get(idx) else {
        return;
    };
    let weak = settings.as_weak();
    std::thread::spawn(move || {
        let current = installer.inspect(browser);
        let outcome = match current.state {
            ManifestState::InstalledMyKeePass { .. } => {
                installer.uninstall_or_restore(browser).map(|_| {
                    format!(
                        "Updated {} manifest (uninstalled/restored).",
                        browser.display_name()
                    )
                })
            }
            ManifestState::NotInstalled | ManifestState::InstalledOther { .. } => {
                installer.install(browser).map(|_| {
                    let proxy_bin = resolve_proxy_binary();
                    if proxy_bin.is_file() {
                        format!(
                            "Installed MyKeePass manifest for {}.",
                            browser.display_name()
                        )
                    } else {
                        format!(
                            "Installed MyKeePass manifest for {} (note: {} not found yet — build or install mykeepass-proxy alongside mykeepass).",
                            browser.display_name(),
                            proxy_bin.display()
                        )
                    }
                })
            }
        };
        let statuses = installer.inspect_all();
        let _ = weak.upgrade_in_event_loop(move |settings| {
            apply_manifest_statuses(&settings, &statuses);
            match outcome {
                Ok(msg) => settings.set_browser_settings_status(msg.into()),
                Err(err) => {
                    settings.set_browser_settings_status(format!("Manifest error: {err}").into());
                }
            }
        });
    });
}

/// Coordinates queued browser/passkey approval requests on the UI thread without blocking.
#[derive(Default)]
pub struct BrowserApprovalQueue {
    active: Option<PendingApprovalEnvelope>,
    pending: VecDeque<PendingApprovalEnvelope>,
    dialog: Option<BrowserApprovalDialog>,
    main_window: Option<slint::Weak<AppWindow>>,
}

impl BrowserApprovalQueue {
    /// Enqueues an incoming browser approval request and displays it in a native dialog if idle.
    pub fn enqueue(queue: &Rc<RefCell<Self>>, ui: &AppWindow, envelope: PendingApprovalEnvelope) {
        let mut this = queue.borrow_mut();
        this.main_window = Some(ui.as_weak());
        if envelope.respond.is_closed() || this.pending.len() >= 15 {
            return;
        }
        this.prune_closed();
        if this.active.is_none() {
            let dialog = this.ensure_dialog(queue, ui);
            if let Some(dialog) = dialog {
                present_approval_dialog(&dialog, &envelope.request);
                show_and_focus_approval_dialog(&dialog);
            }
            this.active = Some(envelope);
        } else {
            this.pending.push_back(envelope);
        }
    }

    /// Returns `true` if an approval request is currently active.
    #[must_use]
    pub const fn has_active(&self) -> bool {
        self.active.is_some()
    }

    /// Removes any timed-out or cancelled requests and advances/hides the dialog.
    pub fn prune_closed(&mut self) {
        self.pending
            .retain(|envelope| !envelope.respond.is_closed());
        if self
            .active
            .as_ref()
            .is_some_and(|active| active.respond.is_closed())
        {
            self.active = None;
            self.advance();
        }
    }

    fn ensure_dialog(
        &mut self,
        queue: &Rc<RefCell<Self>>,
        ui: &AppWindow,
    ) -> Option<BrowserApprovalDialog> {
        if let Some(existing) = &self.dialog {
            existing.set_dark(ui.get_dark());
            return Some(existing.clone_strong());
        }
        let Ok(dialog) = BrowserApprovalDialog::new() else {
            return None;
        };
        dialog.set_dark(ui.get_dark());
        crate::track_idle_activity(dialog.window());
        {
            let q = Rc::clone(queue);
            dialog.on_approve(move || {
                q.borrow_mut().approve_active();
            });
        }
        {
            let q = Rc::clone(queue);
            dialog.on_deny(move || {
                q.borrow_mut().deny_active();
            });
        }
        {
            let q = Rc::clone(queue);
            dialog.window().on_close_requested(move || {
                q.borrow_mut().deny_active();
                slint::CloseRequestResponse::HideWindow
            });
        }
        let handle = dialog.clone_strong();
        self.dialog = Some(dialog);
        Some(handle)
    }

    /// Approves the currently displayed request and advances to the next queued request if any.
    pub fn approve_active(&mut self) {
        if let Some(envelope) = self.active.take() {
            let decision = match &envelope.request {
                ApprovalRequest::Associate { .. } => {
                    let name = self
                        .dialog
                        .as_ref()
                        .map(|d| d.get_approval_name().to_string());
                    ApprovalDecision::Approved {
                        association_name: name,
                    }
                }
                ApprovalRequest::PasskeyGet { candidates, .. } => {
                    let selected_idx = self
                        .dialog
                        .as_ref()
                        .and_then(|d| usize::try_from(d.get_approval_selected()).ok())
                        .unwrap_or(0);
                    candidates
                        .get(selected_idx)
                        .or_else(|| candidates.first())
                        .map_or(ApprovalDecision::Denied, |c| {
                            ApprovalDecision::ApprovedPasskey {
                                entry_uuid: c.entry_uuid,
                            }
                        })
                }
                ApprovalRequest::PasskeyRegister { destinations, .. } => {
                    match self
                        .dialog
                        .as_ref()
                        .and_then(|d| usize::try_from(d.get_approval_selected()).ok())
                    {
                        Some(0) => ApprovalDecision::Approved {
                            association_name: None,
                        },
                        Some(i) => destinations
                            .get(i - 1)
                            .map_or(ApprovalDecision::Denied, |d| {
                                ApprovalDecision::ApprovedPasskey {
                                    entry_uuid: d.entry_uuid,
                                }
                            }),
                        None => ApprovalDecision::Denied,
                    }
                }
                ApprovalRequest::GetLogins { .. } | ApprovalRequest::SetLogin { .. } => {
                    ApprovalDecision::Approved {
                        association_name: None,
                    }
                }
            };
            let _ = envelope.respond.send(decision);
        }
        self.advance();
    }

    /// Denies the currently displayed request and advances to the next queued request if any.
    pub fn deny_active(&mut self) {
        if let Some(envelope) = self.active.take() {
            let _ = envelope.respond.send(ApprovalDecision::Denied);
        }
        self.advance();
    }

    /// Denies all active and queued approval requests (e.g., when the vault locks).
    pub fn deny_all(&mut self) {
        if let Some(envelope) = self.active.take() {
            let _ = envelope.respond.send(ApprovalDecision::Denied);
        }
        while let Some(envelope) = self.pending.pop_front() {
            let _ = envelope.respond.send(ApprovalDecision::Denied);
        }
        if let Some(dialog) = &self.dialog {
            clear_approval_dialog(dialog);
            let _ = dialog.hide();
        }
        self.hide_macos_app_if_main_hidden();
    }

    fn advance(&mut self) {
        while let Some(next) = self.pending.pop_front() {
            if next.respond.is_closed() {
                continue;
            }
            if let Some(dialog) = &self.dialog {
                present_approval_dialog(dialog, &next.request);
                show_and_focus_approval_dialog(dialog);
            }
            self.active = Some(next);
            return;
        }
        if let Some(dialog) = &self.dialog {
            clear_approval_dialog(dialog);
            let _ = dialog.hide();
        }
        self.hide_macos_app_if_main_hidden();
    }

    fn hide_macos_app_if_main_hidden(&self) {
        if self
            .main_window
            .as_ref()
            .and_then(slint::Weak::upgrade)
            .is_some_and(|ui| !ui.window().is_visible())
        {
            crate::hide_macos_app_for_background();
        }
    }
}

fn show_and_focus_approval_dialog(dialog: &BrowserApprovalDialog) {
    mykeepass_platform_desktop::activate_macos_app();
    let _ = dialog.show();
    let _ = dialog.window().with_winit_window(|window| {
        window.set_visible(true);
        window.set_minimized(false);
        window.focus_window();
    });
    let weak = dialog.as_weak();
    slint::Timer::single_shot(std::time::Duration::from_millis(60), move || {
        if let Some(dialog) = weak.upgrade() {
            let _ = dialog.window().with_winit_window(|window| {
                window.focus_window();
            });
        }
    });
}

/// Populates the native [`BrowserApprovalDialog`] for `request`.
#[allow(clippy::too_many_lines)]
pub fn present_approval_dialog(dialog: &BrowserApprovalDialog, request: &ApprovalRequest) {
    dialog.set_approval_selected(0);
    match request {
        ApprovalRequest::Associate { suggested_name, .. } => {
            dialog.set_approval_title("Connect Browser Extension".into());
            dialog.set_approval_detail(
                "A browser extension wants to connect to this vault. Choose a name for this \
                 connection to approve."
                    .into(),
            );
            dialog.set_approval_show_name(true);
            dialog.set_approval_name(suggested_name.clone().into());
            dialog.set_approval_options_selectable(false);
            dialog.set_approval_approve_label("Approve".into());
            dialog.set_approval_deny_label("Ignore".into());
            dialog
                .set_approval_options(Rc::new(VecModel::<BrowserApprovalOption>::default()).into());
        }
        ApprovalRequest::GetLogins {
            url,
            submit_url,
            match_count,
            entries,
        } => {
            dialog.set_approval_title("Browser Login Request".into());
            let site = display_site_for_url(url);
            let submit_site = submit_url
                .as_deref()
                .map(display_site_for_url)
                .filter(|dest| !dest.eq_ignore_ascii_case(&site));
            let noun = if *match_count == 1 {
                "1 login".to_owned()
            } else {
                format!("{match_count} logins")
            };
            let detail = match submit_site {
                Some(dest) => format!("Share {noun} with {site} (submitting to {dest})?"),
                None => format!("Share {noun} with {site}?"),
            };
            dialog.set_approval_detail(detail.into());
            dialog.set_approval_show_name(false);
            dialog.set_approval_name("".into());
            dialog.set_approval_options_selectable(false);
            dialog.set_approval_approve_label("Share".into());
            dialog.set_approval_deny_label("Deny".into());
            let opts: Vec<BrowserApprovalOption> = entries
                .iter()
                .map(|entry| {
                    let title = entry.title.trim();
                    let username = entry.username.trim();
                    let (label, sublabel) = match (title.is_empty(), username.is_empty()) {
                        (false, false) if !title.eq_ignore_ascii_case(username) => {
                            (title.to_owned(), username.to_owned())
                        }
                        (false, _) => (title.to_owned(), String::new()),
                        (true, false) => (username.to_owned(), String::new()),
                        (true, true) => ("Untitled login".to_owned(), String::new()),
                    };
                    BrowserApprovalOption {
                        id: "".into(),
                        label: label.into(),
                        sublabel: sublabel.into(),
                    }
                })
                .collect();
            dialog.set_approval_options(Rc::new(VecModel::from(opts)).into());
        }
        ApprovalRequest::SetLogin {
            url,
            username,
            is_update,
        } => {
            let verb = if *is_update { "Update" } else { "Save" };
            let site = display_site_for_url(url);
            dialog.set_approval_title(format!("{verb} Login").into());
            let detail = if username.trim().is_empty() {
                format!("{verb} login for {site}?")
            } else {
                format!("{verb} login for '{username}' on {site}?")
            };
            dialog.set_approval_detail(detail.into());
            dialog.set_approval_show_name(false);
            dialog.set_approval_name("".into());
            dialog.set_approval_options_selectable(false);
            dialog.set_approval_approve_label(verb.into());
            dialog.set_approval_deny_label("Ignore".into());
            dialog
                .set_approval_options(Rc::new(VecModel::<BrowserApprovalOption>::default()).into());
        }
        ApprovalRequest::PasskeyRegister {
            destinations,
            origin,
            rp_id,
            username,
        } => {
            dialog.set_approval_title("Create Passkey".into());
            let origin_site = display_site_for_url(origin);
            let detail = if origin_site.eq_ignore_ascii_case(rp_id) {
                format!("Create and save a passkey for '{username}' on {rp_id}?")
            } else {
                format!(
                    "Create and save a passkey for '{username}' on {rp_id} (via {origin_site})?"
                )
            };
            dialog.set_approval_detail(detail.into());
            dialog.set_approval_show_name(false);
            dialog.set_approval_name("".into());
            dialog.set_approval_options_selectable(true);
            dialog.set_approval_approve_label("Create Passkey".into());
            dialog.set_approval_deny_label("Cancel".into());
            let destinations = Arc::clone(destinations);
            let options = (destinations.len() + 1).map(move |index| {
                if let Ok(index) = usize::try_from(index - 1)
                    && let Some(d) = destinations.get(index)
                {
                    BrowserApprovalOption {
                        id: d.entry_uuid.to_string().into(),
                        label: d.title.as_str().into(),
                        sublabel: d.detail.as_str().into(),
                    }
                } else {
                    BrowserApprovalOption {
                        label: "Create a new entry".into(),
                        sublabel: if destinations.is_empty() {
                            "No eligible existing entries in this vault"
                        } else {
                            "Only entries without a passkey are available below"
                        }
                        .into(),
                        ..Default::default()
                    }
                }
            });
            dialog.set_approval_options(Rc::new(options).into());
        }
        ApprovalRequest::PasskeyGet {
            origin,
            rp_id,
            candidates,
        } => {
            dialog.set_approval_title("Sign In with Passkey".into());
            let origin_site = display_site_for_url(origin);
            let detail = if origin_site.eq_ignore_ascii_case(rp_id) {
                format!("Choose a passkey to sign in to {rp_id}:")
            } else {
                format!("Choose a passkey to sign in to {rp_id} (via {origin_site}):")
            };
            dialog.set_approval_detail(detail.into());
            dialog.set_approval_show_name(false);
            dialog.set_approval_name("".into());
            dialog.set_approval_options_selectable(true);
            dialog.set_approval_approve_label("Sign In".into());
            dialog.set_approval_deny_label("Cancel".into());
            let opts: Vec<BrowserApprovalOption> = candidates
                .iter()
                .map(|c| {
                    let username = c.username.trim();
                    let title = c.title.trim();
                    let (label, sublabel) = if username.is_empty() {
                        (title.to_owned(), c.relying_party.clone())
                    } else if title.is_empty() || title.eq_ignore_ascii_case(username) {
                        (username.to_owned(), c.relying_party.clone())
                    } else {
                        (username.to_owned(), title.to_owned())
                    };
                    BrowserApprovalOption {
                        id: c.entry_uuid.to_string().into(),
                        label: label.into(),
                        sublabel: sublabel.into(),
                    }
                })
                .collect();
            dialog.set_approval_options(Rc::new(VecModel::from(opts)).into());
        }
    }
}

/// Clears all fields on the native [`BrowserApprovalDialog`].
pub fn clear_approval_dialog(dialog: &BrowserApprovalDialog) {
    dialog.set_approval_title("".into());
    dialog.set_approval_detail("".into());
    dialog.set_approval_show_name(false);
    dialog.set_approval_name("".into());
    dialog.set_approval_options_selectable(true);
    dialog.set_approval_approve_label("Approve".into());
    dialog.set_approval_deny_label("Cancel".into());
    dialog.set_approval_selected(0);
    dialog.set_approval_options(Rc::new(VecModel::<BrowserApprovalOption>::default()).into());
}

/// Helper for tests verifying candidate selection UUID parsing.
#[must_use]
pub fn selected_candidate_uuid(
    candidates: &[mykeepass_browser::PasskeyCandidate],
    idx: i32,
) -> Option<Uuid> {
    let i = usize::try_from(idx).ok()?;
    candidates.get(i).map(|c| c.entry_uuid)
}
