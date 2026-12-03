//! Non-blocking Slint UI integration for browser Native Messaging manifests and
//! explicit pairing/credential/passkey approval dialogs.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::rc::Rc;

use mykeepass_browser::{
    ApprovalDecision, ApprovalRequest, BrowserKind, BrowserManifestStatus, ManifestInstaller,
    ManifestState, PendingApprovalEnvelope,
};
use mykeepass_desktop_config::AppPaths;
use mykeepass_slint_view::{
    AppWindow, BrowserApprovalDialog, BrowserApprovalOption, BrowserManifestRow, SettingsDialog,
};
use slint::{ComponentHandle as _, VecModel};
use uuid::Uuid;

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
                    format!(
                        "Installed MyKeePass manifest for {}.",
                        browser.display_name()
                    )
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
}

impl BrowserApprovalQueue {
    /// Enqueues an incoming browser approval request and displays it in a native dialog if idle.
    pub fn enqueue(queue: &Rc<RefCell<Self>>, ui: &AppWindow, envelope: PendingApprovalEnvelope) {
        let mut this = queue.borrow_mut();
        if this.active.is_none() {
            let dialog = this.ensure_dialog(queue, ui);
            if let Some(dialog) = dialog {
                present_approval_dialog(&dialog, &envelope.request);
                let _ = dialog.show();
            }
            this.active = Some(envelope);
        } else {
            this.pending.push_back(envelope);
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
                ApprovalRequest::GetLogins { .. }
                | ApprovalRequest::SetLogin { .. }
                | ApprovalRequest::PasskeyRegister { .. } => ApprovalDecision::Approved {
                    association_name: None,
                },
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
    }

    fn advance(&mut self) {
        if let Some(next) = self.pending.pop_front() {
            if let Some(dialog) = &self.dialog {
                present_approval_dialog(dialog, &next.request);
                let _ = dialog.show();
            }
            self.active = Some(next);
        } else if let Some(dialog) = &self.dialog {
            clear_approval_dialog(dialog);
            let _ = dialog.hide();
        }
    }
}

/// Populates the native [`BrowserApprovalDialog`] for `request`.
pub fn present_approval_dialog(dialog: &BrowserApprovalDialog, request: &ApprovalRequest) {
    dialog.set_approval_selected(0);
    match request {
        ApprovalRequest::Associate {
            client_id,
            suggested_name,
        } => {
            dialog.set_approval_title("Browser Pairing Request".into());
            dialog.set_approval_detail(
                format!(
                    "A browser extension (client {client_id}) wants to pair with this vault. \
                     Approve to store the association in this vault."
                )
                .into(),
            );
            dialog.set_approval_show_name(true);
            dialog.set_approval_name(suggested_name.clone().into());
            dialog
                .set_approval_options(Rc::new(VecModel::<BrowserApprovalOption>::default()).into());
        }
        ApprovalRequest::GetLogins { url, match_count } => {
            dialog.set_approval_title("Browser Credential Access".into());
            dialog.set_approval_detail(
                format!(
                    "Allow the paired browser extension to access {match_count} matching login(s) for {url}?"
                )
                .into(),
            );
            dialog.set_approval_show_name(false);
            dialog.set_approval_name("".into());
            dialog
                .set_approval_options(Rc::new(VecModel::<BrowserApprovalOption>::default()).into());
        }
        ApprovalRequest::SetLogin {
            url,
            username,
            is_update,
        } => {
            let verb = if *is_update { "Update" } else { "Save" };
            dialog.set_approval_title(format!("{verb} Login from Browser").into());
            dialog.set_approval_detail(
                format!("{verb} credentials for '{username}' on {url} in this vault?").into(),
            );
            dialog.set_approval_show_name(false);
            dialog.set_approval_name("".into());
            dialog
                .set_approval_options(Rc::new(VecModel::<BrowserApprovalOption>::default()).into());
        }
        ApprovalRequest::PasskeyRegister {
            origin,
            rp_id,
            username,
        } => {
            dialog.set_approval_title("Create New Passkey".into());
            dialog.set_approval_detail(
                format!(
                    "Create and save a WebAuthn passkey for '{username}' on {rp_id} (origin: {origin})?"
                )
                .into(),
            );
            dialog.set_approval_show_name(false);
            dialog.set_approval_name("".into());
            dialog
                .set_approval_options(Rc::new(VecModel::<BrowserApprovalOption>::default()).into());
        }
        ApprovalRequest::PasskeyGet {
            origin,
            rp_id,
            candidates,
        } => {
            dialog.set_approval_title("Sign In with Passkey".into());
            dialog.set_approval_detail(
                format!("Select a passkey to sign in to {rp_id} (origin: {origin}):").into(),
            );
            dialog.set_approval_show_name(false);
            dialog.set_approval_name("".into());
            let opts: Vec<BrowserApprovalOption> = candidates
                .iter()
                .map(|c| BrowserApprovalOption {
                    id: c.entry_uuid.to_string().into(),
                    label: format!("{} · {}", c.username, c.title).into(),
                    sublabel: format!("RP: {}", c.relying_party).into(),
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
