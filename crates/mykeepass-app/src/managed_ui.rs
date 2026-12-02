//! Managed vault UI transitions. Filesystem operations are always dispatched.
use super::{
    Arc, BackupStore, Message, MyKeePassApp, NoticeLevel, PathBuf, SecretString, Task, UnlockMode,
    Uuid,
};
use mykeepass_core::managed::{ManagedVault, ManagedVaultStore, StorageBinding};
use mykeepass_sync::managed::ManagedSync;

/// Cached registry presentation; never inspect disk from a view.
#[derive(Debug, Clone)]
pub struct RegistryEntry {
    /// Registration metadata, without credentials.
    pub record: ManagedVault,
    /// Publication has not been acknowledged for the current private copy.
    pub pending: bool,
    /// The private copy needs explicit recovery.
    pub missing: bool,
}

/// Onboarding screens share one form draft while advancing in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnboardingStep {
    /// Select a registration or create/open flow.
    Chooser,
    /// Select the provider and location.
    Storage,
    /// Enter vault credentials after selecting storage.
    Credentials,
}

/// Managed onboarding and active-vault state.
pub struct ManagedState {
    /// Registry presentation.
    pub entries: Vec<RegistryEntry>,
    pub(super) registry_generation: u64,
    /// Candidate user-visible storage location (never the private path).
    pub storage_path: String,
    /// Accepted storage change generation.
    pub changing: Option<u64>,
    pub(super) storage_cancel: Option<tokio::sync::watch::Sender<bool>>,
    /// Current onboarding screen.
    pub step: OnboardingStep,
    /// WebDAV selected instead of a local file.
    pub webdav: bool,
    /// Selected registration on the unlock screen.
    pub selected: Option<ManagedVault>,
    /// Active private copy and durable publication context.
    pub active: Option<ManagedSync>,
    /// Explicit missing-copy recovery requested.
    pub recover: bool,
    /// Registration awaiting removal confirmation.
    pub remove_confirmation: Option<String>,
    /// Registration currently being removed by the worker.
    pub removing: Option<String>,
    pub(super) cancelled: Option<Arc<std::sync::atomic::AtomicBool>>,
}
impl ManagedState {
    /// Whether the vault chooser is visible.
    #[must_use]
    pub const fn choosing(&self) -> bool {
        matches!(self.step, OnboardingStep::Chooser)
    }
    /// Whether onboarding is collecting credentials.
    #[must_use]
    pub const fn credentials(&self) -> bool {
        matches!(self.step, OnboardingStep::Credentials)
    }
}
impl Default for ManagedState {
    fn default() -> Self {
        Self {
            storage_path: String::new(),
            changing: None,
            storage_cancel: None,
            entries: Vec::new(),
            registry_generation: 0,
            step: OnboardingStep::Chooser,
            webdav: false,
            selected: None,
            active: None,
            recover: false,
            remove_confirmation: None,
            removing: None,
            cancelled: None,
        }
    }
}

impl MyKeePassApp {
    pub(super) fn load_registry(&mut self) -> Task<Message> {
        self.managed.registry_generation = self.managed.registry_generation.wrapping_add(1);
        let generation = self.managed.registry_generation;
        let root = self.paths.managed_dir.clone();
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    let store = ManagedVaultStore::open(root).map_err(|e| e.to_string())?;
                    store
                        .list()
                        .map_err(|e| e.to_string())?
                        .into_iter()
                        .map(|record| {
                            let path = store.working_path(&record.id).map_err(|e| e.to_string())?;
                            let missing = !path.is_file();
                            let pending =
                                missing || store.pending(&record).map_err(|e| e.to_string())?;
                            Ok(RegistryEntry {
                                record,
                                pending,
                                missing,
                            })
                        })
                        .collect::<Result<Vec<_>, String>>()
                })
                .await
                .map_err(|e| e.to_string())?
            },
            move |result| Message::RegistryLoaded(generation, result),
        )
    }

    pub(super) fn complete_registry(
        &mut self,
        generation: u64,
        result: Result<Vec<RegistryEntry>, String>,
    ) -> Task<Message> {
        if self.quit_requested || generation != self.managed.registry_generation {
            return Task::none();
        }
        match result {
            Ok(entries) => {
                if let Some(active) = &mut self.managed.active
                    && let Some(entry) = entries
                        .iter()
                        .find(|entry| entry.record.id == active.record.id)
                {
                    active.record.clone_from(&entry.record);
                }
                self.managed.entries = entries;
                if !self.startup.loaded && !self.unlock.vault_path_input.is_empty() {
                    self.managed.step = OnboardingStep::Storage;
                }
                self.startup.loaded = true;
                self.startup.error = None;
            }
            Err(error) => {
                if self.startup.loaded {
                    self.unlock.error = Some(error);
                } else {
                    self.startup.error = Some(error);
                }
            }
        }
        Task::none()
    }

    pub(super) fn select_managed(&mut self, id: &str) -> Task<Message> {
        if self.managed.removing.is_some()
            || self.vault_lock_pending
            || self.unlock_pending()
            || self.is_unlocked()
        {
            return Task::none();
        }
        let Some(entry) = self
            .managed
            .entries
            .iter()
            .find(|entry| entry.record.id == id)
        else {
            return Task::none();
        };
        let record = entry.record.clone();
        self.managed.step = OnboardingStep::Storage;
        self.managed.recover = false;
        self.unlock.mode = UnlockMode::Unlock;
        self.unlock.clear_secrets();
        self.unlock.keyfile_path_input.clear();
        self.unlock.new_vault_name.clone_from(&record.name);
        // The path is used only as the biometric identity, never displayed.
        self.unlock.vault_path_input = self
            .paths
            .managed_dir
            .join(&record.id)
            .join("working.kdbx")
            .display()
            .to_string();
        let _ = crate::managed_job::restore_config(&record.storage, &mut self.config);
        self.settings_modal = super::SettingsModalState::from_config(&self.config, false);
        self.managed.storage_path = match &record.storage {
            StorageBinding::LocalFile(path) => path.display().to_string(),
            StorageBinding::WebDav { .. } => String::new(),
        };
        self.settings_modal_generation = self.settings_modal_generation.wrapping_add(1);
        self.managed.webdav = matches!(record.storage, StorageBinding::WebDav { .. });
        self.managed.selected = Some(record);
        self.unlock.error = None;
        Task::none()
    }

    pub(super) fn show_vault_chooser(&mut self) -> Task<Message> {
        if self.is_unlocked() || self.vault_lock_pending {
            return Task::none();
        }
        if let Some(cancelled) = self.managed.cancelled.take() {
            cancelled.store(true, std::sync::atomic::Ordering::Release);
        }
        self.unlock_operation = None;
        self.settings_modal_generation = self.settings_modal_generation.wrapping_add(1);
        self.managed.step = OnboardingStep::Chooser;
        self.managed.selected = None;
        self.managed.recover = false;
        self.managed.remove_confirmation = None;
        self.unlock.clear_secrets();
        self.settings_modal.clear_secrets();
        self.unlock.vault_path_input.clear();
        self.unlock.error = None;
        self.load_registry()
    }

    pub(super) fn remove_managed(&mut self) -> Task<Message> {
        if self.managed.removing.is_some()
            || self.is_unlocked()
            || self.vault_lock_pending
            || self.unlock_pending()
        {
            return Task::none();
        }
        let Some(id) = self.managed.remove_confirmation.clone() else {
            return Task::none();
        };
        self.managed.removing = Some(id.clone());
        self.managed.registry_generation = self.managed.registry_generation.wrapping_add(1);
        let root = self.paths.managed_dir.clone();
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    ManagedVaultStore::open(root)
                        .and_then(|store| store.remove(&id))
                        .map_err(|e| e.to_string())?;
                    Ok(id)
                })
                .await
                .map_err(|e| e.to_string())?
            },
            Message::ManagedRemoved,
        )
    }

    pub(super) fn discard_opened(opened: crate::vault_job::UnlockedVault) {
        if opened.new_registration
            && let Some(context) = opened.managed
        {
            std::thread::spawn(move || {
                let _ = context.store.remove(&context.record.id);
            });
        }
    }
}

impl MyKeePassApp {
    pub(super) fn prepare_storage_form(&mut self) {
        if let Some(context) = &self.managed.active {
            match &context.record.storage {
                StorageBinding::LocalFile(path) => {
                    self.managed.webdav = false;
                    self.managed.storage_path = path.display().to_string();
                }
                StorageBinding::WebDav { .. } => {
                    self.managed.webdav = true;
                    self.managed.storage_path.clear();
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn change_storage(&mut self) -> Task<Message> {
        if self.settings_saving.is_some() || !self.is_unlocked() {
            return Task::none();
        }
        let Some(mut context) = self.managed.active.clone() else {
            return Task::none();
        };
        if !self.managed.webdav && self.managed.storage_path.trim().is_empty() {
            self.settings_modal.test_result = Some((false, "Choose a local storage file".into()));
            return Task::none();
        }
        let mut config = self.config_from_modal();
        config.webdav.enabled = self.managed.webdav;
        // Keep the old credential binding usable if a destination change fails.
        // Reuse saved credentials only when repairing the same WebDAV resource.
        let same_webdav = matches!(&context.record.storage, StorageBinding::WebDav { base_url, resource, .. }
            if base_url == &config.webdav.base_url && resource == &config.webdav.remote_path);
        if self.managed.webdav && !same_webdav {
            config.webdav.credential_key = format!("webdav:{}", Uuid::new_v4());
        }
        let candidate = match crate::managed_job::binding(
            &config,
            self.managed.webdav,
            PathBuf::from(self.managed.storage_path.trim()),
        ) {
            Ok(binding) => binding,
            Err(error) => {
                self.settings_modal.test_result = Some((false, error));
                return Task::none();
            }
        };
        context.record.storage = candidate.clone();
        context.record.acknowledged_digest = None;
        context.record.last_success = None;
        context.record.storage_revision = None;
        let input = SecretString::from(self.settings_modal.secret_input.as_str().to_owned());
        let prepared = self
            .settings_worker
            .submit(move |_, secrets, _| crate::managed_job::provider(&candidate, secrets, &input));
        self.settings_generation = self.settings_generation.wrapping_add(1);
        let generation = self.settings_generation;
        self.settings_saving = Some(generation);
        self.managed.changing = Some(generation);
        let vault = self.vault.clone();
        let previous = self.sync_handle.take();
        let backup: Arc<dyn BackupStore> = self.backup_store.clone();
        self.sync_generation = self.sync_generation.wrapping_add(1);
        self.sync_prepare_requested = false;
        let (finished, completion) = tokio::sync::watch::channel(None);
        self.settings_finished = Some(completion);
        let (cancel, mut cancelled) = tokio::sync::watch::channel(false);
        self.managed.storage_cancel = Some(cancel);
        Task::perform(
            async move {
                let operation = async {
                    if let Some(previous) = previous {
                        previous.pause_and_wait().await;
                    }
                    let (provider, path) = prepared.await?;
                    // An absent destination may be created only for this explicit change.
                    context.record.initial_publication = provider
                        .stat(&path)
                        .await
                        .map_err(|e| e.to_string())?
                        .is_none();
                    context
                        .reconcile(
                            &vault,
                            provider.as_ref(),
                            &path,
                            &mut mykeepass_sync::SyncSessionState::default(),
                            Some(backup),
                            mykeepass_sync::SyncCycleOptions::default(),
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    let reloaded = tokio::task::spawn_blocking(move || {
                        let record = context
                            .store
                            .list()
                            .map_err(|e| e.to_string())?
                            .into_iter()
                            .find(|r| r.id == context.record.id)
                            .ok_or("Registration missing")?;
                        if record.storage != context.record.storage {
                            return Err::<ManagedSync, String>(
                                "Vault changed or locked before storage could be switched; retry"
                                    .into(),
                            );
                        }
                        Ok(ManagedSync {
                            store: context.store,
                            record,
                        })
                    })
                    .await
                    .map_err(|e| e.to_string())??;
                    Ok(reloaded)
                };
                let result = tokio::select! {
                    result = operation => result,
                    _ = cancelled.changed() => Err("Storage change cancelled; private changes are saved on this device".into()),
                };
                let barrier = if *cancelled.borrow() {
                    Ok(())
                } else {
                    result.as_ref().map(|_| ()).map_err(Clone::clone)
                };
                let _ = finished.send(Some(barrier));
                result
            },
            move |result| Message::StorageChanged(generation, result),
        )
    }

    pub(super) fn complete_storage_change(
        &mut self,
        generation: u64,
        result: Result<ManagedSync, String>,
    ) -> Task<Message> {
        if self.managed.changing != Some(generation) {
            return Task::none();
        }
        self.managed.changing = None;
        self.managed.storage_cancel = None;
        self.settings_saving = None;
        self.settings_finished = None;
        if self.settings_generation != generation {
            return self.load_registry();
        }
        let succeeded = result.is_ok();
        match result {
            Ok(context) => {
                if self.is_unlocked() {
                    let _ = crate::managed_job::restore_config(
                        &context.record.storage,
                        &mut self.config,
                    );
                    self.managed.selected = Some(context.record.clone());
                    self.managed.active = Some(context);
                    self.settings_modal.clear_secrets();
                    self.active_modal = None;
                    self.set_notice(NoticeLevel::Success, "Storage updated and synchronized");
                }
            }
            Err(error) => {
                self.settings_modal.test_result = Some((false, error.clone()));
                self.sync_snapshot.last_error = Some(error.clone());
                self.sync_snapshot.pending_local_changes = true;
                self.set_notice(NoticeLevel::Error, error);
            }
        }
        if succeeded && self.is_unlocked() {
            self.restart_sync_orchestrator_if_enabled();
        }
        self.load_registry()
    }
}
