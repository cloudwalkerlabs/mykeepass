//! Single-owner async application controller with typed Rust commands and events.
//!
//! All blocking vault, KDF, filesystem, provider, and projection work runs on
//! the controller's owned Tokio runtime / blocking pool. UI callbacks submit
//! non-blocking commands and receive small, epoch-guarded events.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use mykeepass_core::managed::{ManagedVault, ManagedVaultStore, StorageBinding};
use mykeepass_core::{
    BackupStore, LocalBackupStore, MasterCredentials, SecretStore, VaultService, VaultWorker,
};
use mykeepass_desktop_config::{AppConfig, AppPaths, ThemePreference};
use mykeepass_kdbx::{DatabaseConfig, KeyFile};
use mykeepass_sync::managed::ManagedSync;
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use uuid::Uuid;

use crate::projection::{EntryFilter, ProjectionCache, ProjectionRequest, WorkspacePage};
use crate::provider::{StorageDestination, build_storage_binding, prepare_storage_provider};

/// Maximum registry rows delivered in one startup page.
pub const REGISTRY_PAGE_SIZE: usize = 200;

/// Non-secret summary of one registered managed vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryVaultSummary {
    /// Stable managed vault ID.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Human-readable storage provider label.
    pub provider_label: String,
    /// Whether this vault uses WebDAV storage.
    pub is_webdav: bool,
    /// Whether the private offline working copy currently exists on disk.
    pub offline_copy_present: bool,
    /// Whether there are unacknowledged/pending local changes.
    pub has_pending_changes: bool,
}

/// Non-secret startup projection built on a worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupSnapshot {
    /// Configured dark theme preference.
    pub dark: bool,
    /// Zero-based registry page, clamped after removals.
    pub page: i32,
    /// Total registry pages (at least 1).
    pub pages: i32,
    /// Bounded slice of registered managed vaults.
    pub vaults: Vec<RegistryVaultSummary>,
}

/// Summary returned when a managed vault is opened or created.
#[derive(Debug, Clone)]
pub struct OpenedVaultSummary {
    /// Managed vault ID.
    pub vault_id: String,
    /// Managed vault display name.
    pub vault_name: String,
    /// Storage provider label.
    pub provider_label: String,
    /// Whether this operation created a new registry entry.
    pub new_registration: bool,
    /// Human-readable status notice.
    pub notice: String,
    /// Initial bounded workspace page.
    pub workspace: WorkspacePage,
}

/// Typed Rust commands submitted by the UI or tests.
#[derive(Debug)]
pub enum AppCommand {
    /// Load configuration and a bounded page of the managed vault registry.
    LoadStartup {
        /// Zero-based registry page.
        page: i32,
    },
    /// Create a brand-new managed KDBX 4.1 vault and bind it to `destination`.
    CreateManagedVault {
        /// Display name for the new vault.
        name: String,
        /// Local file or WebDAV destination.
        destination: StorageDestination,
        /// Master password.
        password: SecretString,
        /// Optional keyfile path.
        keyfile: Option<PathBuf>,
        /// Optional WebDAV password/token.
        webdav_secret: SecretString,
    },
    /// Open an existing external vault from `destination` and register a private copy.
    OpenManagedVault {
        /// Local file or WebDAV destination.
        destination: StorageDestination,
        /// Master password.
        password: SecretString,
        /// Optional keyfile path.
        keyfile: Option<PathBuf>,
        /// Optional WebDAV password/token.
        webdav_secret: SecretString,
    },
    /// Unlock a previously registered managed vault from its private offline copy.
    UnlockRegisteredVault {
        /// Managed vault ID.
        vault_id: String,
        /// Master password.
        password: SecretString,
        /// Optional keyfile path.
        keyfile: Option<PathBuf>,
        /// Optional WebDAV password/token (used only when `recover` is `true`).
        webdav_secret: SecretString,
        /// Whether to recover a missing private copy from configured storage.
        recover: bool,
    },
    /// Project the unlocked workspace for a new group, filter, search query, page, or selection.
    QueryWorkspace {
        /// Optional group filter.
        group: Option<Uuid>,
        /// Selected entry UUID.
        selected: Option<Uuid>,
        /// Search query string.
        query: String,
        /// Quick filter.
        filter: EntryFilter,
        /// Zero-based page index.
        page: usize,
    },
    /// Lock the active vault (or cancel an in-flight unlock) and drop decrypted state.
    LockVault,
}

/// Typed Rust events delivered from the controller to the UI or test harness.
#[derive(Debug)]
pub enum AppEvent {
    /// Startup config & registry page loaded (or failed).
    StartupLoaded {
        /// Operation ID.
        op_id: u64,
        /// Loaded snapshot or user-facing error.
        result: Result<StartupSnapshot, String>,
    },
    /// A managed vault create/open/unlock completed (or failed).
    VaultOpened {
        /// Session epoch at the time the request was admitted.
        epoch: u64,
        /// Operation ID.
        op_id: u64,
        /// Opened summary or user-facing error.
        result: Result<OpenedVaultSummary, String>,
    },
    /// A workspace search/filter/selection projection completed.
    WorkspaceProjected {
        /// Session epoch at the time the query was admitted.
        epoch: u64,
        /// Operation ID.
        op_id: u64,
        /// Bounded workspace page.
        page: WorkspacePage,
    },
    /// The vault was locked and decrypted data was dropped on the worker.
    VaultLocked {
        /// New session epoch after locking.
        epoch: u64,
        /// Optional error if a pending write failed during lock.
        result: Result<String, String>,
    },
}

/// Configuration for constructing an [`AppController`].
pub struct ControllerConfig {
    /// Resolved isolated or user application paths.
    pub paths: AppPaths,
    /// Injected secret store (OS Keychain in production; isolated store in tests).
    pub secret_store: Arc<dyn SecretStore>,
    /// Optional backup store override (defaults to [`LocalBackupStore`] under `paths.backups_dir`).
    pub backup_store: Option<Arc<dyn BackupStore>>,
    /// Use fast Argon2id parameters when creating vaults (tests only; defaults to `false`).
    pub use_fast_test_kdf: bool,
}

impl ControllerConfig {
    /// Constructs a production-default config for `paths` and `secret_store`.
    #[must_use]
    pub fn new(paths: AppPaths, secret_store: Arc<dyn SecretStore>) -> Self {
        Self {
            paths,
            secret_store,
            backup_store: None,
            use_fast_test_kdf: false,
        }
    }
}

/// Callback invoked whenever the controller emits an [`AppEvent`].
pub type EventCallback = Arc<dyn Fn(AppEvent) + Send + Sync>;

struct ActiveSession {
    vault: Arc<AsyncMutex<VaultService>>,
    cache: Arc<StdMutex<ProjectionCache>>,
    _managed: ManagedSync,
    _vault_id: String,
}

/// Owns a staged unregistered vault directory until onboarding succeeds.
struct StagingGuard {
    store: ManagedVaultStore,
    id: String,
    retain: bool,
    staged_file: Option<PathBuf>,
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        let store = self.store.clone();
        let id = self.id.clone();
        let remove_dir = !self.retain;
        let staged_file = self.staged_file.take();
        std::thread::spawn(move || {
            if let Some(path) = staged_file {
                let _ = std::fs::remove_file(path);
            }
            if remove_dir {
                let _ = store.remove(&id);
            }
        });
    }
}

/// Single-owner async application controller.
pub struct AppController {
    runtime: Option<tokio::runtime::Runtime>,
    paths: AppPaths,
    secret_store: Arc<dyn SecretStore>,
    backup_store: Arc<dyn BackupStore>,
    use_fast_test_kdf: bool,
    session_epoch: Arc<AtomicU64>,
    next_op_id: Arc<AtomicU64>,
    unlock_in_flight: Arc<AtomicBool>,
    unlock_cancelled: Arc<AtomicBool>,
    active_session: Arc<StdMutex<Option<ActiveSession>>>,
    sink: EventCallback,
}

impl Drop for AppController {
    fn drop(&mut self) {
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_background();
        }
    }
}

impl AppController {
    /// Creates a new controller with a dedicated multi-threaded Tokio runtime.
    ///
    /// # Errors
    /// Returns an error if the Tokio runtime cannot be built.
    pub fn new(config: ControllerConfig, sink: EventCallback) -> Result<Self, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("mkp-controller")
            .enable_all()
            .build()
            .map_err(|e| format!("Failed to start controller runtime: {e}"))?;

        let backup_store = config.backup_store.unwrap_or_else(|| {
            Arc::new(LocalBackupStore::new(config.paths.backup_dir.clone(), 10))
        });

        Ok(Self {
            runtime: Some(runtime),
            paths: config.paths,
            secret_store: config.secret_store,
            backup_store,
            use_fast_test_kdf: config.use_fast_test_kdf,
            session_epoch: Arc::new(AtomicU64::new(1)),
            next_op_id: Arc::new(AtomicU64::new(1)),
            unlock_in_flight: Arc::new(AtomicBool::new(false)),
            unlock_cancelled: Arc::new(AtomicBool::new(false)),
            active_session: Arc::new(StdMutex::new(None)),
            sink,
        })
    }

    /// Creates a controller wired to an unbounded [`mpsc::UnboundedReceiver`] for tests.
    ///
    /// # Errors
    /// Returns an error if the Tokio runtime cannot be built.
    pub fn with_channel(
        config: ControllerConfig,
    ) -> Result<(Self, mpsc::UnboundedReceiver<AppEvent>), String> {
        let (tx, rx) = mpsc::unbounded_channel();
        let controller = Self::new(
            config,
            Arc::new(move |event| {
                let _ = tx.send(event);
            }),
        )?;
        Ok((controller, rx))
    }

    /// Current session epoch (incremented on every lock/reset).
    #[must_use]
    pub fn session_epoch(&self) -> u64 {
        self.session_epoch.load(Ordering::Acquire)
    }

    /// Submits a typed [`AppCommand`] without blocking the calling thread.
    /// Returns the assigned operation ID.
    pub fn submit(&self, command: AppCommand) -> u64 {
        let op_id = self.next_op_id.fetch_add(1, Ordering::AcqRel);
        match command {
            AppCommand::LoadStartup { page } => self.spawn_startup(op_id, page),
            AppCommand::CreateManagedVault {
                name,
                destination,
                password,
                keyfile,
                webdav_secret,
            } => self.spawn_open_managed(
                op_id,
                OpenKind::Create { name, destination },
                password,
                keyfile,
                webdav_secret,
            ),
            AppCommand::OpenManagedVault {
                destination,
                password,
                keyfile,
                webdav_secret,
            } => self.spawn_open_managed(
                op_id,
                OpenKind::OpenExternal { destination },
                password,
                keyfile,
                webdav_secret,
            ),
            AppCommand::UnlockRegisteredVault {
                vault_id,
                password,
                keyfile,
                webdav_secret,
                recover,
            } => self.spawn_open_managed(
                op_id,
                OpenKind::UnlockRegistered { vault_id, recover },
                password,
                keyfile,
                webdav_secret,
            ),
            AppCommand::QueryWorkspace {
                group,
                selected,
                query,
                filter,
                page,
            } => self.spawn_query(
                op_id,
                ProjectionRequest {
                    group,
                    selected,
                    query,
                    filter,
                    page,
                    initial: false,
                },
            ),
            AppCommand::LockVault => self.spawn_lock(),
        }
        op_id
    }

    /// Gracefully shuts down the controller's worker runtime, waiting up to `timeout`
    /// for in-flight tasks (such as admitted saves) to finish.
    pub fn shutdown(mut self, timeout: std::time::Duration) {
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_timeout(timeout);
        }
    }

    fn spawn_task<F>(&self, future: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        if let Some(rt) = &self.runtime {
            rt.spawn(future);
        }
    }

    fn spawn_startup(&self, op_id: u64, page: i32) {
        let paths = self.paths.clone();
        let sink = Arc::clone(&self.sink);
        self.spawn_task(async move {
            let result = tokio::task::spawn_blocking(move || load_startup_page(&paths, page))
                .await
                .map_err(|e| format!("Startup worker failed: {e}"))
                .and_then(std::convert::identity);
            sink(AppEvent::StartupLoaded { op_id, result });
        });
    }

    fn spawn_open_managed(
        &self,
        op_id: u64,
        kind: OpenKind,
        password: SecretString,
        keyfile: Option<PathBuf>,
        webdav_secret: SecretString,
    ) {
        // Reject duplicate concurrent unlock/create submissions.
        if self
            .unlock_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            (self.sink)(AppEvent::VaultOpened {
                epoch: self.session_epoch(),
                op_id,
                result: Err("Another unlock or vault creation is already in progress".into()),
            });
            return;
        }

        let epoch = self.session_epoch();
        let cancelled = Arc::new(AtomicBool::new(false));
        self.unlock_cancelled.store(false, Ordering::Release);

        let paths = self.paths.clone();
        let secret_store = Arc::clone(&self.secret_store);
        let backup_store = Arc::clone(&self.backup_store);
        let use_fast_test_kdf = self.use_fast_test_kdf;
        let session_epoch = Arc::clone(&self.session_epoch);
        let unlock_in_flight = Arc::clone(&self.unlock_in_flight);
        let shared_cancelled = Arc::clone(&self.unlock_cancelled);
        let active_session = Arc::clone(&self.active_session);
        let sink = Arc::clone(&self.sink);

        self.spawn_task(async move {
            let outcome = run_open_managed(OpenManagedParams {
                paths,
                kind,
                password,
                keyfile,
                webdav_secret,
                secret_store,
                backup_store,
                use_fast_test_kdf,
                cancelled: Arc::clone(&cancelled),
                shared_cancelled: Arc::clone(&shared_cancelled),
                expected_epoch: epoch,
                session_epoch: Arc::clone(&session_epoch),
            })
            .await;

            unlock_in_flight.store(false, Ordering::Release);

            // If a lock/reset happened while we were unlocking, discard the decrypted vault
            // without ever publishing it into active_session or the UI.
            if session_epoch.load(Ordering::Acquire) != epoch
                || shared_cancelled.load(Ordering::Acquire)
                || cancelled.load(Ordering::Acquire)
            {
                if let Ok((session, _)) = outcome {
                    let _ = VaultWorker::new(session.vault)
                        .run(|v| {
                            v.lock();
                            Ok(())
                        })
                        .await;
                }
                return;
            }

            match outcome {
                Ok((session, summary)) => {
                    if let Ok(mut guard) = active_session.lock() {
                        *guard = Some(session);
                    }
                    sink(AppEvent::VaultOpened {
                        epoch,
                        op_id,
                        result: Ok(summary),
                    });
                }
                Err(error) => {
                    sink(AppEvent::VaultOpened {
                        epoch,
                        op_id,
                        result: Err(error),
                    });
                }
            }
        });
    }

    fn spawn_query(&self, op_id: u64, request: ProjectionRequest) {
        let epoch = self.session_epoch();
        let (vault, cache) = {
            let Ok(guard) = self.active_session.lock() else {
                return;
            };
            let Some(session) = guard.as_ref() else {
                return;
            };
            (Arc::clone(&session.vault), Arc::clone(&session.cache))
        };
        let session_epoch = Arc::clone(&self.session_epoch);
        let sink = Arc::clone(&self.sink);

        self.spawn_task(async move {
            let result = VaultWorker::new(vault)
                .run(move |service| {
                    let mut cache_guard = cache
                        .lock()
                        .map_err(|_| mykeepass_core::VaultError::WorkerFailed)?;
                    request.build_page(service, &mut cache_guard)
                })
                .await;

            // Reject late projection results after lock or session change.
            if session_epoch.load(Ordering::Acquire) != epoch {
                return;
            }
            if let Ok(page) = result {
                sink(AppEvent::WorkspaceProjected { epoch, op_id, page });
            }
        });
    }

    fn spawn_lock(&self) {
        let new_epoch = self.session_epoch.fetch_add(1, Ordering::AcqRel) + 1;
        self.unlock_cancelled.store(true, Ordering::Release);

        let previous = self
            .active_session
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        let sink = Arc::clone(&self.sink);

        self.spawn_task(async move {
            let result = if let Some(session) = previous {
                VaultWorker::new(session.vault)
                    .run(|vault| {
                        let save_res = if vault.is_dirty() {
                            vault.save().map_err(|e| e.to_string())
                        } else {
                            Ok(())
                        };
                        vault.lock();
                        Ok(save_res)
                    })
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(std::convert::identity)
                    .map(|()| "Vault locked".to_owned())
            } else {
                Ok("Vault locked".to_owned())
            };
            sink(AppEvent::VaultLocked {
                epoch: new_epoch,
                result,
            });
        });
    }
}

enum OpenKind {
    Create {
        name: String,
        destination: StorageDestination,
    },
    OpenExternal {
        destination: StorageDestination,
    },
    UnlockRegistered {
        vault_id: String,
        recover: bool,
    },
}

struct OpenManagedParams {
    paths: AppPaths,
    kind: OpenKind,
    password: SecretString,
    keyfile: Option<PathBuf>,
    webdav_secret: SecretString,
    secret_store: Arc<dyn SecretStore>,
    backup_store: Arc<dyn BackupStore>,
    use_fast_test_kdf: bool,
    cancelled: Arc<AtomicBool>,
    shared_cancelled: Arc<AtomicBool>,
    expected_epoch: u64,
    session_epoch: Arc<AtomicU64>,
}

fn is_cancelled(params: &OpenManagedParams) -> bool {
    params.cancelled.load(Ordering::Acquire)
        || params.shared_cancelled.load(Ordering::Acquire)
        || params.session_epoch.load(Ordering::Acquire) != params.expected_epoch
}

fn provider_label_for(binding: &StorageBinding) -> String {
    match binding {
        StorageBinding::LocalFile(_) => "Local file · offline copy".into(),
        StorageBinding::WebDav { .. } => "WebDAV · offline copy".into(),
    }
}

/// Loads configuration and a bounded page of registered managed vaults.
///
/// # Errors
/// Reports invalid config/registry, negative page indices, or filesystem errors.
pub fn load_startup_page(paths: &AppPaths, page: i32) -> Result<StartupSnapshot, String> {
    let page = usize::try_from(page).map_err(|_| "Invalid registry page")?;
    let config = AppConfig::load(&paths.config_file).map_err(|e| e.to_string())?;
    let store = ManagedVaultStore::open(paths.managed_dir.clone()).map_err(|e| e.to_string())?;
    let records = store.list().map_err(|e| e.to_string())?;
    let pages = records.len().div_ceil(REGISTRY_PAGE_SIZE).max(1);
    let page = page.min(pages - 1);
    let page_number = i32::try_from(page).map_err(|_| "Registry has too many pages")?;
    let page_count = i32::try_from(pages).map_err(|_| "Registry has too many pages")?;

    let mut vaults = Vec::new();
    for record in records
        .into_iter()
        .skip(page * REGISTRY_PAGE_SIZE)
        .take(REGISTRY_PAGE_SIZE)
    {
        let offline_copy_present = store.working_path(&record.id).is_ok_and(|p| p.is_file());
        let is_webdav = matches!(record.storage, StorageBinding::WebDav { .. });
        let provider_label = provider_label_for(&record.storage);
        let has_pending_changes =
            record.initial_publication || store.pending(&record).unwrap_or(false);
        vaults.push(RegistryVaultSummary {
            id: record.id,
            name: record.name,
            provider_label,
            is_webdav,
            offline_copy_present,
            has_pending_changes,
        });
    }

    Ok(StartupSnapshot {
        dark: config.theme == ThemePreference::Dark,
        page: page_number,
        pages: page_count,
        vaults,
    })
}

#[allow(clippy::too_many_lines)]
async fn run_open_managed(
    params: OpenManagedParams,
) -> Result<(ActiveSession, OpenedVaultSummary), String> {
    if params.password.expose_secret().is_empty() && params.keyfile.is_none() {
        return Err("Please enter a master password or select a keyfile".into());
    }

    let is_create = matches!(params.kind, OpenKind::Create { .. });
    let recover = matches!(
        params.kind,
        OpenKind::UnlockRegistered { recover: true, .. }
    );
    let existing_id = match &params.kind {
        OpenKind::UnlockRegistered { vault_id, .. } => Some(vault_id.clone()),
        _ => None,
    };

    let (create_name, storage_binding) = match &params.kind {
        OpenKind::Create { name, destination } => {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err("Please enter a vault name".into());
            }
            let binding = build_storage_binding(destination.clone())?;
            (Some(trimmed.to_owned()), Some(binding))
        }
        OpenKind::OpenExternal { destination } => {
            let binding = build_storage_binding(destination.clone())?;
            (None, Some(binding))
        }
        OpenKind::UnlockRegistered { .. } => (None, None),
    };

    let managed_dir = params.paths.managed_dir.clone();
    let existing_flag = existing_id.is_some();

    let (store, record, missing_copy) = tokio::task::spawn_blocking(move || {
        let store = ManagedVaultStore::open(managed_dir).map_err(|e| e.to_string())?;
        let record: ManagedVault = if let Some(vault_id) = existing_id {
            store
                .list()
                .map_err(|e| e.to_string())?
                .into_iter()
                .find(|r| r.id == vault_id)
                .ok_or_else(|| "Selected vault is no longer in the registry".to_owned())?
        } else {
            let binding = storage_binding.ok_or_else(|| "Missing storage binding".to_owned())?;
            let derived_name = create_name.unwrap_or_else(|| match &binding {
                StorageBinding::LocalFile(path) => path
                    .file_stem()
                    .map_or_else(|| "Vault".into(), |s| s.to_string_lossy().into_owned()),
                StorageBinding::WebDav { resource, .. } => {
                    PathBuf::from(resource).file_stem().map_or_else(
                        || "WebDAV Vault".into(),
                        |s| s.to_string_lossy().into_owned(),
                    )
                }
            });
            store
                .allocate(derived_name, binding)
                .map_err(|e| e.to_string())?
        };
        let working_path = store.working_path(&record.id).map_err(|e| e.to_string())?;
        let missing = !working_path.is_file();
        Ok::<_, String>((store, record, missing))
    })
    .await
    .map_err(|e| e.to_string())??;

    if existing_flag && missing_copy && !recover {
        return Err(
            "The offline copy is missing. Choose Recover from storage to download it again.".into(),
        );
    }

    let mut cleanup = StagingGuard {
        store: store.clone(),
        id: record.id.clone(),
        retain: existing_flag,
        staged_file: None,
    };

    let needs_fetch = (!existing_flag && !is_create) || (existing_flag && missing_copy);
    let mut prepared = None;
    let mut staged_path: Option<PathBuf> = None;

    if !existing_flag || needs_fetch {
        let binding = record.storage.clone();
        let secrets = Arc::clone(&params.secret_store);
        let input = params.webdav_secret.clone();
        let (provider, remote_path) = tokio::task::spawn_blocking(move || {
            prepare_storage_provider(&binding, secrets.as_ref(), &input)
        })
        .await
        .map_err(|e| e.to_string())??;

        if is_create && let Ok(Some(_)) = provider.stat(&remote_path).await {
            return Err(
                "A vault already exists at this location. Open it or choose another location."
                    .into(),
            );
        }

        if needs_fetch {
            let downloaded = provider
                .download(&remote_path)
                .await
                .map_err(|e| e.to_string())?;
            let staging = store
                .working_path(&record.id)
                .map_err(|e| e.to_string())?
                .with_file_name(format!("incoming-{}.kdbx", Uuid::new_v4()));
            cleanup.staged_file = Some(staging.clone());
            staged_path = Some(staging.clone());
            let bytes = downloaded.bytes;
            tokio::task::spawn_blocking(move || mykeepass_kdbx::atomic_write(&staging, &bytes))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
        }
        prepared = Some((provider, remote_path));
    }

    if is_cancelled(&params) {
        return Err("Opening cancelled".into());
    }

    let working_path = store.working_path(&record.id).map_err(|e| e.to_string())?;
    let password = params.password.clone();
    let keyfile = params.keyfile.clone();
    let backup = Arc::clone(&params.backup_store);
    let db_config = if params.use_fast_test_kdf {
        DatabaseConfig::fast_test_v4_1()
    } else {
        DatabaseConfig::default_v4_1()
    };
    let store_copy = store.clone();
    let mut record_copy = record.clone();
    let vault_name_for_create = record.name.clone();
    let cancelled = Arc::clone(&params.cancelled);
    let shared_cancelled = Arc::clone(&params.shared_cancelled);
    let expected_epoch = params.expected_epoch;
    let session_epoch = Arc::clone(&params.session_epoch);

    let (vault_arc, cache_arc, initial_page, managed_sync, notice) =
        tokio::task::spawn_blocking(move || {
            let mut credentials = MasterCredentials::new();
            if !password.expose_secret().is_empty() {
                credentials = credentials.with_password(password);
            }
            if let Some(kf_path) = keyfile {
                let kf =
                    KeyFile::from_file(&kf_path).map_err(|e| format!("Invalid keyfile: {e}"))?;
                credentials = credentials.with_key_file(kf);
            }

            let mut vault = VaultService::new().with_backup_store(backup);
            let notice = if is_create {
                vault.create_with_config(vault_name_for_create, db_config, credentials);
                vault.save_as(&working_path).map_err(|e| e.to_string())?;
                "New KDBX 4.1 vault created and saved"
            } else {
                if let Some(staging) = staged_path {
                    let res = vault.open_staged_file(&staging, working_path, credentials);
                    let _ = std::fs::remove_file(staging);
                    res.map_err(|e| e.to_string())?;
                } else {
                    vault
                        .open_file(&working_path, credentials)
                        .map_err(|e| e.to_string())?;
                }
                "Vault unlocked"
            };

            if cancelled.load(Ordering::Acquire)
                || shared_cancelled.load(Ordering::Acquire)
                || session_epoch.load(Ordering::Acquire) != expected_epoch
            {
                vault.lock();
                return Err("Opening cancelled".into());
            }

            if !is_create {
                record_copy.initial_publication = false;
            }
            store_copy.save(&record_copy).map_err(|e| e.to_string())?;

            let mut cache = ProjectionCache::default();
            let initial_page = ProjectionRequest::initial()
                .build_page(&vault, &mut cache)
                .map_err(|e| e.to_string())?;

            let managed = ManagedSync {
                store: store_copy,
                record: record_copy,
            };
            Ok::<_, String>((
                Arc::new(AsyncMutex::new(vault)),
                Arc::new(StdMutex::new(cache)),
                initial_page,
                managed,
                notice.to_owned(),
            ))
        })
        .await
        .map_err(|e| e.to_string())??;

    cleanup.retain = true;

    // For local-file creation, perform initial publication right away so the
    // user's chosen `.kdbx` file exists immediately on disk.
    let mut final_managed = managed_sync;
    if is_create
        && let Some((provider, remote_path)) = prepared
        && matches!(record.storage, StorageBinding::LocalFile(_))
    {
        let _ = final_managed
            .reconcile(
                &vault_arc,
                provider.as_ref(),
                &remote_path,
                &mut mykeepass_sync::SyncSessionState::default(),
                None,
                mykeepass_sync::SyncCycleOptions::default(),
            )
            .await;
        let store_refresh = final_managed.store.clone();
        let id_refresh = final_managed.record.id.clone();
        if let Ok(Some(updated)) = tokio::task::spawn_blocking(move || {
            store_refresh
                .list()
                .ok()
                .and_then(|list| list.into_iter().find(|r| r.id == id_refresh))
        })
        .await
        {
            final_managed.record = updated;
        }
    }

    let summary = OpenedVaultSummary {
        vault_id: final_managed.record.id.clone(),
        vault_name: initial_page.vault_name.clone(),
        provider_label: provider_label_for(&final_managed.record.storage),
        new_registration: !existing_flag,
        notice,
        workspace: initial_page,
    };

    let session = ActiveSession {
        vault: vault_arc,
        cache: cache_arc,
        _managed: final_managed,
        _vault_id: summary.vault_id.clone(),
    };

    Ok((session, summary))
}
