//! Single-owner async application controller with typed Rust commands and events.
//!
//! All blocking vault, KDF, filesystem, provider, and projection work runs on
//! the controller's owned Tokio runtime / blocking pool. UI callbacks submit
//! non-blocking commands and receive small, epoch-guarded events.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime};

use jiff::{
    Timestamp,
    tz::{Offset, TimeZone},
};
use mykeepass_app_config::{AppConfig, AppPaths, ThemePreference};
use mykeepass_core::managed::{ManagedVault, ManagedVaultStore, StorageBinding};
use mykeepass_core::{
    BackupStore, BiometricGate, GeneratedSecret, LocalBackupStore, MasterCredentials,
    PassphraseConfig, PasswordConfig, SecretStore, VaultService, VaultWorker, generate_passphrase,
    generate_password,
};
use mykeepass_kdbx::{DatabaseConfig, Entry, KeyFile};
use mykeepass_sync::managed::ManagedSync;
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc, watch};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::editing::{EntryDraftInput, apply_draft_to_entry, validate_draft};
use crate::projection::{EntryFilter, ProjectionCache, ProjectionRequest, WorkspacePage};
use crate::provider::{
    DocumentStorageFactory, StorageDestination, build_storage_binding, prepare_storage_provider,
    resolve_storage_provider,
};
use crate::services::{
    BiometricQuickUnlockStatus, ClipboardPort, ClipboardStatus, ClipboardTracker, FilePickerPort,
    MemoryClipboardPort, PickedBytes,
};

use crate::session_keys::SessionKeys;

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
    /// Configured theme preference, including system-driven appearance.
    pub theme: ThemePreference,
    /// Configured clipboard clear timeout in seconds.
    pub clipboard_clear_seconds: u64,
    /// Whether browser Native Messaging IPC integration is enabled in config.
    pub browser_integration_enabled: bool,
    /// Configured idle lock timeout in minutes, or zero to disable it.
    pub auto_lock_minutes: u64,
    /// Zero-based registry page, clamped after removals.
    pub page: i32,
    /// Total registry pages (at least 1).
    pub pages: i32,
    /// Bounded slice of registered managed vaults.
    pub vaults: Vec<RegistryVaultSummary>,
}

/// High-level synchronization state for the active managed vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncStatusKind {
    /// Private working copy matches the last acknowledged external storage state.
    Synced,
    /// Local edits exist in the private copy and have not yet been published.
    Pending,
    /// Actively connecting to or reconciling with external storage.
    Syncing,
    /// The configured storage is currently unreachable.
    Offline,
    /// The last synchronization attempt failed; local changes stay safely saved.
    Error,
}

impl SyncStatusKind {
    /// Stable lowercase state token for UI presentation bindings.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Synced => "synced",
            Self::Pending => "pending",
            Self::Syncing => "syncing",
            Self::Error => "error",
            Self::Offline => "offline",
        }
    }
}

/// User-facing synchronization state summary for the workspace and settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncStatusInfo {
    /// High-level state category.
    pub kind: SyncStatusKind,
    /// Short badge label (e.g. `"Synced"`, `"Pending sync"`, `"Syncing…"`, `"Sync failed"`).
    pub label: String,
    /// Concise detail explaining what happened or what is currently happening.
    pub detail: String,
    /// Local display timestamp for the last acknowledged sync, if known.
    pub last_success: Option<String>,
}

impl SyncStatusInfo {
    /// Vault is synchronized with external storage.
    #[must_use]
    pub fn synced(detail: impl Into<String>) -> Self {
        Self {
            kind: SyncStatusKind::Synced,
            label: "Synced".to_owned(),
            detail: detail.into(),
            last_success: None,
        }
    }

    /// Vault has unacknowledged local changes waiting to sync.
    #[must_use]
    pub fn pending(detail: impl Into<String>) -> Self {
        Self {
            kind: SyncStatusKind::Pending,
            label: "Pending sync".to_owned(),
            detail: detail.into(),
            last_success: None,
        }
    }

    /// Sync is currently running.
    #[must_use]
    pub fn syncing(detail: impl Into<String>) -> Self {
        Self {
            kind: SyncStatusKind::Syncing,
            label: "Syncing…".to_owned(),
            detail: detail.into(),
            last_success: None,
        }
    }

    /// Last sync attempt failed.
    #[must_use]
    pub fn error(detail: impl Into<String>) -> Self {
        Self {
            kind: SyncStatusKind::Error,
            label: "Sync failed".to_owned(),
            detail: detail.into(),
            last_success: None,
        }
    }
    fn with_last_success(mut self, timestamp: Option<&str>) -> Self {
        self.last_success = format_last_success(timestamp);
        self
    }

    fn for_reconcile_error(error: &mykeepass_sync::SyncError) -> Self {
        if matches!(error, mykeepass_sync::SyncError::Transport(_)) {
            Self {
                kind: SyncStatusKind::Offline,
                label: "Storage unavailable".to_owned(),
                detail: error.to_string(),
                last_success: None,
            }
        } else {
            Self::error(error.to_string())
        }
    }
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
    /// Persisted non-secret storage binding for the active vault.
    pub storage: StorageBinding,
    /// Initial synchronization status for the unlocked vault.
    pub sync_status: SyncStatusInfo,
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
    /// Open, create or recover a vault using an optional scoped keyfile in memory.
    OpenScopedVault {
        /// Requested create, open, or returning unlock operation.
        target: ManagedVaultTarget,
        /// Master password.
        password: SecretString,
        /// Keyfile selected by a platform picker.
        keyfile: Option<Arc<PickedBytes>>,
        /// Optional WebDAV password/token.
        webdav_secret: SecretString,
    },
    /// Reopen a registered vault from its OS-session keyring entry.
    UnlockWithSessionKey {
        /// Managed vault ID.
        vault_id: String,
    },
    /// Use the platform-sealed password to unlock the private copy.
    UnlockWithBiometric {
        /// Managed vault ID.
        vault_id: String,
    },
    /// Check enrollment for a registered vault while locked.
    CheckRegisteredBiometrics {
        /// Managed vault ID.
        vault_id: String,
    },
    /// Seal the active vault's verified password using OS biometric authorization.
    EnrollVerifiedBiometric,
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
    /// Lock after application inactivity and retain any current OS-session key.
    IdleLockVault,
    /// Create a new subgroup under `parent_uuid` and autosave.
    CreateGroup {
        /// Parent group UUID.
        parent_uuid: Uuid,
        /// New group name.
        name: String,
    },
    /// Rename an existing group and autosave.
    RenameGroup {
        /// Group UUID.
        group_uuid: Uuid,
        /// New group name.
        name: String,
    },
    /// Delete or recycle a group and autosave.
    DeleteGroup {
        /// Group UUID.
        group_uuid: Uuid,
        /// `true` to permanently delete; `false` to move to Recycle Bin when enabled.
        permanent: bool,
    },
    /// Move or restore a group by choosing its destination.
    MoveGroup {
        /// Group being moved.
        group_uuid: Uuid,
        /// New parent group.
        target_parent_uuid: Uuid,
    },
    /// Permanently delete all contents of the Recycle Bin.
    EmptyRecycleBin,
    /// Create or update an entry (preserving passkeys/history/unknown XML) and autosave.
    SaveEntry(EntryDraftInput),
    /// Save a mobile draft only if the revision it was opened from still matches.
    SaveEntryAtRevision {
        /// Edited entry fields.
        draft: EntryDraftInput,
        /// Revision from the detail projection used to populate the draft.
        revision: u64,
    },
    /// Review two live entries before consolidation.
    PreviewMerge {
        /// Destination.
        keep: Uuid,
        /// Source.
        remove: Uuid,
    },
    /// Resolve each conflict and commit both changes in one write.
    MergeEntries {
        /// Reviewed entries and revision.
        pair: mykeepass_core::vault::EntryMerge,
        /// True for each conflict where the second value wins.
        use_second: Vec<bool>,
    },
    /// Delete or recycle an entry and autosave.
    DeleteEntry {
        /// Entry UUID.
        entry_uuid: Uuid,
        /// `true` to permanently delete; `false` to move to Recycle Bin when enabled.
        permanent: bool,
    },
    /// Move an entry to another group and autosave.
    MoveEntry {
        /// Entry UUID.
        entry_uuid: Uuid,
        /// Destination group UUID.
        target_group_uuid: Uuid,
    },
    /// Explicitly retry saving the active vault (e.g. after a transient autosave failure).
    SaveVault,
    /// Generate a random password on a worker thread.
    GeneratePassword(PasswordConfig),
    /// Generate a Diceware passphrase on a worker thread.
    GeneratePassphrase(PassphraseConfig),
    /// Generate a v2 XML keyfile atomically in a zeroized buffer on a worker thread.
    GenerateKeyFile {
        /// Destination file path.
        output_path: PathBuf,
    },
    /// Upgrade a legacy KDBX 3.1 vault to KDBX 4.1 and persist atomically.
    UpgradeVaultToV4_1,
    /// Read a file into a zeroized buffer, attach it to `entry_uuid`, and autosave.
    ImportAttachment {
        /// Target entry UUID.
        entry_uuid: Uuid,
        /// Attachment filename/key.
        name: String,
        /// Source file path on disk.
        source_path: PathBuf,
        /// Whether to mark the binary protected.
        protected: bool,
    },
    /// Export an entry's attachment atomically on a worker thread.
    ExportAttachment {
        /// Source entry UUID.
        entry_uuid: Uuid,
        /// Attachment filename/key.
        name: String,
        /// Destination file path on disk.
        output_path: PathBuf,
    },
    /// Attach bytes already selected with a scoped picker.
    ImportScopedAttachment {
        /// Target entry.
        entry_uuid: Uuid,
        /// Bounded, zeroized file contents and display name.
        file: PickedBytes,
    },
    /// Export an attachment to a destination granted by the scoped picker.
    ExportScopedAttachment {
        /// Target entry.
        entry_uuid: Uuid,
        /// Attachment name within the entry.
        name: String,
        /// Granted destination identifier.
        destination: String,
    },
    /// Generate and export an XML keyfile to a granted destination.
    GenerateScopedKeyFile {
        /// Granted destination identifier.
        destination: String,
    },
    /// Remove an attachment from `entry_uuid` and autosave.
    RemoveAttachment {
        /// Target entry UUID.
        entry_uuid: Uuid,
        /// Attachment filename/key.
        name: String,
    },
    /// Restore a previous history snapshot on `entry_uuid` and autosave.
    RestoreEntryHistory {
        /// Target entry UUID.
        entry_uuid: Uuid,
        /// Index in `entry.history`.
        history_index: usize,
    },
    /// Reconcile the active vault's private copy with its configured local or WebDAV provider.
    SyncNow {
        /// Optional WebDAV password/token override.
        webdav_secret: SecretString,
    },
    /// Reconcile a new storage destination BEFORE switching the vault's persisted binding.
    ChangeStorageBinding {
        /// New local file or WebDAV destination.
        destination: StorageDestination,
        /// Optional WebDAV password/token.
        webdav_secret: SecretString,
    },
    /// Repair or switch a scoped vault's provider after reconciling the destination.
    UpdateScopedStorage {
        /// Selected document or WebDAV destination.
        destination: StorageDestination,
        /// Optional WebDAV password/token.
        webdav_secret: SecretString,
        /// Whether the document picker selected an existing file.
        existing_document: bool,
    },
    /// Remove a registered vault's private copy from the registry while preserving user storage.
    RemoveRegisteredVault {
        /// Managed vault ID.
        vault_id: String,
        /// Must be `true` to confirm removing a vault with unsynced private changes.
        force_unsynced: bool,
    },
    /// Copy a secret to the clipboard with ownership-aware autonomous expiry.
    CopyToClipboard {
        /// Non-secret display label (e.g. `"Password"`).
        label: String,
        /// Secret text to copy.
        secret: SecretString,
        /// Seconds before automatic ownership-aware clearing.
        ttl_secs: u64,
    },
    /// Manually trigger ownership-aware clipboard clearing (also used to retry failed clears).
    ClearClipboard,
    /// Load persisted `AppConfig` on a worker.
    LoadSettings,
    /// Persist updated `AppConfig` on a worker.
    SaveSettings(AppConfig),
    /// Check platform biometric availability and active-vault quick-unlock enrollment.
    CheckBiometricStatus,
    /// Enroll the active vault for biometric quick-unlock after verifying biometrics.
    EnrollBiometric {
        /// Master password to seal into `SecretStore`.
        password: SecretString,
    },
    /// Revoke biometric quick-unlock enrollment for the active vault.
    RevokeBiometric,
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
    /// Completed two-entry comparison.
    MergeReviewed {
        /// Active vault epoch.
        epoch: u64,
        /// Request identifier.
        op_id: u64,
        /// Non-secret review details.
        result: Result<mykeepass_core::vault::MergePreview, String>,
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
    /// A serialized vault mutation + autosave succeeded.
    MutationApplied {
        /// Session epoch at admission.
        epoch: u64,
        /// Operation ID.
        op_id: u64,
        /// User-visible notice.
        notice: String,
        /// Updated bounded workspace page.
        page: WorkspacePage,
    },
    /// A vault mutation or save failed.
    MutationFailed {
        /// Session epoch at admission.
        epoch: u64,
        /// Operation ID.
        op_id: u64,
        /// Error message.
        error: String,
        /// The vault was already changed in memory. Retry the save, not the mutation.
        changed: bool,
    },
    /// A password or passphrase was generated off the UI thread.
    SecretGenerated {
        /// Session epoch at admission.
        epoch: u64,
        /// Operation ID.
        op_id: u64,
        /// Generated secret + entropy metadata, or error.
        result: Result<GeneratedSecret, String>,
    },
    /// A v2 XML keyfile was generated atomically on a worker.
    KeyFileGenerated {
        /// Operation ID.
        op_id: u64,
        /// Written keyfile path, or error.
        result: Result<PathBuf, String>,
    },
    /// An attachment was exported atomically on a worker.
    AttachmentExported {
        /// Session epoch at admission.
        epoch: u64,
        /// Operation ID.
        op_id: u64,
        /// Exported file path, or error.
        result: Result<PathBuf, String>,
    },
    /// A scoped document export completed.
    ScopedOutputWritten {
        /// Session epoch at admission.
        epoch: u64,
        /// Operation ID.
        op_id: u64,
        /// Success or user-facing error.
        result: Result<(), String>,
    },
    /// Live synchronization state update (e.g. connecting, reconciling).
    SyncStatusChanged {
        /// Session epoch at admission.
        epoch: u64,
        /// Operation ID.
        op_id: u64,
        /// Current user-facing sync state.
        status: SyncStatusInfo,
    },
    /// Managed storage reconciliation completed (or failed).
    StorageSynced {
        /// Session epoch at admission.
        epoch: u64,
        /// Operation ID (0 for automatic background sync cycles).
        op_id: u64,
        /// `true` when triggered automatically in the background rather than by a manual click.
        is_background: bool,
        /// `true` when reconciliation modified the local vault database (pulled or merged).
        workspace_changed: bool,
        /// Updated sync status after reconciliation.
        sync_status: SyncStatusInfo,
        /// Updated notice + workspace page, or user-facing error.
        result: Result<(String, WorkspacePage), String>,
    },
    /// Storage destination was reconciled and switched (or failed without switching).
    StorageChanged {
        /// Session epoch at admission.
        epoch: u64,
        /// Operation ID.
        op_id: u64,
        /// Updated storage binding when switching succeeded.
        storage: Option<StorageBinding>,
        /// Local display timestamp for the successful reconciliation.
        last_success: Option<String>,
        /// Updated provider label + notice + workspace page, or error.
        result: Result<(String, String, WorkspacePage), String>,
    },
    /// A registered vault was removed from the local registry (or blocked due to unsynced changes).
    VaultRemoved {
        /// Operation ID.
        op_id: u64,
        /// Removed vault ID or error/unsynced warning.
        result: Result<String, String>,
    },
    /// Metadata-only clipboard status update (never includes secret contents).
    ClipboardUpdated {
        /// Current clipboard ownership & countdown status.
        status: ClipboardStatus,
    },
    /// Settings loaded from disk.
    SettingsLoaded {
        /// Operation ID.
        op_id: u64,
        /// Loaded config or error.
        result: Result<AppConfig, String>,
    },
    /// Settings persisted to disk.
    SettingsSaved {
        /// Operation ID.
        op_id: u64,
        /// Saved config or error.
        result: Result<AppConfig, String>,
    },
    /// Biometric availability / enrollment status updated.
    BiometricStatusUpdated {
        /// Session epoch at admission.
        epoch: u64,
        /// Operation ID.
        op_id: u64,
        /// Status or error.
        result: Result<BiometricQuickUnlockStatus, String>,
    },
}

/// Timing configuration for automatic background synchronization while a vault is unlocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoSyncConfig {
    /// Whether automatic background sync is enabled (default: `true`).
    pub enabled: bool,
    /// Short delay after unlock before the initial background sync check (default: 2s).
    pub initial_delay: Duration,
    /// Debounce window after local edits before syncing automatically (default: 3s).
    pub debounce_duration: Duration,
    /// Periodic background poll interval while unlocked (default: 120s).
    pub poll_interval: Duration,
    /// Interval for detecting external modifications to a local `.kdbx` file (default: 3s).
    pub local_watch_interval: Duration,
}

impl Default for AutoSyncConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            initial_delay: Duration::from_secs(2),
            debounce_duration: Duration::from_secs(3),
            poll_interval: Duration::from_secs(120),
            local_watch_interval: Duration::from_secs(3),
        }
    }
}

/// Configuration for constructing an [`AppController`].
pub struct ControllerConfig {
    /// Resolved isolated or user application paths.
    pub paths: AppPaths,
    /// Injected secret store (OS Keychain in production; isolated store in tests).
    pub secret_store: Arc<dyn SecretStore>,
    /// Optional backup store override (defaults to [`LocalBackupStore`] under `paths.backup_dir`).
    pub backup_store: Option<Arc<dyn BackupStore>>,
    /// Optional clipboard port override (defaults to [`MemoryClipboardPort`]).
    pub clipboard: Option<Arc<dyn ClipboardPort>>,
    /// Optional biometric gate override.
    pub biometrics: Option<Arc<dyn BiometricGate>>,
    /// Store that biometrically authorizes each seal and unseal itself.
    pub biometric_secrets: Option<Arc<dyn SecretStore>>,
    /// Optional platform document storage factory (Android SAF / future iOS bookmarks).
    pub document_storage: Option<Arc<dyn DocumentStorageFactory>>,
    /// Optional platform file/document picker port.
    pub file_picker: Option<Arc<dyn FilePickerPort>>,
    /// Automatic background sync policy while a vault is unlocked.
    pub auto_sync: AutoSyncConfig,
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
            clipboard: None,
            biometrics: None,
            biometric_secrets: None,
            document_storage: None,
            file_picker: None,
            auto_sync: AutoSyncConfig::default(),
            use_fast_test_kdf: false,
        }
    }
}

/// Callback invoked whenever the controller emits an [`AppEvent`].
pub type EventCallback = Arc<dyn Fn(AppEvent) + Send + Sync>;

#[derive(Debug, Clone, Copy)]
enum MutationSelection {
    Keep,
    Select(Uuid),
    Clear,
}

#[derive(Clone, Copy)]
enum LockReason {
    Explicit,
    Idle,
    OsSession,
}

struct ActiveSession {
    vault: Arc<AsyncMutex<VaultService>>,
    cache: Arc<StdMutex<ProjectionCache>>,
    last_query: Arc<StdMutex<ProjectionRequest>>,
    managed: Arc<StdMutex<ManagedSync>>,
    sync_session: Arc<StdMutex<mykeepass_sync::SyncSessionState>>,
    sync_lock: Arc<AsyncMutex<()>>,
    local_change_notify: Arc<Notify>,
    shutdown_tx: watch::Sender<bool>,
    vault_id: String,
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
    session_keys: Arc<SessionKeys>,
    backup_store: Arc<dyn BackupStore>,
    clipboard: Arc<StdMutex<ClipboardTracker>>,
    biometrics: Option<Arc<dyn BiometricGate>>,
    biometric_secrets: Option<Arc<dyn SecretStore>>,
    document_storage: Option<Arc<dyn DocumentStorageFactory>>,
    file_picker: Option<Arc<dyn FilePickerPort>>,
    auto_sync: AutoSyncConfig,
    sync_foreground: watch::Sender<bool>,
    use_fast_test_kdf: bool,
    session_epoch: Arc<AtomicU64>,
    next_op_id: Arc<AtomicU64>,
    latest_query_id: Arc<AtomicU64>,
    unlock_in_flight: Arc<AtomicBool>,
    lock_in_flight: Arc<AtomicBool>,
    pending_lock_save: Arc<StdMutex<Option<VaultWorker>>>,
    file_writes: Arc<AsyncMutex<()>>,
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
        let clipboard_port = config
            .clipboard
            .unwrap_or_else(|| Arc::new(MemoryClipboardPort::default()));

        Ok(Self {
            runtime: Some(runtime),
            paths: config.paths,
            session_keys: Arc::new(SessionKeys::new(Arc::clone(&config.secret_store))),
            secret_store: config.secret_store,
            backup_store,
            clipboard: Arc::new(StdMutex::new(ClipboardTracker::new(clipboard_port))),
            biometrics: config.biometrics,
            biometric_secrets: config.biometric_secrets,
            document_storage: config.document_storage,
            file_picker: config.file_picker,
            auto_sync: config.auto_sync,
            sync_foreground: watch::channel(true).0,
            use_fast_test_kdf: config.use_fast_test_kdf,
            session_epoch: Arc::new(AtomicU64::new(1)),
            next_op_id: Arc::new(AtomicU64::new(1)),
            latest_query_id: Arc::new(AtomicU64::new(0)),
            unlock_in_flight: Arc::new(AtomicBool::new(false)),
            lock_in_flight: Arc::new(AtomicBool::new(false)),
            pending_lock_save: Arc::new(StdMutex::new(None)),
            file_writes: Arc::new(AsyncMutex::new(())),
            active_session: Arc::new(StdMutex::new(None)),
            sink,
        })
    }

    /// Enables automatic sync admission while the app has a foreground session.
    pub fn set_sync_foreground(&self, foreground: bool) {
        self.sync_foreground.send_replace(foreground);
    }

    /// Returns the injected platform file/document picker, if configured.
    #[must_use]
    pub fn file_picker(&self) -> Option<Arc<dyn FilePickerPort>> {
        self.file_picker.clone()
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

    /// Reports whether a key can be tried for this registered vault without opening the keyring.
    #[must_use]
    pub fn has_session_key(&self, vault_id: &str) -> bool {
        self.session_keys.has_key(vault_id)
    }

    /// Applies the OS session state. A locked or unavailable monitor revokes the
    /// cache immediately and locks any open vault.
    pub fn set_os_session_unlocked(&self, unlocked: bool) {
        if unlocked {
            self.session_keys.enable();
        } else {
            self.spawn_lock(LockReason::OsSession);
        }
    }

    /// Returns a handle to the controller's Tokio runtime, if still active.
    #[must_use]
    pub fn runtime_handle(&self) -> Option<tokio::runtime::Handle> {
        self.runtime.as_ref().map(|rt| rt.handle().clone())
    }

    /// Returns the authoritative unlocked [`VaultService`] mutex for the active
    /// session, or `None` when the vault is locked.
    #[must_use]
    pub fn active_vault(&self) -> Option<Arc<AsyncMutex<VaultService>>> {
        self.active_session
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| Arc::clone(&s.vault)))
    }

    /// Notifies background sync and refreshes the active workspace projection
    /// after an external component (such as browser integration) mutates the vault.
    pub fn notify_external_vault_change(&self) {
        let req = {
            let Ok(guard) = self.active_session.lock() else {
                return;
            };
            let Some(session) = guard.as_ref() else {
                return;
            };
            session.local_change_notify.notify_one();
            session
                .last_query
                .lock()
                .map_or_else(|_| ProjectionRequest::initial(), |q| q.clone())
        };
        let op_id = self.next_op_id.fetch_add(1, Ordering::AcqRel);
        self.spawn_query(op_id, req);
    }

    /// Submits a typed [`AppCommand`] without blocking the calling thread.
    /// Returns the assigned operation ID.
    #[allow(clippy::too_many_lines)]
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
                ManagedVaultTarget::Create { name, destination },
                password,
                keyfile.map(KeyFileSource::Path),
                webdav_secret,
            ),
            AppCommand::OpenManagedVault {
                destination,
                password,
                keyfile,
                webdav_secret,
            } => self.spawn_open_managed(
                op_id,
                ManagedVaultTarget::OpenExternal { destination },
                password,
                keyfile.map(KeyFileSource::Path),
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
                ManagedVaultTarget::UnlockRegistered { vault_id, recover },
                password,
                keyfile.map(KeyFileSource::Path),
                webdav_secret,
            ),
            AppCommand::OpenScopedVault {
                target,
                password,
                keyfile,
                webdav_secret,
            } => self.spawn_open_managed(
                op_id,
                target,
                password,
                keyfile.map(KeyFileSource::Scoped),
                webdav_secret,
            ),
            AppCommand::UnlockWithSessionKey { vault_id } => self.spawn_open_managed(
                op_id,
                ManagedVaultTarget::SessionKey { vault_id },
                SecretString::default(),
                None,
                SecretString::default(),
            ),
            AppCommand::UnlockWithBiometric { vault_id } => {
                self.spawn_open_managed(
                    op_id,
                    ManagedVaultTarget::Biometric { vault_id },
                    SecretString::default(),
                    None,
                    SecretString::default(),
                );
            }
            AppCommand::CheckRegisteredBiometrics { vault_id } => {
                self.spawn_check_biometrics(op_id, Some(vault_id));
            }
            AppCommand::EnrollVerifiedBiometric => self.spawn_enroll_biometric(op_id, None),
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
            AppCommand::LockVault => self.spawn_lock(LockReason::Explicit),
            AppCommand::IdleLockVault => self.spawn_lock(LockReason::Idle),
            AppCommand::CreateGroup { parent_uuid, name } => {
                self.spawn_mutation(op_id, MutationSelection::Keep, move |vault| {
                    let trimmed = name.trim();
                    if trimmed.is_empty() {
                        return Err("Group name cannot be empty".into());
                    }
                    vault
                        .create_group(parent_uuid, trimmed)
                        .map_err(|e| e.to_string())?;
                    vault.save().map_err(|e| e.to_string())?;
                    Ok((format!("Created group '{trimmed}'"), None))
                });
            }
            AppCommand::RenameGroup { group_uuid, name } => {
                self.spawn_mutation(op_id, MutationSelection::Keep, move |vault| {
                    let trimmed = name.trim();
                    if trimmed.is_empty() {
                        return Err("Group name cannot be empty".into());
                    }
                    vault
                        .rename_group(group_uuid, trimmed)
                        .map_err(|e| e.to_string())?;
                    vault.save().map_err(|e| e.to_string())?;
                    Ok((format!("Renamed group to '{trimmed}'"), None))
                });
            }
            AppCommand::DeleteGroup {
                group_uuid,
                permanent,
            } => {
                self.spawn_mutation(op_id, MutationSelection::Clear, move |vault| {
                    vault
                        .delete_group(group_uuid, permanent)
                        .map_err(|e| e.to_string())?;
                    vault.save().map_err(|e| e.to_string())?;
                    let msg = if permanent {
                        "Group permanently deleted"
                    } else {
                        "Group moved to Recycle Bin"
                    };
                    Ok((msg.into(), None))
                });
            }
            AppCommand::MoveGroup {
                group_uuid,
                target_parent_uuid,
            } => {
                self.spawn_mutation(op_id, MutationSelection::Clear, move |vault| {
                    vault
                        .move_group(group_uuid, target_parent_uuid)
                        .map_err(|e| e.to_string())?;
                    vault.save().map_err(|e| e.to_string())?;
                    Ok(("Group moved".into(), None))
                });
            }
            AppCommand::EmptyRecycleBin => {
                self.spawn_mutation(op_id, MutationSelection::Clear, |vault| {
                    vault.empty_recycle_bin().map_err(|e| e.to_string())?;
                    vault.save().map_err(|e| e.to_string())?;
                    Ok(("Recycle Bin emptied".into(), None))
                });
            }
            command @ (AppCommand::SaveEntry(_) | AppCommand::SaveEntryAtRevision { .. }) => {
                let (draft, revision) = match command {
                    AppCommand::SaveEntry(draft) => (draft, None),
                    AppCommand::SaveEntryAtRevision { draft, revision } => (draft, Some(revision)),
                    _ => return op_id,
                };
                self.spawn_mutation(op_id, MutationSelection::Keep, move |vault| {
                    if revision.is_some() && vault.revision() != revision {
                        return Err("The vault changed during editing. Reopen the entry to edit the latest version.".into());
                    }
                    let target_uuid = if let Some(existing_uuid) = draft.editing_uuid {
                        validate_draft(&draft)?;
                        let db = vault.database().map_err(|e| e.to_string())?;
                        let target = db
                            .find_group(draft.group_uuid)
                            .ok_or("The destination group no longer exists")?;
                        let already_in_target = target
                            .entries
                            .iter()
                            .any(|entry| entry.uuid == existing_uuid);
                        vault
                            .update_entry(existing_uuid, |entry| {
                                // Validated before recording a history snapshot.
                                let _ = apply_draft_to_entry(entry, &draft);
                            })
                            .map_err(|e| e.to_string())?;
                        if !already_in_target {
                            vault
                                .move_entry(existing_uuid, draft.group_uuid)
                                .map_err(|e| e.to_string())?;
                        }
                        existing_uuid
                    } else {
                        let mut entry = Entry::new();
                        apply_draft_to_entry(&mut entry, &draft)?;
                        vault
                            .add_entry(draft.group_uuid, entry)
                            .map_err(|e| e.to_string())?
                    };
                    vault.save().map_err(|e| e.to_string())?;
                    let msg = if draft.editing_uuid.is_some() {
                        "Entry saved"
                    } else {
                        "Entry created and saved"
                    };
                    Ok((msg.into(), Some(target_uuid)))
                });
            }
            AppCommand::PreviewMerge { keep, remove } => {
                let epoch = self.session_epoch();
                let vault = self.active_vault();
                let sink = Arc::clone(&self.sink);
                self.spawn_task(async move {
                    let result = match vault {
                        Some(vault) => {
                            VaultWorker::new(vault)
                                .run(move |service| service.preview_merge(keep, remove))
                                .await
                        }
                        None => Err(mykeepass_core::VaultError::Locked),
                    };
                    sink(AppEvent::MergeReviewed {
                        epoch,
                        op_id,
                        result: result.map_err(|e| e.to_string()),
                    });
                });
            }
            AppCommand::MergeEntries { pair, use_second } => {
                self.spawn_mutation(op_id, MutationSelection::Select(pair.keep), move |vault| {
                    vault
                        .merge_entries(pair, &use_second)
                        .map_err(|e| e.to_string())?;
                    Ok(("Entries merged".into(), Some(pair.keep)))
                });
            }
            AppCommand::DeleteEntry {
                entry_uuid,
                permanent,
            } => {
                self.spawn_mutation(op_id, MutationSelection::Clear, move |vault| {
                    vault
                        .delete_entry(entry_uuid, permanent)
                        .map_err(|e| e.to_string())?;
                    vault.save().map_err(|e| e.to_string())?;
                    let msg = if permanent {
                        "Entry permanently deleted"
                    } else {
                        "Entry moved to Recycle Bin"
                    };
                    Ok((msg.into(), None))
                });
            }
            AppCommand::MoveEntry {
                entry_uuid,
                target_group_uuid,
            } => {
                self.spawn_mutation(op_id, MutationSelection::Select(entry_uuid), move |vault| {
                    vault
                        .move_entry(entry_uuid, target_group_uuid)
                        .map_err(|e| e.to_string())?;
                    vault.save().map_err(|e| e.to_string())?;
                    Ok(("Entry moved".into(), Some(entry_uuid)))
                });
            }
            AppCommand::SaveVault => {
                self.spawn_mutation(op_id, MutationSelection::Keep, move |vault| {
                    vault.save().map_err(|e| e.to_string())?;
                    Ok(("Vault saved".into(), None))
                });
            }
            AppCommand::GeneratePassword(cfg) => self.spawn_generate_password(op_id, cfg),
            AppCommand::GeneratePassphrase(cfg) => self.spawn_generate_passphrase(op_id, cfg),
            AppCommand::GenerateKeyFile { output_path } => {
                self.spawn_generate_keyfile(op_id, output_path);
            }
            AppCommand::UpgradeVaultToV4_1 => {
                self.spawn_mutation(op_id, MutationSelection::Keep, move |vault| {
                    vault.upgrade_to_v4_1().map_err(|e| e.to_string())?;
                    vault.save().map_err(|e| e.to_string())?;
                    Ok(("Vault upgraded to KDBX 4.1".into(), None))
                });
            }
            AppCommand::ImportAttachment {
                entry_uuid,
                name,
                source_path,
                protected,
            } => self.spawn_import_attachment(op_id, entry_uuid, name, source_path, protected),
            AppCommand::ExportAttachment {
                entry_uuid,
                name,
                output_path,
            } => self.spawn_export_attachment(op_id, entry_uuid, name, output_path),
            AppCommand::ImportScopedAttachment { entry_uuid, file } => {
                self.spawn_mutation(op_id, MutationSelection::Select(entry_uuid), move |vault| {
                    let entry = vault
                        .database()
                        .map_err(|e| e.to_string())?
                        .find_entry(entry_uuid)
                        .ok_or("The entry no longer exists")?;
                    if file.display_name.trim().is_empty() {
                        return Err("The selected attachment has no filename".into());
                    }
                    if entry
                        .binaries
                        .iter()
                        .any(|file_ref| file_ref.key == file.display_name)
                    {
                        return Err("An attachment with that name already exists".into());
                    }
                    let name = file.display_name;
                    vault
                        .attach_file(entry_uuid, name.clone(), file.bytes.to_vec(), true)
                        .and_then(|_| vault.save())
                        .map_err(|e| e.to_string())?;
                    Ok((format!("Attached '{name}'"), Some(entry_uuid)))
                });
            }
            AppCommand::ExportScopedAttachment {
                entry_uuid,
                name,
                destination,
            } => {
                self.spawn_scoped_output(op_id, destination, Some((entry_uuid, name)));
            }
            AppCommand::GenerateScopedKeyFile { destination } => {
                self.spawn_scoped_output(op_id, destination, None);
            }
            AppCommand::RemoveAttachment { entry_uuid, name } => {
                self.spawn_mutation(op_id, MutationSelection::Select(entry_uuid), move |vault| {
                    vault
                        .remove_attachment(entry_uuid, &name)
                        .map_err(|e| e.to_string())?;
                    vault.save().map_err(|e| e.to_string())?;
                    Ok((format!("Removed attachment '{name}'"), Some(entry_uuid)))
                });
            }
            AppCommand::RestoreEntryHistory {
                entry_uuid,
                history_index,
            } => {
                self.spawn_mutation(op_id, MutationSelection::Select(entry_uuid), move |vault| {
                    vault
                        .restore_entry_history(entry_uuid, history_index)
                        .map_err(|e| e.to_string())?;
                    vault.save().map_err(|e| e.to_string())?;
                    Ok(("History snapshot restored".into(), Some(entry_uuid)))
                });
            }
            AppCommand::SyncNow { webdav_secret } => self.spawn_sync_now(op_id, webdav_secret),
            AppCommand::ChangeStorageBinding {
                destination,
                webdav_secret,
            } => self.spawn_change_storage(op_id, destination, webdav_secret, None),
            AppCommand::UpdateScopedStorage {
                destination,
                webdav_secret,
                existing_document,
            } => self.spawn_change_storage(
                op_id,
                destination,
                webdav_secret,
                Some(existing_document),
            ),
            AppCommand::RemoveRegisteredVault {
                vault_id,
                force_unsynced,
            } => self.spawn_remove_vault(op_id, vault_id, force_unsynced),
            AppCommand::CopyToClipboard {
                label,
                secret,
                ttl_secs,
            } => self.spawn_copy_clipboard(label, secret, ttl_secs),
            AppCommand::ClearClipboard => self.spawn_clear_clipboard(),
            AppCommand::LoadSettings => self.spawn_load_settings(op_id),
            AppCommand::SaveSettings(cfg) => self.spawn_save_settings(op_id, cfg),
            AppCommand::CheckBiometricStatus => self.spawn_check_biometrics(op_id, None),
            AppCommand::EnrollBiometric { password } => {
                self.spawn_enroll_biometric(op_id, Some(password));
            }
            AppCommand::RevokeBiometric => self.spawn_revoke_biometric(op_id),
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

    #[allow(clippy::too_many_lines)]
    fn spawn_open_managed(
        &self,
        op_id: u64,
        kind: ManagedVaultTarget,
        password: SecretString,
        keyfile: Option<KeyFileSource>,
        webdav_secret: SecretString,
    ) {
        // Capture before admission so a concurrent lock invalidates this open.
        let epoch = self.session_epoch();
        if self.lock_in_flight.load(Ordering::Acquire)
            || self
                .pending_lock_save
                .lock()
                .map_or(true, |pending| pending.is_some())
        {
            (self.sink)(AppEvent::VaultOpened {
                epoch: self.session_epoch(),
                op_id,
                result: Err("Finish the pending lock operation before opening a vault".into()),
            });
            return;
        }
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

        let paths = self.paths.clone();
        let secret_store = Arc::clone(&self.secret_store);
        let backup_store = Arc::clone(&self.backup_store);
        let document_storage = self.document_storage.clone();
        let biometric_secrets = self.biometric_secrets.clone();
        let session_keys = Arc::clone(&self.session_keys);
        let key_generation = session_keys.generation();
        let auto_sync = self.auto_sync;
        let foreground = self.sync_foreground.subscribe();
        let use_fast_test_kdf = self.use_fast_test_kdf;
        let session_epoch = Arc::clone(&self.session_epoch);
        let unlock_in_flight = Arc::clone(&self.unlock_in_flight);
        let active_session = Arc::clone(&self.active_session);
        let sink = Arc::clone(&self.sink);

        self.spawn_task(async move {
            let outcome = run_open_managed(OpenManagedParams {
                paths,
                kind,
                password,
                keyfile,
                webdav_secret,
                biometric_secrets,
                session_keys,
                key_generation,
                secret_store: Arc::clone(&secret_store),
                backup_store,
                document_storage: document_storage.clone(),
                use_fast_test_kdf,
                expected_epoch: epoch,
                session_epoch: Arc::clone(&session_epoch),
            })
            .await;

            unlock_in_flight.store(false, Ordering::Release);

            // If a lock/reset happened while we were unlocking, discard the decrypted vault
            // without ever publishing it into active_session or the UI.
            if session_epoch.load(Ordering::Acquire) != epoch {
                if let Ok((session, _)) = outcome {
                    let _ = session.shutdown_tx.send(true);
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
                    let bg_ctx = auto_sync.enabled.then(|| BackgroundSyncContext {
                        epoch,
                        vault: Arc::clone(&session.vault),
                        cache: Arc::clone(&session.cache),
                        last_query: Arc::clone(&session.last_query),
                        managed: Arc::clone(&session.managed),
                        sync_session: Arc::clone(&session.sync_session),
                        sync_lock: Arc::clone(&session.sync_lock),
                        local_change_notify: Arc::clone(&session.local_change_notify),
                        shutdown_rx: session.shutdown_tx.subscribe(),
                        secrets: Arc::clone(&secret_store),
                        document_storage: document_storage.clone(),
                        session_epoch: Arc::clone(&session_epoch),
                        sink: Arc::clone(&sink),
                        config: auto_sync,
                        foreground,
                    });
                    {
                        let Ok(mut guard) = active_session.lock() else {
                            return;
                        };
                        if session_epoch.load(Ordering::Acquire) != epoch {
                            let _ = session.shutdown_tx.send(true);
                            return;
                        }
                        if let Some(prev) = guard.replace(session) {
                            let _ = prev.shutdown_tx.send(true);
                        }
                    }
                    sink(AppEvent::VaultOpened {
                        epoch,
                        op_id,
                        result: Ok(summary),
                    });
                    if let Some(ctx) = bg_ctx {
                        tokio::spawn(run_background_sync_loop(ctx));
                    }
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
        let (vault, cache, last_query) = {
            let Ok(guard) = self.active_session.lock() else {
                return;
            };
            let Some(session) = guard.as_ref() else {
                return;
            };
            (
                Arc::clone(&session.vault),
                Arc::clone(&session.cache),
                Arc::clone(&session.last_query),
            )
        };
        if let Ok(mut q) = last_query.lock() {
            *q = request.clone();
        }
        self.latest_query_id.store(op_id, Ordering::Release);
        let latest_query_id = Arc::clone(&self.latest_query_id);
        let session_epoch = Arc::clone(&self.session_epoch);
        let sink = Arc::clone(&self.sink);

        self.spawn_task(async move {
            // Skip superseded queries before acquiring the vault lock.
            if latest_query_id.load(Ordering::Acquire) != op_id
                || session_epoch.load(Ordering::Acquire) != epoch
            {
                return;
            }
            let latest_in_worker = Arc::clone(&latest_query_id);
            let epoch_in_worker = Arc::clone(&session_epoch);
            let result = VaultWorker::new(vault)
                .run(move |service| {
                    if latest_in_worker.load(Ordering::Acquire) != op_id
                        || epoch_in_worker.load(Ordering::Acquire) != epoch
                    {
                        return Ok(None);
                    }
                    let mut cache_guard = cache
                        .lock()
                        .map_err(|_| mykeepass_core::VaultError::WorkerFailed)?;
                    request.build_page(service, &mut cache_guard).map(Some)
                })
                .await;

            // Reject late or superseded projection results after lock or newer query.
            if session_epoch.load(Ordering::Acquire) != epoch
                || latest_query_id.load(Ordering::Acquire) != op_id
            {
                return;
            }
            if let Ok(Some(page)) = result {
                sink(AppEvent::WorkspaceProjected { epoch, op_id, page });
            }
        });
    }

    fn spawn_lock(&self, reason: LockReason) {
        let already_locking = self.lock_in_flight.swap(true, Ordering::AcqRel);
        let revoked = match reason {
            LockReason::Explicit => self.session_keys.revoke(false),
            LockReason::OsSession => self.session_keys.revoke(true),
            LockReason::Idle => Vec::new(),
        };
        // Revocation already dropped the process shares. A blocked keyring must
        // never delay saving the vault, clearing the clipboard or hiding the UI.
        if !revoked.is_empty()
            && let Some(runtime) = &self.runtime
        {
            let session_keys = Arc::clone(&self.session_keys);
            runtime.spawn_blocking(move || session_keys.delete(revoked));
        }
        if already_locking {
            return;
        }
        let new_epoch = self.session_epoch.fetch_add(1, Ordering::AcqRel) + 1;

        let previous = self
            .active_session
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        let worker = if let Some(session) = previous {
            let _ = session.shutdown_tx.send(true);
            Some(VaultWorker::new(session.vault))
        } else {
            self.pending_lock_save
                .lock()
                .ok()
                .and_then(|mut pending| pending.take())
        };
        let clipboard = Arc::clone(&self.clipboard);
        let pending_lock_save = Arc::clone(&self.pending_lock_save);
        let file_writes = Arc::clone(&self.file_writes);
        let lock_in_flight = Arc::clone(&self.lock_in_flight);
        let sink = Arc::clone(&self.sink);

        self.spawn_task(async move {
            let mut result = Ok("Vault locked".to_owned());
            if let Some(worker) = worker {
                let saved = worker
                    .run(|vault| {
                        if vault.is_dirty() {
                            vault.save()?;
                        }
                        vault.lock();
                        Ok(())
                    })
                    .await;
                if let Err(error) = saved {
                    if let Ok(mut pending) = pending_lock_save.lock() {
                        *pending = Some(worker);
                    }
                    result = Err(format!(
                        "Saving before lock failed. Retry lock to save pending changes. {error}"
                    ));
                }
            }

            let clipboard_result = tokio::task::spawn_blocking(move || {
                clipboard
                    .lock()
                    .map(|mut tracker| tracker.has_owned().then(|| tracker.clear_if_owned()))
                    .map_err(|_| "Clipboard worker could not complete cleanup".to_owned())
            })
            .await
            .map_err(|_| "Clipboard worker could not complete cleanup".to_owned())
            .and_then(std::convert::identity);
            let cleanup = match clipboard_result {
                Ok(None) => Ok(()),
                Ok(Some(status)) => {
                    let error = status.error.clone();
                    sink(AppEvent::ClipboardUpdated { status });
                    error.map_or(Ok(()), Err)
                }
                Err(error) => Err(error),
            };
            // File exports admitted before lock finish before the lock receipt.
            drop(file_writes.lock().await);
            lock_in_flight.store(false, Ordering::Release);
            sink(AppEvent::VaultLocked {
                epoch: new_epoch,
                result: result.and_then(|message| cleanup.map(|()| message)),
            });
        });
    }

    fn spawn_mutation<F>(&self, op_id: u64, selection_policy: MutationSelection, op: F)
    where
        F: FnOnce(&mut VaultService) -> Result<(String, Option<Uuid>), String> + Send + 'static,
    {
        let epoch = self.session_epoch();
        let (vault, cache, last_query, local_change_notify) = {
            let Ok(guard) = self.active_session.lock() else {
                return;
            };
            let Some(session) = guard.as_ref() else {
                (self.sink)(AppEvent::MutationFailed {
                    epoch,
                    op_id,
                    error: "Vault is locked".into(),
                    changed: false,
                });
                return;
            };
            (
                Arc::clone(&session.vault),
                Arc::clone(&session.cache),
                Arc::clone(&session.last_query),
                Arc::clone(&session.local_change_notify),
            )
        };
        let session_epoch = Arc::clone(&self.session_epoch);
        let worker_epoch = Arc::clone(&session_epoch);
        let sink = Arc::clone(&self.sink);

        self.spawn_task(async move {
            let res = VaultWorker::new(vault)
                .run(move |service| {
                    if worker_epoch.load(Ordering::Acquire) != epoch {
                        return Err(mykeepass_core::VaultError::Locked);
                    }
                    let revision = service.revision();
                    let (notice, selected) = match op(service) {
                        Ok(val) => val,
                        Err(err) => return Ok(Err((err, revision != service.revision()))),
                    };
                    let mut req = last_query
                        .lock()
                        .map_or_else(|_| ProjectionRequest::initial(), |g| g.clone());
                    if let Some(sel) = selected {
                        req.selected = Some(sel);
                        req.initial = false;
                    } else {
                        match selection_policy {
                            MutationSelection::Keep => {}
                            MutationSelection::Select(sel) => {
                                req.selected = Some(sel);
                                req.initial = false;
                            }
                            MutationSelection::Clear => {
                                req.selected = None;
                                req.initial = false;
                            }
                        }
                    }
                    if let Ok(mut guard) = last_query.lock() {
                        *guard = req.clone();
                    }
                    let mut cache_guard = cache
                        .lock()
                        .map_err(|_| mykeepass_core::VaultError::WorkerFailed)?;
                    let page = req
                        .build_page(service, &mut cache_guard)
                        .map_err(|e| e.to_string());
                    Ok(page.map(|p| (notice, p)).map_err(|error| (error, true)))
                })
                .await
                .map_err(|e| (e.to_string(), false))
                .and_then(std::convert::identity);

            // Reject late completions after lock or session change.
            if session_epoch.load(Ordering::Acquire) != epoch {
                return;
            }
            match res {
                Ok((notice, page)) => {
                    local_change_notify.notify_one();
                    sink(AppEvent::MutationApplied {
                        epoch,
                        op_id,
                        notice,
                        page,
                    });
                }
                Err((error, changed)) => sink(AppEvent::MutationFailed {
                    epoch,
                    op_id,
                    error,
                    changed,
                }),
            }
        });
    }

    fn spawn_generate_password(&self, op_id: u64, cfg: PasswordConfig) {
        let epoch = self.session_epoch();
        let sink = Arc::clone(&self.sink);
        self.spawn_task(async move {
            let result = tokio::task::spawn_blocking(move || {
                generate_password(&cfg).map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| format!("Generator worker failed: {e}"))
            .and_then(std::convert::identity);
            sink(AppEvent::SecretGenerated {
                epoch,
                op_id,
                result,
            });
        });
    }

    fn spawn_generate_passphrase(&self, op_id: u64, cfg: PassphraseConfig) {
        let epoch = self.session_epoch();
        let sink = Arc::clone(&self.sink);
        self.spawn_task(async move {
            let result = tokio::task::spawn_blocking(move || {
                generate_passphrase(&cfg).map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| format!("Generator worker failed: {e}"))
            .and_then(std::convert::identity);
            sink(AppEvent::SecretGenerated {
                epoch,
                op_id,
                result,
            });
        });
    }

    fn spawn_generate_keyfile(&self, op_id: u64, output_path: PathBuf) {
        let epoch = self.session_epoch();
        let session_epoch = Arc::clone(&self.session_epoch);
        let file_writes = Arc::clone(&self.file_writes);
        let sink = Arc::clone(&self.sink);
        self.spawn_task(async move {
            let file_write = file_writes.lock_owned().await;
            let worker_epoch = Arc::clone(&session_epoch);
            let result = tokio::task::spawn_blocking(move || {
                let _file_write = file_write;
                if worker_epoch.load(Ordering::Acquire) != epoch {
                    return Err("Keyfile request was cancelled".into());
                }
                let (_kf, xml) = KeyFile::generate_v2();
                mykeepass_kdbx::atomic_write(&output_path, xml.as_bytes())
                    .map_err(|e| format!("Failed to write keyfile: {e}"))?;
                Ok::<_, String>(output_path)
            })
            .await
            .map_err(|e| format!("Keyfile worker failed: {e}"))
            .and_then(std::convert::identity);
            if session_epoch.load(Ordering::Acquire) == epoch {
                sink(AppEvent::KeyFileGenerated { op_id, result });
            }
        });
    }

    fn spawn_scoped_output(
        &self,
        op_id: u64,
        destination: String,
        attachment: Option<(Uuid, String)>,
    ) {
        let epoch = self.session_epoch();
        let session_epoch = Arc::clone(&self.session_epoch);
        let file_writes = Arc::clone(&self.file_writes);
        let sink = Arc::clone(&self.sink);
        let picker = self.file_picker();
        let vault = attachment.as_ref().and_then(|_| self.active_vault());
        self.spawn_task(async move {
            let result = async {
                let picker = picker.ok_or("File picker unavailable")?;
                let attachment = if let Some((uuid, name)) = attachment {
                    let vault = vault.ok_or("Vault is locked")?;
                    let worker_epoch = Arc::clone(&session_epoch);
                    Some(
                        VaultWorker::new(vault)
                            .run(move |service| {
                                if worker_epoch.load(Ordering::Acquire) != epoch {
                                    return Err(mykeepass_core::VaultError::Locked);
                                }
                                service
                                    .read_attachment(uuid, &name)
                                    .map(|file| Zeroizing::new(file.data.to_vec()))
                            })
                            .await
                            .map_err(|e| e.to_string())?,
                    )
                } else {
                    None
                };
                let file_write = file_writes.lock_owned().await;
                let worker_epoch = Arc::clone(&session_epoch);
                tokio::task::spawn_blocking(move || {
                    let _file_write = file_write;
                    if worker_epoch.load(Ordering::Acquire) != epoch {
                        return Err("Document export was cancelled".into());
                    }
                    if let Some(bytes) = attachment {
                        picker.write_output(&destination, &bytes)
                    } else {
                        let (_key, xml) = KeyFile::generate_v2();
                        picker.write_output(&destination, xml.as_bytes())
                    }
                })
                .await
                .map_err(|e| format!("Document worker failed: {e}"))?
            }
            .await;
            if session_epoch.load(Ordering::Acquire) == epoch {
                sink(AppEvent::ScopedOutputWritten {
                    epoch,
                    op_id,
                    result,
                });
            }
        });
    }

    fn spawn_import_attachment(
        &self,
        op_id: u64,
        entry_uuid: Uuid,
        name: String,
        source_path: PathBuf,
        protected: bool,
    ) {
        let epoch = self.session_epoch();
        let (vault, cache, last_query, local_change_notify) = {
            let Ok(guard) = self.active_session.lock() else {
                return;
            };
            let Some(session) = guard.as_ref() else {
                (self.sink)(AppEvent::MutationFailed {
                    epoch,
                    op_id,
                    error: "Vault is locked".into(),
                    changed: false,
                });
                return;
            };
            (
                Arc::clone(&session.vault),
                Arc::clone(&session.cache),
                Arc::clone(&session.last_query),
                Arc::clone(&session.local_change_notify),
            )
        };
        let session_epoch = Arc::clone(&self.session_epoch);
        let sink = Arc::clone(&self.sink);

        self.spawn_task(async move {
            // Read file into a Zeroizing buffer on the blocking pool before acquiring the vault lock.
            let read_res = tokio::task::spawn_blocking(move || {
                mykeepass_kdbx::read_vault_file(&source_path)
                    .map(Zeroizing::new)
                    .map_err(|e| format!("Failed to read attachment file: {e}"))
            })
            .await
            .map_err(|e| format!("Attachment read worker failed: {e}"))
            .and_then(std::convert::identity);

            let bytes = match read_res {
                Ok(b) => b,
                Err(error) => {
                    if session_epoch.load(Ordering::Acquire) == epoch {
                        sink(AppEvent::MutationFailed {
                            epoch,
                            op_id,
                            error,
                            changed: false,
                        });
                    }
                    return;
                }
            };

            // Cancel before mutating the vault if locked during file read.
            if session_epoch.load(Ordering::Acquire) != epoch {
                return;
            }

            let worker_epoch = Arc::clone(&session_epoch);
            let commit_res = VaultWorker::new(vault)
                .run(move |service| {
                    if worker_epoch.load(Ordering::Acquire) != epoch {
                        return Err(mykeepass_core::VaultError::Locked);
                    }
                    let attach_res = service
                        .attach_file(entry_uuid, name.clone(), bytes.to_vec(), protected)
                        .and_then(|_| service.save())
                        .map_err(|e| e.to_string());
                    if let Err(err) = attach_res {
                        return Ok(Err(err));
                    }
                    let mut req = last_query
                        .lock()
                        .map_or_else(|_| ProjectionRequest::initial(), |g| g.clone());
                    req.selected = Some(entry_uuid);
                    let mut cache_guard = cache
                        .lock()
                        .map_err(|_| mykeepass_core::VaultError::WorkerFailed)?;
                    let page = req
                        .build_page(service, &mut cache_guard)
                        .map_err(|e| e.to_string());
                    Ok(page.map(|p| (format!("Attached '{name}'"), p)))
                })
                .await
                .map_err(|e| e.to_string())
                .and_then(std::convert::identity);

            if session_epoch.load(Ordering::Acquire) != epoch {
                return;
            }
            match commit_res {
                Ok((notice, page)) => {
                    local_change_notify.notify_one();
                    sink(AppEvent::MutationApplied {
                        epoch,
                        op_id,
                        notice,
                        page,
                    });
                }
                Err(error) => sink(AppEvent::MutationFailed {
                    epoch,
                    op_id,
                    error,
                    changed: false,
                }),
            }
        });
    }

    fn spawn_export_attachment(
        &self,
        op_id: u64,
        entry_uuid: Uuid,
        name: String,
        output_path: PathBuf,
    ) {
        let epoch = self.session_epoch();
        let vault = {
            let Ok(guard) = self.active_session.lock() else {
                return;
            };
            let Some(session) = guard.as_ref() else {
                (self.sink)(AppEvent::AttachmentExported {
                    epoch,
                    op_id,
                    result: Err("Vault is locked".into()),
                });
                return;
            };
            Arc::clone(&session.vault)
        };
        let session_epoch = Arc::clone(&self.session_epoch);
        let file_writes = Arc::clone(&self.file_writes);
        let sink = Arc::clone(&self.sink);

        self.spawn_task(async move {
            let data_res = VaultWorker::new(vault)
                .run(move |service| {
                    Ok(service
                        .read_attachment(entry_uuid, &name)
                        .map(|b| Zeroizing::new(b.data.to_vec()))
                        .map_err(|e| e.to_string()))
                })
                .await
                .map_err(|e| e.to_string())
                .and_then(std::convert::identity);

            let bytes = match data_res {
                Ok(b) => b,
                Err(err) => {
                    if session_epoch.load(Ordering::Acquire) == epoch {
                        sink(AppEvent::AttachmentExported {
                            epoch,
                            op_id,
                            result: Err(err),
                        });
                    }
                    return;
                }
            };

            let file_write = file_writes.lock_owned().await;
            let worker_epoch = Arc::clone(&session_epoch);
            let write_res = tokio::task::spawn_blocking(move || {
                let _file_write = file_write;
                if worker_epoch.load(Ordering::Acquire) != epoch {
                    return Err("Attachment export was cancelled".into());
                }
                mykeepass_kdbx::atomic_write(&output_path, &bytes)
                    .map_err(|e| format!("Failed to export attachment: {e}"))?;
                Ok::<_, String>(output_path)
            })
            .await
            .map_err(|e| format!("Attachment export worker failed: {e}"))
            .and_then(std::convert::identity);

            if session_epoch.load(Ordering::Acquire) == epoch {
                sink(AppEvent::AttachmentExported {
                    epoch,
                    op_id,
                    result: write_res,
                });
            }
        });
    }

    #[allow(clippy::too_many_lines)]
    fn spawn_sync_now(&self, op_id: u64, webdav_secret: SecretString) {
        let epoch = self.session_epoch();
        let (vault, cache, last_query, managed_arc, sync_session, sync_lock) = {
            let Ok(guard) = self.active_session.lock() else {
                return;
            };
            let Some(session) = guard.as_ref() else {
                let err = "Vault is locked".to_owned();
                (self.sink)(AppEvent::StorageSynced {
                    epoch,
                    op_id,
                    is_background: false,
                    workspace_changed: false,
                    sync_status: SyncStatusInfo::error(err.clone()),
                    result: Err(err),
                });
                return;
            };
            (
                Arc::clone(&session.vault),
                Arc::clone(&session.cache),
                Arc::clone(&session.last_query),
                Arc::clone(&session.managed),
                Arc::clone(&session.sync_session),
                Arc::clone(&session.sync_lock),
            )
        };
        let secrets = Arc::clone(&self.secret_store);
        let document_storage = self.document_storage.clone();
        let session_epoch = Arc::clone(&self.session_epoch);
        let sink = Arc::clone(&self.sink);

        self.spawn_task(async move {
            let _ = execute_reconcile_cycle(ReconcileParams {
                epoch,
                op_id,
                foreground: None,
                is_background: false,
                webdav_secret,
                vault,
                cache,
                last_query,
                managed: managed_arc,
                sync_session,
                sync_lock,
                secrets,
                document_storage,
                session_epoch,
                sink,
            })
            .await;
        });
    }

    #[allow(clippy::too_many_lines)]
    fn spawn_change_storage(
        &self,
        op_id: u64,
        destination: StorageDestination,
        webdav_secret: SecretString,
        scoped_existing_document: Option<bool>,
    ) {
        let epoch = self.session_epoch();
        let (vault, cache, last_query, managed_arc, sync_session_arc, sync_lock) = {
            let Ok(guard) = self.active_session.lock() else {
                return;
            };
            let Some(session) = guard.as_ref() else {
                (self.sink)(AppEvent::StorageChanged {
                    epoch,
                    op_id,
                    storage: None,
                    last_success: None,
                    result: Err("Vault is locked".into()),
                });
                return;
            };
            (
                Arc::clone(&session.vault),
                Arc::clone(&session.cache),
                Arc::clone(&session.last_query),
                Arc::clone(&session.managed),
                Arc::clone(&session.sync_session),
                Arc::clone(&session.sync_lock),
            )
        };
        let secrets = Arc::clone(&self.secret_store);
        let document_storage = self.document_storage.clone();
        let session_epoch = Arc::clone(&self.session_epoch);
        let sink = Arc::clone(&self.sink);

        self.spawn_task(async move {
            let _sync_guard = sync_lock.lock().await;
            if session_epoch.load(Ordering::Acquire) != epoch {
                return;
            }
            let new_binding = match build_storage_binding(destination) {
                Ok(b) => b,
                Err(err) => {
                    sink(AppEvent::StorageChanged {
                        epoch,
                        op_id,
                        storage: None,
                        last_success: None,
                        result: Err(err),
                    });
                    return;
                }
            };
            let managed_copy = match managed_arc.lock() {
                Ok(g) => g.clone(),
                Err(_) => return,
            };

            let same_provider_kind = matches!(
                (&managed_copy.record.storage, &new_binding),
                (StorageBinding::LocalFile(_), StorageBinding::LocalFile(_))
                    | (
                        StorageBinding::WebDav { .. },
                        StorageBinding::WebDav { .. }
                    )
                    | (
                        StorageBinding::PlatformDocument { .. },
                        StorageBinding::PlatformDocument { .. }
                    )
            );
            if !same_provider_kind && scoped_existing_document.is_none() {
                sink(AppEvent::StorageChanged {
                    epoch,
                    op_id,
                    storage: None,
                    last_success: None,
                    result: Err(
                        "Cannot switch storage provider type after vault setup. Create or open a vault with the desired storage provider instead."
                            .into(),
                    ),
                });
                return;
            }

            sink(AppEvent::SyncStatusChanged {
                epoch,
                op_id,
                status: SyncStatusInfo::syncing("Updating storage settings & syncing…"),
            });

            let staged_secret = match (&new_binding, &managed_copy.record.storage) {
                (
                    StorageBinding::WebDav { credential_key, .. },
                    previous
                ) if scoped_existing_document.is_some()
                    && !webdav_secret.expose_secret().is_empty()
                    && !matches!(previous, StorageBinding::WebDav { credential_key: old, .. } if old == credential_key) =>
                {
                    Some(credential_key.clone())
                }
                _ => None,
            };
            let prep_secrets = secrets.clone();
            let binding_for_prep = new_binding.clone();
            let prep = tokio::task::spawn_blocking(move || {
                prepare_storage_provider(
                    &binding_for_prep,
                    prep_secrets.as_ref(),
                    &webdav_secret,
                    document_storage.as_deref(),
                )
            })
            .await
            .map_err(|e| e.to_string())
            .and_then(std::convert::identity);

            let (provider, remote_path) = match prep {
                Ok(p) => p,
                Err(err) => {
                    if session_epoch.load(Ordering::Acquire) == epoch {
                        sink(AppEvent::StorageChanged {
                            epoch,
                            op_id,
                            storage: None,
                            last_success: None,
                            result: Err(err),
                        });
                    }
                    return;
                }
            };

            // Permission and credential repairs keep the registered target's
            // identity and must not recreate it if it has gone missing.
            let same_target = managed_copy.record.storage.same_target(&new_binding);
            let mut candidate = managed_copy;
            candidate.record.storage = new_binding.clone();
            let mut next_sync_session = if same_target {
                sync_session_arc.lock().map_or_else(|_| mykeepass_sync::SyncSessionState::default(), |state| state.clone())
            } else {
                candidate.record.storage_revision = None;
                candidate.record.acknowledged_digest = None;
                candidate.record.last_success = None;
                candidate.record.initial_publication = scoped_existing_document != Some(true);
                mykeepass_sync::SyncSessionState::default()
            };
            let mut options = mykeepass_sync::SyncCycleOptions::default();
            options.merge_options.require_matching_root_uuid = scoped_existing_document == Some(true);

            let reconcile_res = candidate
                .reconcile_record(
                    &vault,
                    provider.as_ref(),
                    &remote_path,
                    &mut next_sync_session,
                    None,
                    options,
                )
                .await
                .map_err(|e| e.to_string())
                .and_then(|(_, record)| record.ok_or_else(|| "The private copy changed during sync. Try again.".to_owned()));

            let updated = match reconcile_res {
                Ok(record) => record,
                Err(err) => {
                    if let Some(key) = staged_secret {
                        let _ = tokio::task::spawn_blocking(move || secrets.delete_secret(&key)).await;
                    }
                    if session_epoch.load(Ordering::Acquire) == epoch {
                        sink(AppEvent::StorageChanged {
                            epoch,
                            op_id,
                            storage: None,
                            last_success: None,
                            result: Err(format!(
                                "Destination reconciliation failed; previous settings kept: {err}"
                            )),
                        });
                    }
                    return;
                }
            };

            if session_epoch.load(Ordering::Acquire) != epoch {
                return;
            }
            if let Ok(mut guard) = sync_session_arc.lock() {
                *guard = next_sync_session;
            }
            let last_success = format_last_success(updated.last_success.as_deref());
            if let Ok(mut guard) = managed_arc.lock() {
                guard.record = updated;
            }
            let provider_label = provider_label_for(&new_binding);

            let page_res = VaultWorker::new(vault)
                .run(move |service| {
                    let req = last_query
                        .lock()
                        .map_or_else(|_| ProjectionRequest::initial(), |g| g.clone());
                    let mut cache_guard = cache
                        .lock()
                        .map_err(|_| mykeepass_core::VaultError::WorkerFailed)?;
                    req.build_page(service, &mut cache_guard)
                })
                .await
                .map_err(|e| e.to_string());

            if session_epoch.load(Ordering::Acquire) == epoch {
                sink(AppEvent::StorageChanged {
                    epoch,
                    op_id,
                    storage: Some(new_binding),
                    last_success,
                    result: page_res.map(|p| {
                        (
                            provider_label,
                            "Storage settings updated and synchronized".to_owned(),
                            p,
                        )
                    }),
                });
            }
        });
    }

    fn spawn_remove_vault(&self, op_id: u64, vault_id: String, force_unsynced: bool) {
        let managed_dir = self.paths.managed_dir.clone();
        let sink = Arc::clone(&self.sink);
        let session_keys = Arc::clone(&self.session_keys);
        self.spawn_task(async move {
            let result = tokio::task::spawn_blocking(move || {
                let store = ManagedVaultStore::open(managed_dir).map_err(|e| e.to_string())?;
                #[cfg(target_os = "android")]
                let _lease = store.try_lease().map_err(|_| "Another vault operation is in progress. Try again.")?;
                let record = store
                    .list()
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .find(|r| r.id == vault_id)
                    .ok_or_else(|| "Vault not found in registry".to_owned())?;
                let has_unsynced =
                    record.initial_publication
                    || (store.working_path(&record.id).is_ok_and(|path| path.is_file())
                        && store.pending(&record).unwrap_or(true));
                if has_unsynced && !force_unsynced {
                    return Err(
                        "This vault has unsynced private changes. Confirm forced removal to remove it from this device (your external storage file will not be deleted)."
                            .into(),
                    );
                }
                store.remove(&record.id).map_err(|e| e.to_string())?;
                session_keys.forget(&record.id);
                Ok::<_, String>(record.id)
            })
            .await
            .map_err(|e| format!("Remove vault worker failed: {e}"))
            .and_then(std::convert::identity);
            sink(AppEvent::VaultRemoved { op_id, result });
        });
    }

    fn spawn_copy_clipboard(&self, label: String, secret: SecretString, ttl_secs: u64) {
        let epoch = self.session_epoch();
        if self.lock_in_flight.load(Ordering::Acquire) {
            return;
        }
        let clipboard = Arc::clone(&self.clipboard);
        let sink = Arc::clone(&self.sink);
        let session_epoch = Arc::clone(&self.session_epoch);
        let ttl = std::time::Duration::from_secs(ttl_secs.max(1));

        self.spawn_task(async move {
            let clip_for_copy = Arc::clone(&clipboard);
            let worker_epoch = Arc::clone(&session_epoch);
            let copy_res = tokio::task::spawn_blocking(move || {
                clip_for_copy.lock().ok().and_then(|mut tracker| {
                    (worker_epoch.load(Ordering::Acquire) == epoch)
                        .then(|| tracker.copy(label, &secret, ttl))
                })
            })
            .await
            .ok()
            .flatten();

            let Some((generation, status)) = copy_res else {
                return;
            };
            let should_expire = status.owned && status.error.is_none();
            if session_epoch.load(Ordering::Acquire) == epoch {
                sink(AppEvent::ClipboardUpdated { status });
            }

            if should_expire {
                tokio::time::sleep(ttl).await;
                let clip_for_clear = Arc::clone(&clipboard);
                let cleared = tokio::task::spawn_blocking(move || {
                    let mut tracker = clip_for_clear.lock().ok()?;
                    if tracker.generation() != generation {
                        return None;
                    }
                    Some(tracker.clear_if_owned())
                })
                .await
                .ok()
                .flatten();
                if let Some(status) = cleared {
                    sink(AppEvent::ClipboardUpdated { status });
                }
            }
        });
    }

    fn spawn_clear_clipboard(&self) {
        let clipboard = Arc::clone(&self.clipboard);
        let sink = Arc::clone(&self.sink);
        self.spawn_task(async move {
            let cleared = tokio::task::spawn_blocking(move || {
                clipboard
                    .lock()
                    .ok()
                    .map(|mut tracker| tracker.clear_if_owned())
            })
            .await
            .ok()
            .flatten();
            if let Some(status) = cleared {
                sink(AppEvent::ClipboardUpdated { status });
            }
        });
    }

    fn spawn_load_settings(&self, op_id: u64) {
        let config_file = self.paths.config_file.clone();
        let sink = Arc::clone(&self.sink);
        self.spawn_task(async move {
            let result = tokio::task::spawn_blocking(move || {
                AppConfig::load(&config_file).map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| format!("Settings load worker failed: {e}"))
            .and_then(std::convert::identity);
            sink(AppEvent::SettingsLoaded { op_id, result });
        });
    }

    fn spawn_save_settings(&self, op_id: u64, config: AppConfig) {
        let config_file = self.paths.config_file.clone();
        let sink = Arc::clone(&self.sink);
        self.spawn_task(async move {
            let result = tokio::task::spawn_blocking(move || {
                config.save(&config_file).map_err(|e| e.to_string())?;
                Ok::<_, String>(config)
            })
            .await
            .map_err(|e| format!("Settings save worker failed: {e}"))
            .and_then(std::convert::identity);
            sink(AppEvent::SettingsSaved { op_id, result });
        });
    }

    fn spawn_check_biometrics(&self, op_id: u64, registered: Option<String>) {
        let epoch = self.session_epoch();
        let vault_id = registered.or_else(|| {
            self.active_session
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(|s| s.vault_id.clone()))
        });
        let biometrics = self.biometrics.clone();
        let secrets = Arc::clone(
            self.biometric_secrets
                .as_ref()
                .unwrap_or(&self.secret_store),
        );
        let session_epoch = Arc::clone(&self.session_epoch);
        let sink = Arc::clone(&self.sink);

        self.spawn_task(async move {
            let result = tokio::task::spawn_blocking(move || {
                let available = biometrics.as_ref().is_some_and(|gate| gate.is_available());
                let enrolled = if let Some(id) = vault_id {
                    secrets
                        .contains_secret(&format!("quick-unlock:{id}"))
                        .unwrap_or(false)
                } else {
                    false
                };
                let detail = if !available {
                    "Biometric hardware unavailable on this device".into()
                } else if enrolled {
                    "Biometric quick-unlock enabled for this vault".into()
                } else {
                    "Biometrics available · not enrolled for this vault".into()
                };
                Ok::<_, String>(BiometricQuickUnlockStatus {
                    available,
                    enrolled,
                    detail,
                })
            })
            .await
            .map_err(|e| format!("Biometric status worker failed: {e}"))
            .and_then(std::convert::identity);

            if session_epoch.load(Ordering::Acquire) == epoch {
                sink(AppEvent::BiometricStatusUpdated {
                    epoch,
                    op_id,
                    result,
                });
            }
        });
    }

    fn spawn_enroll_biometric(&self, op_id: u64, password: Option<SecretString>) {
        let epoch = self.session_epoch();
        let sealed_store = self.biometric_secrets.is_some();
        let active = self.active_session.lock().ok().and_then(|g| {
            g.as_ref()
                .map(|s| (s.vault_id.clone(), Arc::clone(&s.vault)))
        });
        let biometrics = self.biometrics.clone();
        let secrets = Arc::clone(
            self.biometric_secrets
                .as_ref()
                .unwrap_or(&self.secret_store),
        );
        let session_epoch = Arc::clone(&self.session_epoch);
        let sink = Arc::clone(&self.sink);

        self.spawn_task(async move {
            let result = enroll_password(active, password, sealed_store).await;
            let epoch_check = Arc::clone(&session_epoch);
            let result = tokio::task::spawn_blocking(move || {
                let (id, password) = result?;
                let Some(gate) = biometrics else {
                    return Err("Biometric hardware is unavailable".into());
                };
                if !sealed_store {
                    gate.verify("Enroll MyKeePass vault for biometric quick-unlock")
                        .map_err(|e| e.to_string())?;
                }
                if epoch_check.load(Ordering::Acquire) != epoch {
                    return Err("Session locked before keychain enrollment".into());
                }
                secrets
                    .set_secret(
                        &format!("quick-unlock:{id}"),
                        password.expose_secret().as_bytes(),
                    )
                    .map_err(|e| e.to_string())?;
                Ok(BiometricQuickUnlockStatus {
                    available: true,
                    enrolled: true,
                    detail: "Biometric quick-unlock enabled for this vault".into(),
                })
            })
            .await
            .map_err(|e| format!("Biometric enroll worker failed: {e}"))
            .and_then(std::convert::identity);

            if session_epoch.load(Ordering::Acquire) == epoch {
                sink(AppEvent::BiometricStatusUpdated {
                    epoch,
                    op_id,
                    result,
                });
            }
        });
    }

    fn spawn_revoke_biometric(&self, op_id: u64) {
        let epoch = self.session_epoch();
        let vault_id = self
            .active_session
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.vault_id.clone()));
        let biometrics = self.biometrics.clone();
        let secrets = Arc::clone(
            self.biometric_secrets
                .as_ref()
                .unwrap_or(&self.secret_store),
        );
        let session_epoch = Arc::clone(&self.session_epoch);
        let sink = Arc::clone(&self.sink);

        self.spawn_task(async move {
            let result = tokio::task::spawn_blocking(move || {
                let Some(id) = vault_id else {
                    return Err("No active vault".into());
                };
                secrets
                    .delete_secret(&format!("quick-unlock:{id}"))
                    .map_err(|e| e.to_string())?;
                let available = biometrics.as_ref().is_some_and(|g| g.is_available());
                Ok(BiometricQuickUnlockStatus {
                    available,
                    enrolled: false,
                    detail: "Biometric quick-unlock revoked for this vault".into(),
                })
            })
            .await
            .map_err(|e| format!("Biometric revoke worker failed: {e}"))
            .and_then(std::convert::identity);

            if session_epoch.load(Ordering::Acquire) == epoch {
                sink(AppEvent::BiometricStatusUpdated {
                    epoch,
                    op_id,
                    result,
                });
            }
        });
    }
}

async fn enroll_password(
    active: Option<(String, Arc<AsyncMutex<VaultService>>)>,
    password: Option<SecretString>,
    sealed_store: bool,
) -> Result<(String, SecretString), String> {
    let (id, vault) = active.ok_or("Unlock a vault before enrolling biometrics")?;
    if let Some(password) = password {
        return Ok((id, password));
    }
    if !sealed_store {
        return Err("Platform-sealed biometrics are unavailable".into());
    }
    let password = VaultWorker::new(vault)
        .run(|vault| Ok(vault.password_for_quick_unlock()))
        .await
        .map_err(|error| error.to_string())?
        .ok_or("Quick unlock requires a password-only vault")?;
    Ok((id, password))
}

/// Target of a managed create, open or returning unlock operation.
#[derive(Debug)]
pub enum ManagedVaultTarget {
    /// Create a new vault.
    Create {
        /// Display name.
        name: String,
        /// Destination chosen for the vault.
        destination: StorageDestination,
    },
    /// Import an existing vault.
    OpenExternal {
        /// Source of the existing encrypted vault.
        destination: StorageDestination,
    },
    /// Unlock a registered vault with manually supplied credentials.
    UnlockRegistered {
        /// Registry identifier.
        vault_id: String,
        /// Download and verify the private copy if it is missing.
        recover: bool,
    },
    /// Unlock the private offline copy using the OS-session cache.
    SessionKey {
        /// Registry identifier.
        vault_id: String,
    },
    /// Unseal a password with the OS and unlock offline.
    Biometric {
        /// Registry identifier.
        vault_id: String,
    },
}

enum KeyFileSource {
    Path(PathBuf),
    Scoped(Arc<PickedBytes>),
}

struct OpenManagedParams {
    paths: AppPaths,
    kind: ManagedVaultTarget,
    password: SecretString,
    keyfile: Option<KeyFileSource>,
    session_keys: Arc<SessionKeys>,
    key_generation: Option<u64>,
    biometric_secrets: Option<Arc<dyn SecretStore>>,
    webdav_secret: SecretString,
    secret_store: Arc<dyn SecretStore>,
    backup_store: Arc<dyn BackupStore>,
    document_storage: Option<Arc<dyn DocumentStorageFactory>>,
    use_fast_test_kdf: bool,
    expected_epoch: u64,
    session_epoch: Arc<AtomicU64>,
}

fn provider_label_for(binding: &StorageBinding) -> String {
    match binding {
        StorageBinding::LocalFile(_) => "Local file".into(),
        StorageBinding::WebDav { .. } => "WebDAV".into(),
        StorageBinding::PlatformDocument { provider_hint, .. } => {
            if provider_hint.trim().is_empty() {
                "Device / Cloud File".into()
            } else {
                provider_hint.clone()
            }
        }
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
        let has_pending_changes = record.initial_publication
            || (store
                .working_path(&record.id)
                .is_ok_and(|path| path.is_file())
                && store.pending(&record).unwrap_or(true));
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
        theme: config.theme,
        clipboard_clear_seconds: config.clipboard_clear_seconds,
        browser_integration_enabled: config.browser_integration_enabled,
        auto_lock_minutes: config.auto_lock_minutes,
        page: page_number,
        pages: page_count,
        vaults,
    })
}

#[allow(clippy::too_many_lines)]
async fn run_open_managed(
    params: OpenManagedParams,
) -> Result<(ActiveSession, OpenedVaultSummary), String> {
    let biometric = matches!(params.kind, ManagedVaultTarget::Biometric { .. });
    let from_cache = matches!(params.kind, ManagedVaultTarget::SessionKey { .. });
    if !biometric
        && !from_cache
        && params.password.expose_secret().is_empty()
        && params.keyfile.is_none()
    {
        return Err("Please enter a master password or select a keyfile".into());
    }

    let is_create = matches!(params.kind, ManagedVaultTarget::Create { .. });
    let recover = matches!(
        params.kind,
        ManagedVaultTarget::UnlockRegistered { recover: true, .. }
    );
    let existing_id = match &params.kind {
        ManagedVaultTarget::UnlockRegistered { vault_id, .. }
        | ManagedVaultTarget::Biometric { vault_id }
        | ManagedVaultTarget::SessionKey { vault_id } => Some(vault_id.clone()),
        _ => None,
    };

    let (create_name, storage_binding) = match &params.kind {
        ManagedVaultTarget::Create { name, destination } => {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err("Please enter a vault name".into());
            }
            let binding = build_storage_binding(destination.clone())?;
            (Some(trimmed.to_owned()), Some(binding))
        }
        ManagedVaultTarget::OpenExternal { destination } => {
            let binding = build_storage_binding(destination.clone())?;
            (None, Some(binding))
        }
        ManagedVaultTarget::UnlockRegistered { .. }
        | ManagedVaultTarget::Biometric { .. }
        | ManagedVaultTarget::SessionKey { .. } => (None, None),
    };

    let managed_dir = params.paths.managed_dir.clone();
    let existing_flag = existing_id.is_some();

    let (store, record, missing_copy, lease) = tokio::task::spawn_blocking(move || {
        let store = ManagedVaultStore::open(managed_dir).map_err(|e| e.to_string())?;
        #[cfg(target_os = "android")]
        let lease = store
            .try_lease()
            .map_err(|_| "Another vault operation is in progress. Try again.")?;
        #[cfg(not(target_os = "android"))]
        let lease = ();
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
                StorageBinding::PlatformDocument { display_name, .. } => {
                    PathBuf::from(display_name)
                        .file_stem()
                        .map_or_else(|| "Vault".into(), |s| s.to_string_lossy().into_owned())
                }
            });
            store
                .allocate(derived_name, binding)
                .map_err(|e| e.to_string())?
        };
        let working_path = store.working_path(&record.id).map_err(|e| e.to_string())?;
        let missing = !working_path.is_file();
        Ok::<_, String>((store, record, missing, lease))
    })
    .await
    .map_err(|e| e.to_string())??;

    if existing_flag && missing_copy && !recover {
        return Err(
            "Local vault data is missing on this device. Choose Recover from storage to download it again.".into(),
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
    let mut webdav_credentials = None;
    let mut staged_path: Option<PathBuf> = None;
    let mut fetched_revision = None;

    if !existing_flag || needs_fetch {
        let binding = record.storage.clone();
        let secrets = Arc::clone(&params.secret_store);
        let input = params.webdav_secret.clone();
        let document_storage = params.document_storage.clone();
        let resolved = tokio::task::spawn_blocking(move || {
            resolve_storage_provider(
                &binding,
                secrets.as_ref(),
                &input,
                document_storage.as_deref(),
            )
        })
        .await
        .map_err(|e| e.to_string())??;

        let provider = resolved.provider;
        let remote_path = resolved.resource;
        webdav_credentials = resolved.webdav_credentials;
        if is_create
            && let Ok(Some(metadata)) = provider.stat(&remote_path).await
            && !provider.is_initial_upload_placeholder(&metadata)
        {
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
            let digest = tokio::task::spawn_blocking(move || {
                mykeepass_kdbx::atomic_write(&staging, &downloaded.bytes)?;
                Ok::<_, std::io::Error>(ManagedVaultStore::digest(&downloaded.bytes))
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
            fetched_revision = Some((digest, downloaded.metadata.etag));
        }
        prepared = Some((provider, remote_path));
    }

    if params.session_epoch.load(Ordering::Acquire) != params.expected_epoch {
        return Err("Opening cancelled".into());
    }

    let working_path = store.working_path(&record.id).map_err(|e| e.to_string())?;
    let password = params.password;
    let keyfile = params.keyfile;
    let biometric_store = params.biometric_secrets;
    let session_keys = params.session_keys;
    let key_generation = params.key_generation;
    let secrets = params.secret_store;
    let vault_id = record.id.clone();
    let backup = Arc::clone(&params.backup_store);
    let db_config = if params.use_fast_test_kdf {
        DatabaseConfig::fast_test_v4_1()
    } else {
        DatabaseConfig::default_v4_1()
    };
    let store_copy = store.clone();
    let mut record_copy = record.clone();
    let vault_name_for_create = record.name.clone();
    let expected_epoch = params.expected_epoch;
    let session_epoch = Arc::clone(&params.session_epoch);

    let (vault_arc, cache_arc, initial_page, managed_sync, notice) =
        tokio::task::spawn_blocking(move || {
            let password = if biometric {
                let store = biometric_store.ok_or("Biometric quick unlock is unavailable")?;
                let bytes = store
                    .get_secret(&format!("quick-unlock:{vault_id}"))
                    .map_err(|_| "Biometric unlock failed. Use your master password.")?
                    .ok_or("Biometric quick unlock is unavailable. Use your master password.")?;
                let text = std::str::from_utf8(&bytes)
                    .map_err(|_| "Stored credential is invalid. Use your master password.")?;
                SecretString::from(text.to_owned())
            } else {
                password
            };
            if session_epoch.load(Ordering::Acquire) != expected_epoch {
                return Err("Opening cancelled".into());
            }
            let mut credentials = if from_cache {
                let material = key_generation
                    .and_then(|generation| session_keys.get(&vault_id, generation))
                    .ok_or("Session unlock is unavailable. Enter your vault credentials.")?;
                MasterCredentials::from_composite_material(material)
            } else {
                MasterCredentials::new()
            };
            if !password.expose_secret().is_empty() {
                credentials = credentials.with_password(password);
            }
            if let Some(keyfile) = keyfile {
                let kf = match keyfile {
                    KeyFileSource::Path(path) => KeyFile::from_file(&path),
                    KeyFileSource::Scoped(file) => KeyFile::parse(&file.bytes),
                }
                .map_err(|e| format!("Invalid keyfile: {e}"))?;
                credentials = credentials.with_key_file(kf);
            }

            let mut vault = VaultService::new().with_backup_store(backup);
            #[cfg(target_os = "android")]
            vault.hold_managed_lease(lease);
            #[cfg(not(target_os = "android"))]
            let () = lease;
            let notice = if is_create {
                vault.create_with_config(vault_name_for_create, db_config, credentials);
                vault.save_as(&working_path).map_err(|e| e.to_string())?;
                "New KDBX 4.1 vault created and saved"
            } else {
                if let Some(staging) = staged_path {
                    let res = vault.open_staged_file(&staging, working_path, credentials);
                    let _ = std::fs::remove_file(staging);
                    res.map_err(|e| e.to_string())?;
                } else if let Err(error) = vault.open_file(&working_path, credentials) {
                    if from_cache {
                        session_keys.forget(&vault_id);
                        return Err("Session unlock failed. Enter your vault credentials.".into());
                    }
                    return Err(error.to_string());
                }
                "Vault unlocked"
            };

            if session_epoch.load(Ordering::Acquire) != expected_epoch {
                vault.lock();
                return Err("Opening cancelled".into());
            }

            if let Some((digest, etag)) = fetched_revision {
                record_copy.acknowledged_digest = Some(digest);
                record_copy.storage_revision = etag;
                record_copy.last_success = Some(
                    Timestamp::now()
                        .display_with_offset(Offset::UTC)
                        .to_string(),
                );
                record_copy.initial_publication = false;
            }
            let mut cache = ProjectionCache::default();
            let initial_page = ProjectionRequest::initial()
                .build_page(&vault, &mut cache)
                .map_err(|e| e.to_string())?;

            if let Some(auth) = webdav_credentials {
                auth.save(secrets.as_ref())?;
            }
            store_copy.save(&record_copy).map_err(|e| e.to_string())?;

            if !from_cache
                && let Some(generation) = key_generation
                && let Some(material) = vault.cacheable_composite_material()
            {
                session_keys.save(&vault_id, material, generation);
            }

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

    // For local-file or scoped platform-document creation, perform initial publication
    // right away so the user's chosen `.kdbx` document is populated immediately.
    let mut final_managed = managed_sync;
    if is_create
        && let Some((provider, remote_path)) = prepared
        && matches!(
            record.storage,
            StorageBinding::LocalFile(_) | StorageBinding::PlatformDocument { .. }
        )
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

    let sync_status = sync_status_for_managed(&final_managed);

    let summary = OpenedVaultSummary {
        vault_id: final_managed.record.id.clone(),
        vault_name: initial_page.vault_name.clone(),
        provider_label: provider_label_for(&final_managed.record.storage),
        storage: final_managed.record.storage.clone(),
        sync_status,
        new_registration: !existing_flag,
        notice,
        workspace: initial_page,
    };

    let initial_vault_rev = vault_arc.lock().await.revision();
    let initial_pending = final_managed.record.initial_publication
        || final_managed
            .store
            .pending(&final_managed.record)
            .unwrap_or(true);
    let seeded_sync_session = mykeepass_sync::SyncSessionState {
        last_synced_etag: final_managed.record.storage_revision.clone(),
        last_synced_local_revision: (!initial_pending).then_some(initial_vault_rev).flatten(),
        last_synced_at: final_managed
            .record
            .last_success
            .as_deref()
            .and_then(|s| s.parse().ok()),
        pending_upload: initial_pending,
        target_registered: !final_managed.record.initial_publication,
    };

    let (shutdown_tx, _shutdown_rx) = watch::channel(false);
    let session = ActiveSession {
        vault: vault_arc,
        cache: cache_arc,
        last_query: Arc::new(StdMutex::new(ProjectionRequest::initial())),
        managed: Arc::new(StdMutex::new(final_managed)),
        sync_session: Arc::new(StdMutex::new(seeded_sync_session)),
        sync_lock: Arc::new(AsyncMutex::new(())),
        local_change_notify: Arc::new(Notify::new()),
        shutdown_tx,
        vault_id: summary.vault_id.clone(),
    };

    Ok((session, summary))
}

struct ReconcileParams {
    foreground: Option<watch::Receiver<bool>>,
    epoch: u64,
    op_id: u64,
    is_background: bool,
    webdav_secret: SecretString,
    vault: Arc<AsyncMutex<VaultService>>,
    cache: Arc<StdMutex<ProjectionCache>>,
    last_query: Arc<StdMutex<ProjectionRequest>>,
    managed: Arc<StdMutex<ManagedSync>>,
    sync_session: Arc<StdMutex<mykeepass_sync::SyncSessionState>>,
    sync_lock: Arc<AsyncMutex<()>>,
    secrets: Arc<dyn SecretStore>,
    document_storage: Option<Arc<dyn DocumentStorageFactory>>,
    session_epoch: Arc<AtomicU64>,
    sink: EventCallback,
}

#[allow(clippy::too_many_lines)]
async fn execute_reconcile_cycle(params: ReconcileParams) -> Result<(), String> {
    let _sync_guard = params.sync_lock.lock().await;
    if params.session_epoch.load(Ordering::Acquire) != params.epoch
        || params
            .foreground
            .as_ref()
            .is_some_and(|foreground| !*foreground.borrow())
    {
        return Ok(());
    }

    let managed_copy = match params.managed.lock() {
        Ok(g) => g.clone(),
        Err(_) => return Err("Managed sync lock poisoned".into()),
    };

    (params.sink)(AppEvent::SyncStatusChanged {
        epoch: params.epoch,
        op_id: params.op_id,
        status: SyncStatusInfo::syncing("Connecting to storage…"),
    });

    let binding = managed_copy.record.storage.clone();
    let secrets = Arc::clone(&params.secrets);
    let webdav_secret = params.webdav_secret;
    let document_storage = params.document_storage;
    let prep = tokio::task::spawn_blocking(move || {
        prepare_storage_provider(
            &binding,
            secrets.as_ref(),
            &webdav_secret,
            document_storage.as_deref(),
        )
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(std::convert::identity);

    let (provider, remote_path) = match prep {
        Ok(p) => p,
        Err(err) => {
            if params.session_epoch.load(Ordering::Acquire) == params.epoch {
                (params.sink)(AppEvent::StorageSynced {
                    epoch: params.epoch,
                    op_id: params.op_id,
                    is_background: params.is_background,
                    workspace_changed: false,
                    sync_status: SyncStatusInfo::error(err.clone()),
                    result: Err(err.clone()),
                });
            }
            return Err(err);
        }
    };

    if params.session_epoch.load(Ordering::Acquire) != params.epoch {
        return Ok(());
    }

    (params.sink)(AppEvent::SyncStatusChanged {
        epoch: params.epoch,
        op_id: params.op_id,
        status: SyncStatusInfo::syncing("Checking & reconciling with storage…"),
    });

    let mut sync_session = params.sync_session.lock().map_or_else(
        |_| mykeepass_sync::SyncSessionState::default(),
        |g| g.clone(),
    );
    let initial_revision = params.vault.lock().await.revision();
    let reconcile_res = managed_copy
        .reconcile(
            &params.vault,
            provider.as_ref(),
            &remote_path,
            &mut sync_session,
            None,
            mykeepass_sync::SyncCycleOptions::default(),
        )
        .await;

    if let Ok(mut g) = params.sync_session.lock() {
        *g = sync_session.clone();
    }

    if params.session_epoch.load(Ordering::Acquire) != params.epoch {
        return Ok(());
    }

    let outcome = match reconcile_res {
        Ok(outcome) => outcome,
        Err(error) => {
            let err = error.to_string();
            // The merge engine can commit the private copy before a failed upload.
            let workspace_changed = params.vault.lock().await.revision() != initial_revision;
            if params.session_epoch.load(Ordering::Acquire) != params.epoch {
                return Ok(());
            }
            (params.sink)(AppEvent::StorageSynced {
                epoch: params.epoch,
                op_id: params.op_id,
                is_background: params.is_background,
                workspace_changed,
                sync_status: SyncStatusInfo::for_reconcile_error(&error),
                result: Err(err.clone()),
            });
            return Err(err);
        }
    };

    // Refresh managed record metadata after reconciliation.
    let store_refresh = managed_copy.store.clone();
    let id_refresh = managed_copy.record.id.clone();
    let mut last_success = sync_session
        .last_synced_at
        .map(|dt| dt.display_with_offset(Offset::UTC).to_string());
    if let Ok(Some(updated)) = tokio::task::spawn_blocking(move || {
        store_refresh
            .list()
            .ok()
            .and_then(|list| list.into_iter().find(|r| r.id == id_refresh))
    })
    .await
    {
        if updated.last_success.is_some() {
            last_success.clone_from(&updated.last_success);
        }
        if let Ok(mut g) = params.managed.lock() {
            g.record = updated;
        }
    }

    let workspace_changed = matches!(
        outcome.action,
        mykeepass_sync::SyncAction::PulledRemote | mykeepass_sync::SyncAction::MergedAndUploaded
    );

    let (sync_status, notice) = sync_status_for_outcome(
        &outcome,
        sync_session.pending_upload,
        last_success.as_deref(),
    );

    let last_query = Arc::clone(&params.last_query);
    let cache = Arc::clone(&params.cache);
    let page_res = VaultWorker::new(params.vault)
        .run(move |service| {
            let req = last_query
                .lock()
                .map_or_else(|_| ProjectionRequest::initial(), |g| g.clone());
            let mut cache_guard = cache
                .lock()
                .map_err(|_| mykeepass_core::VaultError::WorkerFailed)?;
            req.build_page(service, &mut cache_guard)
        })
        .await
        .map_err(|e| e.to_string());

    if params.session_epoch.load(Ordering::Acquire) == params.epoch {
        let final_status = match &page_res {
            Ok(_) => sync_status,
            Err(err) => SyncStatusInfo::error(err.clone()),
        };
        let ret = page_res.as_ref().map(|_| ()).map_err(Clone::clone);
        (params.sink)(AppEvent::StorageSynced {
            epoch: params.epoch,
            op_id: params.op_id,
            is_background: params.is_background,
            workspace_changed,
            sync_status: final_status,
            result: page_res.map(|p| (notice, p)),
        });
        return ret;
    }
    Ok(())
}

struct BackgroundSyncContext {
    epoch: u64,
    vault: Arc<AsyncMutex<VaultService>>,
    cache: Arc<StdMutex<ProjectionCache>>,
    last_query: Arc<StdMutex<ProjectionRequest>>,
    managed: Arc<StdMutex<ManagedSync>>,
    sync_session: Arc<StdMutex<mykeepass_sync::SyncSessionState>>,
    sync_lock: Arc<AsyncMutex<()>>,
    local_change_notify: Arc<Notify>,
    shutdown_rx: watch::Receiver<bool>,
    secrets: Arc<dyn SecretStore>,
    document_storage: Option<Arc<dyn DocumentStorageFactory>>,
    session_epoch: Arc<AtomicU64>,
    sink: EventCallback,
    config: AutoSyncConfig,
    foreground: watch::Receiver<bool>,
}

type LocalFileFingerprint = (Option<SystemTime>, u64);

async fn probe_local_fingerprint(
    managed: &Arc<StdMutex<ManagedSync>>,
) -> Option<LocalFileFingerprint> {
    let path = {
        let guard = managed.lock().ok()?;
        match &guard.record.storage {
            StorageBinding::LocalFile(p) => p.clone(),
            StorageBinding::WebDav { .. } | StorageBinding::PlatformDocument { .. } => {
                return None;
            }
        }
    };
    tokio::task::spawn_blocking(move || {
        let meta = std::fs::metadata(&path).ok()?;
        Some((meta.modified().ok(), meta.len()))
    })
    .await
    .ok()
    .flatten()
}

fn background_backoff(consecutive_failures: u32) -> Duration {
    let shift = consecutive_failures.saturating_sub(1).min(6);
    Duration::from_secs(5u64.saturating_mul(1u64 << shift)).min(Duration::from_secs(300))
}

async fn run_background_sync_loop(mut ctx: BackgroundSyncContext) {
    let mut debounce_deadline: Option<tokio::time::Instant> = None;
    let mut poll_deadline = tokio::time::Instant::now() + ctx.config.initial_delay;
    let mut local_watch_deadline = tokio::time::Instant::now() + ctx.config.local_watch_interval;
    let mut last_local_fp = probe_local_fingerprint(&ctx.managed).await;
    let mut consecutive_failures: u32 = 0;

    loop {
        if *ctx.shutdown_rx.borrow() || ctx.session_epoch.load(Ordering::Acquire) != ctx.epoch {
            break;
        }

        if !*ctx.foreground.borrow_and_update() {
            tokio::select! {
                _ = ctx.shutdown_rx.changed() => {},
                _ = ctx.foreground.changed() => {},
            }
            continue;
        }

        let sync_deadline = match debounce_deadline {
            Some(d) => d.min(poll_deadline),
            None => poll_deadline,
        };

        let is_local = ctx
            .managed
            .lock()
            .is_ok_and(|g| matches!(g.record.storage, StorageBinding::LocalFile(_)));

        let next_tick = if is_local {
            sync_deadline.min(local_watch_deadline)
        } else {
            sync_deadline
        };

        let mut should_sync = false;

        tokio::select! {
            res = ctx.shutdown_rx.changed() => {
                if res.is_err() || *ctx.shutdown_rx.borrow() {
                    break;
                }
            }
            _ = ctx.foreground.changed() => {}
            () = ctx.local_change_notify.notified() => {
                debounce_deadline = Some(tokio::time::Instant::now() + ctx.config.debounce_duration);
                consecutive_failures = 0;
            }
            () = tokio::time::sleep_until(next_tick) => {
                let now = tokio::time::Instant::now();
                if debounce_deadline.is_some_and(|d| d <= now) {
                    debounce_deadline = None;
                    should_sync = true;
                } else if poll_deadline <= now {
                    should_sync = true;
                } else if is_local && local_watch_deadline <= now {
                    local_watch_deadline = now + ctx.config.local_watch_interval;
                    let current_fp = probe_local_fingerprint(&ctx.managed).await;
                    if current_fp.is_some() && current_fp != last_local_fp {
                        last_local_fp = current_fp;
                        should_sync = true;
                    }
                }
            }
        }

        if !should_sync {
            continue;
        }
        if *ctx.shutdown_rx.borrow() || ctx.session_epoch.load(Ordering::Acquire) != ctx.epoch {
            break;
        }

        let res = execute_reconcile_cycle(ReconcileParams {
            epoch: ctx.epoch,
            op_id: 0,
            foreground: Some(ctx.foreground.clone()),
            is_background: true,
            webdav_secret: SecretString::from(String::new()),
            vault: Arc::clone(&ctx.vault),
            cache: Arc::clone(&ctx.cache),
            last_query: Arc::clone(&ctx.last_query),
            managed: Arc::clone(&ctx.managed),
            sync_session: Arc::clone(&ctx.sync_session),
            sync_lock: Arc::clone(&ctx.sync_lock),
            secrets: Arc::clone(&ctx.secrets),
            document_storage: ctx.document_storage.clone(),
            session_epoch: Arc::clone(&ctx.session_epoch),
            sink: Arc::clone(&ctx.sink),
        })
        .await;

        let now = tokio::time::Instant::now();
        last_local_fp = probe_local_fingerprint(&ctx.managed).await;
        local_watch_deadline = now + ctx.config.local_watch_interval;
        if res.is_ok() {
            consecutive_failures = 0;
            poll_deadline = now + ctx.config.poll_interval;
        } else {
            consecutive_failures = consecutive_failures.saturating_add(1);
            poll_deadline = now + background_backoff(consecutive_failures);
        }
    }
}

fn format_last_success(timestamp: Option<&str>) -> Option<String> {
    timestamp.map(|value| {
        value.parse::<Timestamp>().map_or_else(
            |_| value.to_owned(),
            |dt| {
                dt.to_zoned_datetime(TimeZone::system())
                    .strftime("%Y-%m-%d %H:%M")
                    .to_string()
            },
        )
    })
}

fn format_sync_time(rfc3339: &str) -> String {
    rfc3339.parse::<Timestamp>().map_or_else(
        |_| rfc3339.to_owned(),
        |dt| {
            dt.to_zoned_datetime(TimeZone::system())
                .strftime("%H:%M")
                .to_string()
        },
    )
}

fn sync_status_for_managed(managed: &ManagedSync) -> SyncStatusInfo {
    let last_success = managed.record.last_success.as_deref();
    let status = if managed.record.initial_publication {
        SyncStatusInfo::pending("Initial vault not yet published to storage")
    } else if managed.store.pending(&managed.record).unwrap_or(true) {
        SyncStatusInfo::pending("Local changes waiting to sync")
    } else if let Some(last) = last_success {
        SyncStatusInfo::synced(format!("Up to date · {}", format_sync_time(last)))
    } else {
        SyncStatusInfo::synced("Auto-sync ready")
    };
    status.with_last_success(last_success)
}

fn sync_status_for_outcome(
    outcome: &mykeepass_sync::SyncOutcome,
    pending_upload: bool,
    last_success: Option<&str>,
) -> (SyncStatusInfo, String) {
    if pending_upload {
        let status = SyncStatusInfo::pending("New local edits waiting to sync")
            .with_last_success(last_success);
        return (
            status,
            "Sync finished; newer local edits pending".to_owned(),
        );
    }
    let time = last_success.map(format_sync_time);
    let action_text = match outcome.action {
        mykeepass_sync::SyncAction::UpToDate => "Up to date",
        mykeepass_sync::SyncAction::UploadedInitial => "Published initial vault",
        mykeepass_sync::SyncAction::UploadedLocal => "Uploaded local changes",
        mykeepass_sync::SyncAction::PulledRemote => "Pulled remote changes",
        mykeepass_sync::SyncAction::MergedAndUploaded => "Merged & uploaded changes",
    };
    let detail = match time {
        Some(t) => format!("{action_text} · {t}"),
        None => action_text.to_owned(),
    };
    let notice = format!("Sync complete · {action_text}");
    (
        SyncStatusInfo::synced(detail).with_last_success(last_success),
        notice,
    )
}
