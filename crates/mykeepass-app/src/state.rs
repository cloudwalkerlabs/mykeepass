//! Application state machine, view models, messages, and core/sync/platform orchestration.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use iced::keyboard::{self, Key, Modifiers};
use iced::{Subscription, Task, Theme, time, window};
use mykeepass_core::{
    BackupStore, BiometricGate, Capitalization, GeneratedSecret, LocalBackupStore,
    PassphraseConfig, PasswordConfig, SavedRevision, SearchHit, SecretStore, VaultService,
    VaultWorker, generate_passphrase, generate_password,
};
use mykeepass_kdbx::{
    Database, DatabaseConfig, Entry, EntryString, EntryValue, FIELD_NOTES, FIELD_PASSWORD,
    FIELD_TITLE, FIELD_URL, FIELD_USERNAME, FormatVersion, Group,
};
use mykeepass_platform_desktop::{
    AppConfig, AppPaths, ClipboardBackend, ClipboardOutcome, ClipboardTickOutcome, ClipboardUpdate,
    DesktopBiometricGate, DesktopFileDialog, FileAccess, FileService, IdleTracker, LocalFiles,
    QuickUnlockChange, QuickUnlockEnrollment, QuickUnlockManager, QuickUnlockStatus,
    ThemePreference, TrayAction, TrayController, TrayStatus, WebDavAuthKind, WebDavUploadMode,
    build_secret_store,
};
use mykeepass_sync::{RemoteStorage, SyncConfig, SyncHandle, SyncOrchestrator, SyncSnapshot};
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::cli::LaunchOptions;
use crate::clipboard_state::{ClipboardAction, ClipboardState};
use crate::file_job::{FileJobKind, FileJobOutcome, FileJobToken, FileJobs, signal_completion};
use crate::mutation_job::{Mutation, MutationEffect, MutationJobs, MutationReceipt};
use crate::projection_job::{ProjectionCache, ProjectionRequest};
use crate::settings_job::{
    PreparedClient, SettingsWorker, build_client, credential_present, resolve_auth,
};
use crate::startup_job::{NativeStartup, StartupState};

#[path = "managed_ui.rs"]
mod managed_ui;
pub use managed_ui::{ManagedState, OnboardingStep, RegistryEntry};

/// Injected runtime dependencies so tests can substitute hermetic mocks while
/// production uses native desktop adapters.
pub struct AppDependencies {
    /// Resolved application paths (config, backups, optional isolated secret store).
    pub paths: AppPaths,
    /// Secret storage backend (OS Keychain or isolated file/memory store).
    pub secret_store: Arc<dyn SecretStore>,
    /// Biometric verification backend.
    pub biometric_gate: Arc<dyn BiometricGate>,
    /// Clipboard backend (`arboard` or `MemoryClipboard` in tests).
    pub clipboard_backend: Arc<dyn ClipboardBackend>,
    /// File I/O adapter, invoked on blocking workers.
    pub file_access: Arc<dyn FileAccess>,
    /// Optional system tray controller (`None` in headless tests).
    pub tray: Option<TrayController>,
    /// Initial system theme preference (injected by tests; queried asynchronously in production).
    pub system_dark_mode: bool,
    /// Use fast Argon2id parameters when creating vaults (tests only).
    pub use_fast_test_kdf: bool,
}

impl AppDependencies {
    /// Constructs production desktop dependencies honoring `launch.data_dir` isolation.
    #[must_use]
    pub fn desktop(launch: &LaunchOptions) -> Self {
        let paths = AppPaths::resolve(launch.data_dir.clone());
        let secret_store = build_secret_store(&paths);
        let biometric_gate: Arc<dyn BiometricGate> = Arc::new(DesktopBiometricGate::new());
        let clipboard_backend: Arc<dyn ClipboardBackend> =
            Arc::new(mykeepass_platform_desktop::ArboardClipboard::new());

        Self {
            paths,
            secret_store,
            biometric_gate,
            clipboard_backend,
            file_access: Arc::new(LocalFiles),
            tray: None,
            system_dark_mode: true,
            use_fast_test_kdf: false,
        }
    }
}

/// Active tab on the locked screen.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum UnlockMode {
    /// Unlock an existing `.kdbx` vault.
    #[default]
    Unlock,
    /// Create and save a brand-new KDBX 4.1 vault.
    Create,
}

/// Active quick filter for the entry list pane.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum EntryFilter {
    /// Show entries matching the selected group (or global search query).
    #[default]
    All,
    /// Show only entries storing WebAuthn passkeys (`KPEX_PASSKEY_*`).
    Passkeys,
    /// Show only entries with `<Binaries>` file attachments.
    Attachments,
    /// Include / view Recycle Bin entries.
    RecycleBin,
}

/// Active modal overlay, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveModal {
    /// Password / Diceware Passphrase generator modal.
    Generator,
    /// WebDAV Sync & Security Settings modal.
    Settings,
}

/// Active mode inside the Password Generator modal.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum GeneratorMode {
    /// Character-based random password.
    #[default]
    Password,
    /// Diceware-style passphrase.
    Passphrase,
}

/// Toast / notification severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeLevel {
    /// Neutral / informational notice.
    Info,
    /// Positive confirmation.
    Success,
    /// Warning notice.
    Warning,
    /// Error message.
    Error,
}

/// Transient status message displayed in the UI.
#[derive(Debug, Clone)]
pub struct Notice {
    /// Severity level.
    pub level: NoticeLevel,
    /// Human-readable message.
    pub text: String,
    /// Optional expiration instant.
    pub expires_at: Option<Instant>,
}

/// Flattened group tree row for rendering in the left sidebar.
#[derive(Debug, Clone)]
pub struct GroupNodeView {
    /// Group UUID.
    pub uuid: Uuid,
    /// Display name.
    pub name: String,
    /// Nesting depth (`0` for root).
    pub depth: usize,
    /// Number of direct entries in this group.
    pub direct_entries: usize,
    /// Total entries in this group and its subgroups.
    pub total_entries: usize,
    /// `true` if this is the Recycle Bin group.
    pub is_recycle_bin: bool,
    /// `true` if this is the database root group.
    pub is_root: bool,
}

/// Summary row for a `<Binaries>` attachment on the selected entry.
#[derive(Debug, Clone)]
pub struct AttachmentView {
    /// Attachment filename / key.
    pub name: String,
    /// Size in bytes.
    pub size_bytes: usize,
    /// Whether the blob is marked protected.
    pub protected: bool,
}

/// Summary of `KPEX_PASSKEY_*` attributes when present on an entry.
#[derive(Debug, Clone)]
pub struct PasskeySummary {
    /// Relying party ID (e.g. `github.com`).
    pub relying_party: String,
    /// Passkey username / display name.
    pub username: String,
    /// Credential ID (shortened for display).
    pub credential_id_preview: String,
}

/// Custom (non-standard) string field displayed in the Entry Inspector.
#[derive(Debug, Clone)]
pub struct CustomFieldView {
    /// Field name.
    pub key: String,
    /// Field value (secret-wrapped when protected).
    pub value: SecretString,
    /// Whether the field is marked `Protected="True"`.
    pub protected: bool,
}

/// Summary of an `<Entry><History>` snapshot for the history viewer & restore UI.
#[derive(Debug, Clone)]
pub struct HistoryItemView {
    /// Index in `entry.history`.
    pub index: usize,
    /// Timestamp of the snapshot's last modification.
    pub modified_at: Option<DateTime<Utc>>,
    /// Snapshot title.
    pub title: String,
    /// Snapshot username.
    pub username: String,
    /// Snapshot URL.
    pub url: String,
    /// Whether the password in this snapshot differs from the active entry password.
    pub password_differs: bool,
    /// Number of attachments in this snapshot.
    pub attachment_count: usize,
}

/// Full view model of the currently selected entry for the Entry Inspector.
#[derive(Debug, Clone)]
pub struct EntryDetailView {
    /// Entry UUID.
    pub uuid: Uuid,
    /// Parent group UUID.
    pub group_uuid: Uuid,
    /// Human-readable group path.
    pub group_path: String,
    /// Title.
    pub title: String,
    /// Username.
    pub username: String,
    /// Password (kept in [`SecretString`]).
    pub password: SecretString,
    /// URL.
    pub url: String,
    /// Notes.
    pub notes: String,
    /// Semicolon/comma tags.
    pub tags: String,
    /// Created timestamp.
    pub created_at: Option<DateTime<Utc>>,
    /// Modified timestamp.
    pub modified_at: Option<DateTime<Utc>>,
    /// Optional WebAuthn passkey summary.
    pub passkey: Option<PasskeySummary>,
    /// Custom string fields (excluding standard and `KPEX_PASSKEY_*`).
    pub custom_fields: Vec<CustomFieldView>,
    /// Attached binary files.
    pub attachments: Vec<AttachmentView>,
    /// Entry history snapshots (newest last as stored in KDBX, displayed newest first).
    pub history: Vec<HistoryItemView>,
}

/// Editable draft for creating or updating an entry.
#[derive(Debug, Clone)]
pub struct CustomFieldDraft {
    /// Field key.
    pub key: String,
    /// Field value (zeroized on drop).
    pub value: Zeroizing<String>,
    /// Protected flag.
    pub protected: bool,
}

/// Editable form state for creating or modifying an entry.
#[derive(Debug, Clone)]
pub struct EntryDraft {
    /// `None` when creating a new entry; `Some(uuid)` when editing an existing entry.
    pub editing_uuid: Option<Uuid>,
    /// Destination group UUID.
    pub group_uuid: Uuid,
    /// Title field.
    pub title: String,
    /// Username field.
    pub username: String,
    /// Password field (zeroized on drop).
    pub password: Zeroizing<String>,
    /// Whether the password field is visible in plain text while editing.
    pub reveal_password: bool,
    /// URL field.
    pub url: String,
    /// Tags field.
    pub tags: String,
    /// Notes field.
    pub notes: String,
    /// Editable custom fields.
    pub custom_fields: Vec<CustomFieldDraft>,
    /// New custom field key input.
    pub new_field_key: String,
    /// New custom field value input.
    pub new_field_value: Zeroizing<String>,
    /// New custom field protected toggle.
    pub new_field_protected: bool,
}

impl EntryDraft {
    /// Creates an empty draft for adding a new entry in `group_uuid`.
    #[must_use]
    pub fn new_in_group(group_uuid: Uuid) -> Self {
        Self {
            editing_uuid: None,
            group_uuid,
            title: String::new(),
            username: String::new(),
            password: Zeroizing::new(String::new()),
            reveal_password: false,
            url: String::new(),
            tags: String::new(),
            notes: String::new(),
            custom_fields: Vec::new(),
            new_field_key: String::new(),
            new_field_value: Zeroizing::new(String::new()),
            new_field_protected: false,
        }
    }

    /// Populates an editor draft from an existing [`EntryDetailView`].
    #[must_use]
    pub fn from_detail(detail: &EntryDetailView) -> Self {
        Self {
            editing_uuid: Some(detail.uuid),
            group_uuid: detail.group_uuid,
            title: detail.title.clone(),
            username: detail.username.clone(),
            password: Zeroizing::new(detail.password.expose_secret().to_owned()),
            reveal_password: false,
            url: detail.url.clone(),
            tags: detail.tags.clone(),
            notes: detail.notes.clone(),
            custom_fields: detail
                .custom_fields
                .iter()
                .map(|f| CustomFieldDraft {
                    key: f.key.clone(),
                    value: Zeroizing::new(f.value.expose_secret().to_owned()),
                    protected: f.protected,
                })
                .collect(),
            new_field_key: String::new(),
            new_field_value: Zeroizing::new(String::new()),
            new_field_protected: false,
        }
    }
}

/// Immutable UI snapshot of the currently unlocked vault for lock-free Iced rendering.
#[derive(Debug, Clone)]
pub struct UiVaultSnapshot {
    /// Vault database name.
    pub name: String,
    /// Local `.kdbx` path if associated.
    pub path: Option<PathBuf>,
    /// KDBX format version.
    pub format_version: FormatVersion,
    /// Unsaved changes indicator.
    pub dirty: bool,
    /// Monotonic local revision counter.
    pub revision: u64,
    /// Canonical database hash hex (used for quick-unlock & backup identification).
    pub database_hash_hex: String,
    /// Root group UUID.
    pub root_uuid: Uuid,
    /// Optional Recycle Bin UUID.
    pub recycle_bin_uuid: Option<Uuid>,
    /// Flattened group tree for the left sidebar.
    pub groups: Arc<Vec<GroupNodeView>>,
    /// Group lookup index built with the revision projection.
    pub group_index: Arc<std::collections::HashMap<Uuid, usize>>,
    /// Filtered & ranked entry hits for the middle pane.
    pub entries: Arc<Vec<SearchHit>>,
    /// Detailed view model for the currently selected entry.
    pub selected_entry: Option<Arc<EntryDetailView>>,
    /// Total non-recycle-bin entry count.
    pub total_entry_count: usize,
    /// Total passkey entry count.
    pub passkey_count: usize,
    /// Total entries with attachments, cached for the revision.
    pub attachment_count: usize,
    /// Cached recycle-bin subtree entry count.
    pub recycle_bin_count: usize,
}

/// State of the Unlock / Create screen.
pub struct UnlockScreenState {
    /// Unlock existing vs Create new tab.
    pub mode: UnlockMode,
    /// Vault file path text input.
    pub vault_path_input: String,
    /// New vault display name (Create mode).
    pub new_vault_name: String,
    /// Master password input (zeroized on drop/clear).
    pub password: Zeroizing<String>,
    /// Confirm master password input (Create mode).
    pub confirm_password: Zeroizing<String>,
    /// Reveal password toggle.
    pub show_password: bool,
    /// Optional keyfile path text input.
    pub keyfile_path_input: String,
    /// Inline error banner text.
    pub error: Option<String>,
}

impl UnlockScreenState {
    fn clear_secrets(&mut self) {
        self.password.zeroize();
        self.confirm_password.zeroize();
        self.show_password = false;
    }
}

/// State of the Password / Passphrase Generator modal.
pub struct GeneratorModalState {
    /// Active generator mode.
    pub mode: GeneratorMode,
    /// Character password configuration.
    pub password_config: PasswordConfig,
    /// Diceware passphrase configuration.
    pub passphrase_config: PassphraseConfig,
    /// Latest generated secret + entropy estimate.
    pub preview: Option<GeneratedSecret>,
    /// Validation error if configuration is invalid.
    pub error: Option<String>,
    /// If `true`, show "Apply to Entry" CTA that copies into the active [`EntryDraft`].
    pub apply_to_editor: bool,
}

impl GeneratorModalState {
    /// Creates a generator modal initialized with a freshly generated password.
    #[must_use]
    pub fn new(apply_to_editor: bool) -> Self {
        let mut state = Self {
            mode: GeneratorMode::Password,
            password_config: PasswordConfig::default(),
            passphrase_config: PassphraseConfig::default(),
            preview: None,
            error: None,
            apply_to_editor,
        };
        state.regenerate();
        state
    }

    /// Regenerates the preview secret according to the active mode & config.
    pub fn regenerate(&mut self) {
        let result = match self.mode {
            GeneratorMode::Password => generate_password(&self.password_config),
            GeneratorMode::Passphrase => generate_passphrase(&self.passphrase_config),
        };
        match result {
            Ok(secret) => {
                self.preview = Some(secret);
                self.error = None;
            }
            Err(err) => {
                self.preview = None;
                self.error = Some(err.to_string());
            }
        }
    }
}

/// Editable form state for the WebDAV Sync & Security Settings modal.
#[allow(clippy::struct_excessive_bools)]
pub struct SettingsModalState {
    /// Show synchronization settings instead of general preferences.
    pub sync_tab: bool,
    /// Reveal less frequently used server options.
    pub advanced_sync: bool,
    /// Enable WebDAV background sync.
    pub webdav_enabled: bool,
    /// Base URL input.
    pub base_url: String,
    /// Remote file path input (e.g. `vault.kdbx`).
    pub remote_path: String,
    /// Auth scheme selection.
    pub auth_kind: WebDavAuthKind,
    /// Username input.
    pub username: String,
    /// Password or Bearer token input (stored in `SecretStore`, zeroized on close).
    pub secret_input: Zeroizing<String>,
    /// Whether a secret is already stored in `SecretStore` (so blank keeps existing).
    pub has_stored_secret: bool,
    /// Reveal WebDAV password/token toggle.
    pub show_secret: bool,
    /// Upload strategy selection.
    pub upload_strategy: WebDavUploadMode,
    /// Optional custom root CA PEM path.
    pub custom_ca_path: String,
    /// Pin only the custom root CA certificate.
    pub pin_custom_ca_only: bool,
    /// Background poll interval in seconds.
    pub poll_interval_input: String,
    /// Idle auto-lock timeout in minutes (`0` = disabled).
    pub auto_lock_minutes_input: String,
    /// Clipboard auto-clear delay in seconds (`0` = disabled).
    pub clipboard_clear_seconds_input: String,
    /// Theme preference.
    pub theme: ThemePreference,
    /// Result of "Test Connection" button.
    pub test_result: Option<(bool, String)>,
    /// `true` while an async connection test is running.
    pub testing_connection: bool,
}

impl SettingsModalState {
    fn from_config(config: &AppConfig, has_stored_secret: bool) -> Self {
        Self {
            sync_tab: false,
            advanced_sync: false,
            webdav_enabled: config.webdav.enabled,
            base_url: config.webdav.base_url.clone(),
            remote_path: config.webdav.remote_path.clone(),
            auth_kind: config.webdav.auth_kind,
            username: config.webdav.username.clone(),
            secret_input: Zeroizing::new(String::new()),
            has_stored_secret,
            show_secret: false,
            upload_strategy: config.webdav.upload_strategy,
            custom_ca_path: config
                .webdav
                .custom_ca_path
                .as_ref()
                .map_or_default(|p| p.display().to_string()),
            pin_custom_ca_only: config.webdav.pin_custom_ca_only,
            poll_interval_input: config.webdav.poll_interval_secs.to_string(),
            auto_lock_minutes_input: config.auto_lock_minutes.to_string(),
            clipboard_clear_seconds_input: config.clipboard_clear_seconds.to_string(),
            theme: config.theme,
            test_result: None,
            testing_connection: false,
        }
    }

    fn clear_secrets(&mut self) {
        self.secret_input.zeroize();
        self.show_secret = false;
    }
}

/// Complete message enum driving all Iced UI events, async tasks, and subscriptions.
#[derive(Debug, Clone)]
pub enum Message {
    /// Registry metadata loaded off-thread.
    RegistryLoaded(u64, Result<Vec<RegistryEntry>, String>),
    /// Edit the candidate local storage location.
    StoragePathChanged(String),
    /// Select a new local storage location.
    BrowseStorage,
    /// Local storage picker completion.
    StoragePicked(u64, Option<PathBuf>),
    /// Reconcile a candidate provider before changing the registration.
    ChangeStorage,
    /// Candidate publication and registration completed.
    StorageChanged(u64, Result<mykeepass_sync::managed::ManagedSync, String>),
    /// Choose a registered vault by stable identity.
    SelectManaged(String),
    /// Return to the vault chooser or cancel onboarding.
    VaultChooser,
    /// Choose WebDAV (true) or local file storage.
    StorageKind(bool),
    /// Continue from storage selection to credentials.
    ContinueStorage,
    /// Return to storage selection while preserving the draft.
    BackToStorage,
    /// Recover a missing private copy by fetching storage.
    RecoverPrivateCopy,
    /// Request registration removal, then explicitly confirm.
    RemoveManaged(String),
    /// Confirm removal of the private registration only.
    ConfirmRemoveManaged,
    /// Completion of private registration removal.
    ManagedRemoved(Result<String, String>),

    /// Initial configuration worker completed.
    StartupConfigLoaded(u64, Result<AppConfig, String>),
    /// Retry a failed initial configuration load.
    RetryStartup,
    /// Worker-decoded native assets are ready for thread-affine setup.
    NativeStartupReady(Result<NativeStartup, String>),
    /// Initial system-theme metadata arrived asynchronously.
    SystemThemeLoaded(Option<bool>),
    // --- Unlock / Create screen ---
    /// Switch between Unlock Existing and Create New tabs.
    SetUnlockMode(UnlockMode),
    /// Update vault path text input.
    UnlockVaultPathChanged(String),
    /// Select a vault path from recent vaults list.
    SelectRecentVault(PathBuf),
    /// Open native file picker to browse for a vault.
    BrowseVaultPath,
    /// File picker returned a vault path.
    VaultPathPicked(Option<PathBuf>),
    /// Update new vault name input.
    NewVaultNameChanged(String),
    /// Update master password input.
    MasterPasswordChanged(String),
    /// Update confirm password input.
    ConfirmPasswordChanged(String),
    /// Toggle master password visibility.
    ToggleShowMasterPassword,
    /// Update keyfile path input.
    KeyfilePathChanged(String),
    /// Open native file picker for keyfile.
    BrowseKeyfilePath,
    /// File picker returned a keyfile path.
    KeyfilePathPicked(Option<PathBuf>),
    /// Clear selected keyfile.
    ClearKeyfilePath,
    /// Open save dialog to generate a fresh XML v2.0 `.keyx` keyfile.
    GenerateKeyfilePrompt,
    /// Save dialog returned a destination for generated keyfile.
    GenerateKeyfileAt(FileJobToken, Option<PathBuf>),
    /// Submit unlock or create vault action.
    SubmitUnlockOrCreate,
    /// Trigger Biometric Quick-Unlock for the selected vault path.
    BiometricQuickUnlock,
    /// Refresh the cached biometric availability and enrollment status.
    RefreshQuickUnlockStatus,
    /// Platform status worker finished for one path/session generation.
    QuickUnlockStatusCompleted(u64, Result<QuickUnlockStatus, String>),
    /// Blocking vault worker finished; stale operation IDs are discarded.
    UnlockCompleted(u64, Result<crate::vault_job::UnlockedVault, String>),
    /// Recent-vault configuration was persisted on a worker.
    RecentVaultSaved(Result<(), String>),

    // --- Workspace navigation & group CRUD ---
    /// Select a group in the left sidebar.
    SelectGroup(Uuid),
    /// Toggle inline new-group creation form.
    ToggleNewGroupForm,
    /// Update new-group name input.
    NewGroupNameChanged(String),
    /// Confirm creating a new subgroup under the selected group.
    CreateGroupConfirm,
    /// Start renaming the currently selected group.
    StartRenameGroup,
    /// Update rename-group text input.
    RenameGroupNameChanged(String),
    /// Confirm renaming the selected group.
    ConfirmRenameGroup,
    /// Cancel group rename/create inline forms.
    CancelGroupForm,
    /// Delete the currently selected non-root group.
    DeleteSelectedGroup,

    // --- Search & entry list ---
    /// Update live search query.
    SearchQueryChanged(String),
    /// Clear search query.
    ClearSearch,
    /// Switch active quick filter.
    SetEntryFilter(EntryFilter),
    /// Select an entry to inspect in the right pane.
    SelectEntry(Uuid),

    // --- Entry Inspector & Entry CRUD ---
    /// Begin creating a new entry in the selected group.
    StartNewEntry,
    /// Begin editing the currently selected entry.
    StartEditEntry,
    /// Cancel entry editing / creation.
    CancelEditEntry,
    /// Save the active [`EntryDraft`] to the vault.
    SaveEntryDraft,
    /// Coalesced worker projection completed.
    ProjectionCompleted(u64, Result<Option<UiVaultSnapshot>, String>),
    /// Entry-list viewport changed (offset and height in pixels).
    EntryListScrolled(f32, f32),
    /// Group-tree viewport changed (offset and height in pixels).
    GroupListScrolled(f32, f32),
    /// A captured mutation and its autosave completed on the shared vault worker.
    MutationCompleted(u64, Result<Option<MutationReceipt>, String>),
    /// Update draft title.
    DraftTitleChanged(String),
    /// Update draft username.
    DraftUsernameChanged(String),
    /// Update draft password.
    DraftPasswordChanged(String),
    /// Toggle draft password visibility.
    ToggleDraftRevealPassword,
    /// Update draft URL.
    DraftUrlChanged(String),
    /// Update draft tags.
    DraftTagsChanged(String),
    /// Update draft notes.
    DraftNotesChanged(String),
    /// Change draft destination group.
    DraftGroupChanged(Uuid),
    /// Update draft new custom field key.
    DraftNewFieldKeyChanged(String),
    /// Update draft new custom field value.
    DraftNewFieldValueChanged(String),
    /// Toggle draft new custom field protected flag.
    DraftNewFieldProtectedToggled(bool),
    /// Append new custom field to the draft.
    DraftAddCustomField,
    /// Remove custom field at index from the draft.
    DraftRemoveCustomField(usize),
    /// Toggle password reveal in Inspector view mode.
    ToggleInspectorRevealPassword,
    /// Toggle protected custom field reveal by key.
    ToggleRevealCustomField(String),
    /// Copy entry username to clipboard.
    CopyUsername,
    /// Copy entry password to clipboard (timed auto-clear).
    CopyPassword,
    /// Copy entry URL to clipboard.
    CopyUrl,
    /// Copy a custom field value to clipboard.
    CopyCustomField(String),
    /// Move selected entry to Recycle Bin (or permanently delete if already in Recycle Bin).
    DeleteSelectedEntry {
        /// Force permanent deletion with tombstone.
        permanent: bool,
    },

    // --- Attachments ---
    /// Open file dialog to attach a file to the selected entry.
    AttachFilePrompt,
    /// File dialog returned a file to attach.
    AttachFileSelected(FileJobToken, Option<PathBuf>),
    /// A file write or attachment commit worker completed.
    FileJobCompleted(FileJobToken, Result<FileJobOutcome, String>),
    /// Open save dialog to export a named attachment.
    ExportAttachmentPrompt(String),
    /// Save dialog returned destination path for attachment export.
    ExportAttachmentSelected(FileJobToken, String, Option<PathBuf>),
    /// Remove named attachment from the selected entry.
    RemoveAttachment(String),

    // --- History viewer & restore ---
    /// Toggle visibility of the `<History>` panel in the Entry Inspector.
    ToggleHistoryExpanded,
    /// Restore a history snapshot by index onto the selected entry.
    RestoreHistorySnapshot(usize),

    // --- Vault save / upgrade / lock ---
    /// Save the unlocked vault atomically to disk.
    SaveVault,
    /// Upgrade a KDBX 3.1/4.0 vault to KDBX 4.1 in memory and save.
    UpgradeVaultToV41,
    /// Serialized persistence worker completed; operation ID rejects stale results.
    VaultSaveCompleted(u64, Result<SavedRevision, String>),
    /// Lock the vault immediately and zeroize secrets.
    LockVault,
    /// Finish accepted writes and lock before exiting.
    Quit,
    /// The shared vault was locked after waiting for persistence or sync.
    VaultLockCompleted(Result<(), String>, Option<ClipboardUpdate>),

    // --- Password / Passphrase Generator modal ---
    /// Open the Password Generator modal.
    OpenGenerator {
        /// Whether to offer "Apply to Entry" targeting the active editor draft.
        for_editor: bool,
    },
    /// Close any open modal.
    CloseModal,
    /// Switch Generator between Password and Passphrase mode.
    GeneratorSetMode(GeneratorMode),
    /// Adjust password length.
    GeneratorSetLength(usize),
    /// Toggle uppercase characters.
    GeneratorToggleUppercase(bool),
    /// Toggle lowercase characters.
    GeneratorToggleLowercase(bool),
    /// Toggle digits.
    GeneratorToggleDigits(bool),
    /// Toggle symbols.
    GeneratorToggleSymbols(bool),
    /// Toggle exclude look-alikes.
    GeneratorToggleExcludeLookAlikes(bool),
    /// Toggle require each class.
    GeneratorToggleRequireEachClass(bool),
    /// Adjust passphrase word count.
    GeneratorSetWordCount(usize),
    /// Update passphrase separator.
    GeneratorSetSeparator(String),
    /// Select passphrase capitalization style.
    GeneratorSetCapitalization(Capitalization),
    /// Toggle passphrase trailing digit.
    GeneratorToggleIncludeNumber(bool),
    /// Regenerate random password/passphrase.
    GeneratorRegenerate,
    /// Copy generated secret to clipboard.
    GeneratorCopy,
    /// Apply generated secret to the active entry draft's password field.
    GeneratorApplyToEditor,

    // --- WebDAV Sync & Settings modal ---
    /// Open Settings / WebDAV Sync modal.
    OpenSettings,
    /// Switch settings section without discarding edits.
    SettingsSelectSync(bool),
    /// Toggle advanced synchronization options.
    SettingsToggleAdvanced,
    /// Toggle WebDAV sync enabled.
    SettingsToggleWebDav(bool),
    /// Update WebDAV base URL.
    SettingsBaseUrlChanged(String),
    /// Update WebDAV remote path.
    SettingsRemotePathChanged(String),
    /// Select WebDAV auth scheme.
    SettingsAuthKindChanged(WebDavAuthKind),
    /// Update WebDAV username.
    SettingsUsernameChanged(String),
    /// Update WebDAV password/token input.
    SettingsSecretChanged(String),
    /// Toggle WebDAV password/token visibility.
    SettingsToggleShowSecret,
    /// Select WebDAV upload strategy.
    SettingsUploadStrategyChanged(WebDavUploadMode),
    /// Update custom CA PEM path.
    SettingsCustomCaPathChanged(String),
    /// Browse for a custom CA PEM certificate file.
    SettingsBrowseCustomCa,
    /// File dialog returned custom CA path.
    SettingsCustomCaPicked(u64, Option<PathBuf>),
    /// Toggle pin-custom-CA-only.
    SettingsTogglePinCustomCa(bool),
    /// Update poll interval input.
    SettingsPollIntervalChanged(String),
    /// Update auto-lock minutes input.
    SettingsAutoLockMinutesChanged(String),
    /// Update clipboard auto-clear seconds input.
    SettingsClipboardSecondsChanged(String),
    /// Select theme preference.
    SettingsThemeChanged(ThemePreference),
    /// Test WebDAV connection asynchronously.
    SettingsTestConnection,
    /// Result of async WebDAV connection test.
    SettingsTestConnectionResult(u64, Result<String, String>),
    /// Cached credential lookup completed.
    SettingsCredentialsLoaded(u64, Result<bool, String>),
    /// Serialized settings write completed.
    SettingsSaved(u64, Result<(AppConfig, bool), String>),
    /// HTTP client construction completed on the settings worker.
    SyncClientPrepared(u64, Result<PreparedClient, String>),
    /// Save Settings & apply WebDAV sync configuration.
    SettingsSave,
    /// Enroll or revoke Biometric Quick-Unlock for the currently unlocked vault.
    SettingsToggleQuickUnlock,
    /// Enrollment worker completed; only the current session may update UI state.
    QuickUnlockChangeCompleted(u64, Result<QuickUnlockChange, String>),
    /// Trigger an immediate manual WebDAV sync ("Sync Now").
    SyncNow,
    /// Result of an async manual sync call.
    SyncNowCompleted(u64, Result<String, String>),

    // --- Clipboard, timers, keyboard, tray ---
    /// Immediately clear the clipboard if it still holds our copied secret.
    ClearClipboardNow,
    /// Native clipboard worker completed with metadata only.
    ClipboardCompleted(u64, Result<ClipboardUpdate, String>),
    /// Dismiss active transient notification.
    DismissNotice,
    /// Periodic 1-second timer tick (clipboard countdown, idle auto-lock, tray & sync polling).
    Tick(Instant),
    /// Keyboard shortcut press.
    KeyPressed(Key, Modifiers),
}

/// Top-level Iced application state for `MyKeePass`.
#[allow(clippy::struct_excessive_bools)]
pub struct MyKeePassApp {
    /// Managed registry and onboarding presentation state.
    pub managed: ManagedState,
    /// Scheduler injection for deterministic headless worker tests. Production enables this.
    pub background_sync: bool,
    /// Resolved paths (`--data-dir` or standard OS directories).
    pub paths: AppPaths,
    /// Persisted non-secret application configuration.
    pub config: AppConfig,
    /// Secret store (OS Keychain or isolated store).
    pub secret_store: Arc<dyn SecretStore>,
    /// Biometric verification gate.
    pub biometric_gate: Arc<dyn BiometricGate>,
    /// Rolling backup store.
    pub backup_store: Arc<LocalBackupStore>,
    /// Authoritative vault service shared with background [`SyncOrchestrator`].
    pub vault: Arc<AsyncMutex<VaultService>>,
    /// Async file service with injectable storage.
    pub files: FileService,
    /// Active background sync orchestrator handle (when WebDAV sync is enabled).
    pub sync_handle: Option<Arc<SyncHandle>>,
    /// Latest observed [`SyncSnapshot`] from the background orchestrator.
    pub sync_snapshot: SyncSnapshot,
    /// Timed clipboard auto-clear controller.
    pub clipboard: ClipboardState,
    /// Idle auto-lock tracker.
    pub idle_tracker: IdleTracker,
    /// Optional system tray controller.
    pub tray: Option<TrayController>,
    /// Use fast test Argon2id parameters when creating new vaults.
    pub use_fast_test_kdf: bool,

    // --- Screen & workspace UI state ---
    /// Unlock / Create screen state (shown when `snapshot` is `None`).
    pub unlock: UnlockScreenState,
    /// Unlocked vault UI projection (`None` when locked).
    pub snapshot: Option<UiVaultSnapshot>,
    /// Currently selected group UUID in the Group Tree.
    pub selected_group: Option<Uuid>,
    /// Currently selected entry UUID in the Entry List.
    pub selected_entry_uuid: Option<Uuid>,
    /// Active search query.
    pub search_query: String,
    /// Active quick filter.
    pub entry_filter: EntryFilter,
    /// Active entry editor draft (`Some` when creating/editing an entry).
    pub entry_draft: Option<EntryDraft>,
    /// Whether the Inspector password is revealed.
    pub inspector_reveal_password: bool,
    /// Set of revealed protected custom field keys in the Inspector.
    pub revealed_custom_fields: Vec<String>,
    /// Whether the `<History>` viewer panel is expanded.
    pub history_expanded: bool,
    /// Inline new-group creation state (`Some(name)` when open).
    pub new_group_input: Option<String>,
    /// Inline rename-group state (`Some(name)` when open).
    pub rename_group_input: Option<String>,
    /// Active modal overlay.
    pub active_modal: Option<ActiveModal>,
    /// Password/Passphrase generator modal state.
    pub generator: GeneratorModalState,
    /// WebDAV Sync & Settings modal state.
    pub settings_modal: SettingsModalState,
    /// Active transient notification banner.
    pub notice: Option<Notice>,
    /// Last tick instant (used for deterministic countdown display in `view()`).
    pub now: Instant,
    /// System dark mode hint cached from OS.
    pub system_dark_mode: bool,
    /// Master password cached in memory ONLY while unlocked for quick-unlock enrollment
    /// (zeroized and dropped on lock).
    active_password_for_enroll: Option<SecretString>,
    /// Active keyfile path while unlocked (for quick-unlock enrollment).
    active_keyfile_for_enroll: Option<PathBuf>,
    /// The workspace is hidden while a contended vault lock completes.
    vault_lock_pending: bool,
    unlock_operation: Option<u64>,
    next_unlock_operation: u64,
    save_operation: Option<u64>,
    next_save_operation: u64,
    save_requested: bool,
    upgrade_requested: bool,
    save_notice: String,
    save_finished: Option<tokio::sync::watch::Receiver<Option<Result<(), String>>>>,
    quit_requested: bool,
    quick_unlock_status: crate::quick_unlock_status::QuickUnlockStatusCache,
    file_jobs: FileJobs,
    quick_unlock_changes: crate::quick_unlock_change::QuickUnlockChanges,
    settings_worker: SettingsWorker,
    startup: StartupState,
    mutations: MutationJobs,
    projection_cache: Arc<std::sync::Mutex<ProjectionCache>>,
    projection_generation: u64,
    projection_active: Option<u64>,
    projection_signal: Arc<std::sync::atomic::AtomicU64>,
    projection_requested: bool,
    projection_debounce: bool,
    /// Entry-list viewport offset in pixels.
    pub entry_list_offset: f32,
    /// Entry-list viewport height in pixels.
    pub entry_list_height: f32,
    /// Group-tree viewport offset in pixels.
    pub group_list_offset: f32,
    /// Group-tree viewport height in pixels.
    pub group_list_height: f32,
    form_generation: u64,
    editor_generation: u64,
    settings_generation: u64,
    settings_modal_generation: u64,
    settings_saving: Option<u64>,
    credential_present: bool,
    sync_generation: u64,
    sync_prepare_requested: bool,
    sync_preparing: bool,
    settings_finished: Option<crate::quick_unlock_change::ChangeBarrier>,
}

impl MyKeePassApp {
    /// Boots the application with the provided [`LaunchOptions`] and [`AppDependencies`].
    pub fn boot(launch: &LaunchOptions, deps: AppDependencies) -> (Self, Task<Message>) {
        Self::boot_with_loader(launch, deps, crate::startup_job::load_config)
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn boot_with_loader(
        launch: &LaunchOptions,
        deps: AppDependencies,
        loader: impl FnOnce(&Path) -> Result<AppConfig, String> + Send + 'static,
    ) -> (Self, Task<Message>) {
        let config = AppConfig::default();
        let backup_store = Arc::new(LocalBackupStore::with_default_retention(
            deps.paths.backup_dir.clone(),
        ));

        let vault_service = VaultService::new()
            .with_backup_store(Arc::clone(&backup_store) as Arc<dyn BackupStore>);

        let initial_vault_path = launch
            .vault_path
            .clone()
            .or_else(|| config.last_vault.clone())
            .map_or_default(|p| p.display().to_string());

        let now = Instant::now();
        let idle_tracker = IdleTracker::new(now, config.auto_lock_duration());
        let settings_modal = SettingsModalState::from_config(&config, false);

        let settings_worker = SettingsWorker::new(
            config.clone(),
            deps.paths.config_file.clone(),
            Arc::clone(&deps.secret_store),
        );
        let mut app = Self {
            managed: ManagedState::default(),
            background_sync: true,
            settings_worker,
            startup: StartupState::default(),
            mutations: MutationJobs::default(),
            projection_cache: Arc::default(),
            projection_generation: 0,
            projection_active: None,
            projection_signal: Arc::default(),
            projection_requested: false,
            projection_debounce: false,
            entry_list_offset: 0.0,
            entry_list_height: 800.0,
            group_list_offset: 0.0,
            group_list_height: 800.0,
            form_generation: 0,
            editor_generation: 0,
            settings_generation: 0,
            settings_modal_generation: 0,
            settings_saving: None,
            credential_present: false,
            sync_generation: 0,
            sync_prepare_requested: false,
            sync_preparing: false,
            settings_finished: None,
            paths: deps.paths,
            config,
            secret_store: deps.secret_store,
            biometric_gate: deps.biometric_gate,
            backup_store,
            vault: Arc::new(AsyncMutex::new(vault_service)),
            files: FileService::new(deps.file_access),
            sync_handle: None,
            sync_snapshot: SyncSnapshot::default(),
            clipboard: ClipboardState::new(deps.clipboard_backend),
            idle_tracker,
            tray: deps.tray,
            use_fast_test_kdf: deps.use_fast_test_kdf,
            unlock: UnlockScreenState {
                mode: UnlockMode::Unlock,
                vault_path_input: initial_vault_path,
                new_vault_name: "Personal Vault".to_owned(),
                password: Zeroizing::new(String::new()),
                confirm_password: Zeroizing::new(String::new()),
                show_password: false,
                keyfile_path_input: String::new(),
                error: None,
            },
            snapshot: None,
            selected_group: None,
            selected_entry_uuid: None,
            search_query: String::new(),
            entry_filter: EntryFilter::All,
            entry_draft: None,
            inspector_reveal_password: false,
            revealed_custom_fields: Vec::new(),
            history_expanded: false,
            new_group_input: None,
            rename_group_input: None,
            active_modal: None,
            generator: GeneratorModalState::new(false),
            settings_modal,
            notice: None,
            now,
            system_dark_mode: deps.system_dark_mode,
            active_password_for_enroll: None,
            active_keyfile_for_enroll: None,
            vault_lock_pending: false,
            unlock_operation: None,
            next_unlock_operation: 0,
            save_operation: None,
            next_save_operation: 0,
            save_requested: false,
            upgrade_requested: false,
            save_notice: String::new(),
            save_finished: None,
            quit_requested: false,
            quick_unlock_status: crate::quick_unlock_status::QuickUnlockStatusCache::default(),
            file_jobs: FileJobs::default(),
            quick_unlock_changes: crate::quick_unlock_change::QuickUnlockChanges::default(),
        };

        app.startup.active = Some(0);
        let task = crate::startup_job::config_task(0, app.paths.config_file.clone(), loader);
        (app, task)
    }

    /// Whether startup configuration has loaded successfully.
    #[must_use]
    pub fn startup_ready(&self) -> bool {
        self.startup.loaded
    }
    /// Cached startup error; retry leaves the original config file intact.
    #[must_use]
    pub fn startup_error(&self) -> Option<&str> {
        self.startup.error.as_deref()
    }

    fn install_native_startup(&mut self, result: Result<NativeStartup, String>) -> Task<Message> {
        if self.quit_requested {
            return Task::none();
        }
        let assets = match result {
            Ok(result) => result.0.try_lock().ok().and_then(|mut slot| slot.take()),
            Err(error) => {
                self.set_notice(
                    NoticeLevel::Warning,
                    format!("Native startup failed: {error}"),
                );
                None
            }
        };
        let Some(assets) = assets else {
            return Task::none();
        };
        #[cfg(target_os = "linux")]
        {
            self.tray = assets.tray;
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.tray = TrayController::spawn_with_icon(&TrayStatus::default(), assets.tray_icon)
                .ok()
                .flatten();
        }
        self.update_tray_status();
        window::latest().and_then(move |id| window::set_icon(id, assets.window_icon.clone()))
    }

    /// Returns the dynamic window title.
    #[must_use]
    pub fn title(&self) -> String {
        if let Some(snap) = &self.snapshot {
            let dirty = if snap.dirty { " *" } else { "" };
            format!("{} — MyKeePass{dirty}", snap.name)
        } else {
            "MyKeePass — Locked".to_owned()
        }
    }

    /// Resolves the active Iced [`Theme`] from user preference + OS hint.
    #[must_use]
    pub fn theme(&self) -> Theme {
        let preference = if self.active_modal == Some(ActiveModal::Settings) {
            self.settings_modal.theme
        } else {
            self.config.theme
        };
        match preference {
            ThemePreference::Dark => Theme::Dark,
            ThemePreference::Light => Theme::Light,
            ThemePreference::System => {
                if self.system_dark_mode {
                    Theme::Dark
                } else {
                    Theme::Light
                }
            }
        }
    }

    /// Subscriptions for periodic 1s ticks (idle auto-lock, clipboard auto-clear,
    /// tray actions, sync watch updates) and keyboard shortcuts.
    pub fn subscription(&self) -> Subscription<Message> {
        let tick = time::every(Duration::from_secs(1)).map(|_| Message::Tick(Instant::now()));
        let keys = keyboard::listen().filter_map(|event| match event {
            keyboard::Event::KeyPressed { key, modifiers, .. } => {
                Some(Message::KeyPressed(key, modifiers))
            }
            _ => None,
        });
        let close = window::close_requests().map(|_| Message::Quit);
        Subscription::batch([tick, keys, close])
    }

    /// Returns `true` if the vault is currently unlocked.
    #[must_use]
    pub const fn is_unlocked(&self) -> bool {
        self.snapshot.is_some()
    }

    /// Returns `true` if Biometric Quick-Unlock is available and enrolled for the
    /// vault path currently typed on the Unlock screen.
    #[must_use]
    pub fn can_biometric_quick_unlock_current_path(&self) -> bool {
        !self.is_unlocked()
            && self.quick_unlock_status().is_some_and(|result| {
                result.is_ok_and(|status| status.available && status.enrolled)
            })
    }

    /// Returns `true` if the currently unlocked vault is enrolled for Biometric Quick-Unlock.
    #[must_use]
    pub fn is_current_vault_quick_unlock_enrolled(&self) -> bool {
        self.is_unlocked()
            && self
                .quick_unlock_status()
                .is_some_and(|result| result.is_ok_and(|status| status.enrolled))
    }

    /// Reads cached platform status only; `None` means pending or not applicable
    /// to the current screen.
    #[must_use]
    pub fn quick_unlock_status(&self) -> Option<Result<QuickUnlockStatus, &str>> {
        let key = self.quick_unlock_status_key()?;
        self.quick_unlock_status.result_for(&key)
    }

    fn quick_unlock_status_key(&self) -> Option<String> {
        if !self.startup.loaded {
            return None;
        }
        if self.vault_lock_pending
            || self.unlock_pending()
            || self.quit_requested
            || self.quick_unlock_change_pending()
        {
            return None;
        }
        if self.is_unlocked() {
            (self.active_modal == Some(ActiveModal::Settings))
                .then(|| self.current_vault_quick_unlock_key())
                .flatten()
        } else {
            let path = self.unlock.vault_path_input.trim();
            (self.unlock.mode == UnlockMode::Unlock && !path.is_empty()).then(|| path.to_owned())
        }
    }

    fn refresh_quick_unlock_status(&mut self) -> Option<Task<Message>> {
        let key = self.quick_unlock_status_key();
        let manager = self.quick_unlock_manager();
        self.quick_unlock_status.refresh(key, manager)
    }

    fn current_vault_quick_unlock_key(&self) -> Option<String> {
        self.snapshot
            .as_ref()
            .and_then(|s| s.path.as_ref())
            .map(|p| p.display().to_string())
    }

    fn quick_unlock_manager(&self) -> QuickUnlockManager {
        QuickUnlockManager::new(
            Arc::clone(&self.secret_store),
            Arc::clone(&self.biometric_gate),
        )
    }

    /// Main Iced state transition handler.
    pub fn update(&mut self, message: Message) -> Task<Message> {
        let reset_scroll = matches!(
            message,
            Message::SearchQueryChanged(_)
                | Message::ClearSearch
                | Message::SetEntryFilter(_)
                | Message::SelectGroup(_)
        );
        let mut task = self.update_inner(message);
        if reset_scroll {
            self.entry_list_offset = 0.0;
            task = Task::batch([
                task,
                iced::widget::operation::scroll_to(
                    iced::widget::Id::new("entry-list"),
                    iced::widget::scrollable::AbsoluteOffset { x: 0.0, y: 0.0 },
                ),
            ]);
        }
        if self.save_requested
            && self.save_operation.is_none()
            && self.is_unlocked()
            && !self.vault_lock_pending
        {
            task = Task::batch([task, self.start_pending_save()]);
        }
        if let Some(status) = self.refresh_quick_unlock_status() {
            task = Task::batch([task, status]);
        }
        if self.sync_prepare_requested {
            task = Task::batch([task, self.prepare_sync_client()]);
        }
        if self.projection_requested && self.projection_active.is_none() && self.is_unlocked() {
            task = Task::batch([task, self.start_projection()]);
        }
        task
    }

    #[allow(clippy::too_many_lines, clippy::match_same_arms)]
    fn update_inner(&mut self, message: Message) -> Task<Message> {
        if !self.startup.loaded
            && !matches!(
                message,
                Message::StartupConfigLoaded(_, _)
                    | Message::RegistryLoaded(_, _)
                    | Message::RetryStartup
                    | Message::NativeStartupReady(_)
                    | Message::SystemThemeLoaded(_)
                    | Message::Quit
                    | Message::LockVault
                    | Message::VaultLockCompleted(_, _)
                    | Message::ClipboardCompleted(_, _)
                    | Message::Tick(_)
            )
        {
            return Task::none();
        }
        if matches!(
            message,
            Message::StartNewEntry
                | Message::StartEditEntry
                | Message::CancelEditEntry
                | Message::SelectEntry(_)
        ) {
            self.editor_generation = self.editor_generation.wrapping_add(1);
        }
        if matches!(
            message,
            Message::DraftTitleChanged(_)
                | Message::DraftUsernameChanged(_)
                | Message::DraftPasswordChanged(_)
                | Message::DraftUrlChanged(_)
                | Message::DraftTagsChanged(_)
                | Message::DraftNotesChanged(_)
                | Message::DraftGroupChanged(_)
                | Message::DraftNewFieldKeyChanged(_)
                | Message::DraftNewFieldValueChanged(_)
                | Message::DraftNewFieldProtectedToggled(_)
                | Message::DraftAddCustomField
                | Message::DraftRemoveCustomField(_)
                | Message::SelectGroup(_)
                | Message::SelectEntry(_)
                | Message::StartNewEntry
                | Message::StartEditEntry
                | Message::CancelEditEntry
                | Message::ToggleNewGroupForm
                | Message::NewGroupNameChanged(_)
                | Message::StartRenameGroup
                | Message::RenameGroupNameChanged(_)
                | Message::CancelGroupForm
        ) {
            self.form_generation = self.form_generation.wrapping_add(1);
        }
        if self.settings_saving.is_some()
            && matches!(
                message,
                Message::OpenSettings
                    | Message::SettingsSave
                    | Message::StorageKind(_)
                    | Message::StoragePathChanged(_)
                    | Message::BrowseStorage
                    | Message::StoragePicked(_, _)
                    | Message::ChangeStorage
                    | Message::CloseModal
                    | Message::SettingsToggleWebDav(_)
                    | Message::SettingsBaseUrlChanged(_)
                    | Message::SettingsRemotePathChanged(_)
                    | Message::SettingsAuthKindChanged(_)
                    | Message::SettingsUsernameChanged(_)
                    | Message::SettingsSecretChanged(_)
                    | Message::SettingsUploadStrategyChanged(_)
                    | Message::SettingsCustomCaPathChanged(_)
                    | Message::SettingsTogglePinCustomCa(_)
                    | Message::SettingsPollIntervalChanged(_)
                    | Message::SettingsAutoLockMinutesChanged(_)
                    | Message::SettingsClipboardSecondsChanged(_)
                    | Message::SettingsThemeChanged(_)
                    | Message::SettingsTestConnection
                    | Message::SettingsBrowseCustomCa
                    | Message::SettingsCustomCaPicked(_, _)
            )
        {
            return Task::none();
        }
        if matches!(message, Message::OpenSettings | Message::CloseModal) {
            self.settings_modal_generation = self.settings_modal_generation.wrapping_add(1);
        }
        // Any form edit invalidates an in-flight test or picker result.
        if matches!(
            message,
            Message::OpenSettings
                | Message::CloseModal
                | Message::SettingsToggleWebDav(_)
                | Message::SettingsBaseUrlChanged(_)
                | Message::SettingsRemotePathChanged(_)
                | Message::SettingsAuthKindChanged(_)
                | Message::SettingsUsernameChanged(_)
                | Message::SettingsSecretChanged(_)
                | Message::SettingsUploadStrategyChanged(_)
                | Message::SettingsCustomCaPathChanged(_)
                | Message::SettingsTogglePinCustomCa(_)
        ) {
            self.settings_generation = self.settings_generation.wrapping_add(1);
            self.settings_modal.testing_connection = false;
            self.settings_modal.test_result = None;
        }
        // Freeze the request's form while its worker runs. This also rejects
        // delayed picker/input events, not just disabled widget clicks.
        if self.unlock_pending()
            && matches!(
                message,
                Message::SetUnlockMode(_)
                    | Message::StorageKind(_)
                    | Message::ContinueStorage
                    | Message::BackToStorage
                    | Message::SelectManaged(_)
                    | Message::SettingsBaseUrlChanged(_)
                    | Message::SettingsRemotePathChanged(_)
                    | Message::SettingsUsernameChanged(_)
                    | Message::SettingsSecretChanged(_)
                    | Message::SettingsAuthKindChanged(_)
                    | Message::UnlockVaultPathChanged(_)
                    | Message::SelectRecentVault(_)
                    | Message::BrowseVaultPath
                    | Message::VaultPathPicked(_)
                    | Message::NewVaultNameChanged(_)
                    | Message::MasterPasswordChanged(_)
                    | Message::ConfirmPasswordChanged(_)
                    | Message::ToggleShowMasterPassword
                    | Message::KeyfilePathChanged(_)
                    | Message::BrowseKeyfilePath
                    | Message::KeyfilePathPicked(_)
                    | Message::ClearKeyfilePath
                    | Message::GenerateKeyfilePrompt
                    | Message::OpenSettings
            )
        {
            return Task::none();
        }
        // Any interactive message resets the idle auto-lock clock.
        if !matches!(
            message,
            Message::Tick(_)
                | Message::StartupConfigLoaded(_, _)
                | Message::RegistryLoaded(_, _)
                | Message::NativeStartupReady(_)
                | Message::SystemThemeLoaded(_)
                | Message::SettingsTestConnectionResult(_, _)
                | Message::SettingsCredentialsLoaded(_, _)
                | Message::SettingsSaved(_, _)
                | Message::SyncClientPrepared(_, _)
                | Message::SyncNowCompleted(_, _)
                | Message::VaultLockCompleted(_, _)
                | Message::ClipboardCompleted(_, _)
                | Message::ProjectionCompleted(_, _)
                | Message::EntryListScrolled(_, _)
                | Message::GroupListScrolled(_, _)
                | Message::MutationCompleted(_, _)
                | Message::VaultSaveCompleted(_, _)
                | Message::QuickUnlockStatusCompleted(_, _)
                | Message::QuickUnlockChangeCompleted(_, _)
                | Message::FileJobCompleted(_, _)
                | Message::AttachFileSelected(_, _)
                | Message::ExportAttachmentSelected(_, _, _)
                | Message::GenerateKeyfileAt(_, _)
        ) {
            self.now = Instant::now();
            self.idle_tracker.record_activity(self.now);
        }

        match message {
            Message::RegistryLoaded(generation, result) => {
                self.complete_registry(generation, result)
            }
            Message::StoragePathChanged(path) => {
                self.managed.storage_path = path;
                Task::none()
            }
            Message::BrowseStorage => {
                let recovery = self.managed.selected.as_ref().is_some_and(|record| {
                    self.managed
                        .entries
                        .iter()
                        .any(|entry| entry.record.id == record.id && entry.missing)
                });
                if (!self.is_unlocked() || self.active_modal != Some(ActiveModal::Settings))
                    && !recovery
                {
                    return Task::none();
                }
                let generation = self.settings_modal_generation;
                Task::perform(
                    async move {
                        if recovery {
                            DesktopFileDialog::pick_vault_open(None).await
                        } else {
                            DesktopFileDialog::pick_vault_save(None, "vault.kdbx").await
                        }
                    },
                    move |path| Message::StoragePicked(generation, path),
                )
            }
            Message::StoragePicked(generation, path) => {
                let recovery = self.managed.selected.as_ref().is_some_and(|record| {
                    self.managed
                        .entries
                        .iter()
                        .any(|entry| entry.record.id == record.id && entry.missing)
                });
                if generation == self.settings_modal_generation
                    && !self.unlock_pending()
                    && ((self.active_modal == Some(ActiveModal::Settings) && self.is_unlocked())
                        || recovery)
                    && let Some(path) = path
                {
                    self.managed.storage_path = path.display().to_string();
                }
                Task::none()
            }
            Message::ChangeStorage => self.change_storage(),
            Message::StorageChanged(generation, result) => {
                self.complete_storage_change(generation, result)
            }
            Message::SelectManaged(id) => self.select_managed(&id),
            Message::VaultChooser => self.show_vault_chooser(),
            Message::ContinueStorage => {
                if !self.unlock_pending() {
                    if self.managed.webdav && self.settings_modal.base_url.trim().is_empty() {
                        self.unlock.error = Some("Enter a WebDAV server URL".into());
                    } else if !self.managed.webdav && self.unlock.vault_path_input.trim().is_empty()
                    {
                        self.unlock.error = Some("Choose a local storage file".into());
                    } else {
                        self.managed.step = OnboardingStep::Credentials;
                        self.unlock.error = None;
                    }
                }
                Task::none()
            }
            Message::BackToStorage => {
                if !self.unlock_pending() {
                    self.managed.step = OnboardingStep::Storage;
                }
                Task::none()
            }
            Message::StorageKind(webdav) => {
                if !self.unlock_pending() {
                    self.managed.webdav = webdav;
                }
                Task::none()
            }
            Message::RecoverPrivateCopy => {
                self.managed.recover = true;
                self.start_unlock(false)
            }
            Message::RemoveManaged(id) => {
                if !self.unlock_pending() {
                    self.managed.remove_confirmation = Some(id);
                }
                Task::none()
            }
            Message::ConfirmRemoveManaged => self.remove_managed(),
            Message::ManagedRemoved(result) => {
                self.managed.removing = None;
                match result {
                    Ok(id) => {
                        self.managed.entries.retain(|entry| entry.record.id != id);
                        self.managed.remove_confirmation = None;
                    }
                    Err(error) => self.unlock.error = Some(error),
                }
                Task::none()
            }
            Message::StartupConfigLoaded(id, result) => {
                if self.startup.active != Some(id) || self.quit_requested {
                    return Task::none();
                }
                self.startup.active = None;
                match result {
                    Ok(config) => {
                        self.settings_worker = SettingsWorker::new(
                            config.clone(),
                            self.paths.config_file.clone(),
                            self.secret_store.clone(),
                        );
                        self.idle_tracker.set_timeout(config.auto_lock_duration());
                        self.settings_modal = SettingsModalState::from_config(&config, false);
                        self.config = config;
                        self.startup.error = None;
                        return self.load_registry();
                    }
                    Err(error) => self.startup.error = Some(error),
                }
                Task::none()
            }
            Message::RetryStartup => {
                if self.startup.loaded || self.startup.active.is_some() {
                    return Task::none();
                }
                self.startup.next_id = self.startup.next_id.wrapping_add(1);
                let id = self.startup.next_id;
                self.startup.active = Some(id);
                self.startup.error = None;
                crate::startup_job::config_task(
                    id,
                    self.paths.config_file.clone(),
                    crate::startup_job::load_config,
                )
            }
            Message::SystemThemeLoaded(preference) => {
                if let Some(dark) = preference {
                    self.system_dark_mode = dark;
                }
                Task::none()
            }
            Message::NativeStartupReady(result) => self.install_native_startup(result),
            // --- Unlock / Create ---
            Message::SetUnlockMode(mode) => {
                if self.managed.removing.is_some() {
                    return Task::none();
                }
                if self.unlock.mode != mode {
                    self.file_jobs.invalidate_keyfile();
                }
                self.unlock.mode = mode;
                self.managed.step = OnboardingStep::Storage;
                self.managed.step = OnboardingStep::Storage;
                self.managed.selected = None;
                self.managed.recover = false;
                self.managed.webdav = false;
                self.unlock.vault_path_input.clear();
                self.unlock.error = None;
                Task::none()
            }
            Message::UnlockVaultPathChanged(path) => {
                self.file_jobs.invalidate_keyfile();
                self.unlock.vault_path_input = path;
                self.unlock.error = None;
                Task::none()
            }
            Message::SelectRecentVault(path) => {
                self.file_jobs.invalidate_keyfile();
                self.unlock.mode = UnlockMode::Unlock;
                self.unlock.vault_path_input = path.display().to_string();
                self.unlock.error = None;
                Task::none()
            }
            Message::BrowseVaultPath => {
                let is_create = self.unlock.mode == UnlockMode::Create;
                let start_dir = Path::new(self.unlock.vault_path_input.trim())
                    .parent()
                    .map(Path::to_path_buf);
                Task::perform(
                    async move {
                        if is_create {
                            DesktopFileDialog::pick_vault_save(start_dir.as_deref(), "vault.kdbx")
                                .await
                        } else {
                            DesktopFileDialog::pick_vault_open(start_dir.as_deref()).await
                        }
                    },
                    Message::VaultPathPicked,
                )
            }
            Message::VaultPathPicked(path) => {
                if let Some(p) = path {
                    self.file_jobs.invalidate_keyfile();
                    self.unlock.vault_path_input = p.display().to_string();
                    self.unlock.error = None;
                }
                Task::none()
            }
            Message::NewVaultNameChanged(name) => {
                self.unlock.new_vault_name = name;
                Task::none()
            }
            Message::MasterPasswordChanged(pw) => {
                self.unlock.password = Zeroizing::new(pw);
                self.unlock.error = None;
                Task::none()
            }
            Message::ConfirmPasswordChanged(pw) => {
                self.unlock.confirm_password = Zeroizing::new(pw);
                self.unlock.error = None;
                Task::none()
            }
            Message::ToggleShowMasterPassword => {
                self.unlock.show_password = !self.unlock.show_password;
                Task::none()
            }
            Message::KeyfilePathChanged(path) => {
                self.file_jobs.invalidate_keyfile();
                self.unlock.keyfile_path_input = path;
                self.unlock.error = None;
                Task::none()
            }
            Message::BrowseKeyfilePath => {
                let start_dir = Path::new(self.unlock.keyfile_path_input.trim())
                    .parent()
                    .map(Path::to_path_buf);
                Task::perform(
                    async move { DesktopFileDialog::pick_keyfile_open(start_dir.as_deref()).await },
                    Message::KeyfilePathPicked,
                )
            }
            Message::KeyfilePathPicked(path) => {
                if let Some(p) = path {
                    self.file_jobs.invalidate_keyfile();
                    self.unlock.keyfile_path_input = p.display().to_string();
                }
                Task::none()
            }
            Message::ClearKeyfilePath => {
                self.file_jobs.invalidate_keyfile();
                self.unlock.keyfile_path_input.clear();
                Task::none()
            }
            Message::GenerateKeyfilePrompt => {
                let Some(token) = self.begin_file_job(FileJobKind::Keyfile) else {
                    return Task::none();
                };
                let start_dir = Path::new(self.unlock.vault_path_input.trim())
                    .parent()
                    .map(Path::to_path_buf);
                Task::perform(
                    async move {
                        DesktopFileDialog::pick_keyfile_save(start_dir.as_deref(), "vault.keyx")
                            .await
                    },
                    move |path| Message::GenerateKeyfileAt(token, path),
                )
            }
            Message::GenerateKeyfileAt(token, path) => {
                if !self.file_jobs.accept_picker(token) {
                    return Task::none();
                }
                let Some(path) = path else {
                    self.file_jobs.finish(token);
                    return Task::none();
                };
                self.start_keyfile_generation(token, path)
            }
            Message::SubmitUnlockOrCreate => self.start_unlock(false),
            Message::BiometricQuickUnlock => self.start_unlock(true),
            Message::RefreshQuickUnlockStatus => {
                self.quick_unlock_status.invalidate();
                Task::none()
            }
            Message::QuickUnlockStatusCompleted(id, result) => {
                self.quick_unlock_status.complete(id, result);
                Task::none()
            }
            Message::UnlockCompleted(id, result) => self.complete_unlock(id, result),
            Message::RecentVaultSaved(result) => {
                if let Err(err) = result {
                    self.set_notice(
                        NoticeLevel::Warning,
                        format!("Could not save recent vault: {err}"),
                    );
                }
                Task::none()
            }

            // --- Group navigation & CRUD ---
            Message::SelectGroup(uuid) => {
                self.selected_group = Some(uuid);
                if self.entry_filter == EntryFilter::RecycleBin
                    && self.snapshot.as_ref().and_then(|s| s.recycle_bin_uuid) != Some(uuid)
                {
                    self.entry_filter = EntryFilter::All;
                }
                self.new_group_input = None;
                self.rename_group_input = None;
                self.refresh_snapshot();
                Task::none()
            }
            Message::ToggleNewGroupForm => {
                self.rename_group_input = None;
                if self.new_group_input.is_some() {
                    self.new_group_input = None;
                } else {
                    self.new_group_input = Some(String::new());
                }
                Task::none()
            }
            Message::NewGroupNameChanged(name) => {
                self.new_group_input = Some(name);
                Task::none()
            }
            Message::CreateGroupConfirm => self.handle_create_group(),
            Message::StartRenameGroup => {
                self.new_group_input = None;
                if let (Some(snap), Some(group_uuid)) = (&self.snapshot, self.selected_group)
                    && let Some(node) = snap
                        .group_index
                        .get(&group_uuid)
                        .and_then(|index| snap.groups.get(*index))
                    && !node.is_root
                    && !node.is_recycle_bin
                {
                    self.rename_group_input = Some(node.name.clone());
                }
                Task::none()
            }
            Message::RenameGroupNameChanged(name) => {
                self.rename_group_input = Some(name);
                Task::none()
            }
            Message::ConfirmRenameGroup => self.handle_rename_group(),
            Message::CancelGroupForm => {
                self.new_group_input = None;
                self.rename_group_input = None;
                Task::none()
            }
            Message::DeleteSelectedGroup => self.handle_delete_group(),

            // --- Search & entry selection ---
            Message::SearchQueryChanged(query) => {
                self.search_query = query;
                self.projection_debounce = true;
                self.entry_list_offset = 0.0;
                self.refresh_snapshot();
                Task::none()
            }
            Message::ClearSearch => {
                self.search_query.clear();
                self.entry_list_offset = 0.0;
                self.refresh_snapshot();
                Task::none()
            }
            Message::SetEntryFilter(filter) => {
                self.entry_filter = filter;
                self.entry_list_offset = 0.0;
                self.refresh_snapshot();
                Task::none()
            }
            Message::SelectEntry(uuid) => {
                self.selected_entry_uuid = Some(uuid);
                if let Some(snapshot) = &mut self.snapshot {
                    snapshot.selected_entry = None;
                }
                self.entry_draft = None;
                self.inspector_reveal_password = false;
                self.revealed_custom_fields.clear();
                self.refresh_snapshot();
                Task::none()
            }

            // --- Entry CRUD ---
            Message::StartNewEntry => {
                if let Some(snap) = &self.snapshot {
                    let target_group = self.selected_group.unwrap_or(snap.root_uuid);
                    self.entry_draft = Some(EntryDraft::new_in_group(target_group));
                    self.inspector_reveal_password = false;
                }
                Task::none()
            }
            Message::StartEditEntry => {
                if let Some(detail) = self
                    .snapshot
                    .as_ref()
                    .and_then(|s| s.selected_entry.as_ref())
                {
                    self.entry_draft = Some(EntryDraft::from_detail(detail));
                }
                Task::none()
            }
            Message::CancelEditEntry => {
                self.entry_draft = None;
                Task::none()
            }
            Message::SaveEntryDraft => self.handle_save_entry_draft(),
            Message::DraftTitleChanged(v) => {
                if let Some(d) = &mut self.entry_draft {
                    d.title = v;
                }
                Task::none()
            }
            Message::DraftUsernameChanged(v) => {
                if let Some(d) = &mut self.entry_draft {
                    d.username = v;
                }
                Task::none()
            }
            Message::DraftPasswordChanged(v) => {
                if let Some(d) = &mut self.entry_draft {
                    d.password = Zeroizing::new(v);
                }
                Task::none()
            }
            Message::ToggleDraftRevealPassword => {
                if let Some(d) = &mut self.entry_draft {
                    d.reveal_password = !d.reveal_password;
                }
                Task::none()
            }
            Message::DraftUrlChanged(v) => {
                if let Some(d) = &mut self.entry_draft {
                    d.url = v;
                }
                Task::none()
            }
            Message::DraftTagsChanged(v) => {
                if let Some(d) = &mut self.entry_draft {
                    d.tags = v;
                }
                Task::none()
            }
            Message::DraftNotesChanged(v) => {
                if let Some(d) = &mut self.entry_draft {
                    d.notes = v;
                }
                Task::none()
            }
            Message::DraftGroupChanged(uuid) => {
                if let Some(d) = &mut self.entry_draft {
                    d.group_uuid = uuid;
                }
                Task::none()
            }
            Message::DraftNewFieldKeyChanged(k) => {
                if let Some(d) = &mut self.entry_draft {
                    d.new_field_key = k;
                }
                Task::none()
            }
            Message::DraftNewFieldValueChanged(v) => {
                if let Some(d) = &mut self.entry_draft {
                    d.new_field_value = Zeroizing::new(v);
                }
                Task::none()
            }
            Message::DraftNewFieldProtectedToggled(p) => {
                if let Some(d) = &mut self.entry_draft {
                    d.new_field_protected = p;
                }
                Task::none()
            }
            Message::DraftAddCustomField => {
                if let Some(d) = &mut self.entry_draft {
                    let key = d.new_field_key.trim().to_owned();
                    if !key.is_empty() {
                        d.custom_fields.push(CustomFieldDraft {
                            key,
                            value: d.new_field_value.clone(),
                            protected: d.new_field_protected,
                        });
                        d.new_field_key.clear();
                        d.new_field_value.zeroize();
                        d.new_field_protected = false;
                    }
                }
                Task::none()
            }
            Message::DraftRemoveCustomField(idx) => {
                if let Some(d) = &mut self.entry_draft
                    && idx < d.custom_fields.len()
                {
                    d.custom_fields.remove(idx);
                }
                Task::none()
            }
            Message::ToggleInspectorRevealPassword => {
                self.inspector_reveal_password = !self.inspector_reveal_password;
                Task::none()
            }
            Message::ToggleRevealCustomField(key) => {
                if let Some(pos) = self.revealed_custom_fields.iter().position(|k| k == &key) {
                    self.revealed_custom_fields.remove(pos);
                } else {
                    self.revealed_custom_fields.push(key);
                }
                Task::none()
            }
            Message::CopyUsername => {
                if let Some(u) = self
                    .snapshot
                    .as_ref()
                    .and_then(|s| s.selected_entry.as_ref())
                    .map(|e| e.username.clone())
                {
                    return self.copy_plain_to_clipboard("Username", u);
                }
                Task::none()
            }
            Message::CopyPassword => {
                if let Some(pw) = self
                    .snapshot
                    .as_ref()
                    .and_then(|s| s.selected_entry.as_ref())
                    .map(|e| e.password.clone())
                {
                    return self.copy_secret_to_clipboard("Password", pw);
                }
                Task::none()
            }
            Message::CopyUrl => {
                if let Some(url) = self
                    .snapshot
                    .as_ref()
                    .and_then(|s| s.selected_entry.as_ref())
                    .map(|e| e.url.clone())
                {
                    return self.copy_plain_to_clipboard("URL", url);
                }
                Task::none()
            }
            Message::CopyCustomField(key) => {
                if let Some(field) = self
                    .snapshot
                    .as_ref()
                    .and_then(|s| s.selected_entry.as_ref())
                    .and_then(|e| e.custom_fields.iter().find(|f| f.key == key))
                    .cloned()
                {
                    return self.copy_secret_to_clipboard(field.key, field.value);
                }
                Task::none()
            }
            Message::DeleteSelectedEntry { permanent } => self.handle_delete_entry(permanent),

            // --- Attachments ---
            Message::AttachFilePrompt => {
                let Some(token) = self.begin_file_job(FileJobKind::Import) else {
                    return Task::none();
                };
                Task::perform(
                    async move { DesktopFileDialog::pick_attachment_open(None).await },
                    move |path| Message::AttachFileSelected(token, path),
                )
            }
            Message::AttachFileSelected(token, path) => {
                if !self.file_jobs.accept_picker(token) {
                    return Task::none();
                }
                let Some(path) = path else {
                    self.file_jobs.finish(token);
                    return Task::none();
                };
                self.start_attachment_import(token, path)
            }
            Message::FileJobCompleted(token, result) => {
                self.complete_file_job(token, result);
                Task::none()
            }
            Message::ExportAttachmentPrompt(name) => {
                let Some(token) = self.begin_file_job(FileJobKind::Export) else {
                    return Task::none();
                };
                Task::perform(
                    async move {
                        let picked = DesktopFileDialog::pick_attachment_save(None, &name).await;
                        (name, picked)
                    },
                    move |(name, path)| Message::ExportAttachmentSelected(token, name, path),
                )
            }
            Message::ExportAttachmentSelected(token, name, path) => {
                if !self.file_jobs.accept_picker(token) {
                    return Task::none();
                }
                let Some(path) = path else {
                    self.file_jobs.finish(token);
                    return Task::none();
                };
                self.start_attachment_export(token, name, path)
            }
            Message::RemoveAttachment(name) => self.handle_remove_attachment(&name),

            // --- History ---
            Message::ToggleHistoryExpanded => {
                self.history_expanded = !self.history_expanded;
                Task::none()
            }
            Message::RestoreHistorySnapshot(idx) => self.handle_restore_history(idx),

            // --- Vault save / upgrade / lock ---
            Message::SaveVault => {
                self.request_save(false, "Vault saved");
                Task::none()
            }
            Message::UpgradeVaultToV41 => {
                self.request_save(
                    true,
                    "Upgraded database to KDBX 4.1 (Argon2id + ChaCha20) and saved",
                );
                Task::none()
            }
            Message::GroupListScrolled(offset, height) => {
                self.group_list_offset = offset;
                self.group_list_height = height;
                Task::none()
            }
            Message::EntryListScrolled(offset, height) => {
                self.entry_list_offset = offset;
                self.entry_list_height = height;
                Task::none()
            }
            Message::ProjectionCompleted(id, result) => {
                self.complete_projection(id, result);
                Task::none()
            }
            Message::MutationCompleted(id, result) => {
                self.complete_mutation(id, result);
                Task::none()
            }
            Message::VaultSaveCompleted(id, result) => self.complete_save(id, result),
            Message::LockVault => self.lock_vault(None),
            Message::Quit => {
                self.quit_requested = true;
                let lock = self.lock_vault(None);
                if self.vault_lock_pending {
                    lock
                } else {
                    iced::exit()
                }
            }
            Message::VaultLockCompleted(result, clipboard) => {
                if let Some(update) = clipboard {
                    self.clipboard.apply_update(&update);
                }
                self.vault_lock_pending = false;
                if let Err(err) = result {
                    self.quit_requested = false;
                    self.set_notice(NoticeLevel::Error, format!("Vault lock/save failed: {err}"));
                } else if self.quit_requested {
                    return iced::exit();
                }
                Task::none()
            }

            // --- Generator Modal ---
            Message::OpenGenerator { for_editor } => {
                self.generator = GeneratorModalState::new(for_editor);
                self.active_modal = Some(ActiveModal::Generator);
                Task::none()
            }
            Message::CloseModal => {
                if self.active_modal == Some(ActiveModal::Settings) {
                    self.settings_modal.clear_secrets();
                }
                self.active_modal = None;
                Task::none()
            }
            Message::GeneratorSetMode(mode) => {
                self.generator.mode = mode;
                self.generator.regenerate();
                Task::none()
            }
            Message::GeneratorSetLength(len) => {
                self.generator.password_config.length = len.clamp(4, 128);
                self.generator.regenerate();
                Task::none()
            }
            Message::GeneratorToggleUppercase(v) => {
                self.generator.password_config.uppercase = v;
                self.generator.regenerate();
                Task::none()
            }
            Message::GeneratorToggleLowercase(v) => {
                self.generator.password_config.lowercase = v;
                self.generator.regenerate();
                Task::none()
            }
            Message::GeneratorToggleDigits(v) => {
                self.generator.password_config.digits = v;
                self.generator.regenerate();
                Task::none()
            }
            Message::GeneratorToggleSymbols(v) => {
                self.generator.password_config.symbols = v;
                self.generator.regenerate();
                Task::none()
            }
            Message::GeneratorToggleExcludeLookAlikes(v) => {
                self.generator.password_config.exclude_look_alikes = v;
                self.generator.regenerate();
                Task::none()
            }
            Message::GeneratorToggleRequireEachClass(v) => {
                self.generator.password_config.require_each_class = v;
                self.generator.regenerate();
                Task::none()
            }
            Message::GeneratorSetWordCount(n) => {
                self.generator.passphrase_config.word_count = n.clamp(3, 12);
                self.generator.regenerate();
                Task::none()
            }
            Message::GeneratorSetSeparator(sep) => {
                self.generator.passphrase_config.separator = sep;
                self.generator.regenerate();
                Task::none()
            }
            Message::GeneratorSetCapitalization(cap) => {
                self.generator.passphrase_config.capitalization = cap;
                self.generator.regenerate();
                Task::none()
            }
            Message::GeneratorToggleIncludeNumber(v) => {
                self.generator.passphrase_config.include_number = v;
                self.generator.regenerate();
                Task::none()
            }
            Message::GeneratorRegenerate => {
                self.generator.regenerate();
                Task::none()
            }
            Message::GeneratorCopy => {
                if let Some(generated) = &self.generator.preview {
                    let secret = generated.secret.clone();
                    return self.copy_secret_to_clipboard("Generated password", secret);
                }
                Task::none()
            }
            Message::GeneratorApplyToEditor => {
                if let (Some(generated), Some(draft)) =
                    (&self.generator.preview, &mut self.entry_draft)
                {
                    draft.password = Zeroizing::new(generated.secret.expose_secret().to_owned());
                    self.active_modal = None;
                    self.set_notice(NoticeLevel::Success, "Applied generated password to entry");
                }
                Task::none()
            }

            // --- WebDAV Sync & Settings Modal ---
            Message::OpenSettings => {
                self.quick_unlock_status.invalidate();
                self.settings_modal =
                    SettingsModalState::from_config(&self.config, self.credential_present);
                self.prepare_storage_form();
                self.active_modal = Some(ActiveModal::Settings);
                self.load_credential_presence()
            }
            Message::SettingsSelectSync(sync) => {
                self.settings_modal.sync_tab = sync;
                iced::widget::operation::snap_to(
                    "settings-content",
                    iced::widget::scrollable::RelativeOffset::START,
                )
            }
            Message::SettingsToggleAdvanced => {
                self.settings_modal.advanced_sync = !self.settings_modal.advanced_sync;
                Task::none()
            }
            Message::SettingsToggleWebDav(v) => {
                self.settings_modal.webdav_enabled = v;
                self.settings_modal.test_result = None;
                Task::none()
            }
            Message::SettingsBaseUrlChanged(v) => {
                self.settings_modal.base_url = v;
                self.settings_modal.test_result = None;
                Task::none()
            }
            Message::SettingsRemotePathChanged(v) => {
                self.settings_modal.remote_path = v;
                Task::none()
            }
            Message::SettingsAuthKindChanged(k) => {
                self.settings_modal.auth_kind = k;
                self.settings_modal.test_result = None;
                Task::none()
            }
            Message::SettingsUsernameChanged(v) => {
                self.settings_modal.username = v;
                Task::none()
            }
            Message::SettingsSecretChanged(v) => {
                self.settings_modal.secret_input = Zeroizing::new(v);
                Task::none()
            }
            Message::SettingsToggleShowSecret => {
                self.settings_modal.show_secret = !self.settings_modal.show_secret;
                Task::none()
            }
            Message::SettingsUploadStrategyChanged(m) => {
                self.settings_modal.upload_strategy = m;
                Task::none()
            }
            Message::SettingsCustomCaPathChanged(v) => {
                self.settings_modal.custom_ca_path = v;
                Task::none()
            }
            Message::SettingsBrowseCustomCa => {
                let generation = self.settings_generation;
                Task::perform(
                    async move { DesktopFileDialog::pick_pem_open(None).await },
                    move |path| Message::SettingsCustomCaPicked(generation, path),
                )
            }
            Message::SettingsCustomCaPicked(generation, path) => {
                if generation == self.settings_generation
                    && self.active_modal == Some(ActiveModal::Settings)
                    && let Some(path) = path
                {
                    self.settings_generation = self.settings_generation.wrapping_add(1);
                    self.settings_modal.testing_connection = false;
                    self.settings_modal.custom_ca_path = path.display().to_string();
                }
                Task::none()
            }
            Message::SettingsTogglePinCustomCa(v) => {
                self.settings_modal.pin_custom_ca_only = v;
                Task::none()
            }
            Message::SettingsPollIntervalChanged(v) => {
                self.settings_modal.poll_interval_input = v;
                Task::none()
            }
            Message::SettingsAutoLockMinutesChanged(v) => {
                self.settings_modal.auto_lock_minutes_input = v;
                Task::none()
            }
            Message::SettingsClipboardSecondsChanged(v) => {
                self.settings_modal.clipboard_clear_seconds_input = v;
                Task::none()
            }
            Message::SettingsThemeChanged(t) => {
                self.settings_modal.theme = t;
                Task::none()
            }
            Message::SettingsTestConnection => self.handle_test_webdav_connection(),
            Message::SettingsTestConnectionResult(generation, result) => {
                if generation == self.settings_generation
                    && (self.active_modal == Some(ActiveModal::Settings)
                        || (!self.is_unlocked() && self.managed.webdav))
                {
                    self.settings_modal.testing_connection = false;
                    self.settings_modal.test_result = Some(match result {
                        Ok(msg) => (true, msg),
                        Err(err) => (false, err),
                    });
                }
                Task::none()
            }
            Message::SettingsCredentialsLoaded(generation, result) => {
                if generation == self.settings_modal_generation
                    && self.active_modal == Some(ActiveModal::Settings)
                {
                    match result {
                        Ok(present) => {
                            self.credential_present = present;
                            self.settings_modal.has_stored_secret = present;
                        }
                        Err(error) => self.settings_modal.test_result = Some((false, error)),
                    }
                }
                Task::none()
            }
            Message::SettingsSave => {
                if self.settings_modal.sync_tab && self.managed.active.is_some() {
                    self.change_storage()
                } else {
                    self.handle_save_settings()
                }
            }
            Message::SettingsSaved(generation, result) => {
                self.complete_settings_save(generation, result);
                Task::none()
            }
            Message::SyncClientPrepared(generation, result) => {
                if generation == self.sync_generation && self.is_unlocked() {
                    self.sync_preparing = false;
                    self.install_sync_client(result);
                }
                Task::none()
            }
            Message::SettingsToggleQuickUnlock => self.start_quick_unlock_change(),
            Message::QuickUnlockChangeCompleted(id, result) => {
                self.complete_quick_unlock_change(id, result);
                Task::none()
            }
            Message::SyncNow => self.handle_sync_now(),
            Message::SyncNowCompleted(generation, result) => {
                if generation != self.sync_generation || !self.is_unlocked() {
                    return Task::none();
                }
                if !self.is_unlocked() {
                    return Task::none();
                }
                if let Some(handle) = &self.sync_handle {
                    self.sync_snapshot = handle.snapshot();
                }
                self.refresh_snapshot();
                match result {
                    Ok(msg) => self.set_notice(NoticeLevel::Success, msg),
                    Err(err) => self.set_notice(NoticeLevel::Error, err),
                }
                self.update_tray_status();
                Task::none()
            }

            // --- Clipboard, timers, keyboard ---
            Message::ClearClipboardNow => self.clear_clipboard(),
            Message::ClipboardCompleted(id, result) => {
                self.complete_clipboard(id, result);
                Task::none()
            }
            Message::DismissNotice => {
                self.notice = None;
                Task::none()
            }
            Message::Tick(now) => self.handle_tick(now),
            Message::KeyPressed(key, modifiers) => self.handle_key_pressed(key, modifiers),
        }
    }

    // -------------------------------------------------------------------------
    // Unlock / Create / Lock
    // -------------------------------------------------------------------------

    /// Whether an unlock/create worker is in flight.
    #[must_use]
    pub const fn unlock_pending(&self) -> bool {
        self.unlock_operation.is_some()
    }

    #[allow(clippy::too_many_lines)]
    fn start_unlock(&mut self, biometric: bool) -> Task<Message> {
        if self.managed.removing.is_some()
            || self.unlock_pending()
            || self.is_unlocked()
            || self.keyfile_pending()
        {
            return Task::none();
        }
        if self.vault_lock_pending {
            self.unlock.error = Some("Vault is still locking. Please try again.".into());
            return Task::none();
        }
        let path = self.unlock.vault_path_input.trim();
        if path.is_empty() && !self.managed.webdav && self.managed.selected.is_none() {
            self.unlock.error = Some("Please enter or browse for a .kdbx vault file path.".into());
            return Task::none();
        }
        let path = PathBuf::from(path);
        let keyfile = (!self.unlock.keyfile_path_input.trim().is_empty())
            .then(|| PathBuf::from(self.unlock.keyfile_path_input.trim()));
        let create = !biometric && self.unlock.mode == UnlockMode::Create;
        if create {
            if self.unlock.password.is_empty() && keyfile.is_none() {
                self.unlock.error =
                    Some("Provide a master password or keyfile for the new vault.".into());
                return Task::none();
            }
            if *self.unlock.password != *self.unlock.confirm_password {
                self.unlock.error = Some("Master passwords do not match.".into());
                return Task::none();
            }
        }
        let password = (!self.unlock.password.is_empty())
            .then(|| SecretString::from(self.unlock.password.as_str().to_owned()));
        let create = create.then(|| {
            let name = if self.unlock.new_vault_name.trim().is_empty() {
                "MyKeePass Vault".to_owned()
            } else {
                self.unlock.new_vault_name.trim().to_owned()
            };
            let config = if self.use_fast_test_kdf {
                DatabaseConfig::fast_test_v4_1()
            } else {
                DatabaseConfig::default_v4_1()
            };
            (name, config)
        });
        let mut storage_config = self.config_from_modal();
        storage_config.webdav.enabled = self.managed.webdav;
        if self.managed.selected.is_none() {
            storage_config.webdav.credential_key = format!("webdav:{}", Uuid::new_v4());
        }
        let mut existing = self.managed.selected.clone();
        if self.managed.recover
            && let Some(record) = &mut existing
        {
            let candidate = match crate::managed_job::binding(
                &storage_config,
                self.managed.webdav,
                PathBuf::from(self.managed.storage_path.trim()),
            ) {
                Ok(binding) => binding,
                Err(error) => {
                    self.unlock.error = Some(error);
                    return Task::none();
                }
            };
            if candidate != record.storage {
                record.storage = candidate;
                record.acknowledged_digest = None;
                record.storage_revision = None;
                record.last_success = None;
            }
        }
        let storage = match existing.as_ref() {
            Some(record) => record.storage.clone(),
            None => match crate::managed_job::binding(
                &storage_config,
                self.managed.webdav,
                path.clone(),
            ) {
                Ok(binding) => binding,
                Err(error) => {
                    self.unlock.error = Some(error);
                    return Task::none();
                }
            },
        };
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        self.managed.cancelled = Some(cancelled.clone());
        let request = crate::managed_job::OpenManaged {
            root: self.paths.managed_dir.clone(),
            existing,
            storage,
            secrets: self.secret_store.clone(),
            secret_input: SecretString::from(self.settings_modal.secret_input.as_str().to_owned()),
            cancelled,
            recover: self.managed.recover,
            request: crate::vault_job::UnlockRequest {
                path,
                staged: None,
                password,
                keyfile,
                create,
                biometric: biometric.then(|| self.quick_unlock_manager()),
                backup: Arc::clone(&self.backup_store) as Arc<dyn BackupStore>,
            },
        };
        self.file_jobs.invalidate_keyfile();
        self.next_unlock_operation = self.next_unlock_operation.wrapping_add(1);
        let id = self.next_unlock_operation;
        self.unlock_operation = Some(id);
        self.unlock.error = None;
        Task::perform(request.run(), move |result| {
            Message::UnlockCompleted(id, result)
        })
    }

    fn complete_unlock(
        &mut self,
        id: u64,
        result: Result<crate::vault_job::UnlockedVault, String>,
    ) -> Task<Message> {
        if self.unlock_operation != Some(id) {
            if let Ok(opened) = result {
                Self::discard_opened(opened);
            }
            return Task::none();
        }
        self.unlock_operation = None;
        self.save_operation = None;
        self.save_finished = None;
        self.save_requested = false;
        self.upgrade_requested = false;
        let opened = match result {
            Ok(opened) => opened,
            Err(err) => {
                self.unlock.error = Some(err);
                return Task::none();
            }
        };
        self.managed.cancelled = None;
        self.settings_modal.clear_secrets();
        self.managed.active = opened.managed.map(|context| *context);
        if let Some(active) = &self.managed.active {
            self.managed.selected = Some(active.record.clone());
            let _ = crate::managed_job::restore_config(&active.record.storage, &mut self.config);
            self.managed.webdav = self.config.webdav.enabled;
            self.unlock.vault_path_input = opened.path.display().to_string();
        }
        self.vault = opened.vault;
        self.snapshot = Some(opened.snapshot);
        self.projection_cache = opened.projection_cache;
        self.clipboard.new_session();
        let _ = self.quick_unlock_changes.invalidate();
        self.file_jobs.invalidate();
        self.quick_unlock_status.invalidate();
        self.active_password_for_enroll = opened.password;
        self.active_keyfile_for_enroll = opened.keyfile;
        self.unlock.clear_secrets();
        self.unlock.error = None;

        self.now = Instant::now();
        self.finish_unlock_transition(opened.notice);
        self.load_registry()
    }

    fn finish_unlock_transition(&mut self, msg: &str) {
        self.unlock.mode = UnlockMode::Unlock;
        self.selected_group = None;
        self.selected_entry_uuid = None;
        self.search_query.clear();
        self.entry_filter = EntryFilter::All;
        self.entry_draft = None;
        self.inspector_reveal_password = false;
        self.revealed_custom_fields.clear();
        self.history_expanded = false;
        self.idle_tracker.record_activity(self.now);
        if let Some(snap) = &self.snapshot {
            self.selected_group = Some(snap.root_uuid);
            self.selected_entry_uuid = snap.selected_entry.as_ref().map(|entry| entry.uuid);
        }
        self.refresh_snapshot();
        self.restart_sync_orchestrator_if_enabled();
        self.update_tray_status();
        self.set_notice(NoticeLevel::Success, msg);
    }

    /// Clears the workspace immediately, then finishes accepted writes and
    /// locks the vault after persistence and sync release their access.
    #[allow(clippy::too_many_lines)]
    pub fn lock_vault(&mut self, reason: Option<&str>) -> Task<Message> {
        // Hide the workspace immediately, but finish accepted saves before
        // dropping secrets. A save future may not have been polled yet.
        if let Some(cancelled) = self.managed.storage_cancel.take() {
            let _ = cancelled.send(true);
        }
        self.settings_generation = self.settings_generation.wrapping_add(1);
        self.settings_modal_generation = self.settings_modal_generation.wrapping_add(1);
        self.sync_generation = self.sync_generation.wrapping_add(1);
        self.sync_prepare_requested = false;
        self.sync_preparing = false;
        self.unlock_operation = None;
        if let Some(cancelled) = self.managed.cancelled.take() {
            cancelled.store(true, std::sync::atomic::Ordering::Release);
        }
        self.file_jobs.invalidate();
        self.quick_unlock_status.invalidate();
        self.projection_generation = self.projection_generation.wrapping_add(1);
        self.projection_signal.store(
            self.projection_generation,
            std::sync::atomic::Ordering::Release,
        );
        self.projection_requested = false;
        self.projection_active = None;
        self.projection_cache = Arc::default();
        if self.vault_lock_pending {
            return Task::none();
        }
        let (clipboard_task, clipboard_finished) = self.clipboard.clear(true);
        self.save_operation = None;
        let save_finished = self.save_finished.take();
        let enrollment_finished = self.quick_unlock_changes.invalidate();
        let file_finished = self.file_jobs.barrier();
        let mutation_finished = self.mutations.invalidate();
        let settings_finished = self.settings_finished.clone();
        let settings_flush = (self.quit_requested && self.settings_worker.pending())
            .then(|| self.settings_worker.submit(|_, _, _| Ok(())));
        let save_pending = std::mem::take(&mut self.save_requested);
        let upgrade_pending = std::mem::take(&mut self.upgrade_requested);
        let lock_task = if save_finished.is_none()
            && file_finished.is_none()
            && mutation_finished.is_none()
            && enrollment_finished.is_none()
            && clipboard_finished.is_none()
            && settings_finished.is_none()
            && settings_flush.is_none()
            && !save_pending
            && let Ok(mut guard) = self.vault.try_lock()
            && !guard.is_unlocked()
        {
            guard.lock();
            Task::none()
        } else {
            self.vault_lock_pending = true;
            let request = crate::vault_job::LockRequest {
                vault: Arc::clone(&self.vault),
                save_finished,
                file_finished,
                mutation_finished,
                enrollment_finished,
                clipboard_finished,
                save_pending,
                upgrade_pending,
            };
            Task::perform(
                async move {
                    let (mut result, clipboard) = request.run().await;
                    if let Some(barrier) = settings_finished {
                        result =
                            result.and(crate::quick_unlock_change::wait_for_change(barrier).await);
                    }
                    if let Some(flush) = settings_flush {
                        result = result.and(flush.await);
                    }
                    (result, clipboard)
                },
                |(result, clipboard)| Message::VaultLockCompleted(result, clipboard),
            )
        };
        if let Some(old_handle) = self.sync_handle.take()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            rt.spawn(async move {
                old_handle.notify_locked().await;
                if let Ok(owned) = Arc::try_unwrap(old_handle) {
                    owned.shutdown().await;
                }
            });
        }
        self.sync_snapshot = SyncSnapshot {
            status: mykeepass_sync::SyncStatus::PausedLocked,
            ..SyncSnapshot::default()
        };
        self.clear_workspace();
        if let Some(msg) = reason {
            self.set_notice(NoticeLevel::Warning, msg);
        } else {
            self.set_notice(NoticeLevel::Info, "Vault locked");
        }
        self.update_tray_status();
        if let Some(task) = clipboard_task {
            Task::batch([lock_task, task])
        } else {
            lock_task
        }
    }

    fn clear_workspace(&mut self) {
        self.snapshot = None;
        self.selected_group = None;
        self.selected_entry_uuid = None;
        self.entry_draft = None;
        self.inspector_reveal_password = false;
        self.revealed_custom_fields.clear();
        self.history_expanded = false;
        self.new_group_input = None;
        self.rename_group_input = None;
        self.active_modal = None;
        self.generator.preview = None;
        self.settings_modal.clear_secrets();
        self.active_password_for_enroll = None;
        self.active_keyfile_for_enroll = None;
        self.unlock.clear_secrets();
    }

    // -------------------------------------------------------------------------
    // Group & Entry CRUD
    // -------------------------------------------------------------------------

    fn start_mutation(&mut self, mutation: Mutation) -> Task<Message> {
        if !self.is_unlocked() || self.vault_lock_pending || self.quit_requested {
            return Task::none();
        }
        if let Some(task) = self.mutations.start(
            self.vault.clone(),
            mutation,
            self.form_generation,
            self.editor_generation,
        ) {
            task
        } else {
            self.set_notice(
                NoticeLevel::Info,
                "A vault command is pending; try again when it finishes",
            );
            Task::none()
        }
    }

    fn handle_create_group(&mut self) -> Task<Message> {
        let Some(name) = self
            .new_group_input
            .as_ref()
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty())
        else {
            return Task::none();
        };
        let Some(parent) = self
            .selected_group
            .or_else(|| self.snapshot.as_ref().map(|s| s.root_uuid))
        else {
            return Task::none();
        };
        self.start_mutation(Mutation::CreateGroup(parent, name))
    }
    fn handle_rename_group(&mut self) -> Task<Message> {
        let Some(name) = self
            .rename_group_input
            .as_ref()
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty())
        else {
            return Task::none();
        };
        let Some(uuid) = self.selected_group else {
            return Task::none();
        };
        self.start_mutation(Mutation::RenameGroup(uuid, name))
    }
    fn handle_delete_group(&mut self) -> Task<Message> {
        let (Some(uuid), Some(root)) = (
            self.selected_group,
            self.snapshot.as_ref().map(|s| s.root_uuid),
        ) else {
            return Task::none();
        };
        if uuid == root {
            self.set_notice(NoticeLevel::Warning, "Cannot delete the root group");
            return Task::none();
        }
        self.start_mutation(Mutation::DeleteGroup(uuid, root))
    }
    fn handle_save_entry_draft(&mut self) -> Task<Message> {
        let Some(draft) = self.entry_draft.clone() else {
            return Task::none();
        };
        if draft.title.trim().is_empty() {
            self.set_notice(NoticeLevel::Warning, "Entry title cannot be empty");
            return Task::none();
        }
        self.start_mutation(Mutation::SaveEntry(Box::new(draft)))
    }
    fn handle_delete_entry(&mut self, permanent: bool) -> Task<Message> {
        let Some(uuid) = self.selected_entry_uuid else {
            return Task::none();
        };
        self.start_mutation(Mutation::DeleteEntry(uuid, permanent))
    }
    fn complete_mutation(&mut self, id: u64, result: Result<Option<MutationReceipt>, String>) {
        let Some((form, editor)) = self.mutations.complete(id) else {
            return;
        };
        match result {
            Ok(Some(receipt)) => {
                let message = receipt.effect.notice();
                if form == self.form_generation {
                    match receipt.effect {
                        MutationEffect::GroupCreated(uuid) => {
                            self.new_group_input = None;
                            self.selected_group = Some(uuid);
                        }
                        MutationEffect::GroupRenamed => self.rename_group_input = None,
                        MutationEffect::GroupDeleted(root) => self.selected_group = Some(root),
                        MutationEffect::EntrySaved(uuid) => {
                            self.entry_draft = None;
                            self.selected_entry_uuid = Some(uuid);
                            self.inspector_reveal_password = false;
                        }
                        MutationEffect::EntryDeleted(_) => {
                            self.entry_draft = None;
                            self.selected_entry_uuid = None;
                        }
                        MutationEffect::AttachmentRemoved(_) | MutationEffect::HistoryRestored => {}
                    }
                } else if let MutationEffect::EntrySaved(uuid) = receipt.effect
                    && editor == self.editor_generation
                    && let Some(draft) = &mut self.entry_draft
                    && draft.editing_uuid.is_none()
                {
                    // Further edits to a newly inserted draft update that same entry.
                    draft.editing_uuid = Some(uuid);
                }
                self.refresh_snapshot();
                self.notify_sync_local_change();
                match receipt.saved {
                    Ok(true) => self.set_notice(NoticeLevel::Success, message),
                    Ok(false) => self.set_notice(NoticeLevel::Info, format!("{message} (unsaved)")),
                    Err(error) => self.set_notice(
                        NoticeLevel::Error,
                        format!("Save failed; changes remain unsaved: {error}"),
                    ),
                }
            }
            Ok(None) => {}
            Err(error) => self.set_notice(NoticeLevel::Error, error),
        }
    }

    /// Identity of the current file picker or worker, if one is active.
    #[must_use]
    pub fn file_job_token(&self) -> Option<FileJobToken> {
        self.file_jobs.token()
    }

    /// Whether the current form is waiting for its requested keyfile.
    #[must_use]
    pub fn keyfile_pending(&self) -> bool {
        self.file_jobs.keyfile_pending()
    }

    fn begin_file_job(&mut self, kind: FileJobKind) -> Option<FileJobToken> {
        if self.vault_lock_pending || self.unlock_pending() {
            return None;
        }
        let entry = if kind == FileJobKind::Keyfile {
            if self.is_unlocked() {
                return None;
            }
            None
        } else {
            if !self.is_unlocked() {
                return None;
            }
            Some(self.selected_entry_uuid?)
        };
        let token = self.file_jobs.begin(kind, entry);
        if token.is_none() {
            self.set_notice(NoticeLevel::Info, "A file operation is already in progress");
        }
        token
    }

    fn start_attachment_import(&mut self, token: FileJobToken, path: PathBuf) -> Task<Message> {
        let Some(entry) = token.entry else {
            return Task::none();
        };
        let Some(cancelled) = self.file_jobs.cancellation() else {
            return Task::none();
        };
        let name = path.file_name().map_or_else(
            || "attachment.bin".to_owned(),
            |name| name.to_string_lossy().into_owned(),
        );
        let files = self.files.clone();
        let worker = VaultWorker::new(Arc::clone(&self.vault));
        Task::perform(
            async move {
                if cancelled.load(std::sync::atomic::Ordering::Acquire) {
                    return Ok(FileJobOutcome::Cancelled);
                }
                let mut bytes = files.read(path).await.map_err(|e| e.to_string())?;
                // Move the buffer into the worker even when cancelled, so its
                // destruction/zeroization also stays off the UI and executor.
                worker
                    .run(move |vault| {
                        if cancelled.load(std::sync::atomic::Ordering::Acquire) {
                            return Ok(FileJobOutcome::Cancelled);
                        }
                        vault.attach_file(entry, &name, std::mem::take(&mut *bytes), false)?;
                        let saved = if vault.path().is_some()
                            && vault.format_version()? != FormatVersion::V3_1
                        {
                            vault.save().map(|()| true).map_err(|e| e.to_string())
                        } else {
                            Ok(false)
                        };
                        Ok(FileJobOutcome::Imported { name, saved })
                    })
                    .await
                    .map_err(|e| e.to_string())
            },
            move |result| Message::FileJobCompleted(token, result),
        )
    }

    fn start_attachment_export(
        &mut self,
        token: FileJobToken,
        name: String,
        path: PathBuf,
    ) -> Task<Message> {
        let Some(entry) = token.entry else {
            return Task::none();
        };
        let Some(cancelled) = self.file_jobs.cancellation() else {
            return Task::none();
        };
        let finished = self.file_jobs.track_completion();
        let worker = VaultWorker::new(Arc::clone(&self.vault));
        let files = self.files.clone();
        Task::perform(
            async move {
                let result = async {
                    let read_name = name.clone();
                    let read_cancelled = Arc::clone(&cancelled);
                    let bytes = worker
                        .run(move |vault| {
                            if read_cancelled.load(std::sync::atomic::Ordering::Acquire) {
                                return Ok(None);
                            }
                            vault
                                .read_attachment(entry, &read_name)
                                .map(|attachment| Some(attachment.data.clone()))
                        })
                        .await
                        .map_err(|e| e.to_string())?;
                    let Some(bytes) = bytes else {
                        return Ok(FileJobOutcome::Cancelled);
                    };
                    if files
                        .write(path.clone(), bytes, cancelled)
                        .await
                        .map_err(|e| e.to_string())?
                    {
                        Ok(FileJobOutcome::Exported { name, path })
                    } else {
                        Ok(FileJobOutcome::Cancelled)
                    }
                }
                .await;
                signal_completion(&finished, &result);
                result
            },
            move |result| Message::FileJobCompleted(token, result),
        )
    }

    fn start_keyfile_generation(&mut self, token: FileJobToken, path: PathBuf) -> Task<Message> {
        let Some(cancelled) = self.file_jobs.cancellation() else {
            return Task::none();
        };
        let finished = self.file_jobs.track_completion();
        self.unlock.error = None;
        let files = self.files.clone();
        Task::perform(
            async move {
                let result = files
                    .generate_keyfile(path.clone(), cancelled)
                    .await
                    .map(|written| {
                        if written {
                            FileJobOutcome::KeyfileGenerated(path)
                        } else {
                            FileJobOutcome::Cancelled
                        }
                    })
                    .map_err(|e| e.to_string());
                signal_completion(&finished, &result);
                result
            },
            move |result| Message::FileJobCompleted(token, result),
        )
    }

    fn complete_file_job(&mut self, token: FileJobToken, result: Result<FileJobOutcome, String>) {
        if !self.file_jobs.finish(token) {
            return;
        }
        match result {
            Ok(FileJobOutcome::Cancelled) => {}
            Ok(FileJobOutcome::Imported { name, saved }) => {
                self.refresh_snapshot();
                match saved {
                    Ok(true) => {
                        self.notify_sync_local_change();
                        self.set_notice(NoticeLevel::Success, format!("Attached '{name}'"));
                    }
                    Ok(false) => {
                        self.set_notice(NoticeLevel::Info, format!("Attached '{name}' (unsaved)"));
                    }
                    Err(error) => self.set_notice(
                        NoticeLevel::Error,
                        format!("Attachment added; changes remain unsaved: {error}"),
                    ),
                }
            }
            Ok(FileJobOutcome::Exported { name, path }) => self.set_notice(
                NoticeLevel::Success,
                format!("Exported '{name}' to {}", path.display()),
            ),
            Ok(FileJobOutcome::KeyfileGenerated(path)) => {
                self.unlock.keyfile_path_input = path.display().to_string();
                self.set_notice(
                    NoticeLevel::Success,
                    format!("Generated XML v2.0 keyfile at {}", path.display()),
                );
            }
            Err(error) if token.kind == FileJobKind::Keyfile => {
                self.unlock.error = Some(format!("Failed to write keyfile: {error}"));
            }
            Err(error) => self.set_notice(
                NoticeLevel::Error,
                format!("File operation failed: {error}"),
            ),
        }
    }

    fn handle_remove_attachment(&mut self, name: &str) -> Task<Message> {
        let Some(uuid) = self.selected_entry_uuid else {
            return Task::none();
        };
        self.start_mutation(Mutation::RemoveAttachment(uuid, name.to_owned()))
    }
    fn handle_restore_history(&mut self, index: usize) -> Task<Message> {
        let Some(uuid) = self.selected_entry_uuid else {
            return Task::none();
        };
        self.start_mutation(Mutation::RestoreHistory(uuid, index))
    }

    fn request_save(&mut self, upgrade: bool, notice: &str) {
        if self.is_unlocked() && !self.vault_lock_pending {
            self.save_requested = true;
            self.upgrade_requested |= upgrade;
            notice.clone_into(&mut self.save_notice);
        }
    }

    fn start_pending_save(&mut self) -> Task<Message> {
        if !self.save_requested
            || self.save_operation.is_some()
            || !self.is_unlocked()
            || self.vault_lock_pending
        {
            return Task::none();
        }
        self.save_requested = false;
        let upgrade = std::mem::take(&mut self.upgrade_requested);
        self.next_save_operation = self.next_save_operation.wrapping_add(1);
        let id = self.next_save_operation;
        self.save_operation = Some(id);
        let worker = VaultWorker::new(Arc::clone(&self.vault));
        let (finished, waiting) = tokio::sync::watch::channel(None);
        self.save_finished = Some(waiting);
        Task::perform(
            async move {
                let result = if upgrade {
                    worker.upgrade_and_save().await
                } else {
                    worker.save().await
                };
                let result = result.map_err(|err| err.to_string());
                let _ = finished.send(Some(result.as_ref().map(|_| ()).map_err(Clone::clone)));
                result
            },
            move |result| Message::VaultSaveCompleted(id, result),
        )
    }

    fn complete_save(&mut self, id: u64, result: Result<SavedRevision, String>) -> Task<Message> {
        if self.save_operation != Some(id) {
            return Task::none();
        }
        self.save_operation = None;
        self.save_finished = None;
        self.refresh_snapshot();
        match result {
            Ok(saved) => {
                // Requests received while the worker was active need another save
                // only if that write did not cover their revision (or an upgrade).
                if !self.upgrade_requested
                    && self
                        .snapshot
                        .as_ref()
                        .is_some_and(|snapshot| snapshot.revision <= saved.revision)
                {
                    self.save_requested = false;
                }
                self.notify_sync_local_change();
                // An attachment worker can have committed a newer revision
                // whose save failed while this completion was awaiting delivery.
                // Do not replace its error with success for an older write.
                if !self.save_requested
                    && self
                        .snapshot
                        .as_ref()
                        .is_some_and(|snapshot| !snapshot.dirty)
                {
                    self.set_notice(NoticeLevel::Success, self.save_notice.clone());
                }
            }
            Err(err) => {
                // Keep dirty data in memory; an explicit save or later edit retries.
                // Do not spin on an unavailable disk or failed backup store.
                self.save_requested = false;
                self.upgrade_requested = false;
                self.set_notice(
                    NoticeLevel::Error,
                    format!("Save failed; changes remain unsaved: {err}"),
                );
            }
        }
        Task::none()
    }

    // -------------------------------------------------------------------------
    // WebDAV Sync & Settings
    // -------------------------------------------------------------------------

    /// Whether an accepted settings write is still pending.
    #[must_use]
    pub fn settings_save_pending(&self) -> bool {
        self.settings_saving.is_some()
    }

    fn load_credential_presence(&self) -> Task<Message> {
        let generation = self.settings_modal_generation;
        let config = self.config.clone();
        Task::perform(
            self.settings_worker
                .submit(move |_, secrets, _| credential_present(secrets, &config)),
            move |result| Message::SettingsCredentialsLoaded(generation, result),
        )
    }

    fn handle_test_webdav_connection(&mut self) -> Task<Message> {
        if self.settings_modal.testing_connection
            || (self.active_modal != Some(ActiveModal::Settings) && !self.managed.webdav)
        {
            return Task::none();
        }
        let config = self.config_from_modal();
        let secret = SecretString::from(self.settings_modal.secret_input.as_str().to_owned());
        let prepared = self.settings_worker.submit(move |_, secrets, _| {
            let auth = resolve_auth(&config, &secret, secrets)?;
            build_client(&config, auth)
        });
        self.settings_modal.testing_connection = true;
        self.settings_modal.test_result = None;
        let generation = self.settings_generation;
        Task::perform(
            async move {
                let client = prepared.await?;
                let caps = client
                    .0
                    .test_connection()
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(format!(
                    "Connected (ETag concurrency={}, atomic MOVE={})",
                    caps.supports_etag_concurrency, caps.supports_atomic_move
                ))
            },
            move |result| Message::SettingsTestConnectionResult(generation, result),
        )
    }

    fn config_from_modal(&self) -> AppConfig {
        let mut config = self.config.clone();
        let auto_lock = self
            .settings_modal
            .auto_lock_minutes_input
            .trim()
            .parse::<u64>()
            .unwrap_or(self.config.auto_lock_minutes);
        let clip_secs = self
            .settings_modal
            .clipboard_clear_seconds_input
            .trim()
            .parse::<u64>()
            .unwrap_or(self.config.clipboard_clear_seconds);
        let poll_secs = self
            .settings_modal
            .poll_interval_input
            .trim()
            .parse::<u64>()
            .unwrap_or(self.config.webdav.poll_interval_secs)
            .max(15);

        config.auto_lock_minutes = auto_lock;
        config.clipboard_clear_seconds = clip_secs;
        config.theme = self.settings_modal.theme;
        config.webdav.enabled = self.settings_modal.webdav_enabled;
        self.settings_modal
            .base_url
            .trim()
            .clone_into(&mut config.webdav.base_url);
        let remote_path = self.settings_modal.remote_path.trim();
        config.webdav.remote_path = if remote_path.is_empty() {
            "vault.kdbx".to_owned()
        } else {
            remote_path.to_owned()
        };
        config.webdav.auth_kind = self.settings_modal.auth_kind;
        self.settings_modal
            .username
            .trim()
            .clone_into(&mut config.webdav.username);
        config.webdav.upload_strategy = self.settings_modal.upload_strategy;
        let ca_trimmed = self.settings_modal.custom_ca_path.trim();
        config.webdav.custom_ca_path = if ca_trimmed.is_empty() {
            None
        } else {
            Some(PathBuf::from(ca_trimmed))
        };
        config.webdav.pin_custom_ca_only = self.settings_modal.pin_custom_ca_only;
        config.webdav.poll_interval_secs = poll_secs;

        config
    }

    fn handle_save_settings(&mut self) -> Task<Message> {
        if self.settings_saving.is_some() || self.active_modal != Some(ActiveModal::Settings) {
            return Task::none();
        }
        self.settings_generation = self.settings_generation.wrapping_add(1);
        let generation = self.settings_generation;
        self.settings_saving = Some(generation);
        let mut config = self.config_from_modal();
        let secret = SecretString::from(self.settings_modal.secret_input.as_str().to_owned());
        let (finished, completion) = tokio::sync::watch::channel(None);
        self.settings_finished = Some(completion);
        Task::perform(
            self.settings_worker.submit(move |current, secrets, file| {
                let result = (|| {
                    // Recent-vault commands and settings commands share one ordered writer.
                    config.recent_vaults.clone_from(&current.recent_vaults);
                    config.last_vault.clone_from(&current.last_vault);
                    if config.webdav.enabled {
                        let auth = resolve_auth(&config, &secret, secrets)?;
                        build_client(&config, auth.clone())?;
                        auth.save_to_secret_store(secrets, &config.webdav.credential_key)
                            .map_err(|e| e.to_string())?;
                    }
                    let present = credential_present(secrets, &config)?;
                    config.save(file).map_err(|e| e.to_string())?;
                    *current = config.clone();
                    Ok((config, present))
                })();
                let _ = finished.send(Some(result.as_ref().map(|_| ()).map_err(Clone::clone)));
                result
            }),
            move |result| Message::SettingsSaved(generation, result),
        )
    }

    fn complete_settings_save(
        &mut self,
        generation: u64,
        result: Result<(AppConfig, bool), String>,
    ) {
        if self.settings_saving != Some(generation) {
            return;
        }
        self.settings_saving = None;
        self.settings_finished = None;
        match result {
            Ok((mut config, present)) => {
                // A later unlock may already have updated the UI's recent paths.
                config.recent_vaults.clone_from(&self.config.recent_vaults);
                config.last_vault.clone_from(&self.config.last_vault);
                self.config = config;
                self.credential_present = present;
                self.idle_tracker
                    .set_timeout(self.config.auto_lock_duration());
                self.restart_sync_orchestrator_if_enabled();
                if generation == self.settings_generation
                    && self.active_modal == Some(ActiveModal::Settings)
                {
                    self.settings_modal.clear_secrets();
                    self.active_modal = None;
                    self.set_notice(NoticeLevel::Success, "Settings saved");
                }
            }
            Err(error) => {
                if generation == self.settings_generation
                    && self.active_modal == Some(ActiveModal::Settings)
                {
                    self.settings_modal.test_result = Some((false, error));
                } else {
                    self.set_notice(NoticeLevel::Error, format!("Settings save failed: {error}"));
                }
            }
        }
    }

    /// Whether an enrollment command is still running, including a cancelled
    /// native prompt that has not yet returned.
    #[must_use]
    pub fn quick_unlock_change_pending(&self) -> bool {
        self.quick_unlock_changes.pending()
    }

    fn start_quick_unlock_change(&mut self) -> Task<Message> {
        if self.quick_unlock_change_pending()
            || !self.is_unlocked()
            || self.active_modal != Some(ActiveModal::Settings)
        {
            return Task::none();
        }
        let Some(key) = self.current_vault_quick_unlock_key() else {
            self.set_notice(
                NoticeLevel::Warning,
                "Save the vault to a file before enabling Biometric Quick-Unlock",
            );
            return Task::none();
        };
        let Some(Ok(status)) = self.quick_unlock_status() else {
            return Task::none();
        };
        if !status.available {
            return Task::none();
        }
        let enabled = !status.enrolled;
        let Some((id, operation, finished)) = self.quick_unlock_changes.begin() else {
            return Task::none();
        };
        let request = QuickUnlockEnrollment {
            vault_key: key,
            enabled,
            password: if enabled {
                self.active_password_for_enroll.clone()
            } else {
                None
            },
            keyfile_path: if enabled {
                self.active_keyfile_for_enroll.clone()
            } else {
                None
            },
        };
        self.quick_unlock_status.invalidate();
        let manager = self.quick_unlock_manager();
        Task::perform(
            async move {
                let result = manager
                    .change_enrollment(request, operation)
                    .await
                    .map_err(|e| e.to_string());
                let _ = finished.send(Some(result.as_ref().map(|_| ()).map_err(Clone::clone)));
                result
            },
            move |result| Message::QuickUnlockChangeCompleted(id, result),
        )
    }

    fn complete_quick_unlock_change(&mut self, id: u64, result: Result<QuickUnlockChange, String>) {
        if !self.quick_unlock_changes.complete(id) {
            return;
        }
        self.quick_unlock_status.invalidate();
        match result {
            Ok(QuickUnlockChange::Enabled) => {
                self.set_notice(NoticeLevel::Success, "Biometric Quick-Unlock enabled");
            }
            Ok(QuickUnlockChange::Disabled) => {
                self.set_notice(NoticeLevel::Info, "Biometric Quick-Unlock disabled");
            }
            Ok(QuickUnlockChange::Cancelled) => {
                self.set_notice(NoticeLevel::Info, "Biometric Quick-Unlock change cancelled");
            }
            Err(error) => self.set_notice(NoticeLevel::Error, error),
        }
    }

    fn restart_sync_orchestrator_if_enabled(&mut self) {
        self.sync_generation = self.sync_generation.wrapping_add(1);
        self.sync_prepare_requested = false;
        self.sync_preparing = false;
        if let Some(old) = self.sync_handle.take()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            rt.spawn(async move {
                old.notify_locked().await;
                if let Ok(owned) = Arc::try_unwrap(old) {
                    owned.shutdown().await;
                }
            });
        }

        if !self.background_sync || self.managed.active.is_none() || !self.is_unlocked() {
            self.sync_snapshot = SyncSnapshot::default();
            return;
        }

        self.sync_prepare_requested = true;
    }

    fn prepare_sync_client(&mut self) -> Task<Message> {
        self.sync_prepare_requested = false;
        self.sync_preparing = true;
        let context = self.managed.active.clone();
        let generation = self.sync_generation;
        Task::perform(
            self.settings_worker.submit(move |_, secrets, _| {
                let context = context.ok_or("No managed vault selected")?;
                let (provider, _) = crate::managed_job::provider(
                    &context.record.storage,
                    secrets,
                    &SecretString::from(String::new()),
                )?;
                Ok(PreparedClient(provider))
            }),
            move |result| Message::SyncClientPrepared(generation, result),
        )
    }

    fn install_sync_client(&mut self, result: Result<PreparedClient, String>) {
        let client = match result {
            Ok(client) => client,
            Err(error) => {
                self.sync_snapshot.last_error = Some(error.clone());
                self.set_notice(NoticeLevel::Error, error);
                return;
            }
        };
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            // Headless unit test without Tokio runtime active.
            return;
        };

        let Some(context) = self.managed.active.clone() else {
            return;
        };
        let path = match &context.record.storage {
            mykeepass_core::managed::StorageBinding::LocalFile(path) => path.display().to_string(),
            mykeepass_core::managed::StorageBinding::WebDav { resource, .. } => resource.clone(),
        };
        let mut sync_cfg = SyncConfig::new(path);
        sync_cfg.managed = Some(context);
        sync_cfg.poll_interval = Duration::from_secs(self.config.webdav.poll_interval_secs.max(15));

        let storage: Arc<dyn RemoteStorage> = client.0;
        let backup: Arc<dyn BackupStore> = Arc::clone(&self.backup_store) as Arc<dyn BackupStore>;
        let vault = Arc::clone(&self.vault);

        let handle = {
            let _guard = rt.enter();
            SyncOrchestrator::spawn(vault, storage, Some(backup), sync_cfg)
        };
        self.sync_snapshot = handle.snapshot();
        self.sync_handle = Some(Arc::new(handle));
    }

    fn notify_sync_local_change(&mut self) {
        self.sync_snapshot.pending_local_changes = true;
        if let Some(handle) = self.sync_handle.as_ref().map(Arc::clone)
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            rt.spawn(async move {
                handle.notify_local_change().await;
            });
        }
    }

    fn handle_sync_now(&mut self) -> Task<Message> {
        if !self.is_unlocked() {
            return Task::none();
        }
        if self.managed.active.is_none() {
            return self.update_inner(Message::OpenSettings);
        }

        if let Some(handle) = self.sync_handle.as_ref().map(Arc::clone) {
            self.sync_snapshot.status = mykeepass_sync::SyncStatus::Syncing;
            self.update_tray_status();
            let generation = self.sync_generation;
            return Task::perform(
                async move {
                    match handle.sync_now().await {
                        Ok(outcome) => Ok(format!("Sync complete: {:?}", outcome.action)),
                        Err(err) => Err(format!("Sync failed: {err}")),
                    }
                },
                move |result| Message::SyncNowCompleted(generation, result),
            );
        }

        if !self.sync_preparing {
            self.restart_sync_orchestrator_if_enabled();
        }
        self.set_notice(NoticeLevel::Info, "Preparing WebDAV sync");
        Task::none()
    }

    // -------------------------------------------------------------------------
    // Clipboard, Tick, Keyboard, Tray, Snapshot Refresh
    // -------------------------------------------------------------------------

    fn copy_secret_to_clipboard(
        &mut self,
        label: impl Into<String>,
        secret: SecretString,
    ) -> Task<Message> {
        self.copy_to_clipboard(label.into(), secret)
    }

    fn copy_plain_to_clipboard(&mut self, label: impl Into<String>, text: String) -> Task<Message> {
        self.copy_to_clipboard(label.into(), SecretString::from(text))
    }

    fn copy_to_clipboard(&mut self, label: String, value: SecretString) -> Task<Message> {
        if self.vault_lock_pending || self.quit_requested {
            return Task::none();
        }
        let ttl = self.config.clipboard_clear_duration();
        if let Some(task) = self.clipboard.copy(label, value, ttl) {
            task
        } else {
            self.set_notice(NoticeLevel::Info, "Clipboard is busy; try again");
            Task::none()
        }
    }

    fn clear_clipboard(&mut self) -> Task<Message> {
        if self.vault_lock_pending || self.quit_requested {
            return Task::none();
        }
        let (task, completion) = self.clipboard.clear(false);
        if completion.is_none() {
            self.set_notice(NoticeLevel::Info, "No copied clipboard text to clear");
        }
        task.unwrap_or_else(Task::none)
    }

    fn complete_clipboard(&mut self, id: u64, result: Result<ClipboardUpdate, String>) {
        let Some((action, result)) = self.clipboard.complete(id, result) else {
            return;
        };
        if matches!(action, ClipboardAction::LockClear) {
            return;
        }
        match result {
            Ok(ClipboardOutcome::Copied) => {
                if let ClipboardAction::Copy { label, ttl } = action {
                    let suffix = ttl.map_or_else(String::new, |duration| {
                        format!(" (auto-clears in {}s)", duration.as_secs())
                    });
                    self.set_notice(NoticeLevel::Info, format!("Copied {label}{suffix}"));
                }
            }
            Ok(ClipboardOutcome::Clear(ClipboardTickOutcome::Cleared)) => {
                self.set_notice(NoticeLevel::Info, "Clipboard cleared");
            }
            Ok(ClipboardOutcome::Clear(ClipboardTickOutcome::SkippedUserModified)) => {
                self.set_notice(NoticeLevel::Info, "Clipboard changed; left it untouched");
            }
            Ok(ClipboardOutcome::Clear(ClipboardTickOutcome::NoAction)) => {
                self.set_notice(NoticeLevel::Info, "No copied clipboard text to clear");
            }
            Ok(ClipboardOutcome::Cancelled) => {}
            Err(error) => self.set_notice(
                NoticeLevel::Error,
                format!("Clipboard operation failed: {error}"),
            ),
        }
    }

    fn handle_tick(&mut self, now: Instant) -> Task<Message> {
        self.now = now;

        // 1. Expire transient notices.
        if self
            .notice
            .as_ref()
            .and_then(|n| n.expires_at)
            .is_some_and(|exp| now >= exp)
        {
            self.notice = None;
        }

        // 2. Read worker metadata only. Expiry and ownership checks run even
        // when the UI is not processing ticks.
        match self.clipboard.poll() {
            Some(Ok(ClipboardOutcome::Clear(ClipboardTickOutcome::Cleared))) => {
                self.set_notice(NoticeLevel::Info, "Clipboard auto-cleared");
            }
            Some(Err(error)) => self.set_notice(
                NoticeLevel::Error,
                format!("Clipboard auto-clear failed: {error}"),
            ),
            _ => {}
        }

        // 3. Idle auto-lock.
        if self.is_unlocked() && self.idle_tracker.is_expired(now) {
            return self.lock_vault(Some("Vault locked due to inactivity"));
        }

        // 4. Observe background sync status & refresh UI snapshot if vault revision changed.
        if let Some(handle) = &self.sync_handle {
            let latest = handle.snapshot();
            if latest != self.sync_snapshot {
                self.sync_snapshot = latest;
                self.update_tray_status();
            }
            let current_rev = self.vault.try_lock().ok().and_then(|g| g.revision());
            let ui_rev = self.snapshot.as_ref().map(|s| s.revision);
            if current_rev.is_some() && current_rev != ui_rev {
                self.refresh_snapshot();
            }
        }

        // 5. Poll system tray actions.
        if let Some(action) = self.tray.as_ref().and_then(TrayController::try_recv) {
            match action {
                TrayAction::ShowWindow => {
                    return window::latest().and_then(|id| {
                        Task::batch([window::minimize(id, false), window::gain_focus(id)])
                    });
                }
                TrayAction::LockVault => {
                    if self.is_unlocked() {
                        return self.lock_vault(Some("Vault locked from system tray"));
                    }
                }
                TrayAction::SyncNow => {
                    if self.is_unlocked() {
                        return self.handle_sync_now();
                    }
                }
                TrayAction::Quit => {
                    return self.update(Message::Quit);
                }
            }
        }

        Task::none()
    }

    fn handle_key_pressed(&mut self, key: Key, modifiers: Modifiers) -> Task<Message> {
        if key == Key::Named(keyboard::key::Named::Escape) {
            if self.active_modal.is_some() {
                return self.update(Message::CloseModal);
            }
            if self.entry_draft.is_some() {
                return self.update(Message::CancelEditEntry);
            }
            if self.new_group_input.is_some() || self.rename_group_input.is_some() {
                return self.update(Message::CancelGroupForm);
            }
            return Task::none();
        }

        if !self.is_unlocked() || !modifiers.command() {
            return Task::none();
        }

        if let Key::Character(c) = key {
            match c.as_str().to_ascii_lowercase().as_str() {
                "s" => return self.update(Message::SaveVault),
                "l" => return self.update(Message::LockVault),
                "n" => return self.update(Message::StartNewEntry),
                "g" => {
                    return self.update(Message::OpenGenerator {
                        for_editor: self.entry_draft.is_some(),
                    });
                }
                _ => {}
            }
        }
        Task::none()
    }

    fn set_notice(&mut self, level: NoticeLevel, text: impl Into<String>) {
        self.notice = Some(Notice {
            level,
            text: text.into(),
            expires_at: Some(self.now + Duration::from_secs(6)),
        });
    }

    fn update_tray_status(&self) {
        if let Some(tray) = &self.tray {
            let sync_label = match self.sync_snapshot.status {
                mykeepass_sync::SyncStatus::Disabled => "Sync Off",
                mykeepass_sync::SyncStatus::Idle => "Synced",
                mykeepass_sync::SyncStatus::PausedLocked => "Locked",
                mykeepass_sync::SyncStatus::Syncing => "Syncing...",
                mykeepass_sync::SyncStatus::OfflineBackoff => "Offline",
                mykeepass_sync::SyncStatus::MasterKeyMismatch => "Key Mismatch",
                mykeepass_sync::SyncStatus::AuthError => "Auth Error",
            };
            tray.update_status(&TrayStatus {
                unlocked: self.is_unlocked(),
                sync_label: sync_label.to_owned(),
            });
        }
    }

    /// Requests a coalesced projection; database work runs on a vault worker.
    pub fn refresh_snapshot(&mut self) {
        if self.vault_lock_pending || !self.is_unlocked() {
            return;
        }
        self.projection_generation = self.projection_generation.wrapping_add(1);
        self.projection_signal.store(
            self.projection_generation,
            std::sync::atomic::Ordering::Release,
        );
        self.projection_requested = true;
    }

    fn start_projection(&mut self) -> Task<Message> {
        self.projection_requested = false;
        let id = self.projection_generation;
        self.projection_active = Some(id);
        let delay = std::mem::take(&mut self.projection_debounce);
        let signal = self.projection_signal.clone();
        let cache = self.projection_cache.clone();
        let request = ProjectionRequest {
            group: self.selected_group,
            selected: self.selected_entry_uuid,
            query: self.search_query.clone(),
            filter: self.entry_filter,
            initial: false,
        };
        let worker = VaultWorker::new(self.vault.clone());
        Task::perform(
            async move {
                if delay {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                }
                if signal.load(std::sync::atomic::Ordering::Acquire) != id {
                    return Ok(None);
                }
                worker
                    .run(move |vault| {
                        if signal.load(std::sync::atomic::Ordering::Acquire) != id {
                            return Ok(None);
                        }
                        let mut cache = cache
                            .lock()
                            .map_err(|_| mykeepass_core::VaultError::WorkerFailed)?;
                        request.build(vault, &mut cache).map(Some)
                    })
                    .await
                    .map_err(|error| error.to_string())
            },
            move |result| Message::ProjectionCompleted(id, result),
        )
    }

    fn complete_projection(&mut self, id: u64, result: Result<Option<UiVaultSnapshot>, String>) {
        if self.projection_active != Some(id) {
            return;
        }
        self.projection_active = None;
        if id != self.projection_generation || !self.is_unlocked() {
            return;
        }
        match result {
            Ok(Some(snapshot)) => {
                self.selected_entry_uuid =
                    snapshot.selected_entry.as_ref().map(|detail| detail.uuid);
                self.snapshot = Some(snapshot);
            }
            Ok(None) => {}
            Err(error) => self.set_notice(
                NoticeLevel::Error,
                format!("Could not refresh vault: {error}"),
            ),
        }
    }
}

pub(crate) fn flatten_groups(
    group: &Group,
    depth: usize,
    is_root: bool,
    recycle_bin_uuid: Option<Uuid>,
    out: &mut Vec<GroupNodeView>,
) {
    let index = out.len();
    let is_recycle_bin = recycle_bin_uuid == Some(group.uuid);
    out.push(GroupNodeView {
        uuid: group.uuid,
        name: group.name.clone(),
        depth,
        direct_entries: group.entries.len(),
        total_entries: group.entries.len(),
        is_recycle_bin,
        is_root,
    });
    let mut total = group.entries.len();
    for sub in &group.groups {
        let child_index = out.len();
        flatten_groups(sub, depth + 1, false, recycle_bin_uuid, out);
        if !out[child_index].is_recycle_bin {
            total += out[child_index].total_entries;
        }
    }
    out[index].total_entries = total;
}

pub(crate) fn find_entry_group_uuid(group: &Group, entry_uuid: Uuid) -> Option<Uuid> {
    if group.entries.iter().any(|e| e.uuid == entry_uuid) {
        return Some(group.uuid);
    }
    for sub in &group.groups {
        if let Some(found) = find_entry_group_uuid(sub, entry_uuid) {
            return Some(found);
        }
    }
    None
}

fn find_entry_with_path<'a>(
    group: &'a Group,
    entry_uuid: Uuid,
    segments: &mut Vec<String>,
) -> Option<(&'a Entry, Uuid, String)> {
    segments.push(group.name.clone());
    if let Some(entry) = group.entries.iter().find(|e| e.uuid == entry_uuid) {
        let path = segments.join(" / ");
        segments.pop();
        return Some((entry, group.uuid, path));
    }
    for sub in &group.groups {
        if let Some(found) = find_entry_with_path(sub, entry_uuid, segments) {
            segments.pop();
            return Some(found);
        }
    }
    segments.pop();
    None
}

pub(crate) fn build_entry_detail(db: &Database, entry_uuid: Uuid) -> Option<EntryDetailView> {
    let mut segments = Vec::new();
    let (entry, group_uuid, group_path) =
        find_entry_with_path(&db.root, entry_uuid, &mut segments)?;

    let active_password = entry.password().unwrap_or_default();

    let passkey = if entry.has_passkey() {
        let rp = entry
            .get_field("KPEX_PASSKEY_RELYING_PARTY")
            .map_or("Unknown RP", EntryValue::expose)
            .to_owned();
        let user = entry
            .get_field("KPEX_PASSKEY_USERNAME")
            .map_or_else(|| entry.username().unwrap_or_default(), EntryValue::expose)
            .to_owned();
        let cred_raw = entry
            .get_field("KPEX_PASSKEY_CREDENTIAL_ID")
            .map_or("", EntryValue::expose);
        let preview = if cred_raw.chars().count() > 24 {
            let short: String = cred_raw.chars().take(24).collect();
            format!("{short}...")
        } else {
            cred_raw.to_owned()
        };
        Some(PasskeySummary {
            relying_party: rp,
            username: user,
            credential_id_preview: preview,
        })
    } else {
        None
    };

    let custom_fields = entry
        .strings
        .iter()
        .filter(|f| {
            !matches!(
                f.key.as_str(),
                FIELD_TITLE | FIELD_USERNAME | FIELD_PASSWORD | FIELD_URL | FIELD_NOTES
            ) && !f.key.starts_with(mykeepass_core::PASSKEY_ATTRIBUTE_PREFIX)
        })
        .map(|f| CustomFieldView {
            key: f.key.clone(),
            value: SecretString::from(f.value.expose().to_owned()),
            protected: f.value.is_protected(),
        })
        .collect();

    let attachments = entry
        .binaries
        .iter()
        .map(|b| {
            let (size_bytes, protected) = db
                .binaries
                .get(b.ref_id)
                .map_or((0, false), |blob| (blob.data.len(), blob.protected));
            AttachmentView {
                name: b.key.clone(),
                size_bytes,
                protected,
            }
        })
        .collect();

    let history = entry
        .history
        .iter()
        .enumerate()
        .map(|(index, snap)| HistoryItemView {
            index,
            modified_at: snap.times.last_modification_time,
            title: snap.title().unwrap_or_default().to_owned(),
            username: snap.username().unwrap_or_default().to_owned(),
            url: snap.url().unwrap_or_default().to_owned(),
            password_differs: snap.password().unwrap_or_default() != active_password,
            attachment_count: snap.binaries.len(),
        })
        .collect();

    Some(EntryDetailView {
        uuid: entry.uuid,
        group_uuid,
        group_path,
        title: entry.title().unwrap_or_default().to_owned(),
        username: entry.username().unwrap_or_default().to_owned(),
        password: SecretString::from(active_password.to_owned()),
        url: entry.url().unwrap_or_default().to_owned(),
        notes: entry.notes().unwrap_or_default().to_owned(),
        tags: entry.tags.clone(),
        created_at: entry.times.creation_time,
        modified_at: entry.times.last_modification_time,
        passkey,
        custom_fields,
        attachments,
        history,
    })
}

pub(crate) fn apply_draft_to_entry(entry: &mut Entry, draft: &EntryDraft) {
    // Preserve any KPEX_PASSKEY_* attributes untouched for lossless round-tripping.
    let preserved_passkeys: Vec<EntryString> = entry
        .strings
        .iter()
        .filter(|f| f.key.starts_with(mykeepass_core::PASSKEY_ATTRIBUTE_PREFIX))
        .cloned()
        .collect();

    entry.strings.clear();
    entry.set_plain_field(FIELD_TITLE, draft.title.trim());
    entry.set_plain_field(FIELD_USERNAME, draft.username.trim());
    entry.set_protected_field(
        FIELD_PASSWORD,
        SecretString::from(draft.password.as_str().to_owned()),
    );
    entry.set_plain_field(FIELD_URL, draft.url.trim());
    entry.set_plain_field(FIELD_NOTES, draft.notes.clone());

    for cf in &draft.custom_fields {
        if cf.protected {
            entry.set_protected_field(
                cf.key.clone(),
                SecretString::from(cf.value.as_str().to_owned()),
            );
        } else {
            entry.set_plain_field(cf.key.clone(), cf.value.as_str().to_owned());
        }
    }

    for pk in preserved_passkeys {
        entry.strings.push(pk);
    }

    draft.tags.trim().clone_into(&mut entry.tags);
}

#[cfg(test)]
#[path = "settings_tests.rs"]
mod settings_tests;

#[cfg(test)]
#[path = "startup_tests.rs"]
mod startup_tests;
