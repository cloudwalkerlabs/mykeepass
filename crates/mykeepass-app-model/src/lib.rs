//! Toolkit-independent application model and async controller for MyKeePass.
//!
//! Calls Portable Core (`mykeepass-core`, `mykeepass-kdbx`, `mykeepass-sync`,
//! `mykeepass-sync-webdav`) directly through ordinary Rust APIs without any
//! UI toolkit, JSON-RPC, or native desktop dependencies.

pub mod controller;
pub mod editing;
pub mod projection;
pub mod provider;
pub mod services;
mod session_keys;

pub use controller::{
    AppCommand, AppController, AppEvent, AutoSyncConfig, ControllerConfig, EventCallback,
    ManagedVaultTarget, OpenedVaultSummary, REGISTRY_PAGE_SIZE, RegistryVaultSummary,
    StartupSnapshot, SyncStatusInfo, SyncStatusKind, load_startup_page,
};
pub use editing::{CustomFieldInput, EntryDraftInput, apply_draft_to_entry};
pub use projection::{
    AttachmentView, CustomFieldView, ENTRY_PAGE_SIZE, EntryDetailView, EntryFilter, EntryRowView,
    GroupNodeView, HistoryItemView, PasskeySummary, ProjectionCache, ProjectionRequest,
    VaultSnapshot, WorkspacePage, build_entry_detail, flatten_groups,
};
pub use provider::{DocumentStorageFactory, StorageDestination, build_storage_binding};
pub use services::{
    BiometricQuickUnlockStatus, ClipboardPort, ClipboardStatus, ClipboardTracker, FilePickerPort,
    MemoryClipboardPort, PickedBytes, PickedDocument, sha256_text,
};
