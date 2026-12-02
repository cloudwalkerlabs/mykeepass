//! Toolkit-independent application model and async controller for MyKeePass.
//!
//! Calls Portable Core (`mykeepass-core`, `mykeepass-kdbx`, `mykeepass-sync`,
//! `mykeepass-sync-webdav`) directly through ordinary Rust APIs without any
//! UI toolkit, JSON-RPC, or native desktop dependencies.

pub mod controller;
pub mod projection;
pub mod provider;

pub use controller::{
    AppCommand, AppController, AppEvent, ControllerConfig, EventCallback, OpenedVaultSummary,
    REGISTRY_PAGE_SIZE, RegistryVaultSummary, StartupSnapshot, load_startup_page,
};
pub use projection::{
    AttachmentView, CustomFieldView, ENTRY_PAGE_SIZE, EntryDetailView, EntryFilter, EntryRowView,
    GroupNodeView, HistoryItemView, PasskeySummary, ProjectionCache, ProjectionRequest,
    VaultSnapshot, WorkspacePage, build_entry_detail, flatten_groups,
};
pub use provider::{StorageDestination, build_storage_binding};
