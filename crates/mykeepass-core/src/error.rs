//! Error types for the portable core vault service and platform adapters.

use mykeepass_kdbx::KdbxError;
use thiserror::Error;
use uuid::Uuid;

/// Errors returned by platform capability adapters.
#[derive(Debug, Error)]
pub enum PlatformError {
    /// Requested capability is not available on this host.
    #[error("platform capability unavailable: {0}")]
    Unavailable(String),
    /// The user cancelled an interactive prompt (e.g. biometrics or hardware touch).
    #[error("operation cancelled by user")]
    Cancelled,
    /// Underlying platform adapter failure.
    #[error("platform error: {0}")]
    Backend(String),
}

/// Errors returned by [`crate::VaultService`] and core vault operations.
#[derive(Debug, Error)]
pub enum VaultError {
    /// A passkey cannot be attached to the reviewed destination.
    #[error("{0}")]
    InvalidPasskeyDestination(&'static str),
    /// Invalid or stale two-entry merge.
    #[error("{0}")]
    InvalidEntryMerge(&'static str),
    /// A blocking vault worker failed before returning a result.
    #[error("vault worker failed")]
    WorkerFailed,
    /// Vault is currently locked and must be unlocked before accessing data.
    #[error("vault is locked")]
    Locked,
    /// No local file path is associated with this vault (use `save_as`).
    #[error("vault has no associated file path")]
    NoPath,
    /// Requested group UUID was not found.
    #[error("group not found: {0}")]
    GroupNotFound(Uuid),
    /// Requested entry UUID was not found.
    #[error("entry not found: {0}")]
    EntryNotFound(Uuid),
    /// Requested binary attachment was not found.
    #[error("attachment not found: {0}")]
    AttachmentNotFound(String),
    /// Requested history index is out of bounds.
    #[error("history index {index} out of bounds (len {len})")]
    HistoryIndexOutOfBounds {
        /// Requested history index.
        index: usize,
        /// Available history count.
        len: usize,
    },
    /// Invalid group hierarchy operation (e.g. moving a group into itself or deleting root).
    #[error("invalid group operation: {0}")]
    InvalidGroupOperation(String),
    /// Invalid password/passphrase generator configuration.
    #[error("invalid generator configuration: {0}")]
    InvalidGeneratorConfig(String),
    /// Underlying KDBX codec error.
    #[error("KDBX error: {0}")]
    Kdbx(#[from] KdbxError),
    /// Underlying platform adapter error.
    #[error("platform error: {0}")]
    Platform(#[from] PlatformError),
    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
