//! Error types for remote storage backends and background sync orchestration.

use mykeepass_core::{PlatformError, VaultError};
use mykeepass_kdbx::KdbxError;
use mykeepass_merge::MergeError;
use thiserror::Error;

/// Errors returned by remote storage backends and sync orchestration.
#[derive(Debug, Error)]
pub enum SyncError {
    /// Required conditional replacement cannot be guaranteed by the provider.
    #[error("storage capability unavailable: {0}")]
    Capability(String),
    /// Upload precondition failed (HTTP 412 / `ETag` mismatch); caller should re-fetch and re-merge.
    #[error("remote vault changed concurrently (etag mismatch)")]
    Conflict,

    /// Exceeded maximum consecutive HTTP 412 conflict retry attempts.
    #[error("sync conflict retry limit exceeded after {attempts} attempts")]
    RetryLimitExceeded {
        /// Number of merge+upload attempts performed.
        attempts: usize,
    },

    /// Remote vault could not be decrypted with the currently unlocked master key.
    #[error("remote vault master key does not match the local vault")]
    MasterKeyMismatch,

    /// Sync was requested while the vault is locked.
    #[error("vault is locked; sync only runs while unlocked")]
    VaultLocked,

    /// Remote resource does not exist (`404 Not Found`).
    #[error("remote resource not found: {0}")]
    NotFound(String),

    /// Authentication or authorization failed (`401` / `403`).
    #[error("remote authentication failed: {0}")]
    Unauthorized(String),

    /// Remote storage is currently unreachable or returned a transient server error.
    #[error("remote storage unavailable: {0}")]
    Transport(String),

    /// Malformed or unexpected remote protocol response (e.g. invalid WebDAV XML).
    #[error("remote protocol error: {0}")]
    Protocol(String),

    /// Invalid sync configuration (e.g. malformed URL or remote path).
    #[error("invalid sync configuration: {0}")]
    InvalidConfig(String),

    /// Underlying KDBX codec error.
    #[error("KDBX error: {0}")]
    Kdbx(#[from] KdbxError),

    /// Underlying entry-level merge error.
    #[error("merge error: {0}")]
    Merge(#[from] MergeError),

    /// Underlying vault service error.
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),

    /// Underlying platform backup/keychain error.
    #[error("platform error: {0}")]
    Platform(#[from] PlatformError),
}

impl SyncError {
    /// Returns `true` for transient errors (offline, network timeouts, HTTP 5xx,
    /// or concurrent conflicts) that should trigger exponential backoff retries.
    #[must_use]
    pub const fn is_transient(&self) -> bool {
        matches!(
            self,
            Self::Transport(_) | Self::Conflict | Self::RetryLimitExceeded { .. }
        )
    }
}
