//! Modular remote storage abstraction and unlocked-only background sync orchestrator.
//!
//! Part of the Portable Headless Core tier (zero C FFI, zero desktop dependencies).

use mykeepass_kdbx::FormatVersion;
use mykeepass_merge::MergeReport;
use thiserror::Error;

/// Errors returned by remote storage backends and sync orchestration.
#[derive(Debug, Error)]
pub enum SyncError {
    /// Upload precondition failed (HTTP 412 / `ETag` mismatch); caller should re-fetch and re-merge.
    #[error("remote vault changed concurrently (etag mismatch)")]
    Conflict,
    /// Remote vault could not be decrypted with the currently unlocked master key.
    #[error("remote vault master key does not match the local vault")]
    MasterKeyMismatch,
    /// Remote storage is currently unreachable.
    #[error("remote storage unavailable: {0}")]
    Transport(String),
}

/// Metadata describing a remote vault file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteMetadata {
    /// Opaque entity tag used for `If-Match` optimistic concurrency.
    pub etag: Option<String>,
    /// File length in bytes, if reported by the server.
    pub content_length: Option<u64>,
}

/// Outcome of a completed sync cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncOutcome {
    /// Target KDBX version written during synchronization.
    pub format: FormatVersion,
    /// Summary of entry-level changes merged during the cycle.
    pub merge_report: MergeReport,
    /// Remote metadata observed after uploading or verifying parity.
    pub remote: RemoteMetadata,
}

/// High-level state of the background sync orchestrator.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SyncStatus {
    /// No remote backend configured.
    #[default]
    Disabled,
    /// Local and remote vaults are synchronized.
    Idle,
    /// Sync is paused while the vault is locked.
    PausedLocked,
    /// A sync round-trip is currently running.
    Syncing,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_sync_status_is_disabled() {
        assert_eq!(SyncStatus::default(), SyncStatus::Disabled);
    }
}
