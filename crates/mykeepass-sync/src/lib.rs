//! Modular remote storage abstraction and unlocked-only background sync orchestrator.
//!
//! Part of the Portable Headless Core tier (zero C FFI, zero desktop dependencies).
//!
//! # Architecture
//! - [`RemoteStorage`]: async trait implemented by WebDAV (`mykeepass-sync-webdav`)
//!   and future S3/SFTP/OpenDAL cloud backends.
//! - [`sync_once`]: single-cycle sync with lightweight `stat` fast-path, conditional
//!   `If-Match` / `If-None-Match: *` optimistic concurrency, bounded HTTP 412
//!   re-fetch + entry-level re-merge retries, rolling pre-merge backups, and safe
//!   master-key-mismatch abort.
//! - [`SyncOrchestrator`] / [`SyncHandle`]: unlocked-only background state machine
//!   handling unlock checks, debounced local saves (~3s), periodic polling (5m),
//!   manual "Sync Now", offline queues, and exponential backoff.

pub mod engine;
pub mod error;
pub mod local;
pub mod managed;
pub mod orchestrator;
pub mod storage;

pub use crate::engine::{SyncAction, SyncCycleOptions, SyncOutcome, SyncSessionState, sync_once};
pub use crate::error::SyncError;
pub use crate::orchestrator::{SyncConfig, SyncHandle, SyncOrchestrator, SyncSnapshot, SyncStatus};
pub use crate::storage::{
    RemoteBlob, RemoteMetadata, RemoteStorage, ServerCapabilities, StorageProvider, UploadCondition,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_sync_status_is_disabled() {
        assert_eq!(SyncStatus::default(), SyncStatus::Disabled);
    }

    #[test]
    fn exponential_backoff_doubles_and_caps() {
        let cfg = SyncConfig::new("vault.kdbx");
        assert_eq!(cfg.backoff_delay(1), std::time::Duration::from_secs(5));
        assert_eq!(cfg.backoff_delay(2), std::time::Duration::from_secs(10));
        assert_eq!(cfg.backoff_delay(3), std::time::Duration::from_secs(20));
        assert_eq!(cfg.backoff_delay(4), std::time::Duration::from_secs(40));
        assert_eq!(cfg.backoff_delay(10), std::time::Duration::from_secs(300));
    }
}
