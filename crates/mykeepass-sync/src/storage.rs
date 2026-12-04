//! Modular async [`RemoteStorage`] trait and metadata types.
//!
//! WebDAV (`mykeepass-sync-webdav`) is the day-one provider; future S3, SFTP,
//! and OpenDAL cloud backends plug into this exact trait without touching the
//! merge or background sync scheduler code.

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::SyncError;

/// Capabilities reported by a remote storage backend during [`RemoteStorage::test_connection`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerCapabilities {
    /// Optional server identification or DAV compliance class header (e.g. `"1, 2, 3"`).
    pub server_info: Option<String>,
    /// Whether the server supports conditional `If-Match` / `If-None-Match` ETag concurrency.
    pub supports_etag_concurrency: bool,
    /// Whether the server supports WebDAV `MOVE` for temp-file atomic replacement.
    pub supports_atomic_move: bool,
}

/// Metadata describing a remote vault file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteMetadata {
    /// Opaque entity tag used for `If-Match` optimistic concurrency.
    pub etag: Option<String>,
    /// Last-Modified timestamp reported by the server, if available.
    pub last_modified: Option<DateTime<Utc>>,
    /// File length in bytes, if reported by the server.
    pub content_length: Option<u64>,
}

/// Downloaded remote vault payload paired with the metadata observed during download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteBlob {
    /// Raw encrypted KDBX file bytes.
    pub bytes: Vec<u8>,
    /// Remote metadata (including `ETag`) observed when downloading.
    pub metadata: RemoteMetadata,
}

/// Optimistic concurrency precondition passed to [`RemoteStorage::upload_atomic`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UploadCondition {
    /// Upload only if the remote resource still has this exact `ETag` (`If-Match: <etag>`).
    IfMatch(String),
    /// Initialize an absent resource (`If-None-Match: *`) or populate the empty
    /// document reserved by a provider's creation picker.
    IfNoneMatchAny,
    /// Legacy callers only; providers must reject unsupported unconditional writes.
    Unconditional,
}

/// Async remote storage abstraction implemented by WebDAV and future cloud providers.
#[async_trait]
pub trait StorageProvider: Send + Sync {
    /// Verifies endpoint reachability, authentication, and server capabilities.
    async fn test_connection(&self) -> Result<ServerCapabilities, SyncError>;

    /// Queries remote metadata for `path` without downloading the full payload.
    ///
    /// Returns `Ok(None)` if the remote file does not exist (`404 Not Found`).
    async fn stat(&self, path: &str) -> Result<Option<RemoteMetadata>, SyncError>;

    /// Downloads the remote file at `path` along with its current metadata.
    ///
    /// Returns `Err(SyncError::NotFound(_))` if the remote file does not exist.
    async fn download(&self, path: &str) -> Result<RemoteBlob, SyncError>;

    /// Whether the provider uses a reserved, empty document for initial publication.
    /// Registered targets still undergo the normal fetch and merge checks.
    fn is_initial_upload_placeholder(&self, _metadata: &RemoteMetadata) -> bool {
        false
    }

    /// Publishes `bytes` to `path` subject to `condition`.
    ///
    /// Providers advertise their atomic replacement capabilities separately.
    /// A best-effort implementation must check the revision before writing and
    /// verify the published contents before acknowledging success.
    ///
    /// Must return `Err(SyncError::Conflict)` on HTTP `412 Precondition Failed`
    /// so the sync engine can re-fetch, re-merge, and retry.
    async fn upload_atomic(
        &self,
        path: &str,
        bytes: Vec<u8>,
        condition: UploadCondition,
    ) -> Result<RemoteMetadata, SyncError>;
}

/// Historical name retained for existing adapters and protocol clients.
pub use StorageProvider as RemoteStorage;
