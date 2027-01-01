//! Local storage with explicit coordination guarantees.
//!
//! A persistent sibling lock serializes cooperating writers (including other
//! app processes). A ciphertext digest detects edits by other clients before
//! replacement. Ordinary filesystems do not provide atomic compare-and-swap
//! against noncooperating rename/write operations: callers must explicitly opt
//! into advisory coordination, or replacement returns a capability error. Never
//! treat a sibling rename alone as CAS. Network/document providers should supply
//! their own coordinated adapter instead of using this one.
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    RemoteBlob, RemoteMetadata, ServerCapabilities, StorageProvider, SyncError, UploadCondition,
};

/// Ordinary local-file provider. All filesystem work runs on blocking workers.
#[derive(Debug, Clone, Default)]
pub struct LocalFileStorage {
    advisory_coordination: bool,
}

impl LocalFileStorage {
    /// Enables replacement where the caller accepts advisory writer coordination.
    /// Noncooperating clients must not write during the final check/rename window.
    #[must_use]
    pub const fn coordinated() -> Self {
        Self {
            advisory_coordination: true,
        }
    }
}

#[allow(clippy::needless_pass_by_value)] // Used directly as a map_err adapter.
fn io_error(e: std::io::Error) -> SyncError {
    if e.kind() == std::io::ErrorKind::Unsupported {
        SyncError::Capability(e.to_string())
    } else {
        SyncError::Transport(e.to_string())
    }
}
fn metadata(bytes: &[u8]) -> RemoteMetadata {
    use std::fmt::Write as _;
    let mut etag = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        let _ = write!(etag, "{byte:02x}");
    }
    RemoteMetadata {
        etag: Some(etag),
        content_length: Some(bytes.len() as u64),
        last_modified: None,
    }
}
fn read(path: &Path) -> Result<RemoteBlob, SyncError> {
    let bytes = mykeepass_kdbx::read_vault_file(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            SyncError::NotFound(path.display().to_string())
        } else {
            io_error(e)
        }
    })?;
    Ok(RemoteBlob {
        metadata: metadata(&bytes),
        bytes,
    })
}
async fn blocking<T: Send + 'static>(
    job: impl FnOnce() -> Result<T, SyncError> + Send + 'static,
) -> Result<T, SyncError> {
    tokio::task::spawn_blocking(job)
        .await
        .map_err(|e| SyncError::Transport(e.to_string()))?
}
fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).read(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

struct Temporary(PathBuf);
impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[async_trait]
impl StorageProvider for LocalFileStorage {
    async fn test_connection(&self) -> Result<ServerCapabilities, SyncError> {
        Ok(ServerCapabilities {
            server_info: Some("Local file (advisory writer coordination)".into()),
            supports_etag_concurrency: self.advisory_coordination,
            supports_atomic_move: true,
        })
    }
    async fn stat(&self, path: &str) -> Result<Option<RemoteMetadata>, SyncError> {
        let path = PathBuf::from(path);
        blocking(move || match read(&path) {
            Ok(blob) => Ok(Some(blob.metadata)),
            Err(SyncError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        })
        .await
    }
    async fn download(&self, path: &str) -> Result<RemoteBlob, SyncError> {
        let path = PathBuf::from(path);
        blocking(move || read(&path)).await
    }
    async fn upload_atomic(
        &self,
        path: &str,
        bytes: Vec<u8>,
        condition: UploadCondition,
    ) -> Result<RemoteMetadata, SyncError> {
        let path = PathBuf::from(path);
        let advisory = self.advisory_coordination;
        blocking(move || {
            if matches!(condition, UploadCondition::Unconditional)
                || (matches!(condition, UploadCondition::IfMatch(_)) && !advisory)
            {
                return Err(SyncError::Capability(
                    "local replacement requires advisory coordination".into(),
                ));
            }
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let name = path
                .file_name()
                .ok_or_else(|| SyncError::InvalidConfig("missing local filename".into()))?;
            let lock_path = parent.join(format!(".{}.mykeepass-lock", name.to_string_lossy()));
            let mut options = private_options();
            options.create_new(false).create(true);
            let lock = options.open(lock_path).map_err(io_error)?;
            lock.try_lock().map_err(|error| match error {
                std::fs::TryLockError::WouldBlock => SyncError::Conflict,
                std::fs::TryLockError::Error(error) => {
                    SyncError::Capability(format!("local writer coordination unavailable: {error}"))
                }
            })?;
            match &condition {
                UploadCondition::IfMatch(expected) => {
                    let current = read(&path)?;
                    if current.metadata.etag.as_ref() != Some(expected) {
                        return Err(SyncError::Conflict);
                    }
                }
                UploadCondition::IfNoneMatchAny => {
                    if path.try_exists().map_err(io_error)? {
                        return Err(SyncError::Conflict);
                    }
                }
                UploadCondition::Unconditional => {
                    return Err(SyncError::Capability("unconditional replacement".into()));
                }
            }
            let temporary = Temporary(parent.join(format!(
                ".{}.{}.tmp",
                name.to_string_lossy(),
                Uuid::new_v4()
            )));
            let mut file = private_options().open(&temporary.0).map_err(io_error)?;
            file.write_all(&bytes)
                .and_then(|()| file.sync_all())
                .map_err(io_error)?;
            drop(file);
            match condition {
                UploadCondition::IfNoneMatchAny => {
                    // Linking is an atomic create-only operation even for noncooperating writers.
                    std::fs::hard_link(&temporary.0, &path).map_err(|e| {
                        if e.kind() == std::io::ErrorKind::AlreadyExists {
                            SyncError::Conflict
                        } else {
                            io_error(e)
                        }
                    })?;
                }
                UploadCondition::IfMatch(expected) => {
                    if read(&path)?.metadata.etag.as_ref() != Some(&expected) {
                        return Err(SyncError::Conflict);
                    }
                    std::fs::rename(&temporary.0, &path).map_err(io_error)?;
                }
                UploadCondition::Unconditional => {
                    return Err(SyncError::Capability("unconditional replacement".into()));
                }
            }
            #[cfg(unix)]
            File::open(parent)
                .and_then(|dir| dir.sync_all())
                .map_err(io_error)?;
            Ok(metadata(&bytes))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn conditional_create_replace_and_capability() -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!("mkp-local-{}", Uuid::new_v4()));
        std::fs::create_dir(&root)?;
        let path = root.join("vault.kdbx").display().to_string();
        let provider = LocalFileStorage::coordinated();
        assert!(provider.stat(&path).await?.is_none());
        let first = provider
            .upload_atomic(&path, b"first".to_vec(), UploadCondition::IfNoneMatchAny)
            .await?;
        assert!(matches!(
            provider
                .upload_atomic(
                    &path,
                    b"collision".to_vec(),
                    UploadCondition::IfNoneMatchAny
                )
                .await,
            Err(SyncError::Conflict)
        ));
        let condition = UploadCondition::IfMatch(first.etag.ok_or("no digest")?);
        assert!(matches!(
            LocalFileStorage::default()
                .upload_atomic(&path, b"unsafe".to_vec(), condition.clone())
                .await,
            Err(SyncError::Capability(_))
        ));
        let (a, b) = tokio::join!(
            provider.upload_atomic(&path, b"a".to_vec(), condition.clone()),
            provider.upload_atomic(&path, b"b".to_vec(), condition.clone())
        );
        assert_eq!(usize::from(a.is_ok()) + usize::from(b.is_ok()), 1);
        assert!(matches!(
            provider
                .upload_atomic(&path, b"stale".to_vec(), condition)
                .await,
            Err(SyncError::Conflict)
        ));
        assert!(matches!(
            provider
                .upload_atomic(&path, b"unsafe".to_vec(), UploadCondition::Unconditional)
                .await,
            Err(SyncError::Capability(_))
        ));
        std::fs::remove_dir_all(root)?;
        Ok(())
    }
}
