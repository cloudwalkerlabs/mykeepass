//! Async file operations backed by injectable synchronous storage.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use mykeepass_core::PlatformError;
use mykeepass_kdbx::{KeyFile, atomic_write};
use zeroize::Zeroizing;

/// Synchronous file primitives, called exclusively on blocking workers.
pub trait FileAccess: Send + Sync {
    /// Reads a file into memory that is zeroized when dropped.
    ///
    /// # Errors
    /// Returns an I/O error.
    fn read(&self, path: &Path) -> Result<Zeroizing<Vec<u8>>, PlatformError>;
    /// Atomically replaces a file, including durability operations.
    ///
    /// # Errors
    /// Returns an I/O error.
    fn write_atomic(&self, path: &Path, bytes: &[u8]) -> Result<(), PlatformError>;
}

/// Local filesystem adapter.
pub struct LocalFiles;

impl FileAccess for LocalFiles {
    fn read(&self, path: &Path) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        let mut bytes = Zeroizing::new(Vec::new());
        std::fs::File::open(path)
            .and_then(|mut file| file.read_to_end(&mut bytes))
            .map_err(|e| PlatformError::Backend(e.to_string()))?;
        Ok(bytes)
    }

    fn write_atomic(&self, path: &Path, bytes: &[u8]) -> Result<(), PlatformError> {
        atomic_write(path, bytes).map_err(|e| PlatformError::Backend(e.to_string()))
    }
}

/// Async boundary for file reads, exports and keyfile generation.
#[derive(Clone)]
pub struct FileService {
    backend: Arc<dyn FileAccess>,
}

impl FileService {
    /// Uses the supplied storage adapter on blocking workers.
    #[must_use]
    pub fn new(backend: Arc<dyn FileAccess>) -> Self {
        Self { backend }
    }

    /// Reads a file without blocking the executor.
    ///
    /// # Errors
    /// Returns a storage or worker error.
    pub async fn read(&self, path: PathBuf) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        let backend = Arc::clone(&self.backend);
        tokio::task::spawn_blocking(move || backend.read(&path))
            .await
            .map_err(|_| PlatformError::Backend("file read worker failed".into()))?
    }

    /// Writes an export on a worker; returns false if cancelled before writing.
    /// Once an atomic write starts, it runs to completion.
    ///
    /// # Errors
    /// Returns a storage or worker error.
    pub async fn write(
        &self,
        path: PathBuf,
        bytes: Zeroizing<Vec<u8>>,
        cancelled: Arc<AtomicBool>,
    ) -> Result<bool, PlatformError> {
        let backend = Arc::clone(&self.backend);
        tokio::task::spawn_blocking(move || {
            if cancelled.load(Ordering::Acquire) {
                return Ok(false);
            }
            backend.write_atomic(&path, &bytes)?;
            Ok(true)
        })
        .await
        .map_err(|_| PlatformError::Backend("file write worker failed".into()))?
    }

    /// Generates and writes an XML v2 keyfile entirely on a blocking worker.
    /// Returns false if cancelled before writing. Key material stays zeroized.
    ///
    /// # Errors
    /// Returns a storage or worker error.
    pub async fn generate_keyfile(
        &self,
        path: PathBuf,
        cancelled: Arc<AtomicBool>,
    ) -> Result<bool, PlatformError> {
        let backend = Arc::clone(&self.backend);
        tokio::task::spawn_blocking(move || {
            if cancelled.load(Ordering::Acquire) {
                return Ok(false);
            }
            let (_key, xml) = KeyFile::generate_v2();
            if cancelled.load(Ordering::Acquire) {
                return Ok(false);
            }
            backend.write_atomic(&path, xml.as_bytes())?;
            Ok(true)
        })
        .await
        .map_err(|_| PlatformError::Backend("keyfile worker failed".into()))?
    }
}
