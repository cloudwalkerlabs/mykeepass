//! Host-owned scoped file capabilities. Paths never enter the wire protocol.
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// Storage failures are deliberately independent of OS diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileError;

/// Required atomic-write policy, enforced by the trusted host adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteMode {
    CreateNew,
    Replace,
}

/// A retained scoped vault file, implemented by the platform host.
///
/// Calls run on the serialized blocking vault worker. `CreateNew` MUST fail if a
/// file exists, including races; Replace MUST atomically persist the complete
/// encrypted file and apply the host's backup policy. Read and write permission
/// must be authorized by the native selection. Drop must release scoped access
/// without blocking an executor (dispatch thread-affine release to its owner).
/// Release completion is included in the injected Cleanup barrier.
pub trait ScopedFile: Send + Sync {
    /// # Errors
    /// Returns a sanitized storage failure.
    fn read(&self) -> Result<Zeroizing<Vec<u8>>, FileError>;
    /// # Errors
    /// Returns a sanitized storage failure without clearing engine dirty state.
    fn write_atomic(&self, bytes: &[u8], mode: WriteMode) -> Result<(), FileError>;
}

/// Host cleanup barrier for scoped grants, prompts and owned native resources.
/// No vault mutex is held while this executes. Failure must remain retryable.
pub trait Cleanup: Send + Sync {
    /// # Errors
    /// Returns failure until all owned native cleanup has finished.
    fn finish(&self) -> Result<(), FileError>;
}
pub(crate) struct NoCleanup;
impl Cleanup for NoCleanup {
    fn finish(&self) -> Result<(), FileError> {
        Ok(())
    }
}

/// Monotonic time source; injectable for deterministic lifetime tests.
pub trait Clock: Send + Sync {
    fn now(&self) -> Duration;
}
pub(crate) struct Monotonic(pub Instant);
impl Clock for Monotonic {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
}

/// Embedded engine configuration. Defaults use production KDF settings and no
/// native resources. Hosts that register file grants must supply their cleanup
/// barrier if releasing those grants has asynchronous/native completion.
pub struct EngineConfig {
    pub cleanup: Arc<dyn Cleanup>,
    pub clock: Arc<dyn Clock>,
    pub create_config: mykeepass_kdbx::DatabaseConfig,
}
impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            cleanup: Arc::new(NoCleanup),
            clock: Arc::new(Monotonic(Instant::now())),
            create_config: mykeepass_kdbx::DatabaseConfig::default_v4_1(),
        }
    }
}

impl std::fmt::Display for FileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("scoped storage failure")
    }
}
impl std::error::Error for FileError {}
