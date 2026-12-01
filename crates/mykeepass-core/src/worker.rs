//! Async service boundary for serialized synchronous vault work.

use std::sync::Arc;

use tokio::sync::Mutex;

use crate::{VaultError, VaultService};

/// Revision successfully persisted by a vault worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SavedRevision {
    /// Vault revision covered by the successful atomic write.
    pub revision: u64,
}

/// Schedules blocking vault operations without occupying the caller's executor.
///
/// All handles for a vault must share the same mutex, including sync. Acquiring
/// it before dispatch bounds blocking-pool occupancy to one job per vault and
/// serializes writes with existing sync commits. Dropping a waiting future
/// cancels acquisition; a dispatched write runs to completion even if its
/// caller is dropped. Callers must invalidate stale UI completions separately.
#[derive(Clone)]
pub struct VaultWorker {
    vault: Arc<Mutex<VaultService>>,
}

impl VaultWorker {
    /// Wraps the authoritative vault shared by UI and sync callers.
    #[must_use]
    pub const fn new(vault: Arc<Mutex<VaultService>>) -> Self {
        Self { vault }
    }

    /// Runs a synchronous operation on a blocking worker with exclusive access.
    ///
    /// # Errors
    /// Returns the operation's error or [`VaultError::WorkerFailed`] if the
    /// worker fails. This method requires an active Tokio runtime.
    pub async fn run<T, F>(&self, operation: F) -> Result<T, VaultError>
    where
        T: Send + 'static,
        F: FnOnce(&mut VaultService) -> Result<T, VaultError> + Send + 'static,
    {
        let mut guard = Arc::clone(&self.vault).lock_owned().await;
        tokio::task::spawn_blocking(move || operation(&mut guard))
            .await
            .map_err(|_| VaultError::WorkerFailed)?
    }

    /// Persists the latest vault state, including backups and atomic disk write.
    ///
    /// # Errors
    /// Returns a vault save error or a worker failure. Failed saves leave the
    /// in-memory changes dirty for a later retry.
    pub async fn save(&self) -> Result<SavedRevision, VaultError> {
        self.persist(false).await
    }

    /// Upgrades the vault to KDBX 4.1 and persists it in the same serialized job.
    ///
    /// # Errors
    /// Returns an upgrade/save error or a worker failure. If writing fails after
    /// upgrading, the upgraded in-memory database remains dirty for retry.
    pub async fn upgrade_and_save(&self) -> Result<SavedRevision, VaultError> {
        self.persist(true).await
    }

    async fn persist(&self, upgrade: bool) -> Result<SavedRevision, VaultError> {
        self.run(move |vault| {
            if upgrade {
                vault.upgrade_to_v4_1()?;
            }
            vault.save()?;
            Ok(SavedRevision {
                revision: vault.revision().ok_or(VaultError::Locked)?,
            })
        })
        .await
    }
}
