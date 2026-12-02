//! Blocking vault operations run here, never in Iced's update/view callbacks.

use std::path::PathBuf;
use std::sync::Arc;

use mykeepass_core::{BackupStore, MasterCredentials, VaultService, VaultWorker};
use mykeepass_kdbx::{DatabaseConfig, KeyFile};
use mykeepass_platform_desktop::{ClipboardUpdate, QuickUnlockManager};
use secrecy::SecretString;
use tokio::sync::Mutex;

/// Ordered vault persistence and platform cleanup for lock/quit.
pub(crate) struct LockRequest {
    pub vault: Arc<Mutex<VaultService>>,
    pub save_finished: Option<tokio::sync::watch::Receiver<Option<Result<(), String>>>>,
    pub mutation_finished: Option<crate::file_job::FileBarrier>,
    pub file_finished: Option<crate::file_job::FileBarrier>,
    pub enrollment_finished: Option<crate::quick_unlock_change::ChangeBarrier>,
    pub clipboard_finished: Option<crate::clipboard_state::ClipboardBarrier>,
    pub save_pending: bool,
    pub upgrade_pending: bool,
}

impl LockRequest {
    pub async fn run(self) -> (Result<(), String>, Option<ClipboardUpdate>) {
        let previous_save = if let Some(mut finished) = self.save_finished {
            let _ = finished.wait_for(Option::is_some).await;
            finished
                .borrow()
                .clone()
                .unwrap_or_else(|| Err("Save task ended before returning a result".into()))
        } else {
            Ok(())
        };
        let previous_mutation = if let Some(barrier) = self.mutation_finished {
            crate::file_job::wait_for_file_job(barrier).await
        } else {
            Ok(())
        };
        let previous_file = if let Some(barrier) = self.file_finished {
            crate::file_job::wait_for_file_job(barrier).await
        } else {
            Ok(())
        };
        let previous_enrollment = if let Some(barrier) = self.enrollment_finished {
            crate::quick_unlock_change::wait_for_change(barrier).await
        } else {
            Ok(())
        };
        let result = VaultWorker::new(self.vault)
            .run(move |vault| {
                let result = if self.save_pending {
                    let upgraded = if self.upgrade_pending {
                        vault.upgrade_to_v4_1()
                    } else {
                        Ok(())
                    };
                    upgraded
                        .and_then(|()| vault.save())
                        .map_err(|e| e.to_string())
                } else {
                    previous_save
                };
                let result = result
                    .and(previous_file)
                    .and(previous_enrollment)
                    .and(previous_mutation);
                vault.lock();
                Ok(result)
            })
            .await
            .map_err(|e| e.to_string())
            .and_then(std::convert::identity);
        // Clipboard IPC never needs to retain the decrypted vault while waiting.
        if let Some(barrier) = self.clipboard_finished {
            match crate::clipboard_state::wait_for_clipboard(barrier).await {
                Ok(update) => (result.and(update.result.clone().map(|_| ())), Some(update)),
                Err(error) => (result.and(Err(error)), None),
            }
        } else {
            (result, None)
        }
    }
}

pub(crate) struct UnlockRequest {
    pub path: PathBuf,
    pub staged: Option<PathBuf>,
    pub password: Option<SecretString>,
    pub keyfile: Option<PathBuf>,
    pub create: Option<(String, DatabaseConfig)>,
    pub biometric: Option<QuickUnlockManager>,
    pub backup: Arc<dyn BackupStore>,
}

/// Completion owns a separate vault until the UI accepts the operation ID.
/// A lock or superseding request can discard it without reopening the UI vault.
#[derive(Clone)]
pub struct UnlockedVault {
    pub(crate) vault: Arc<Mutex<VaultService>>,
    pub(crate) snapshot: crate::state::UiVaultSnapshot,
    pub(crate) projection_cache: Arc<std::sync::Mutex<crate::projection_job::ProjectionCache>>,
    pub(crate) path: PathBuf,
    pub(crate) password: Option<SecretString>,
    pub(crate) keyfile: Option<PathBuf>,
    pub(crate) managed: Option<Box<mykeepass_sync::managed::ManagedSync>>,
    pub(crate) new_registration: bool,
    pub(crate) notice: &'static str,
}

impl std::fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockedVault").finish_non_exhaustive()
    }
}

impl UnlockRequest {
    pub fn run(mut self) -> Result<UnlockedVault, String> {
        let biometric = self.biometric.is_some();
        if let Some(manager) = self.biometric {
            let unsealed = manager
                .unseal(&self.path.display().to_string(), "Unlock MyKeePass vault")
                .map_err(|e| e.to_string())?;
            self.password = unsealed.password;
            self.keyfile = unsealed.keyfile_path;
        }
        let mut credentials = MasterCredentials::new();
        if let Some(password) = &self.password {
            credentials = credentials.with_password(password.clone());
        }
        if let Some(path) = &self.keyfile {
            credentials = credentials.with_key_file(
                KeyFile::from_file(path).map_err(|e| format!("Invalid keyfile: {e}"))?,
            );
        }
        let mut vault = VaultService::new().with_backup_store(self.backup);
        let notice = if let Some((name, config)) = self.create {
            vault.create_with_config(name, config, credentials);
            vault.save_as(&self.path).map_err(|e| e.to_string())?;
            "New KDBX 4.1 vault created and saved"
        } else {
            if let Some(staging) = self.staged {
                let result = vault.open_staged_file(&staging, self.path.clone(), credentials);
                let _ = std::fs::remove_file(staging);
                result.map_err(|e| e.to_string())?;
            } else {
                vault
                    .open_file(&self.path, credentials)
                    .map_err(|e| e.to_string())?;
            }
            if biometric {
                "Vault unlocked with biometrics"
            } else {
                "Vault unlocked"
            }
        };
        let mut cache = crate::projection_job::ProjectionCache::default();
        let snapshot = crate::projection_job::ProjectionRequest::initial()
            .build(&vault, &mut cache)
            .map_err(|error| error.to_string())?;
        Ok(UnlockedVault {
            managed: None,
            new_registration: false,
            snapshot,
            projection_cache: Arc::new(std::sync::Mutex::new(cache)),
            vault: Arc::new(Mutex::new(vault)),
            path: self.path,
            password: self.password,
            keyfile: self.keyfile,
            notice,
        })
    }
}
