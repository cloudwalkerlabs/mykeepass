//! Blocking vault operations run here, never in Iced's update/view callbacks.

use std::path::PathBuf;
use std::sync::Arc;

use mykeepass_core::{BackupStore, MasterCredentials, VaultService};
use mykeepass_kdbx::{DatabaseConfig, KeyFile};
use mykeepass_platform_desktop::QuickUnlockManager;
use secrecy::SecretString;
use tokio::sync::Mutex;

pub(crate) struct UnlockRequest {
    pub path: PathBuf,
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
    pub(crate) path: PathBuf,
    pub(crate) password: Option<SecretString>,
    pub(crate) keyfile: Option<PathBuf>,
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
            vault
                .open_file(&self.path, credentials)
                .map_err(|e| e.to_string())?;
            if biometric {
                "Vault unlocked with biometrics"
            } else {
                "Vault unlocked"
            }
        };
        Ok(UnlockedVault {
            vault: Arc::new(Mutex::new(vault)),
            path: self.path,
            password: self.password,
            keyfile: self.keyfile,
            notice,
        })
    }
}
