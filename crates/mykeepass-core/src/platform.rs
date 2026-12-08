//! Platform capability traits and portable local rolling backup store.
//!
//! Desktop (`mykeepass-platform-desktop`) and future mobile (`mykeepass-ffi`)
//! shells implement these traits so the Portable Core stays 100% pure Rust.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::Timestamp;
use mykeepass_kdbx::{ChallengeResponseKey, KdbxError, atomic_write};
use rand::RngCore;
use zeroize::Zeroizing;

use crate::error::PlatformError;

/// Default number of rolling pre-merge / pre-save backup snapshots retained per vault.
pub const DEFAULT_MAX_BACKUPS: usize = 5;

/// Reads, stores, and deletes named secrets in the OS keychain or keystore.
pub trait SecretStore: Send + Sync {
    /// Reads a secret by logical key, returning `None` if absent.
    ///
    /// # Errors
    /// Returns [`PlatformError`] if the underlying keychain cannot be accessed.
    fn get_secret(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError>;

    /// Checks whether a named secret exists. Gated stores override this to
    /// check enrollment without prompting for or unsealing the secret.
    ///
    /// # Errors
    /// Returns [`PlatformError`] if the underlying store cannot be accessed.
    fn contains_secret(&self, key: &str) -> Result<bool, PlatformError> {
        Ok(self.get_secret(key)?.is_some())
    }

    /// Stores or replaces a secret under `key`.
    ///
    /// # Errors
    /// Returns [`PlatformError`] if the secret cannot be persisted.
    fn set_secret(&self, key: &str, secret: &[u8]) -> Result<(), PlatformError>;

    /// Deletes a secret if present.
    ///
    /// # Errors
    /// Returns [`PlatformError`] if deletion fails.
    fn delete_secret(&self, key: &str) -> Result<(), PlatformError>;
}

/// Prompts native OS biometrics (Touch ID, Windows Hello, Secret Service / polkit).
pub trait BiometricGate: Send + Sync {
    /// Returns whether biometric verification is available on this device.
    fn is_available(&self) -> bool;

    /// Requests user verification with the provided human-readable prompt.
    ///
    /// # Errors
    /// Returns [`PlatformError::Cancelled`] or [`PlatformError::Unavailable`] on failure.
    fn verify(&self, reason: &str) -> Result<(), PlatformError>;
}

/// Executes hardware HMAC-SHA1 challenge-response (e.g. `YubiKey` USB or mobile NFC).
pub trait ChallengeResponseProvider: Send + Sync {
    /// Sends `challenge` to the configured hardware slot and returns the 20-byte response.
    ///
    /// # Errors
    /// Returns [`PlatformError`] if no token is present or the challenge fails.
    fn challenge_response(&self, slot: u8, challenge: &[u8]) -> Result<[u8; 20], PlatformError>;
}

/// Writes atomic local snapshots and rolling pre-merge backups.
pub trait BackupStore: Send + Sync {
    /// Persists a named pre-merge or pre-save vault snapshot.
    ///
    /// # Errors
    /// Returns [`PlatformError`] if the backup cannot be written safely.
    fn save_backup(&self, vault_id: &str, payload: &[u8]) -> Result<(), PlatformError>;

    /// Lists stored backup identifiers for `vault_id`, newest first.
    ///
    /// # Errors
    /// Returns [`PlatformError`] if backups cannot be enumerated.
    fn list_backups(&self, vault_id: &str) -> Result<Vec<String>, PlatformError> {
        let _ = vault_id;
        Ok(Vec::new())
    }
}

/// Adapter bridging a [`ChallengeResponseProvider`] + slot into [`ChallengeResponseKey`].
pub struct ChallengeResponseAdapter {
    provider: Arc<dyn ChallengeResponseProvider>,
    slot: u8,
}

impl ChallengeResponseAdapter {
    /// Wraps `provider` targeting hardware `slot` (typically `1` or `2`).
    #[must_use]
    pub fn new(provider: Arc<dyn ChallengeResponseProvider>, slot: u8) -> Self {
        Self { provider, slot }
    }
}

impl ChallengeResponseKey for ChallengeResponseAdapter {
    fn respond(&self, challenge: &[u8]) -> Result<Zeroizing<[u8; 20]>, KdbxError> {
        let resp = self
            .provider
            .challenge_response(self.slot, challenge)
            .map_err(|e| KdbxError::ChallengeResponse(e.to_string()))?;
        Ok(Zeroizing::new(resp))
    }
}

/// Filesystem-backed rolling [`BackupStore`] using atomic writes.
///
/// Stores snapshots at `<root_dir>/<sanitized_vault_id>/backup-<timestamp>-<hex>.kdbx`
/// and prunes older snapshots beyond `max_backups`.
#[derive(Debug, Clone)]
pub struct LocalBackupStore {
    root_dir: PathBuf,
    max_backups: usize,
}

impl LocalBackupStore {
    /// Creates a backup store rooted at `root_dir` retaining up to `max_backups` snapshots per vault.
    #[must_use]
    pub fn new(root_dir: impl Into<PathBuf>, max_backups: usize) -> Self {
        Self {
            root_dir: root_dir.into(),
            max_backups: max_backups.max(1),
        }
    }

    /// Creates a backup store with [`DEFAULT_MAX_BACKUPS`] (5 snapshots per vault).
    #[must_use]
    pub fn with_default_retention(root_dir: impl Into<PathBuf>) -> Self {
        Self::new(root_dir, DEFAULT_MAX_BACKUPS)
    }

    /// Returns the backup directory for a given `vault_id`.
    #[must_use]
    pub fn vault_dir(&self, vault_id: &str) -> PathBuf {
        self.root_dir.join(sanitize_vault_id(vault_id))
    }

    /// Reads the raw bytes of a backup file listed by [`BackupStore::list_backups`].
    ///
    /// # Errors
    /// Returns [`PlatformError`] if the backup cannot be read.
    pub fn read_backup(&self, vault_id: &str, backup_name: &str) -> Result<Vec<u8>, PlatformError> {
        if backup_name.contains('/') || backup_name.contains('\\') || backup_name.contains("..") {
            return Err(PlatformError::Backend("invalid backup name".into()));
        }
        let path = self.vault_dir(vault_id).join(backup_name);
        std::fs::read(&path).map_err(|e| PlatformError::Backend(e.to_string()))
    }
}

impl BackupStore for LocalBackupStore {
    fn save_backup(&self, vault_id: &str, payload: &[u8]) -> Result<(), PlatformError> {
        let dir = self.vault_dir(vault_id);
        std::fs::create_dir_all(&dir).map_err(|e| PlatformError::Backend(e.to_string()))?;

        let ts = Timestamp::now().strftime("%Y%m%dT%H%M%S%.6fZ");
        let mut suffix = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let suffix_hex = format!(
            "{:02x}{:02x}{:02x}{:02x}",
            suffix[0], suffix[1], suffix[2], suffix[3]
        );
        let filename = format!("backup-{ts}-{suffix_hex}.kdbx");
        let target = dir.join(filename);

        atomic_write(&target, payload).map_err(|e| PlatformError::Backend(e.to_string()))?;
        prune_old_backups(&dir, self.max_backups)?;
        Ok(())
    }

    fn list_backups(&self, vault_id: &str) -> Result<Vec<String>, PlatformError> {
        let dir = self.vault_dir(vault_id);
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut names = list_backup_names(&dir)?;
        // Descending lexicographical order == newest timestamp first.
        names.sort_by(|a, b| b.cmp(a));
        Ok(names)
    }
}

fn sanitize_vault_id(vault_id: &str) -> String {
    let cleaned: String = vault_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "default".into()
    } else {
        cleaned
    }
}

fn list_backup_names(dir: &Path) -> Result<Vec<String>, PlatformError> {
    let entries = std::fs::read_dir(dir).map_err(|e| PlatformError::Backend(e.to_string()))?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| PlatformError::Backend(e.to_string()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("backup-")
            && Path::new(&name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("kdbx"))
        {
            names.push(name);
        }
    }
    Ok(names)
}

fn prune_old_backups(dir: &Path, max_backups: usize) -> Result<(), PlatformError> {
    let mut names = list_backup_names(dir)?;
    if names.len() <= max_backups {
        return Ok(());
    }
    // Sort newest first, remove everything past max_backups.
    names.sort_by(|a, b| b.cmp(a));
    for old_name in names.into_iter().skip(max_backups) {
        let _ = std::fs::remove_file(dir.join(old_name));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_backup_store_retains_latest_n_snapshots() -> Result<(), PlatformError> {
        let mut rand_bytes = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut rand_bytes);
        let dir = std::env::temp_dir().join(format!(
            "mykeepass-backups-{:02x}{:02x}{:02x}{:02x}",
            rand_bytes[0], rand_bytes[1], rand_bytes[2], rand_bytes[3]
        ));

        let store = LocalBackupStore::new(&dir, 3);
        for i in 0..5u8 {
            store.save_backup("primary/vault", &[i; 16])?;
            std::thread::sleep(std::time::Duration::from_millis(2));
        }

        let listed = store.list_backups("primary/vault")?;
        assert_eq!(listed.len(), 3);
        let newest = store.read_backup("primary/vault", &listed[0])?;
        assert_eq!(newest, vec![4u8; 16]);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
