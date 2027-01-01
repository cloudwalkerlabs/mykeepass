//! Durable, encrypted working copies. Call only on the authoritative vault worker.
//!
//! Acknowledgements identify the exact private ciphertext. Saving different bytes
//! automatically makes publication pending, even after a crash before metadata
//! could be updated. An interrupted publication is always reconciled by fetching.
use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Non-secret provider binding. Credentials belong exclusively in `SecretStore`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageBinding {
    /// A user-owned KDBX, distinct from the private working copy.
    LocalFile(PathBuf),
    /// WebDAV endpoint, resource, and non-secret transport options.
    WebDav {
        /// Base collection URL.
        base_url: String,
        /// Resource relative to the collection.
        resource: String,
        /// Adapter options; never passwords or tokens.
        options: BTreeMap<String, String>,
        /// Key used to resolve credentials through `SecretStore`.
        credential_key: String,
    },
    /// Scoped platform document handle (Android SAF `content://` URI or iOS security-scoped bookmark).
    PlatformDocument {
        /// Opaque platform identifier (e.g. persistable SAF URI or bookmark token).
        id: String,
        /// User-facing document filename (e.g. `"vault.kdbx"`).
        display_name: String,
        /// Non-secret storage provider hint (e.g. `"Device / Cloud File"`).
        provider_hint: String,
    },
}

impl StorageBinding {
    /// Whether two bindings address the same storage resource, ignoring access settings.
    #[must_use]
    pub fn same_target(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::LocalFile(a), Self::LocalFile(b)) => a == b,
            (
                Self::WebDav {
                    base_url: a,
                    resource: ar,
                    ..
                },
                Self::WebDav {
                    base_url: b,
                    resource: br,
                    ..
                },
            ) => a.trim_end_matches('/') == b.trim_end_matches('/') && ar == br,
            (Self::PlatformDocument { id: a, .. }, Self::PlatformDocument { id: b, .. }) => a == b,
            _ => false,
        }
    }
}

impl std::fmt::Debug for StorageBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LocalFile(_) => f.debug_tuple("LocalFile").finish_non_exhaustive(),
            Self::WebDav { .. } => f.debug_struct("WebDav").finish_non_exhaustive(),
            Self::PlatformDocument { .. } => {
                f.debug_struct("PlatformDocument").finish_non_exhaustive()
            }
        }
    }
}

/// Stable registration and last acknowledged publication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedVault {
    /// Opaque UUID; validated before resolving any filesystem paths.
    pub id: String,
    /// User-visible vault name.
    pub name: String,
    /// Selected storage.
    pub storage: StorageBinding,
    /// Last acknowledged storage revision.
    pub storage_revision: Option<String>,
    /// UTC timestamp of the last acknowledged publication.
    pub last_success: Option<String>,
    /// Exact private ciphertext acknowledged by storage.
    pub acknowledged_digest: Option<String>,
    /// Creation is allowed only until the first successful publication.
    pub initial_publication: bool,
}

/// Registry stored as independent, atomically replaced per-vault records.
#[derive(Debug, Clone)]
pub struct ManagedVaultStore {
    root: PathBuf,
}

fn invalid(message: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message.into())
}

impl ManagedVaultStore {
    /// Acquires exclusive access to the managed registry and its working copies.
    /// Keep the returned file open until the vault session and its writes finish.
    ///
    /// # Errors
    /// Returns an error if the lock cannot be acquired immediately.
    #[cfg(target_os = "android")]
    pub fn try_lease(&self) -> std::io::Result<std::fs::File> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.root.join(".android-vault.lock"))?;
        file.try_lock().map_err(std::io::Error::from)?;
        Ok(file)
    }

    /// Creates/opens private app state. Does not inspect user storage.
    /// # Errors
    /// Returns filesystem errors, including inability to restrict directory access.
    pub fn open(root: PathBuf) -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&root)?;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    fn directory(&self, id: &str) -> std::io::Result<PathBuf> {
        let uuid = Uuid::parse_str(id).map_err(|e| invalid(e.to_string()))?;
        if uuid.to_string() != id {
            return Err(invalid("noncanonical vault ID"));
        }
        Ok(self.root.join(id))
    }

    /// Internal private path, never presented to users as their storage location.
    /// # Errors
    /// Rejects invalid IDs.
    pub fn working_path(&self, id: &str) -> std::io::Result<PathBuf> {
        Ok(self.directory(id)?.join("working.kdbx"))
    }

    /// Allocates an unregistered staging identity. Dropping a failed flow must
    /// call `remove`; incomplete identities never appear in `list`.
    /// # Errors
    /// Returns directory creation errors.
    pub fn allocate(&self, name: String, storage: StorageBinding) -> std::io::Result<ManagedVault> {
        let record = ManagedVault {
            id: Uuid::new_v4().to_string(),
            name,
            storage,
            storage_revision: None,
            last_success: None,
            acknowledged_digest: None,
            initial_publication: true,
        };
        let directory = self.directory(&record.id)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(directory)?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir(directory)?;
        Ok(record)
    }

    /// Registers only a durable private copy. Must follow successful validation.
    /// # Errors
    /// Returns missing-copy, serialization, or atomic persistence errors.
    pub fn save(&self, record: &ManagedVault) -> std::io::Result<()> {
        if !self.working_path(&record.id)?.is_file() {
            return Err(invalid("private copy missing; recover from storage"));
        }
        let bytes = serde_json::to_vec_pretty(record).map_err(|e| invalid(e.to_string()))?;
        mykeepass_kdbx::atomic_write(&self.directory(&record.id)?.join("vault.json"), &bytes)
    }

    /// Loads registry metadata, including records whose private copy needs recovery.
    /// # Errors
    /// Reports malformed metadata rather than silently forgetting registrations.
    pub fn list(&self) -> std::io::Result<Vec<ManagedVault>> {
        let mut records = Vec::new();
        for entry in std::fs::read_dir(&self.root)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let path = entry.path().join("vault.json");
            let bytes = match std::fs::read(path) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            let record: ManagedVault =
                serde_json::from_slice(&bytes).map_err(|e| invalid(e.to_string()))?;
            if self.directory(&record.id)? != entry.path() {
                return Err(invalid("registry identity mismatch"));
            }
            records.push(record);
        }
        records.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        Ok(records)
    }

    /// True whenever the current private copy has not been acknowledged.
    /// # Errors
    /// Missing/corrupt private state is an explicit recovery error.
    pub fn pending(&self, record: &ManagedVault) -> std::io::Result<bool> {
        Ok(record.acknowledged_digest.as_ref()
            != Some(&Self::digest(&mykeepass_kdbx::read_vault_file(
                &self.working_path(&record.id)?,
            )?)))
    }

    /// Ciphertext fingerprint used for durable acknowledgements.
    #[must_use]
    pub fn digest(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(64);
        for byte in Sha256::digest(bytes) {
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    /// Deletes private state only; caller must confirm unsynced removal first.
    /// # Errors
    /// Returns filesystem errors. Never accesses the provider target.
    pub fn remove(&self, id: &str) -> std::io::Result<()> {
        std::fs::remove_dir_all(self.directory(id)?)
    }

    /// Cleans abandoned unregistered staging after an interrupted first-open flow.
    /// # Errors
    /// Returns directory access errors.
    pub fn clean_staging(&self) -> std::io::Result<()> {
        for entry in std::fs::read_dir(&self.root)? {
            let entry = entry?;
            if entry.file_type()?.is_dir()
                && Uuid::parse_str(&entry.file_name().to_string_lossy()).is_ok()
                && !entry.path().join("vault.json").exists()
            {
                std::fs::remove_dir_all(entry.path())?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restart_detects_interrupted_save_and_publication() -> Result<(), Box<dyn std::error::Error>>
    {
        let root = std::env::temp_dir().join(format!("mkp-registry-{}", Uuid::new_v4()));
        let store = ManagedVaultStore::open(root.clone())?;
        let target = root.join("user.kdbx");
        let mut record =
            store.allocate("Test".into(), StorageBinding::LocalFile(target.clone()))?;
        assert_eq!(store.list()?, Vec::<ManagedVault>::new());
        assert!(store.save(&record).is_err());
        let path = store.working_path(&record.id)?;
        mykeepass_kdbx::atomic_write(&path, b"encrypted-first")?;
        store.save(&record)?;
        assert!(store.pending(&record)?);
        record.acknowledged_digest = Some(ManagedVaultStore::digest(b"encrypted-first"));
        record.initial_publication = false;
        store.save(&record)?;
        assert!(!store.pending(&record)?);
        mykeepass_kdbx::atomic_write(&path, b"encrypted-offline-edit")?;
        let restarted = ManagedVaultStore::open(root.clone())?;
        let records = restarted.list()?;
        assert_eq!(records, vec![record.clone()]);
        assert!(restarted.pending(&records[0])?);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path)?.permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(&root)?.permissions().mode() & 0o777,
                0o700
            );
        }
        std::fs::write(&target, b"preserve user storage")?;
        restarted.remove(&record.id)?;
        assert_eq!(std::fs::read(&target)?, b"preserve user storage");
        assert!(restarted.working_path("../../user").is_err());
        std::fs::remove_dir_all(root)?;
        Ok(())
    }
}
