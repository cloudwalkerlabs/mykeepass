//! OS Keychain (`keyring`), isolated file-backed, and in-memory [`SecretStore`] adapters.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use mykeepass_core::{APP_ID, PlatformError, SecretStore};
use mykeepass_kdbx::atomic_write;
use zeroize::Zeroizing;

/// Native OS Keychain secret store backed by the `keyring` crate:
/// - macOS Keychain (`apple-native`)
/// - Windows Credential Manager (`windows-native`)
/// - Linux Secret Service (`sync-secret-service` + pure-Rust `crypto-rust`)
#[derive(Debug, Clone)]
pub struct OsKeychainSecretStore {
    service: String,
}

impl Default for OsKeychainSecretStore {
    fn default() -> Self {
        Self::new(APP_ID)
    }
}

impl OsKeychainSecretStore {
    /// Creates an OS Keychain store scoped under `service` (default [`APP_ID`]).
    #[must_use]
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    fn entry(&self, key: &str) -> Result<keyring::Entry, PlatformError> {
        keyring::Entry::new(&self.service, key)
            .map_err(|e| PlatformError::Backend(format!("keychain entry error: {e}")))
    }
}

impl SecretStore for OsKeychainSecretStore {
    fn get_secret(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> {
        let entry = self.entry(key)?;
        match entry.get_password() {
            Ok(encoded) => {
                let encoded = Zeroizing::new(encoded);
                let decoded = BASE64.decode(encoded.as_bytes()).map_err(|e| {
                    PlatformError::Backend(format!("corrupt keychain payload: {e}"))
                })?;
                Ok(Some(Zeroizing::new(decoded)))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(PlatformError::Backend(format!(
                "keychain get_secret failed: {err}"
            ))),
        }
    }

    fn set_secret(&self, key: &str, secret: &[u8]) -> Result<(), PlatformError> {
        let entry = self.entry(key)?;
        let encoded = Zeroizing::new(BASE64.encode(secret));
        entry
            .set_password(&encoded)
            .map_err(|e| PlatformError::Backend(format!("keychain set_secret failed: {e}")))
    }

    fn delete_secret(&self, key: &str) -> Result<(), PlatformError> {
        let entry = self.entry(key)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(PlatformError::Backend(format!(
                "keychain delete_secret failed: {err}"
            ))),
        }
    }
}

/// Ephemeral in-memory [`SecretStore`] with automatic zeroization on drop.
///
/// Ideal for automated tests and isolated sessions where the host OS Keychain
/// must never be touched.
#[derive(Default)]
pub struct MemorySecretStore {
    entries: Mutex<BTreeMap<String, Zeroizing<Vec<u8>>>>,
}

impl std::fmt::Debug for MemorySecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.entries.lock().map_or(0, |g| g.len());
        f.debug_struct("MemorySecretStore")
            .field("entry_count", &count)
            .finish()
    }
}

impl MemorySecretStore {
    /// Creates an empty in-memory secret store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for MemorySecretStore {
    fn get_secret(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| PlatformError::Backend("memory secret store lock poisoned".into()))?;
        Ok(guard.get(key).cloned())
    }

    fn set_secret(&self, key: &str, secret: &[u8]) -> Result<(), PlatformError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| PlatformError::Backend("memory secret store lock poisoned".into()))?;
        guard.insert(key.to_owned(), Zeroizing::new(secret.to_vec()));
        Ok(())
    }

    fn delete_secret(&self, key: &str) -> Result<(), PlatformError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| PlatformError::Backend("memory secret store lock poisoned".into()))?;
        guard.remove(key);
        Ok(())
    }
}

/// Isolated file-backed [`SecretStore`] used exclusively when `--data-dir` is
/// explicitly passed (tests / dev sessions) so real OS Keychain entries are never
/// read or mutated while still persisting across restarts inside the temp dir.
#[derive(Debug)]
pub struct FileSecretStore {
    path: PathBuf,
    lock: Mutex<()>,
}

impl FileSecretStore {
    /// Creates an isolated file-backed secret store at `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            lock: Mutex::new(()),
        }
    }

    fn read_map(&self) -> Result<BTreeMap<String, String>, PlatformError> {
        if !self.path.exists() {
            return Ok(BTreeMap::new());
        }
        let raw =
            Zeroizing::new(std::fs::read_to_string(&self.path).map_err(|e| {
                PlatformError::Backend(format!("failed to read secrets file: {e}"))
            })?);
        serde_json::from_str(&raw)
            .map_err(|e| PlatformError::Backend(format!("failed to parse secrets file: {e}")))
    }

    fn write_map(&self, map: &BTreeMap<String, String>) -> Result<(), PlatformError> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                PlatformError::Backend(format!("failed to create secrets dir: {e}"))
            })?;
        }
        let json = Zeroizing::new(
            serde_json::to_vec_pretty(map)
                .map_err(|e| PlatformError::Backend(format!("failed to encode secrets: {e}")))?,
        );
        atomic_write(&self.path, &json)
            .map_err(|e| PlatformError::Backend(format!("failed to write secrets file: {e}")))?;
        restrict_file_permissions(&self.path);
        Ok(())
    }
}

#[cfg(unix)]
fn restrict_file_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn restrict_file_permissions(_path: &Path) {}

impl SecretStore for FileSecretStore {
    fn get_secret(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| PlatformError::Backend("file secret store lock poisoned".into()))?;
        let map = self.read_map()?;
        let Some(encoded) = map.get(key) else {
            return Ok(None);
        };
        let decoded = BASE64
            .decode(encoded.as_bytes())
            .map_err(|e| PlatformError::Backend(format!("corrupt secret entry: {e}")))?;
        Ok(Some(Zeroizing::new(decoded)))
    }

    fn set_secret(&self, key: &str, secret: &[u8]) -> Result<(), PlatformError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| PlatformError::Backend("file secret store lock poisoned".into()))?;
        let mut map = self.read_map()?;
        map.insert(key.to_owned(), BASE64.encode(secret));
        self.write_map(&map)
    }

    fn delete_secret(&self, key: &str) -> Result<(), PlatformError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| PlatformError::Backend("file secret store lock poisoned".into()))?;
        let mut map = self.read_map()?;
        if map.remove(key).is_some() {
            self.write_map(&map)?;
        }
        Ok(())
    }
}

/// Builds the appropriate [`SecretStore`] for `paths`: an isolated [`FileSecretStore`]
/// when `--data-dir` was explicitly provided, or [`OsKeychainSecretStore`] otherwise.
#[must_use]
pub fn build_secret_store(paths: &crate::config::AppPaths) -> std::sync::Arc<dyn SecretStore> {
    if let Some(file) = &paths.isolated_secrets_file {
        std::sync::Arc::new(FileSecretStore::new(file))
    } else {
        std::sync::Arc::new(OsKeychainSecretStore::default())
    }
}

#[cfg(test)]
mod tests {
    use rand::RngCore;

    use super::*;

    #[test]
    fn memory_secret_store_crud() -> Result<(), PlatformError> {
        let store = MemorySecretStore::new();
        assert!(store.get_secret("k1")?.is_none());
        store.set_secret("k1", b"top-secret")?;
        assert_eq!(
            store.get_secret("k1")?.as_deref().map(Vec::as_slice),
            Some(b"top-secret".as_slice())
        );
        store.delete_secret("k1")?;
        assert!(store.get_secret("k1")?.is_none());
        Ok(())
    }

    #[test]
    fn file_secret_store_round_trips_and_deletes() -> Result<(), PlatformError> {
        let mut r = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut r);
        let dir = std::env::temp_dir().join(format!(
            "mkp-secrets-{:02x}{:02x}{:02x}{:02x}",
            r[0], r[1], r[2], r[3]
        ));
        let path = dir.join("secrets.json");

        let store = FileSecretStore::new(&path);
        assert!(store.get_secret("webdav")?.is_none());
        store.set_secret("webdav", b"app-password-123")?;

        let reopened = FileSecretStore::new(&path);
        assert_eq!(
            reopened.get_secret("webdav")?.as_deref().map(Vec::as_slice),
            Some(b"app-password-123".as_slice())
        );

        reopened.delete_secret("webdav")?;
        assert!(reopened.get_secret("webdav")?.is_none());

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
