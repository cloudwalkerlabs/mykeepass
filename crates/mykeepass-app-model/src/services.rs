//! Toolkit-independent native service traits and ownership-aware clipboard worker.
//!
//! `mykeepass-app-model` never links desktop crates (`arboard`, `keyring`, `ksni`,
//! `rfd`). Instead, desktop shells inject adapters implementing these traits and
//! tests inject deterministic fakes or fault-injecting mocks.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Scoped platform document selected or created through [`FilePickerPort`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickedDocument {
    /// Opaque platform identifier (e.g. Android SAF `content://` URI or iOS bookmark token).
    pub id: String,
    /// User-facing filename (e.g. `"personal.kdbx"`).
    pub display_name: String,
    /// Non-secret storage provider hint (e.g. `"Device / Cloud File"`, `"iCloud Drive"`).
    pub provider_hint: String,
}

/// Zeroized byte payload imported through [`FilePickerPort`] (keyfiles, attachments, custom CAs).
pub struct PickedBytes {
    /// User-facing filename.
    pub display_name: String,
    /// File bytes wrapped in [`Zeroizing`] so sensitive payloads are wiped on drop.
    pub bytes: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for PickedBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PickedBytes")
            .field("display_name", &self.display_name)
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// Platform-neutral file/document picker injected by mobile and desktop shells.
///
/// Implementations MUST be called on worker threads (never on UI threads) and
/// return `Ok(None)` when the user cancels the picker.
pub trait FilePickerPort: Send + Sync {
    /// Prompts the user to select an existing `.kdbx` vault document.
    ///
    /// # Errors
    /// Returns a human-readable error if the OS picker fails or permission is denied.
    fn pick_open_vault(&self) -> Result<Option<PickedDocument>, String>;

    /// Prompts the user to choose a destination for a new `.kdbx` vault document.
    ///
    /// # Errors
    /// Returns a human-readable error if the OS picker fails or permission is denied.
    fn pick_create_vault(&self, suggested_name: &str) -> Result<Option<PickedDocument>, String>;

    /// Prompts the user to select a keyfile and streams its bytes into a zeroized buffer.
    ///
    /// # Errors
    /// Returns a human-readable error if the OS picker or stream read fails.
    fn pick_keyfile_bytes(&self) -> Result<Option<PickedBytes>, String>;

    /// Prompts the user to select an attachment to import into `<Binaries>`.
    ///
    /// # Errors
    /// Returns a human-readable error if the OS picker or stream read fails.
    fn pick_import_attachment(&self) -> Result<Option<PickedBytes>, String>;

    /// Prompts for a new output document (for a keyfile or attachment).
    ///
    /// # Errors
    /// Returns a human-readable error if the picker fails.
    fn pick_output(&self, suggested_name: &str) -> Result<Option<String>, String>;

    /// Writes bytes to an output document granted by the picker.
    ///
    /// # Errors
    /// Returns a human-readable error if the stream write fails.
    fn write_output(&self, id: &str, bytes: &[u8]) -> Result<(), String>;

    /// Prompts the user to select a PEM-encoded custom root CA certificate.
    ///
    /// # Errors
    /// Returns a human-readable error if the OS picker or stream read fails.
    fn pick_custom_ca_pem(&self) -> Result<Option<PickedBytes>, String>;
}

/// Result of a native clipboard write/read/clear operation.
pub trait ClipboardPort: Send + Sync {
    /// Copies a secret string to the OS clipboard (with concealed/transient hints where supported).
    ///
    /// # Errors
    /// Returns a human-readable error if the clipboard backend fails.
    fn write_secret(&self, secret: &SecretString) -> Result<(), String>;

    /// Reads the current clipboard text and returns its SHA-256 digest if text is present.
    ///
    /// # Errors
    /// Returns a human-readable error if the clipboard cannot be inspected.
    fn read_text_sha256(&self) -> Result<Option<[u8; 32]>, String>;

    /// Clears the OS clipboard.
    ///
    /// # Errors
    /// Returns a human-readable error if the clipboard cannot be cleared.
    fn clear(&self) -> Result<(), String>;
}

/// Computes the SHA-256 hash of `text` for ownership-aware clipboard verification.
#[must_use]
pub fn sha256_text(text: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Safe in-memory clipboard adapter used by isolated previews and automated tests
/// so they never touch the owner's real system clipboard.
#[derive(Default)]
pub struct MemoryClipboardPort {
    content: std::sync::Mutex<Option<String>>,
}

impl MemoryClipboardPort {
    /// Inspects the current in-memory clipboard content (tests only).
    #[must_use]
    pub fn current(&self) -> Option<String> {
        self.content.lock().ok().and_then(|g| g.clone())
    }

    /// Simulates an external user copying unrelated text to the clipboard.
    pub fn set_external(&self, text: impl Into<String>) {
        if let Ok(mut g) = self.content.lock() {
            *g = Some(text.into());
        }
    }
}

impl ClipboardPort for MemoryClipboardPort {
    fn write_secret(&self, secret: &SecretString) -> Result<(), String> {
        let mut guard = self
            .content
            .lock()
            .map_err(|_| "Clipboard lock poisoned".to_owned())?;
        *guard = Some(secret.expose_secret().to_owned());
        Ok(())
    }

    fn read_text_sha256(&self) -> Result<Option<[u8; 32]>, String> {
        let guard = self
            .content
            .lock()
            .map_err(|_| "Clipboard lock poisoned".to_owned())?;
        Ok(guard.as_deref().map(sha256_text))
    }

    fn clear(&self) -> Result<(), String> {
        let mut guard = self
            .content
            .lock()
            .map_err(|_| "Clipboard lock poisoned".to_owned())?;
        *guard = None;
        Ok(())
    }
}

/// Metadata-only clipboard status delivered to the UI (never contains secret text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardStatus {
    /// Human-readable label of what was copied (e.g. `"Password"` or `"Username"`).
    pub label: String,
    /// Remaining seconds until autonomous expiry, or `0` when cleared/unowned.
    pub remaining_secs: u64,
    /// `true` while we still own a copied secret (including when clear failed and awaits retry).
    pub owned: bool,
    /// Optional error message if clearing failed (ownership is retained for retry).
    pub error: Option<String>,
}

/// Tracks clipboard ownership hashes without retaining plaintext secrets.
pub struct ClipboardTracker {
    port: Arc<dyn ClipboardPort>,
    owned_hashes: Vec<[u8; 32]>,
    label: String,
    expires_at: Option<Instant>,
    generation: AtomicU64,
}

const MAX_CANDIDATE_HASHES: usize = 8;

impl ClipboardTracker {
    /// Creates a new tracker backed by `port`.
    #[must_use]
    pub fn new(port: Arc<dyn ClipboardPort>) -> Self {
        Self {
            port,
            owned_hashes: Vec::new(),
            label: String::new(),
            expires_at: None,
            generation: AtomicU64::new(0),
        }
    }

    /// Copies `secret` to the clipboard and records its SHA-256 ownership hash.
    /// Failed writes retain bounded candidate hashes so subsequent clears stay safe.
    pub fn copy(
        &mut self,
        label: String,
        secret: &SecretString,
        ttl: Duration,
    ) -> (u64, ClipboardStatus) {
        let hash = sha256_text(secret.expose_secret());
        let generation = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        match self.port.write_secret(secret) {
            Ok(()) => {
                self.owned_hashes.clear();
                self.owned_hashes.push(hash);
                self.label.clone_from(&label);
                self.expires_at = Some(Instant::now() + ttl);
                (
                    generation,
                    ClipboardStatus {
                        label,
                        remaining_secs: ttl.as_secs(),
                        owned: true,
                        error: None,
                    },
                )
            }
            Err(err) => {
                if self.owned_hashes.len() >= MAX_CANDIDATE_HASHES {
                    self.owned_hashes.remove(0);
                }
                self.owned_hashes.push(hash);
                (
                    generation,
                    ClipboardStatus {
                        label,
                        remaining_secs: 0,
                        owned: !self.owned_hashes.is_empty(),
                        error: Some(err),
                    },
                )
            }
        }
    }

    /// Current clipboard copy generation.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Returns `true` if we currently track at least one owned clipboard secret hash.
    #[must_use]
    pub fn has_owned(&self) -> bool {
        !self.owned_hashes.is_empty()
    }

    /// Ownership-aware clear: only clears the OS clipboard if its current text
    /// matches one of our recorded SHA-256 hashes. Retains ownership on failure for retry.
    pub fn clear_if_owned(&mut self) -> ClipboardStatus {
        if self.owned_hashes.is_empty() {
            return ClipboardStatus {
                label: String::new(),
                remaining_secs: 0,
                owned: false,
                error: None,
            };
        }
        match self.port.read_text_sha256() {
            Ok(Some(current_hash)) if self.owned_hashes.contains(&current_hash) => {
                match self.port.clear() {
                    Ok(()) => {
                        self.owned_hashes.clear();
                        self.label.clear();
                        self.expires_at = None;
                        ClipboardStatus {
                            label: String::new(),
                            remaining_secs: 0,
                            owned: false,
                            error: None,
                        }
                    }
                    Err(err) => ClipboardStatus {
                        label: self.label.clone(),
                        remaining_secs: 0,
                        owned: true,
                        error: Some(format!("Clipboard clear failed (retry required): {err}")),
                    },
                }
            }
            Ok(_) => {
                // User copied something else; preserve their clipboard content!
                self.owned_hashes.clear();
                self.label.clear();
                self.expires_at = None;
                ClipboardStatus {
                    label: String::new(),
                    remaining_secs: 0,
                    owned: false,
                    error: None,
                }
            }
            Err(err) => ClipboardStatus {
                label: self.label.clone(),
                remaining_secs: 0,
                owned: true,
                error: Some(format!("Clipboard check failed (retry required): {err}")),
            },
        }
    }
}

/// Non-secret biometric quick-unlock status for the Settings UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BiometricQuickUnlockStatus {
    /// Whether platform biometrics are available on this device.
    pub available: bool,
    /// Whether the active vault is enrolled for biometric quick-unlock.
    pub enrolled: bool,
    /// Human-readable status description.
    pub detail: String,
}
