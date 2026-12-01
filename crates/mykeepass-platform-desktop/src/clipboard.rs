//! Timed clipboard auto-clear manager with content verification before clearing.
//!
//! Security invariant (see `docs/DEPENDENCY_SECURITY.md`):
//! Before clearing the clipboard after a timeout (or on vault lock),
//! [`ClipboardManager`] hashes the current clipboard text and verifies via
//! constant-time equality (`subtle::ConstantTimeEq`) that it still matches the
//! secret we originally placed there — ensuring we never clobber unrelated text
//! the user copied afterward.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use mykeepass_core::PlatformError;
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Low-level clipboard abstraction so tests can run hermetically without touching
/// the host desktop clipboard.
pub trait ClipboardBackend: Send + Sync {
    /// Reads current plain-text clipboard contents, if any.
    ///
    /// # Errors
    /// Returns [`PlatformError::Backend`] on clipboard access failure.
    fn get_text(&self) -> Result<Option<Zeroizing<String>>, PlatformError>;

    /// Replaces clipboard contents with `text`.
    ///
    /// # Errors
    /// Returns [`PlatformError::Backend`] on clipboard write failure.
    fn set_text(&self, text: &str) -> Result<(), PlatformError>;

    /// Clears the clipboard.
    ///
    /// # Errors
    /// Returns [`PlatformError::Backend`] on clipboard clear failure.
    fn clear(&self) -> Result<(), PlatformError>;
}

/// Native desktop clipboard backend powered by `arboard` (with `wayland-data-control` on Linux).
pub struct ArboardClipboard {
    inner: Mutex<Option<arboard::Clipboard>>,
}

impl Default for ArboardClipboard {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for ArboardClipboard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArboardClipboard").finish_non_exhaustive()
    }
}

impl ArboardClipboard {
    /// Creates a lazily-initialized `arboard` clipboard handle.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            inner: Mutex::new(None),
        }
    }

    fn with_clipboard<T>(
        &self,
        f: impl FnOnce(&mut arboard::Clipboard) -> Result<T, arboard::Error>,
    ) -> Result<T, PlatformError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| PlatformError::Backend("clipboard mutex poisoned".into()))?;
        if guard.is_none() {
            let cb = arboard::Clipboard::new()
                .map_err(|e| PlatformError::Unavailable(format!("clipboard unavailable: {e}")))?;
            *guard = Some(cb);
        }
        let Some(cb) = guard.as_mut() else {
            return Err(PlatformError::Unavailable("clipboard unavailable".into()));
        };
        f(cb).map_err(|e| PlatformError::Backend(format!("clipboard operation failed: {e}")))
    }
}

impl ClipboardBackend for ArboardClipboard {
    fn get_text(&self) -> Result<Option<Zeroizing<String>>, PlatformError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| PlatformError::Backend("clipboard mutex poisoned".into()))?;
        if guard.is_none() {
            let cb = arboard::Clipboard::new()
                .map_err(|e| PlatformError::Unavailable(format!("clipboard unavailable: {e}")))?;
            *guard = Some(cb);
        }
        let Some(cb) = guard.as_mut() else {
            return Ok(None);
        };
        match cb.get_text() {
            Ok(text) => Ok(Some(Zeroizing::new(text))),
            Err(arboard::Error::ContentNotAvailable) => Ok(None),
            Err(err) => Err(PlatformError::Backend(format!(
                "clipboard read failed: {err}"
            ))),
        }
    }

    fn set_text(&self, text: &str) -> Result<(), PlatformError> {
        self.with_clipboard(|cb| cb.set_text(text.to_owned()))
    }

    fn clear(&self) -> Result<(), PlatformError> {
        self.with_clipboard(arboard::Clipboard::clear)
    }
}

/// Hermetic in-memory [`ClipboardBackend`] for unit and headless E2E tests.
#[derive(Default)]
pub struct MemoryClipboard {
    content: Mutex<Option<Zeroizing<String>>>,
}

impl std::fmt::Debug for MemoryClipboard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let has_content = self.content.lock().is_ok_and(|g| g.is_some());
        f.debug_struct("MemoryClipboard")
            .field("has_content", &has_content)
            .finish()
    }
}

impl MemoryClipboard {
    /// Creates an empty in-memory clipboard.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl ClipboardBackend for MemoryClipboard {
    fn get_text(&self) -> Result<Option<Zeroizing<String>>, PlatformError> {
        let guard = self
            .content
            .lock()
            .map_err(|_| PlatformError::Backend("memory clipboard poisoned".into()))?;
        Ok(guard.clone())
    }

    fn set_text(&self, text: &str) -> Result<(), PlatformError> {
        let mut guard = self
            .content
            .lock()
            .map_err(|_| PlatformError::Backend("memory clipboard poisoned".into()))?;
        *guard = Some(Zeroizing::new(text.to_owned()));
        Ok(())
    }

    fn clear(&self) -> Result<(), PlatformError> {
        let mut guard = self
            .content
            .lock()
            .map_err(|_| PlatformError::Backend("memory clipboard poisoned".into()))?;
        *guard = None;
        Ok(())
    }
}

/// Outcome of calling [`ClipboardManager::tick`] or [`ClipboardManager::clear_if_owned`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardTickOutcome {
    /// No pending auto-clear or deadline has not yet elapsed.
    NoAction,
    /// Clipboard still matched our copied secret and was safely cleared.
    Cleared,
    /// Clipboard had already been replaced by the user, so we left it untouched.
    SkippedUserModified,
}

struct PendingClear {
    label: String,
    expected_sha256: Zeroizing<[u8; 32]>,
    deadline: Option<Instant>,
}

/// High-level clipboard controller with timed auto-clear and ownership verification.
pub struct ClipboardManager {
    backend: std::sync::Arc<dyn ClipboardBackend>,
    pending: Option<PendingClear>,
}

impl std::fmt::Debug for ClipboardManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClipboardManager")
            .field("has_pending_clear", &self.pending.is_some())
            .finish_non_exhaustive()
    }
}

impl ClipboardManager {
    /// Creates a manager using the given [`ClipboardBackend`].
    #[must_use]
    pub fn new(backend: std::sync::Arc<dyn ClipboardBackend>) -> Self {
        Self {
            backend,
            pending: None,
        }
    }

    /// Creates a manager backed by the native desktop [`ArboardClipboard`].
    #[must_use]
    pub fn system() -> Self {
        Self::new(std::sync::Arc::new(ArboardClipboard::new()))
    }

    /// Copies a sensitive [`SecretString`] and arms auto-clear for `ttl` (if `Some`).
    ///
    /// # Errors
    /// Returns [`PlatformError`] if the clipboard cannot be written.
    pub fn copy_secret(
        &mut self,
        label: impl Into<String>,
        secret: &SecretString,
        ttl: Option<Duration>,
        now: Instant,
    ) -> Result<(), PlatformError> {
        self.copy_str(label, secret.expose_secret(), ttl, now)
    }

    /// Copies plain text (such as a username or URL) and optionally arms auto-clear.
    ///
    /// # Errors
    /// Returns [`PlatformError`] if the clipboard cannot be written.
    pub fn copy_plain(
        &mut self,
        label: impl Into<String>,
        text: &str,
        ttl: Option<Duration>,
        now: Instant,
    ) -> Result<(), PlatformError> {
        self.copy_str(label, text, ttl, now)
    }

    fn copy_str(
        &mut self,
        label: impl Into<String>,
        value: &str,
        ttl: Option<Duration>,
        now: Instant,
    ) -> Result<(), PlatformError> {
        self.backend.set_text(value)?;
        let hash = sha256_bytes(value.as_bytes());
        self.pending = Some(PendingClear {
            label: label.into(),
            expected_sha256: hash,
            deadline: ttl.map(|d| now + d),
        });
        Ok(())
    }

    /// Returns `(label, remaining_seconds)` if a timed auto-clear countdown is active.
    #[must_use]
    pub fn active_countdown(&self, now: Instant) -> Option<(&str, u64)> {
        let pending = self.pending.as_ref()?;
        let deadline = pending.deadline?;
        let remaining = deadline.saturating_duration_since(now);
        Some((pending.label.as_str(), remaining.as_secs()))
    }

    /// Returns `true` if a clipboard secret is currently being tracked for clearing.
    #[must_use]
    pub const fn has_pending(&self) -> bool {
        self.pending.is_some()
    }

    /// Checks whether the auto-clear timer has expired at `now`, clearing the clipboard
    /// only if its current contents still match what we copied.
    ///
    /// # Errors
    /// Returns [`PlatformError`] if clipboard access fails while clearing.
    pub fn tick(&mut self, now: Instant) -> Result<ClipboardTickOutcome, PlatformError> {
        let expired = self
            .pending
            .as_ref()
            .and_then(|p| p.deadline)
            .is_some_and(|d| now >= d);
        if !expired {
            return Ok(ClipboardTickOutcome::NoAction);
        }
        self.clear_if_owned()
    }

    /// Immediately clears the clipboard if it still contains the secret we copied
    /// (called on timer expiry, vault lock, or application exit).
    ///
    /// # Errors
    /// Returns [`PlatformError`] if clearing fails.
    pub fn clear_if_owned(&mut self) -> Result<ClipboardTickOutcome, PlatformError> {
        let Some(pending) = self.pending.take() else {
            return Ok(ClipboardTickOutcome::NoAction);
        };
        let Some(current) = self.backend.get_text()? else {
            return Ok(ClipboardTickOutcome::SkippedUserModified);
        };
        let current_hash = sha256_bytes(current.as_bytes());
        if bool::from(current_hash.ct_eq(&*pending.expected_sha256)) {
            self.backend.clear()?;
            Ok(ClipboardTickOutcome::Cleared)
        } else {
            Ok(ClipboardTickOutcome::SkippedUserModified)
        }
    }
}

fn sha256_bytes(data: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&Sha256::digest(data));
    out
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn timed_auto_clear_clears_matching_secret_after_ttl() -> Result<(), PlatformError> {
        let backend = Arc::new(MemoryClipboard::new());
        let mut mgr = ClipboardManager::new(Arc::clone(&backend) as Arc<dyn ClipboardBackend>);

        let t0 = Instant::now();
        let secret = SecretString::from("hunter2-super-secret");
        mgr.copy_secret("Password", &secret, Some(Duration::from_secs(20)), t0)?;
        assert_eq!(
            backend.get_text()?.as_deref().map(String::as_str),
            Some("hunter2-super-secret")
        );
        assert_eq!(
            mgr.active_countdown(t0 + Duration::from_secs(5)),
            Some(("Password", 15))
        );

        // Before deadline: no action.
        assert_eq!(
            mgr.tick(t0 + Duration::from_secs(19))?,
            ClipboardTickOutcome::NoAction
        );
        assert!(backend.get_text()?.is_some());

        // At deadline: verified match and cleared.
        assert_eq!(
            mgr.tick(t0 + Duration::from_secs(20))?,
            ClipboardTickOutcome::Cleared
        );
        assert!(backend.get_text()?.is_none());
        assert!(!mgr.has_pending());
        Ok(())
    }

    #[test]
    fn auto_clear_preserves_clipboard_when_user_copied_something_else() -> Result<(), PlatformError>
    {
        let backend = Arc::new(MemoryClipboard::new());
        let mut mgr = ClipboardManager::new(Arc::clone(&backend) as Arc<dyn ClipboardBackend>);

        let t0 = Instant::now();
        mgr.copy_secret(
            "Password",
            &SecretString::from("vault-pw"),
            Some(Duration::from_secs(10)),
            t0,
        )?;

        // User copies something unrelated before expiry.
        backend.set_text("user notes")?;

        assert_eq!(
            mgr.tick(t0 + Duration::from_secs(15))?,
            ClipboardTickOutcome::SkippedUserModified
        );
        assert_eq!(
            backend.get_text()?.as_deref().map(String::as_str),
            Some("user notes")
        );
        Ok(())
    }
}
