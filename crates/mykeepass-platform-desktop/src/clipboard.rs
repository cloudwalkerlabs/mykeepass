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
        self.with_clipboard(|cb| {
            let write = cb.set();
            #[cfg(target_os = "linux")]
            let write = {
                use arboard::SetExtLinux as _;
                write.exclude_from_history()
            };
            #[cfg(target_os = "macos")]
            let write = {
                use arboard::SetExtApple as _;
                write.exclude_from_history()
            };
            #[cfg(target_os = "windows")]
            let write = {
                use arboard::SetExtWindows as _;
                write
                    .exclude_from_monitoring()
                    .exclude_from_cloud()
                    .exclude_from_history()
            };
            write.text(text.to_owned())
        })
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

/// Synchronous clipboard engine with expiry and ownership verification.
/// Interactive callers should use [`ClipboardService`], which schedules this
/// engine and its native backend on a dedicated worker.
pub struct ClipboardManager {
    backend: std::sync::Arc<dyn ClipboardBackend>,
    pending: Vec<PendingClear>,
}

impl std::fmt::Debug for ClipboardManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClipboardManager")
            .field("has_pending_clear", &!self.pending.is_empty())
            .finish_non_exhaustive()
    }
}

impl ClipboardManager {
    /// Creates a manager using the given [`ClipboardBackend`].
    #[must_use]
    pub fn new(backend: std::sync::Arc<dyn ClipboardBackend>) -> Self {
        Self {
            backend,
            pending: Vec::new(),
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
        self.copy_str(label, secret.expose_secret(), ttl, || now)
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
        self.copy_str(label, text, ttl, || now)
    }

    fn copy_str(
        &mut self,
        label: impl Into<String>,
        value: &str,
        ttl: Option<Duration>,
        now: impl FnOnce() -> Instant,
    ) -> Result<(), PlatformError> {
        // A failed native set may still have changed the clipboard. Retain the
        // previous and attempted ownership hashes until a successful write or
        // verified clear resolves that uncertainty. Bound repeated failures.
        if self.pending.len() >= 8 {
            self.clear_if_owned()?;
        }
        let hash = sha256_bytes(value.as_bytes());
        let result = self.backend.set_text(value);
        if result.is_ok() {
            self.pending.clear();
        }
        self.pending.push(PendingClear {
            label: label.into(),
            expected_sha256: hash,
            deadline: ttl.map(|duration| now() + duration),
        });
        result
    }

    fn deadline(&self) -> Option<Instant> {
        self.pending
            .iter()
            .filter_map(|pending| pending.deadline)
            .min()
    }

    fn retry_after_failure(&mut self) {
        for pending in &mut self.pending {
            pending.deadline = Some(Instant::now() + Duration::from_secs(1));
        }
    }

    /// Returns `(label, remaining_seconds)` if a timed auto-clear countdown is active.
    #[must_use]
    pub fn active_countdown(&self, now: Instant) -> Option<(&str, u64)> {
        let pending = self.pending.last()?;
        let deadline = self.deadline()?;
        let remaining = deadline.saturating_duration_since(now);
        Some((pending.label.as_str(), remaining.as_secs()))
    }

    /// Returns `true` if a clipboard secret is currently being tracked for clearing.
    #[must_use]
    pub const fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Checks whether the auto-clear timer has expired at `now`, clearing the clipboard
    /// only if its current contents still match what we copied.
    ///
    /// # Errors
    /// Returns [`PlatformError`] if clipboard access fails while clearing.
    pub fn tick(&mut self, now: Instant) -> Result<ClipboardTickOutcome, PlatformError> {
        let expired = self.deadline().is_some_and(|deadline| now >= deadline);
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
        if self.pending.is_empty() {
            return Ok(ClipboardTickOutcome::NoAction);
        }
        let Some(current) = self.backend.get_text()? else {
            self.pending.clear();
            return Ok(ClipboardTickOutcome::SkippedUserModified);
        };
        let current_hash = sha256_bytes(current.as_bytes());
        let matches = self
            .pending
            .iter()
            .fold(subtle::Choice::from(0), |matches, pending| {
                matches | current_hash.ct_eq(&*pending.expected_sha256)
            });
        if bool::from(matches) {
            self.backend.clear()?;
            self.pending.clear();
            Ok(ClipboardTickOutcome::Cleared)
        } else {
            self.pending.clear();
            Ok(ClipboardTickOutcome::SkippedUserModified)
        }
    }
}

fn sha256_bytes(data: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&Sha256::digest(data));
    out
}

/// Revocable permission for queued clipboard copies from one UI session.
#[derive(Clone, Default)]
pub struct ClipboardSession(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl ClipboardSession {
    /// Prevents queued copies from writing. A copy already inside native IPC
    /// is followed by ownership-checked clearing on the same worker.
    pub fn revoke(&self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
    fn revoked(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// Cached metadata only; clipboard contents and ownership hashes stay on the worker.
#[derive(Debug, Clone, Default)]
pub struct ClipboardSnapshot {
    /// Whether any copied value is still tracked for clearing.
    pub has_pending: bool,
    /// Countdown label and deadline, if expiry is armed.
    pub countdown: Option<(String, Instant)>,
}

/// Clipboard worker result without secret contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardOutcome {
    /// Requested text was copied successfully.
    Copied,
    /// Session was revoked before the copy completed.
    Cancelled,
    /// Ownership-checked clearing outcome.
    Clear(ClipboardTickOutcome),
}

/// Reason for a metadata update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardEvent {
    Copy,
    Clear,
    Expiry,
}

/// Monotonically ordered worker metadata, safe to cache in the UI.
#[derive(Debug, Clone)]
pub struct ClipboardUpdate {
    /// Worker sequence, used to reject out-of-order completions.
    pub sequence: u64,
    /// Source of the update.
    pub event: ClipboardEvent,
    /// Result, including native errors while retaining ownership for retry.
    pub result: Result<ClipboardOutcome, String>,
    /// State after the operation, including on failure.
    pub snapshot: ClipboardSnapshot,
}

enum ClipboardCommand {
    Copy {
        session: ClipboardSession,
        label: String,
        value: SecretString,
        ttl: Option<Duration>,
    },
    Clear,
}

struct ClipboardRequest {
    command: ClipboardCommand,
    reply: tokio::sync::oneshot::Sender<ClipboardUpdate>,
}

/// Async clipboard service with one dedicated native thread and an autonomous
/// expiry timer. The bounded command queue serializes copies and clears.
#[derive(Clone)]
pub struct ClipboardService {
    sender: Result<std::sync::mpsc::SyncSender<ClipboardRequest>, String>,
    updates: tokio::sync::watch::Receiver<ClipboardUpdate>,
}

impl ClipboardService {
    /// Starts the worker without initializing the native clipboard on this
    /// thread. Startup failure is reported by subsequent async operations.
    #[must_use]
    pub fn new(backend: std::sync::Arc<dyn ClipboardBackend>) -> Self {
        let initial = ClipboardUpdate {
            sequence: 0,
            event: ClipboardEvent::Clear,
            result: Ok(ClipboardOutcome::Clear(ClipboardTickOutcome::NoAction)),
            snapshot: ClipboardSnapshot::default(),
        };
        let (publish, updates) = tokio::sync::watch::channel(initial);
        let (sender, receiver) = std::sync::mpsc::sync_channel(4);
        let started = std::thread::Builder::new()
            .name("mykeepass-clipboard".into())
            .spawn(move || clipboard_worker(ClipboardManager::new(backend), &receiver, &publish));
        Self {
            sender: started
                .map(|_| sender)
                .map_err(|_| "clipboard worker could not start".into()),
            updates,
        }
    }

    /// Copies redacted, zeroizing text for the supplied session. TTL starts
    /// after the native write returns. Queue saturation is reported as busy.
    ///
    /// # Errors
    /// Returns a worker/channel error. Native errors are in the returned update.
    pub async fn copy(
        &self,
        session: ClipboardSession,
        label: String,
        value: SecretString,
        ttl: Option<Duration>,
    ) -> Result<ClipboardUpdate, PlatformError> {
        self.execute(ClipboardCommand::Copy {
            session,
            label,
            value,
            ttl,
        })
        .await
    }

    /// Clears only text owned by this service, after previously queued commands.
    /// Revoke copy sessions before calling when cancelling pending copies.
    ///
    /// # Errors
    /// Returns a worker/channel error. Native errors are in the returned update.
    pub async fn clear(&self) -> Result<ClipboardUpdate, PlatformError> {
        self.execute(ClipboardCommand::Clear).await
    }

    /// Reads published metadata; never accesses the native clipboard.
    #[must_use]
    pub fn latest_update(&self) -> ClipboardUpdate {
        self.updates.borrow().clone()
    }

    /// Subscribes to metadata, including expiry that runs independently of UI ticks.
    #[must_use]
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<ClipboardUpdate> {
        self.updates.clone()
    }

    async fn execute(&self, command: ClipboardCommand) -> Result<ClipboardUpdate, PlatformError> {
        let sender = self
            .sender
            .as_ref()
            .map_err(|error| PlatformError::Backend(error.clone()))?;
        let (reply, result) = tokio::sync::oneshot::channel();
        sender
            .try_send(ClipboardRequest { command, reply })
            .map_err(|error| match error {
                std::sync::mpsc::TrySendError::Full(_) => {
                    PlatformError::Backend("clipboard worker is busy".into())
                }
                std::sync::mpsc::TrySendError::Disconnected(_) => {
                    PlatformError::Backend("clipboard worker stopped".into())
                }
            })?;
        result
            .await
            .map_err(|_| PlatformError::Backend("clipboard worker stopped without a result".into()))
    }
}

fn clipboard_worker(
    mut manager: ClipboardManager,
    receiver: &std::sync::mpsc::Receiver<ClipboardRequest>,
    publish: &tokio::sync::watch::Sender<ClipboardUpdate>,
) {
    let mut sequence = 0_u64;
    loop {
        let request = if let Some(deadline) = manager.deadline() {
            match receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(request) => Some(request),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => None,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        } else {
            match receiver.recv() {
                Ok(request) => Some(request),
                Err(_) => break,
            }
        };
        let (event, result, reply) = if let Some(ClipboardRequest { command, reply }) = request {
            match command {
                ClipboardCommand::Copy {
                    session,
                    label,
                    value,
                    ttl,
                } => {
                    let result = if session.revoked() {
                        Ok(ClipboardOutcome::Cancelled)
                    } else {
                        manager
                            .copy_str(label, value.expose_secret(), ttl, Instant::now)
                            .and_then(|()| {
                                if session.revoked() {
                                    manager
                                        .clear_if_owned()
                                        .map(|_| ClipboardOutcome::Cancelled)
                                } else {
                                    Ok(ClipboardOutcome::Copied)
                                }
                            })
                    };
                    (ClipboardEvent::Copy, result, Some(reply))
                }
                ClipboardCommand::Clear => (
                    ClipboardEvent::Clear,
                    manager.clear_if_owned().map(ClipboardOutcome::Clear),
                    Some(reply),
                ),
            }
        } else {
            (
                ClipboardEvent::Expiry,
                manager.tick(Instant::now()).map(ClipboardOutcome::Clear),
                None,
            )
        };
        if result.is_err() {
            manager.retry_after_failure();
        }
        sequence = sequence.wrapping_add(1);
        let update = ClipboardUpdate {
            sequence,
            event,
            result: result.map_err(|error| error.to_string()),
            snapshot: ClipboardSnapshot {
                has_pending: manager.has_pending(),
                countdown: manager.pending.last().and_then(|pending| {
                    manager
                        .deadline()
                        .map(|deadline| (pending.label.clone(), deadline))
                }),
            },
        };
        publish.send_replace(update.clone());
        if let Some(reply) = reply {
            let _ = reply.send(update);
        }
    }
    // Last-handle drop is best effort. Graceful lock/quit explicitly awaits clear.
    let _ = manager.clear_if_owned();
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
