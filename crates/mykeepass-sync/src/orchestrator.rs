//! Unlocked-only background sync state machine and control handle.
//!
//! Runs on a background `tokio` task and coordinates:
//! - Unlock check (syncs immediately upon unlock, pauses cleanly on lock).
//! - Debounced local save trigger (~3s default) coalescing rapid edits.
//! - Periodic polling (5m default) while unlocked.
//! - Manual "Sync Now" command returning the exact [`SyncOutcome`].
//! - Exponential backoff on offline / transient errors with queued local edits.
//! - Safe abort on [`SyncError::MasterKeyMismatch`] (pauses auto-sync and leaves
//!   the local vault completely untouched until resolved).

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use mykeepass_core::{BackupStore, VaultService};
use mykeepass_merge::MergeOptions;
use tokio::sync::{Mutex, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, info, warn};

use crate::engine::{SyncCycleOptions, SyncSessionState, sync_once};
use crate::{RemoteStorage, SyncError, SyncOutcome};

/// High-level state of the background sync orchestrator.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SyncStatus {
    /// No remote backend configured or orchestrator has been shut down.
    #[default]
    Disabled,
    /// Local and remote vaults are synchronized.
    Idle,
    /// Sync is paused while the vault is locked.
    PausedLocked,
    /// A sync round-trip is currently running.
    Syncing,
    /// Remote is temporarily unreachable; waiting on exponential backoff.
    OfflineBackoff,
    /// Remote master key does not match the unlocked local vault; auto-sync paused safely.
    MasterKeyMismatch,
    /// Remote rejected authentication credentials (`401` / `403`); auto-sync paused.
    AuthError,
}

/// Live observable status snapshot published via `tokio::sync::watch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncSnapshot {
    /// Current state of the sync state machine.
    pub status: SyncStatus,
    /// Timestamp of the last successful sync.
    pub last_sync_at: Option<DateTime<Utc>>,
    /// Outcome of the last successful sync.
    pub last_outcome: Option<SyncOutcome>,
    /// Human-readable message for the most recent error, if any.
    pub last_error: Option<String>,
    /// Number of consecutive transient sync failures (drives exponential backoff).
    pub consecutive_failures: u32,
    /// Next scheduled retry time when in [`SyncStatus::OfflineBackoff`].
    pub next_retry_at: Option<DateTime<Utc>>,
    /// `true` if local changes are queued waiting to be uploaded.
    pub pending_local_changes: bool,
}

impl Default for SyncSnapshot {
    fn default() -> Self {
        Self {
            status: SyncStatus::Disabled,
            last_sync_at: None,
            last_outcome: None,
            last_error: None,
            consecutive_failures: 0,
            next_retry_at: None,
            pending_local_changes: false,
        }
    }
}

/// Configuration for [`SyncOrchestrator`].
#[derive(Debug, Clone)]
pub struct SyncConfig {
    /// Private working copy and durable publication state, when managed.
    pub managed: Option<crate::managed::ManagedSync>,
    /// Remote path passed to [`RemoteStorage`] (e.g. `"vault.kdbx"`).
    pub remote_path: String,
    /// Debounce window after local edits before syncing (default: 3s).
    pub debounce_duration: Duration,
    /// Periodic background poll interval while unlocked (default: 5m).
    pub poll_interval: Duration,
    /// Initial exponential backoff delay after a transient failure (default: 5s).
    pub backoff_initial: Duration,
    /// Maximum exponential backoff delay cap (default: 5m).
    pub backoff_max: Duration,
    /// Maximum HTTP 412 conflict retries within a single sync cycle (default: 5).
    pub max_conflict_retries: usize,
    /// Options passed to `mykeepass-merge`.
    pub merge_options: MergeOptions,
}

impl SyncConfig {
    /// Creates a [`SyncConfig`] targeting `remote_path` with production defaults
    /// (3s debounce, 5m poll, 5s..5m exponential backoff, 5 conflict retries).
    #[must_use]
    pub fn new(remote_path: impl Into<String>) -> Self {
        Self {
            managed: None,
            remote_path: remote_path.into(),
            debounce_duration: Duration::from_secs(3),
            poll_interval: Duration::from_secs(300),
            backoff_initial: Duration::from_secs(5),
            backoff_max: Duration::from_secs(300),
            max_conflict_retries: 5,
            merge_options: MergeOptions::default(),
        }
    }

    /// Computes the exponential backoff delay for `consecutive_failures` (1-indexed).
    #[must_use]
    pub fn backoff_delay(&self, consecutive_failures: u32) -> Duration {
        let shift = consecutive_failures.saturating_sub(1).min(16);
        let mult = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        self.backoff_initial
            .saturating_mul(mult)
            .min(self.backoff_max)
    }
}

enum Command {
    Pause(oneshot::Sender<()>),
    Unlocked,
    Locked,
    LocalChanged,
    SyncNow(oneshot::Sender<Result<SyncOutcome, SyncError>>),
    Shutdown,
}

/// Handle controlling a running background [`SyncOrchestrator`] task.
pub struct SyncHandle {
    tx: mpsc::Sender<Command>,
    status_rx: watch::Receiver<SyncSnapshot>,
    task: Option<JoinHandle<()>>,
}

impl SyncHandle {
    /// Returns a watch receiver for observing live [`SyncSnapshot`] updates.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<SyncSnapshot> {
        self.status_rx.clone()
    }

    /// Returns the latest [`SyncSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> SyncSnapshot {
        self.status_rx.borrow().clone()
    }

    /// Notifies the orchestrator that the vault was unlocked, triggering an immediate check.
    pub async fn notify_unlocked(&self) {
        let _ = self.tx.send(Command::Unlocked).await;
    }

    /// Notifies the orchestrator that the vault was locked, pausing all background sync.
    pub async fn notify_locked(&self) {
        let _ = self.tx.send(Command::Locked).await;
    }

    /// Notifies the orchestrator of a local vault edit, arming/resetting the debounce timer.
    pub async fn notify_local_change(&self) {
        let _ = self.tx.send(Command::LocalChanged).await;
    }

    /// Triggers an immediate manual sync ("Sync Now") and awaits its result.
    ///
    /// # Errors
    /// Returns [`SyncError`] if the sync fails or the background task has stopped.
    pub async fn sync_now(&self) -> Result<SyncOutcome, SyncError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(Command::SyncNow(reply_tx))
            .await
            .map_err(|_| SyncError::Transport("sync orchestrator has stopped".into()))?;
        reply_rx
            .await
            .map_err(|_| SyncError::Transport("sync orchestrator dropped reply".into()))?
    }

    /// Pauses scheduling after any admitted cycle has completed.
    pub async fn pause_and_wait(&self) {
        let (sender, receiver) = oneshot::channel();
        if self.tx.send(Command::Pause(sender)).await.is_ok() {
            let _ = receiver.await;
        }
    }

    /// Gracefully stops the background sync task and awaits its completion.
    pub async fn shutdown(mut self) {
        let _ = self.tx.send(Command::Shutdown).await;
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
    }
}

/// Spawns and manages the unlocked-only background sync task.
pub struct SyncOrchestrator;

impl SyncOrchestrator {
    /// Spawns a background sync task on the current `tokio` runtime.
    ///
    /// If `vault` is already unlocked at spawn time, an initial unlock check is
    /// scheduled immediately; otherwise the orchestrator starts in
    /// [`SyncStatus::PausedLocked`] until [`SyncHandle::notify_unlocked`] is called.
    #[must_use]
    pub fn spawn(
        vault: Arc<Mutex<VaultService>>,
        storage: Arc<dyn RemoteStorage>,
        backup_store: Option<Arc<dyn BackupStore>>,
        config: SyncConfig,
    ) -> SyncHandle {
        let (tx, rx) = mpsc::channel(32);
        let initial = SyncSnapshot {
            status: SyncStatus::PausedLocked,
            ..SyncSnapshot::default()
        };
        let (status_tx, status_rx) = watch::channel(initial);

        let runner = OrchestratorRunner {
            vault,
            storage,
            backup_store,
            config,
            session: SyncSessionState::default(),
            status_tx,
            snapshot: SyncSnapshot {
                status: SyncStatus::PausedLocked,
                ..SyncSnapshot::default()
            },
            rx,
            debounce_deadline: None,
            poll_deadline: None,
            backoff_deadline: None,
            halted_for_user: false,
        };

        let task = tokio::spawn(runner.run());
        SyncHandle {
            tx,
            status_rx,
            task: Some(task),
        }
    }
}

struct OrchestratorRunner {
    vault: Arc<Mutex<VaultService>>,
    storage: Arc<dyn RemoteStorage>,
    backup_store: Option<Arc<dyn BackupStore>>,
    config: SyncConfig,
    session: SyncSessionState,
    status_tx: watch::Sender<SyncSnapshot>,
    snapshot: SyncSnapshot,
    rx: mpsc::Receiver<Command>,
    debounce_deadline: Option<Instant>,
    poll_deadline: Option<Instant>,
    backoff_deadline: Option<Instant>,
    halted_for_user: bool,
}

impl OrchestratorRunner {
    async fn run(mut self) {
        // Check initial unlocked state on startup.
        if self.is_vault_unlocked().await {
            self.arm_poll();
            let _ = self.execute_sync().await;
        } else {
            self.set_paused_locked();
        }

        loop {
            let next_timer = self.earliest_deadline();

            tokio::select! {
                cmd = self.rx.recv() => {
                    match cmd {
                        Some(Command::Unlocked) => {
                            info!("vault unlocked; running sync check");
                            self.halted_for_user = false;
                            self.backoff_deadline = None;
                            self.debounce_deadline = None;
                            self.arm_poll();
                            let _ = self.execute_sync().await;
                        }
                        Some(Command::Locked) => {
                            info!("vault locked; pausing background sync");
                            self.set_paused_locked();
                        }
                        Some(Command::LocalChanged) => {
                            self.session.pending_upload = true;
                            self.snapshot.pending_local_changes = true;
                            self.publish();
                            if self.is_vault_unlocked().await && !self.halted_for_user {
                                // Debounce rapid local edits (resets timer on every edit).
                                self.debounce_deadline =
                                    Some(Instant::now() + self.config.debounce_duration);
                            }
                        }
                        Some(Command::SyncNow(reply)) => {
                            self.halted_for_user = false;
                            self.debounce_deadline = None;
                            self.backoff_deadline = None;
                            let result = self.execute_sync().await;
                            let _ = reply.send(result);
                        }
                        Some(Command::Pause(reply)) => {
                            self.set_paused_locked();
                            let _ = reply.send(());
                        }
                        Some(Command::Shutdown) | None => {
                            debug!("sync orchestrator shutting down");
                            self.snapshot.status = SyncStatus::Disabled;
                            self.snapshot.next_retry_at = None;
                            self.publish();
                            break;
                        }
                    }
                }
                () = sleep_until_opt(next_timer), if next_timer.is_some() => {
                    let now = Instant::now();
                    if self.debounce_deadline.is_some_and(|d| d <= now) {
                        self.debounce_deadline = None;
                    }
                    if self.backoff_deadline.is_some_and(|d| d <= now) {
                        self.backoff_deadline = None;
                    }
                    if self.poll_deadline.is_some_and(|d| d <= now) {
                        self.poll_deadline = None;
                    }

                    if self.halted_for_user {
                        continue;
                    }
                    if !self.is_vault_unlocked().await {
                        self.set_paused_locked();
                        continue;
                    }
                    let _ = self.execute_sync().await;
                }
            }
        }
    }

    async fn is_vault_unlocked(&self) -> bool {
        self.vault.lock().await.is_unlocked()
    }

    fn earliest_deadline(&self) -> Option<Instant> {
        // When halted (master key mismatch / auth error), suppress automatic timers.
        if self.halted_for_user {
            return None;
        }
        // When in backoff, only backoff timer drives automatic retry (debounce waits for backoff).
        if let Some(backoff) = self.backoff_deadline {
            return Some(backoff);
        }
        match (self.debounce_deadline, self.poll_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    fn arm_poll(&mut self) {
        self.poll_deadline = Some(Instant::now() + self.config.poll_interval);
    }

    fn set_paused_locked(&mut self) {
        self.debounce_deadline = None;
        self.poll_deadline = None;
        self.backoff_deadline = None;
        self.snapshot.status = SyncStatus::PausedLocked;
        self.snapshot.next_retry_at = None;
        self.publish();
    }

    #[allow(clippy::too_many_lines)]
    async fn execute_sync(&mut self) -> Result<SyncOutcome, SyncError> {
        if !self.is_vault_unlocked().await {
            self.set_paused_locked();
            return Err(SyncError::VaultLocked);
        }

        self.snapshot.status = SyncStatus::Syncing;
        self.snapshot.pending_local_changes = true;
        self.snapshot.next_retry_at = None;
        self.publish();

        let cycle_options = SyncCycleOptions {
            max_conflict_retries: self.config.max_conflict_retries,
            merge_options: self.config.merge_options,
        };
        let result = if let Some(managed) = &self.config.managed {
            managed
                .reconcile(
                    &self.vault,
                    self.storage.as_ref(),
                    &self.config.remote_path,
                    &mut self.session,
                    self.backup_store.clone(),
                    cycle_options,
                )
                .await
        } else {
            sync_once(
                &self.vault,
                self.storage.as_ref(),
                &self.config.remote_path,
                &mut self.session,
                self.backup_store.clone(),
                cycle_options,
            )
            .await
        };

        match result {
            Ok(outcome) => {
                self.snapshot.status = SyncStatus::Idle;
                self.snapshot.last_sync_at = self.session.last_synced_at;
                self.snapshot.last_outcome = Some(outcome.clone());
                self.snapshot.last_error = None;
                self.snapshot.consecutive_failures = 0;
                self.snapshot.next_retry_at = None;
                self.snapshot.pending_local_changes = self.session.pending_upload;
                self.backoff_deadline = None;
                self.halted_for_user = false;
                if self.session.pending_upload {
                    self.debounce_deadline = Some(Instant::now() + self.config.debounce_duration);
                }
                self.arm_poll();
                self.publish();
                Ok(outcome)
            }
            Err(SyncError::VaultLocked) => {
                self.set_paused_locked();
                Err(SyncError::VaultLocked)
            }
            Err(SyncError::MasterKeyMismatch) => {
                warn!("sync paused safely due to remote master key mismatch");
                self.halted_for_user = true;
                self.debounce_deadline = None;
                self.poll_deadline = None;
                self.backoff_deadline = None;
                self.snapshot.status = SyncStatus::MasterKeyMismatch;
                self.snapshot.last_error = Some(SyncError::MasterKeyMismatch.to_string());
                self.snapshot.next_retry_at = None;
                self.publish();
                Err(SyncError::MasterKeyMismatch)
            }
            Err(SyncError::Unauthorized(msg)) => {
                warn!(error = %msg, "sync paused due to remote authentication error");
                self.halted_for_user = true;
                self.debounce_deadline = None;
                self.poll_deadline = None;
                self.backoff_deadline = None;
                self.snapshot.status = SyncStatus::AuthError;
                self.snapshot.last_error = Some(msg.clone());
                self.snapshot.next_retry_at = None;
                self.publish();
                Err(SyncError::Unauthorized(msg))
            }
            Err(err) if err.is_transient() => {
                self.snapshot.consecutive_failures =
                    self.snapshot.consecutive_failures.saturating_add(1);
                let delay = self
                    .config
                    .backoff_delay(self.snapshot.consecutive_failures);
                let next_instant = Instant::now() + delay;
                let next_utc = chrono::Duration::from_std(delay)
                    .ok()
                    .map(|d| Utc::now() + d);

                warn!(
                    failures = self.snapshot.consecutive_failures,
                    delay_ms = delay.as_millis(),
                    error = %err,
                    "transient sync failure; scheduling exponential backoff"
                );
                self.backoff_deadline = Some(next_instant);
                self.snapshot.status = SyncStatus::OfflineBackoff;
                self.snapshot.last_error = Some(err.to_string());
                self.snapshot.next_retry_at = next_utc;
                self.snapshot.pending_local_changes = self.session.pending_upload;
                self.publish();
                Err(err)
            }
            Err(err) => {
                self.snapshot.status = SyncStatus::Idle;
                self.snapshot.last_error = Some(err.to_string());
                self.arm_poll();
                self.publish();
                Err(err)
            }
        }
    }

    fn publish(&self) {
        let _ = self.status_tx.send(self.snapshot.clone());
    }
}

async fn sleep_until_opt(deadline: Option<Instant>) {
    if let Some(d) = deadline {
        tokio::time::sleep_until(d).await;
    }
}
