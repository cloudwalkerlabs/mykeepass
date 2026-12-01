//! Single-cycle sync engine: `stat` fast-path, bounded HTTP 412 retry-with-remerge,
//! rolling pre-merge backups, and safe master-key-mismatch abort.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use mykeepass_core::{BackupStore, VaultError, VaultService, VaultWorker};
use mykeepass_kdbx::{Database, FormatVersion, KdbxError};
use mykeepass_merge::{MergeOptions, MergeReport, MergeResult, merge_databases_with_options};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use crate::{RemoteMetadata, RemoteStorage, SyncError, UploadCondition};

/// Action taken during a completed sync cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncAction {
    /// Local and remote vaults were already identical; no write was needed.
    UpToDate,
    /// Remote file did not exist; local vault was uploaded as the initial copy.
    UploadedInitial,
    /// Only local vault changed; uploaded directly via `If-Match` without downloading.
    UploadedLocal,
    /// Remote vault had newer changes; pulled and merged locally without re-uploading.
    PulledRemote,
    /// Local and remote both diverged (or remote required upgrade); merged and uploaded.
    MergedAndUploaded,
}

/// Outcome of a completed sync cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncOutcome {
    /// High-level action performed during this sync cycle.
    pub action: SyncAction,
    /// Target KDBX version written during synchronization.
    pub format: FormatVersion,
    /// Summary of entry/group changes merged into the local vault during the cycle.
    pub merge_report: MergeReport,
    /// Remote metadata observed after uploading or verifying parity.
    pub remote: RemoteMetadata,
    /// Number of HTTP 412 conflict retries performed before succeeding.
    pub retries: usize,
}

/// Mutable session tracking maintained across sync cycles for a single vault.
#[derive(Debug, Default, Clone)]
pub struct SyncSessionState {
    /// `ETag` of the remote vault observed after the last successful sync.
    pub last_synced_etag: Option<String>,
    /// Local [`VaultService::revision`] observed after the last successful sync.
    pub last_synced_local_revision: Option<u64>,
    /// Timestamp of the last successful sync.
    pub last_synced_at: Option<DateTime<Utc>>,
    /// Set when local edits were queued while offline or during an in-flight upload.
    pub pending_upload: bool,
}

impl SyncSessionState {
    /// Clears session sync memory (e.g. when switching remote endpoints or re-unlocking).
    pub fn reset(&mut self) {
        self.last_synced_etag = None;
        self.last_synced_local_revision = None;
        self.last_synced_at = None;
        self.pending_upload = false;
    }
}

/// Parameters controlling a single sync execution.
#[derive(Debug, Clone, Copy)]
pub struct SyncCycleOptions {
    /// Maximum number of HTTP 412 conflict re-fetch + re-merge retries (default: `5`).
    pub max_conflict_retries: usize,
    /// Options passed to `mykeepass-merge`.
    pub merge_options: MergeOptions,
}

impl Default for SyncCycleOptions {
    fn default() -> Self {
        Self {
            max_conflict_retries: 5,
            merge_options: MergeOptions::default(),
        }
    }
}

/// Executes one complete unlocked-only sync cycle against `storage` at `remote_path`.
///
/// The vault mutex is never held across `.await` boundaries. On
/// [`SyncError::MasterKeyMismatch`], the local vault is left completely untouched.
///
/// # Errors
/// Returns [`SyncError`] on locked vault, master key mismatch, transport failure,
/// auth failure, conflict retry exhaustion, or merge/codec error.
pub async fn sync_once(
    vault: &Arc<Mutex<VaultService>>,
    storage: &dyn RemoteStorage,
    remote_path: &str,
    session: &mut SyncSessionState,
    backup_store: Option<Arc<dyn BackupStore>>,
    options: SyncCycleOptions,
) -> Result<SyncOutcome, SyncError> {
    if remote_path.trim().is_empty() {
        return Err(SyncError::InvalidConfig(
            "remote vault path must not be empty".into(),
        ));
    }

    // Step 1: Unlocked check & local revision snapshot (short lock, no await).
    let (local_rev, local_dirty) = {
        let guard = vault.lock().await;
        if !guard.is_unlocked() {
            return Err(SyncError::VaultLocked);
        }
        let rev = guard.revision().ok_or(SyncError::VaultLocked)?;
        (rev, guard.is_dirty())
    };

    let local_changed = local_dirty
        || session.pending_upload
        || session.last_synced_local_revision != Some(local_rev);

    // Step 2: Lightweight metadata check via `stat`.
    let remote_meta = storage.stat(remote_path).await?;

    match remote_meta {
        None => {
            // Remote does not exist yet -> attempt conditional initial upload (`If-None-Match: *`).
            match try_initial_upload(vault, storage, remote_path, session).await {
                Ok(outcome) => return Ok(outcome),
                Err(SyncError::Conflict) => {
                    info!(
                        path = remote_path,
                        "remote vault appeared concurrently during initial upload; entering merge loop"
                    );
                }
                Err(err) => return Err(err),
            }
        }
        Some(meta) => {
            let remote_unchanged = session.last_synced_etag.is_some()
                && meta.etag.is_some()
                && session.last_synced_etag == meta.etag;

            if remote_unchanged && !local_changed {
                debug!(path = remote_path, "vault already up to date");
                session.last_synced_at = Some(Utc::now());
                return Ok(SyncOutcome {
                    action: SyncAction::UpToDate,
                    format: mykeepass_merge::merged_format_version(),
                    merge_report: MergeReport::default(),
                    remote: meta,
                    retries: 0,
                });
            }

            if remote_unchanged
                && local_changed
                && let Some(etag) = meta.etag.clone()
            {
                // Fast-path: only local changed and ETag still matches -> conditional PUT directly.
                match try_direct_local_upload(vault, storage, remote_path, etag, session).await {
                    Ok(outcome) => return Ok(outcome),
                    Err(SyncError::Conflict) => {
                        info!(
                            path = remote_path,
                            "HTTP 412 on direct local upload; entering re-fetch and re-merge loop"
                        );
                    }
                    Err(err) => return Err(err),
                }
            }
        }
    }

    // Step 3: Bounded re-fetch + decrypt + merge + conditional upload retry loop.
    run_merge_retry_loop(vault, storage, remote_path, session, backup_store, options).await
}

async fn try_initial_upload(
    vault: &Arc<Mutex<VaultService>>,
    storage: &dyn RemoteStorage,
    remote_path: &str,
    session: &mut SyncSessionState,
) -> Result<SyncOutcome, SyncError> {
    let (bytes, exported_rev) = vault_job(vault, |guard| {
        if !guard.is_unlocked() {
            return Err(SyncError::VaultLocked);
        }
        if guard.format_version()? == FormatVersion::V3_1 {
            guard.upgrade_to_v4_1()?;
        }
        let rev = guard.revision().ok_or(SyncError::VaultLocked)?;
        let bytes = guard.export_bytes()?;
        Ok((bytes, rev))
    })
    .await?;

    let new_meta = storage
        .upload_atomic(remote_path, bytes, UploadCondition::IfNoneMatchAny)
        .await?;

    let still_pending = {
        let guard = vault.lock().await;
        guard.revision() != Some(exported_rev)
    };

    session.last_synced_etag.clone_from(&new_meta.etag);
    session.last_synced_local_revision = Some(exported_rev);
    session.last_synced_at = Some(Utc::now());
    session.pending_upload = still_pending;

    Ok(SyncOutcome {
        action: SyncAction::UploadedInitial,
        format: mykeepass_merge::merged_format_version(),
        merge_report: MergeReport::default(),
        remote: new_meta,
        retries: 0,
    })
}

async fn try_direct_local_upload(
    vault: &Arc<Mutex<VaultService>>,
    storage: &dyn RemoteStorage,
    remote_path: &str,
    expected_etag: String,
    session: &mut SyncSessionState,
) -> Result<SyncOutcome, SyncError> {
    let (bytes, exported_rev) = vault_job(vault, |guard| {
        if !guard.is_unlocked() {
            return Err(SyncError::VaultLocked);
        }
        if guard.format_version()? == FormatVersion::V3_1 {
            guard.upgrade_to_v4_1()?;
        }
        let rev = guard.revision().ok_or(SyncError::VaultLocked)?;
        let bytes = guard.export_bytes()?;
        Ok((bytes, rev))
    })
    .await?;

    let (bytes, upload_bytes) = compute(move || {
        let copy = bytes.clone();
        Ok((bytes, copy))
    })
    .await?;
    let new_meta = storage
        .upload_atomic(
            remote_path,
            upload_bytes,
            UploadCondition::IfMatch(expected_etag),
        )
        .await?;

    // If local vault has an on-disk path and was dirty, ensure local disk matches what we uploaded.
    let (final_rev, still_pending) = vault_job(vault, move |guard| {
        Ok(if guard.revision() == Some(exported_rev) {
            if guard.is_dirty() && guard.path().is_some() {
                let db = guard.database()?.clone();
                let new_rev = guard.commit_merged_database(db, Some(&bytes), None)?;
                (new_rev, false)
            } else {
                (exported_rev, false)
            }
        } else {
            (guard.revision().unwrap_or(exported_rev), true)
        })
    })
    .await?;

    session.last_synced_etag.clone_from(&new_meta.etag);
    session.last_synced_local_revision = Some(final_rev);
    session.last_synced_at = Some(Utc::now());
    session.pending_upload = still_pending;

    Ok(SyncOutcome {
        action: SyncAction::UploadedLocal,
        format: mykeepass_merge::merged_format_version(),
        merge_report: MergeReport::default(),
        remote: new_meta,
        retries: 0,
    })
}

async fn run_merge_retry_loop(
    vault: &Arc<Mutex<VaultService>>,
    storage: &dyn RemoteStorage,
    remote_path: &str,
    session: &mut SyncSessionState,
    backup_store: Option<Arc<dyn BackupStore>>,
    options: SyncCycleOptions,
) -> Result<SyncOutcome, SyncError> {
    for attempt in 0..=options.max_conflict_retries {
        // 3a. Download remote blob (handle rare case where remote was deleted mid-sync).
        let blob = match storage.download(remote_path).await {
            Ok(blob) => blob,
            Err(SyncError::NotFound(_)) => {
                match try_initial_upload(vault, storage, remote_path, session).await {
                    Ok(mut outcome) => {
                        outcome.retries = attempt;
                        return Ok(outcome);
                    }
                    Err(SyncError::Conflict) => continue,
                    Err(err) => return Err(err),
                }
            }
            Err(err) => return Err(err),
        };

        // 3b. Decrypt remote with active unlocked credentials & snapshot local database.
        let (local_db, local_rev, remote_db) =
            decrypt_remote_and_snapshot_local(vault, remote_path.to_owned(), blob.bytes).await?;

        // Merge and semantic comparisons are bounded CPU work, off executor/lock.
        let (merged, remote_needs_update, local_needs_update, remote_db) =
            compute(move || plan_merge(&local_db, remote_db, options.merge_options)).await?;

        if !remote_needs_update {
            // Remote already has everything in `merged.database`; commit locally if needed.
            let commit_outcome = commit_pull_only(
                vault,
                merged.database,
                merged.report,
                local_needs_update,
                local_rev,
                blob.metadata,
                session,
                backup_store.clone(),
                attempt,
            )
            .await?;

            if let Some(outcome) = commit_outcome {
                return Ok(outcome);
            }
            // User modified local vault while download/merge was in flight; loop and re-merge!
            continue;
        }

        // 3d. Remote needs our merged result: re-check for in-flight local edits and encrypt.
        let (final_merged_db, final_report, upload_bytes, snapshot_rev) = prepare_merged_upload(
            vault,
            merged.database,
            merged.report,
            remote_db,
            local_rev,
            options.merge_options,
        )
        .await?;

        let condition = match blob.metadata.etag {
            Some(etag) => UploadCondition::IfMatch(etag),
            None => UploadCondition::Unconditional,
        };

        // Keep the local commit ciphertext copy off the executor as well.
        let (upload_bytes, transport_bytes) = compute(move || {
            let copy = upload_bytes.clone();
            Ok((upload_bytes, copy))
        })
        .await?;
        // 3e. Conditional atomic upload with 412 conflict retry.
        match storage
            .upload_atomic(remote_path, transport_bytes, condition)
            .await
        {
            Ok(new_meta) => {
                // Commit merged database locally with rolling pre-merge backup.
                let (committed_rev, still_pending) = commit_after_upload(
                    vault,
                    final_merged_db,
                    upload_bytes,
                    snapshot_rev,
                    backup_store.clone(),
                    options.merge_options,
                )
                .await?;

                session.last_synced_etag.clone_from(&new_meta.etag);
                session.last_synced_local_revision = Some(committed_rev);
                session.last_synced_at = Some(Utc::now());
                session.pending_upload = still_pending;

                return Ok(SyncOutcome {
                    action: SyncAction::MergedAndUploaded,
                    format: mykeepass_merge::merged_format_version(),
                    merge_report: final_report,
                    remote: new_meta,
                    retries: attempt,
                });
            }
            Err(SyncError::Conflict) => {
                warn!(
                    path = remote_path,
                    attempt = attempt + 1,
                    max_retries = options.max_conflict_retries,
                    "HTTP 412 conflict on upload; re-fetching and re-merging"
                );
            }
            Err(err) => return Err(err),
        }
    }

    Err(SyncError::RetryLimitExceeded {
        attempts: options.max_conflict_retries + 1,
    })
}

async fn decrypt_remote_and_snapshot_local(
    vault: &Arc<Mutex<VaultService>>,
    remote_path: String,
    remote_bytes: Vec<u8>,
) -> Result<(Database, u64, Database), SyncError> {
    vault_job(vault, move |guard| {
        if !guard.is_unlocked() {
            return Err(SyncError::VaultLocked);
        }
        let remote_db = match guard.decrypt_with_active_credentials(&remote_bytes) {
            Ok(db) => db,
            Err(VaultError::Kdbx(KdbxError::InvalidCredentials)) => {
                warn!(
                    path = remote_path,
                    "aborting sync safely: remote vault master key does not match local vault"
                );
                return Err(SyncError::MasterKeyMismatch);
            }
            Err(VaultError::Locked) => return Err(SyncError::VaultLocked),
            Err(err) => return Err(SyncError::Vault(err)),
        };
        let local_db = guard.database()?.clone();
        let rev = guard.revision().ok_or(SyncError::VaultLocked)?;
        Ok((local_db, rev, remote_db))
    })
    .await
}

async fn prepare_merged_upload(
    vault: &Arc<Mutex<VaultService>>,
    merged_db: Database,
    merged_report: MergeReport,
    remote_db: Database,
    local_rev: u64,
    merge_options: MergeOptions,
) -> Result<(Database, MergeReport, Vec<u8>, u64), SyncError> {
    vault_job(vault, move |guard| {
        if !guard.is_unlocked() {
            return Err(SyncError::VaultLocked);
        }
        let current_rev = guard.revision().ok_or(SyncError::VaultLocked)?;
        let (mut db_to_upload, report) = if current_rev == local_rev {
            (merged_db, merged_report)
        } else {
            let latest_local = guard.database()?;
            let re_merged = merge_databases_with_options(latest_local, &remote_db, merge_options)?;
            (re_merged.database, re_merged.report)
        };
        let bytes = guard.encrypt_with_active_credentials(&mut db_to_upload)?;
        Ok((db_to_upload, report, bytes, current_rev))
    })
    .await
}

#[allow(clippy::too_many_arguments)]
async fn commit_pull_only(
    vault: &Arc<Mutex<VaultService>>,
    merged_db: Database,
    report: MergeReport,
    local_needs_update: bool,
    expected_rev: u64,
    remote_meta: RemoteMetadata,
    session: &mut SyncSessionState,
    backup_store: Option<Arc<dyn BackupStore>>,
    retries: usize,
) -> Result<Option<SyncOutcome>, SyncError> {
    let committed = vault_job(vault, move |guard| {
        if !guard.is_unlocked() {
            return Err(SyncError::VaultLocked);
        }
        if guard.revision() != Some(expected_rev) {
            // Local edits happened while we were downloading; caller should re-merge!
            return Ok(None);
        }

        let (action, final_rev) = if local_needs_update {
            let rev = guard.commit_merged_database(merged_db, None, backup_store.as_deref())?;
            (SyncAction::PulledRemote, rev)
        } else {
            (SyncAction::UpToDate, expected_rev)
        };

        Ok(Some((action, final_rev)))
    })
    .await?;
    let Some((action, final_rev)) = committed else {
        return Ok(None);
    };

    session.last_synced_etag.clone_from(&remote_meta.etag);
    session.last_synced_local_revision = Some(final_rev);
    session.last_synced_at = Some(Utc::now());
    session.pending_upload = false;

    Ok(Some(SyncOutcome {
        action,
        format: mykeepass_merge::merged_format_version(),
        merge_report: report,
        remote: remote_meta,
        retries,
    }))
}

async fn commit_after_upload(
    vault: &Arc<Mutex<VaultService>>,
    uploaded_db: Database,
    uploaded_bytes: Vec<u8>,
    snapshot_rev: u64,
    backup_store: Option<Arc<dyn BackupStore>>,
    merge_options: MergeOptions,
) -> Result<(u64, bool), SyncError> {
    vault_job(vault, move |guard| {
        if !guard.is_unlocked() {
            // Vault was locked while upload finished; remote has our merged copy safely.
            return Ok((snapshot_rev, false));
        }

        if guard.revision() == Some(snapshot_rev) {
            let rev = guard.commit_merged_database(
                uploaded_db,
                Some(&uploaded_bytes),
                backup_store.as_deref(),
            )?;
            Ok((rev, false))
        } else {
            // User edited local vault while upload was in flight! Merge those newest
            // local edits on top of the uploaded state and mark pending_upload = true.
            let latest_local = guard.database()?;
            let re_merged =
                merge_databases_with_options(latest_local, &uploaded_db, merge_options)?;
            let rev =
                guard.commit_merged_database(re_merged.database, None, backup_store.as_deref())?;
            Ok((rev, true))
        }
    })
    .await
}

fn plan_merge(
    local: &Database,
    remote: Database,
    options: MergeOptions,
) -> Result<(MergeResult, bool, bool, Database), SyncError> {
    let merged = merge_databases_with_options(local, &remote, options)?;
    let remote_needs_update =
        database_needs_update_relative_to(&merged.database, &remote, options)?;
    let local_needs_update =
        merged.report.has_local_changes() || !databases_semantically_equal(&merged.database, local);
    Ok((merged, remote_needs_update, local_needs_update, remote))
}

fn database_needs_update_relative_to(
    merged: &Database,
    remote: &Database,
    options: MergeOptions,
) -> Result<bool, SyncError> {
    if remote.config.version != mykeepass_merge::merged_format_version() {
        return Ok(true);
    }
    let reverse = merge_databases_with_options(remote, merged, options)?;
    if reverse.report.has_local_changes() {
        return Ok(true);
    }
    Ok(!databases_semantically_equal(&reverse.database, remote))
}

fn databases_semantically_equal(a: &Database, b: &Database) -> bool {
    a.root == b.root
        && a.meta == b.meta
        && a.deleted_objects == b.deleted_objects
        && a.binaries == b.binaries
        && a.root_unknown_elements == b.root_unknown_elements
        && a.file_unknown_elements == b.file_unknown_elements
}

// Acquiring the shared vault mutex before dispatch permits one blocking job per
// vault. Never hold it during transport; revision checks protect every commit.
async fn vault_job<T: Send + 'static>(
    vault: &Arc<Mutex<VaultService>>,
    operation: impl FnOnce(&mut VaultService) -> Result<T, SyncError> + Send + 'static,
) -> Result<T, SyncError> {
    VaultWorker::new(Arc::clone(vault))
        .run(move |vault| Ok(operation(vault)))
        .await?
}

// Bound detached database work across sync cycles, including cancelled callers.
async fn compute<T: Send + 'static>(
    operation: impl FnOnce() -> Result<T, SyncError> + Send + 'static,
) -> Result<T, SyncError> {
    static JOBS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    let permit = JOBS
        .acquire()
        .await
        .map_err(|_| SyncError::Vault(VaultError::WorkerFailed))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        operation()
    })
    .await
    .map_err(|_| SyncError::Vault(VaultError::WorkerFailed))?
}

#[cfg(test)]
mod worker_tests {
    use super::*;
    use mykeepass_core::{MasterCredentials, PlatformError};
    use mykeepass_kdbx::{DatabaseConfig, Entry, FIELD_TITLE};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    struct HeldBackup {
        started: tokio::sync::mpsc::UnboundedSender<std::thread::ThreadId>,
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
        fail: AtomicBool,
    }
    impl BackupStore for HeldBackup {
        fn save_backup(&self, _: &str, _: &[u8]) -> Result<(), PlatformError> {
            let _ = self.started.send(std::thread::current().id());
            self.release
                .lock()
                .map_err(|e| PlatformError::Backend(e.to_string()))?
                .recv_timeout(Duration::from_secs(10))
                .map_err(|e| PlatformError::Backend(e.to_string()))?;
            if self.fail.load(Ordering::SeqCst) {
                return Err(PlatformError::Backend("controlled backup failure".into()));
            }
            Ok(())
        }
    }
    fn vault() -> Arc<Mutex<VaultService>> {
        let mut vault = VaultService::new();
        vault.create_with_config(
            "Private",
            DatabaseConfig::fast_test_v4_1(),
            MasterCredentials::from_password("test-only"),
        );
        Arc::new(Mutex::new(vault))
    }

    #[tokio::test(flavor = "current_thread")]
    async fn slow_sync_commit_keeps_executor_running_and_orders_lock() -> TestResult {
        let vault = vault();
        let (started, mut entered) = tokio::sync::mpsc::unbounded_channel();
        let (release, wait) = std::sync::mpsc::channel();
        let backup = Arc::new(HeldBackup {
            started,
            release: std::sync::Mutex::new(wait),
            fail: false.into(),
        });
        let (database, revision) = {
            let guard = vault.lock().await;
            (
                guard.database()?.clone(),
                guard.revision().ok_or("missing revision")?,
            )
        };
        let shared = vault.clone();
        let committing = tokio::spawn(async move {
            commit_after_upload(
                &shared,
                database,
                Vec::new(),
                revision,
                Some(backup),
                MergeOptions::default(),
            )
            .await
        });
        let worker = tokio::time::timeout(Duration::from_secs(5), entered.recv())
            .await?
            .ok_or("backup did not start")?;
        assert_ne!(worker, std::thread::current().id());
        assert!(vault.try_lock().is_err());
        let shared = vault.clone();
        let locking = tokio::spawn(async move {
            VaultWorker::new(shared)
                .run(|vault| {
                    vault.lock();
                    Ok(())
                })
                .await
        });
        tokio::task::yield_now().await;
        assert!(!locking.is_finished());
        release.send(())?;
        committing.await??;
        locking.await??;
        assert!(!vault.lock().await.is_unlocked());
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn upload_commit_remerges_new_edits_and_does_not_reopen_locked_vault() -> TestResult {
        let vault = vault();
        let (uploaded, revision, root) = {
            let guard = vault.lock().await;
            (
                guard.database()?.clone(),
                guard.revision().ok_or("missing revision")?,
                guard.database()?.root.uuid,
            )
        };
        let mut entry = Entry::new();
        entry.set_plain_field(FIELD_TITLE, "Edit during upload");
        let uuid = entry.uuid;
        vault.lock().await.add_entry(root, entry)?;
        let (_, pending) = commit_after_upload(
            &vault,
            uploaded.clone(),
            Vec::new(),
            revision,
            None,
            MergeOptions::default(),
        )
        .await?;
        assert!(pending);
        assert!(vault.lock().await.database()?.find_entry(uuid).is_some());
        VaultWorker::new(vault.clone())
            .run(|vault| {
                vault.lock();
                Ok(())
            })
            .await?;
        commit_after_upload(
            &vault,
            uploaded,
            Vec::new(),
            revision,
            None,
            MergeOptions::default(),
        )
        .await?;
        assert!(!vault.lock().await.is_unlocked());
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn failed_sync_backup_preserves_revision_and_allows_retry() -> TestResult {
        let vault = vault();
        let (started, mut entered) = tokio::sync::mpsc::unbounded_channel();
        let (release, wait) = std::sync::mpsc::channel();
        let backup = Arc::new(HeldBackup {
            started,
            release: std::sync::Mutex::new(wait),
            fail: true.into(),
        });
        let (database, revision) = {
            let guard = vault.lock().await;
            (
                guard.database()?.clone(),
                guard.revision().ok_or("missing revision")?,
            )
        };
        let shared = vault.clone();
        let store = backup.clone();
        let db = database.clone();
        let committing = tokio::spawn(async move {
            commit_after_upload(
                &shared,
                db,
                Vec::new(),
                revision,
                Some(store),
                MergeOptions::default(),
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(5), entered.recv())
            .await?
            .ok_or("backup did not start")?;
        release.send(())?;
        assert!(committing.await?.is_err());
        assert_eq!(vault.lock().await.revision(), Some(revision));
        assert!(vault.lock().await.is_dirty());
        backup.fail.store(false, Ordering::SeqCst);
        release.send(())?;
        commit_after_upload(
            &vault,
            database,
            Vec::new(),
            revision,
            Some(backup),
            MergeOptions::default(),
        )
        .await?;
        assert!(vault.lock().await.is_unlocked());
        Ok(())
    }
}
