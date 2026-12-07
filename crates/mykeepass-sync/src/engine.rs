//! Single-cycle sync engine: `stat` fast-path, bounded HTTP 412 retry-with-remerge,
//! rolling pre-merge backups, and safe master-key-mismatch abort.

use std::sync::Arc;

use jiff::Timestamp;
use mykeepass_core::{BackupStore, VaultError, VaultService, VaultWorker};
use mykeepass_kdbx::{Database, FormatVersion, KdbxError};
use mykeepass_merge::{MergeOptions, MergeReport, MergeResult, merge_databases_with_options};
use tokio::sync::Mutex;
use tracing::warn;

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
    pub last_synced_at: Option<Timestamp>,
    /// Set when local edits were queued while offline or during an in-flight upload.
    pub pending_upload: bool,
    /// Registered targets may never be silently recreated.
    pub target_registered: bool,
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

    // Persist accepted edits before any provider I/O. A failed/ambiguous cycle
    // remains pending and is recovered by fetching and merging on the next run.
    let (local_rev, format_version, was_dirty) = vault_job(vault, |guard| {
        if !guard.is_unlocked() {
            return Err(SyncError::VaultLocked);
        }
        let dirty = guard.is_dirty();
        if dirty && guard.path().is_some() {
            if guard.format_version()? == FormatVersion::V3_1 {
                guard.upgrade_to_v4_1()?;
            }
            guard.save()?;
        }
        let rev = guard.revision().ok_or(SyncError::VaultLocked)?;
        let fmt = guard.format_version()?;
        Ok((rev, fmt, dirty))
    })
    .await?;

    let remote_stat = storage.stat(remote_path).await?;
    let may_initialize = !session.target_registered && session.last_synced_etag.is_none();
    if let Some(remote_meta) = remote_stat
        .filter(|metadata| !(may_initialize && storage.is_initial_upload_placeholder(metadata)))
    {
        // Fast-path: when remote ETag and local revision both match the last
        // confirmed sync and there are no pending local changes, skip download
        // and Argon2id KDF decryption completely.
        if !was_dirty
            && !session.pending_upload
            && remote_meta.etag.is_some()
            && session.last_synced_etag == remote_meta.etag
            && session.last_synced_local_revision == Some(local_rev)
        {
            session.last_synced_at = Some(Timestamp::now());
            return Ok(SyncOutcome {
                action: SyncAction::UpToDate,
                format: format_version,
                merge_report: MergeReport::default(),
                remote: remote_meta,
                retries: 0,
            });
        }
        session.pending_upload = true;
    } else {
        session.pending_upload = true;
        if !may_initialize {
            return Err(SyncError::NotFound(remote_path.to_owned()));
        }
        match try_initial_upload(vault, storage, remote_path, session).await {
            Ok(outcome) => {
                session.target_registered = true;
                return Ok(outcome);
            }
            Err(SyncError::Conflict) => {}
            Err(error) => return Err(error),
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
        if guard.is_dirty() && guard.path().is_some() {
            guard.save()?;
        }
        let bytes = if let Some(path) = guard.path() {
            mykeepass_kdbx::read_vault_file(path).map_err(VaultError::from)?
        } else {
            guard.export_bytes()?
        };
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
    session.last_synced_at = Some(Timestamp::now());
    session.pending_upload = still_pending;

    Ok(SyncOutcome {
        action: SyncAction::UploadedInitial,
        format: mykeepass_merge::merged_format_version(),
        merge_report: MergeReport::default(),
        remote: new_meta,
        retries: 0,
    })
}

#[allow(clippy::too_many_lines)]
async fn run_merge_retry_loop(
    vault: &Arc<Mutex<VaultService>>,
    storage: &dyn RemoteStorage,
    remote_path: &str,
    session: &mut SyncSessionState,
    backup_store: Option<Arc<dyn BackupStore>>,
    options: SyncCycleOptions,
) -> Result<SyncOutcome, SyncError> {
    let mut cumulative = MergeReport::default();
    for attempt in 0..=options.max_conflict_retries {
        // 3a. Download remote blob (handle rare case where remote was deleted mid-sync).
        let blob = match storage.download(remote_path).await {
            Ok(blob) => blob,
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
            None => {
                return Err(SyncError::Capability(
                    "storage did not provide a revision for conditional replacement".into(),
                ));
            }
        };

        // Commit the merged encrypted private state and backup before publication.
        // A lost acknowledgement can never leave storage as the sole merged copy.
        let (upload_bytes, transport_bytes) = compute(move || {
            let transport = upload_bytes.clone();
            Ok((upload_bytes, transport))
        })
        .await?;
        let committed = commit_before_publish(
            vault,
            final_merged_db,
            upload_bytes,
            snapshot_rev,
            backup_store.clone(),
        )
        .await?;
        let Some(committed_rev) = committed else {
            continue;
        };
        accumulate_report(&mut cumulative, &final_report);
        // 3e. Conditional publication with conflict retry.
        match storage
            .upload_atomic(remote_path, transport_bytes, condition)
            .await
        {
            Ok(new_meta) => {
                let still_pending = vault.lock().await.revision() != Some(committed_rev);
                session.last_synced_etag.clone_from(&new_meta.etag);
                session.last_synced_local_revision = Some(committed_rev);
                session.last_synced_at = Some(Timestamp::now());
                session.pending_upload = still_pending;
                session.target_registered = true;

                return Ok(SyncOutcome {
                    action: SyncAction::MergedAndUploaded,
                    format: mykeepass_merge::merged_format_version(),
                    merge_report: cumulative,
                    remote: new_meta,
                    retries: attempt,
                });
            }
            Err(SyncError::Conflict) => {
                warn!(
                    path = remote_path,
                    attempt = attempt + 1,
                    max_retries = options.max_conflict_retries,
                    "Revision conflict on upload; re-fetching and re-merging"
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
    // Snapshot credentials and local database briefly under the vault mutex, then
    // release the lock before running Argon2id KDF and KDBX decryption so UI
    // queries, mutations, and lock requests are never stalled by sync crypto.
    let (crypto, local_db, rev) = vault_job(vault, move |guard| {
        if !guard.is_unlocked() {
            return Err(SyncError::VaultLocked);
        }
        let crypto = guard.crypto_context()?;
        let local_db = guard.database()?.clone();
        let rev = guard.revision().ok_or(SyncError::VaultLocked)?;
        Ok((crypto, local_db, rev))
    })
    .await?;

    let remote_db = compute(move || match crypto.decrypt_bytes(&remote_bytes) {
        Ok(db) => Ok(db),
        Err(VaultError::Kdbx(KdbxError::InvalidCredentials)) => {
            warn!(
                path = remote_path,
                "aborting sync safely: remote vault master key does not match local vault"
            );
            Err(SyncError::MasterKeyMismatch)
        }
        Err(VaultError::Locked) => Err(SyncError::VaultLocked),
        Err(err) => Err(SyncError::Vault(err)),
    })
    .await?;

    Ok((local_db, rev, remote_db))
}

async fn prepare_merged_upload(
    vault: &Arc<Mutex<VaultService>>,
    merged_db: Database,
    merged_report: MergeReport,
    remote_db: Database,
    local_rev: u64,
    merge_options: MergeOptions,
) -> Result<(Database, MergeReport, Vec<u8>, u64), SyncError> {
    // Snapshot revision, credentials, and (only if local edits arrived during
    // download/merge) the latest local database under the mutex; run re-merge
    // and Argon2id KDF encryption off-lock in `compute`.
    let (crypto, current_rev, latest_local) = vault_job(vault, move |guard| {
        if !guard.is_unlocked() {
            return Err(SyncError::VaultLocked);
        }
        let current_rev = guard.revision().ok_or(SyncError::VaultLocked)?;
        let crypto = guard.crypto_context()?;
        let latest_local = if current_rev == local_rev {
            None
        } else {
            Some(guard.database()?.clone())
        };
        Ok((crypto, current_rev, latest_local))
    })
    .await?;

    compute(move || {
        let (mut db_to_upload, report) = if let Some(latest_local) = latest_local {
            let re_merged = merge_databases_with_options(&latest_local, &remote_db, merge_options)?;
            (re_merged.database, re_merged.report)
        } else {
            (merged_db, merged_report)
        };
        let bytes = crypto.encrypt_database(&mut db_to_upload)?;
        Ok((db_to_upload, report, bytes, current_rev))
    })
    .await
}

#[allow(clippy::too_many_arguments)]
async fn commit_pull_only(
    vault: &Arc<Mutex<VaultService>>,
    mut merged_db: Database,
    report: MergeReport,
    local_needs_update: bool,
    expected_rev: u64,
    remote_meta: RemoteMetadata,
    session: &mut SyncSessionState,
    backup_store: Option<Arc<dyn BackupStore>>,
    retries: usize,
) -> Result<Option<SyncOutcome>, SyncError> {
    // When persisting a pulled remote update to disk, encrypt off-lock first so
    // the vault mutex is never held across Argon2id KDF.
    let pre_serialized = if local_needs_update {
        let maybe_crypto = vault_job(vault, move |guard| {
            if !guard.is_unlocked() {
                return Err(SyncError::VaultLocked);
            }
            if guard.revision() != Some(expected_rev) {
                return Ok(None);
            }
            if guard.path().is_some() {
                Ok(Some(guard.crypto_context()?))
            } else {
                Ok(None)
            }
        })
        .await?;

        if let Some(crypto) = maybe_crypto {
            let (db, bytes) = compute(move || {
                let bytes = crypto.encrypt_database(&mut merged_db)?;
                Ok((merged_db, bytes))
            })
            .await?;
            merged_db = db;
            Some(bytes)
        } else {
            None
        }
    } else {
        None
    };

    let committed = vault_job(vault, move |guard| {
        if !guard.is_unlocked() {
            return Err(SyncError::VaultLocked);
        }
        if guard.revision() != Some(expected_rev) {
            // Local edits happened while we were downloading; caller should re-merge!
            return Ok(None);
        }

        let (action, final_rev) = if local_needs_update {
            let rev = guard.commit_merged_database(
                merged_db,
                pre_serialized.as_deref(),
                backup_store.as_deref(),
            )?;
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
    session.last_synced_at = Some(Timestamp::now());
    session.pending_upload = false;

    Ok(Some(SyncOutcome {
        action,
        format: mykeepass_merge::merged_format_version(),
        merge_report: report,
        remote: remote_meta,
        retries,
    }))
}

async fn commit_before_publish(
    vault: &Arc<Mutex<VaultService>>,
    database: Database,
    bytes: Vec<u8>,
    expected_revision: u64,
    backup: Option<Arc<dyn BackupStore>>,
) -> Result<Option<u64>, SyncError> {
    vault_job(vault, move |guard| {
        if !guard.is_unlocked() {
            return Err(SyncError::VaultLocked);
        }
        if guard.revision() != Some(expected_revision) {
            return Ok(None);
        }
        let revision = guard.commit_merged_database(database, Some(&bytes), backup.as_deref())?;
        Ok(Some(revision))
    })
    .await
}

fn accumulate_report(total: &mut MergeReport, next: &MergeReport) {
    total.entries_added += next.entries_added;
    total.entries_updated += next.entries_updated;
    total.entries_deleted += next.entries_deleted;
    total.conflicts_preserved += next.conflicts_preserved;
    total.groups_added += next.groups_added;
    total.groups_updated += next.groups_updated;
    total.groups_deleted += next.groups_deleted;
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
            commit_before_publish(&shared, database, Vec::new(), revision, Some(backup)).await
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
    async fn stale_prepublication_commit_preserves_new_edits_and_does_not_reopen_locked_vault()
    -> TestResult {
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
        let committed =
            commit_before_publish(&vault, uploaded.clone(), Vec::new(), revision, None).await?;
        assert!(committed.is_none());
        assert!(vault.lock().await.database()?.find_entry(uuid).is_some());
        VaultWorker::new(vault.clone())
            .run(|vault| {
                vault.lock();
                Ok(())
            })
            .await?;
        assert!(matches!(
            commit_before_publish(&vault, uploaded, Vec::new(), revision, None).await,
            Err(SyncError::VaultLocked)
        ));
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
            commit_before_publish(&shared, db, Vec::new(), revision, Some(store)).await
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
        commit_before_publish(&vault, database, Vec::new(), revision, Some(backup)).await?;
        assert!(vault.lock().await.is_unlocked());
        Ok(())
    }

    struct CountingStorage {
        inner: crate::local::LocalFileStorage,
        stats: std::sync::atomic::AtomicUsize,
        downloads: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl crate::RemoteStorage for CountingStorage {
        async fn test_connection(&self) -> Result<crate::ServerCapabilities, SyncError> {
            self.inner.test_connection().await
        }
        async fn stat(&self, path: &str) -> Result<Option<RemoteMetadata>, SyncError> {
            self.stats.fetch_add(1, Ordering::SeqCst);
            self.inner.stat(path).await
        }
        async fn download(&self, path: &str) -> Result<crate::RemoteBlob, SyncError> {
            self.downloads.fetch_add(1, Ordering::SeqCst);
            self.inner.download(path).await
        }
        fn is_initial_upload_placeholder(&self, metadata: &RemoteMetadata) -> bool {
            metadata.content_length == Some(0)
        }

        async fn upload_atomic(
            &self,
            path: &str,
            bytes: Vec<u8>,
            condition: UploadCondition,
        ) -> Result<RemoteMetadata, SyncError> {
            let condition = if condition == UploadCondition::IfNoneMatchAny {
                let placeholder = self.inner.stat(path).await?.ok_or(SyncError::Conflict)?;
                if !self.is_initial_upload_placeholder(&placeholder) {
                    return Err(SyncError::Conflict);
                }
                UploadCondition::IfMatch(placeholder.etag.ok_or(SyncError::Conflict)?)
            } else {
                condition
            };
            self.inner.upload_atomic(path, bytes, condition).await
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn reserved_document_initializes_and_uses_revision_fast_path() -> TestResult {
        let dir = std::env::temp_dir().join(format!(
            "mkp-sync-fastpath-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir)?;
        let local_path = dir.join("private.kdbx");
        let remote_path = dir.join("remote.kdbx");
        let remote_str = remote_path.to_string_lossy().into_owned();
        std::fs::write(&remote_path, [])?;

        let mut svc = VaultService::new();
        svc.create_with_config(
            "FastPath",
            DatabaseConfig::fast_test_v4_1(),
            MasterCredentials::from_password("test-only"),
        );
        svc.save_as(&local_path)?;
        let vault = Arc::new(Mutex::new(svc));

        let storage = CountingStorage {
            inner: crate::local::LocalFileStorage::coordinated(),
            stats: std::sync::atomic::AtomicUsize::new(0),
            downloads: std::sync::atomic::AtomicUsize::new(0),
        };
        let mut session = SyncSessionState::default();

        // Initial upload populates the system picker's empty reservation.
        let first = sync_once(
            &vault,
            &storage,
            &remote_str,
            &mut session,
            None,
            SyncCycleOptions::default(),
        )
        .await?;
        assert_eq!(first.action, SyncAction::UploadedInitial);
        assert_eq!(storage.downloads.load(Ordering::SeqCst), 0);

        // Second sync with unchanged ETag & local revision must take stat fast-path
        let second = sync_once(
            &vault,
            &storage,
            &remote_str,
            &mut session,
            None,
            SyncCycleOptions::default(),
        )
        .await?;
        assert_eq!(second.action, SyncAction::UpToDate);
        assert_eq!(storage.stats.load(Ordering::SeqCst), 2);
        assert_eq!(
            storage.downloads.load(Ordering::SeqCst),
            0,
            "unchanged ETag + local revision must not download or decrypt"
        );

        // Local mutation invalidates local_rev -> must sync normally
        {
            let mut guard = vault.lock().await;
            let root = guard.database()?.root.uuid;
            let mut entry = Entry::new();
            entry.set_plain_field(FIELD_TITLE, "After fast path");
            guard.add_entry(root, entry)?;
        }
        let third = sync_once(
            &vault,
            &storage,
            &remote_str,
            &mut session,
            None,
            SyncCycleOptions::default(),
        )
        .await?;
        assert_eq!(third.action, SyncAction::MergedAndUploaded);
        assert_eq!(storage.downloads.load(Ordering::SeqCst), 1);
        // An already registered target becoming empty must never be reinitialized.
        std::fs::write(&remote_path, [])?;
        assert!(
            sync_once(
                &vault,
                &storage,
                &remote_str,
                &mut session,
                None,
                SyncCycleOptions::default(),
            )
            .await
            .is_err()
        );
        assert_eq!(std::fs::metadata(&remote_path)?.len(), 0);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sync_decrypt_does_not_hold_vault_mutex_during_kdf() -> TestResult {
        struct HeldCr {
            gate_active: AtomicBool,
            started: tokio::sync::mpsc::UnboundedSender<()>,
            release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
        }

        impl mykeepass_core::ChallengeResponseProvider for HeldCr {
            fn challenge_response(
                &self,
                _slot: u8,
                _challenge: &[u8],
            ) -> Result<[u8; 20], PlatformError> {
                if self.gate_active.load(Ordering::SeqCst) {
                    let _ = self.started.send(());
                    self.release
                        .lock()
                        .map_err(|e| PlatformError::Backend(e.to_string()))?
                        .recv_timeout(Duration::from_secs(10))
                        .map_err(|e| PlatformError::Backend(e.to_string()))?;
                }
                Ok([0x42u8; 20])
            }
        }

        let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let cr = Arc::new(HeldCr {
            gate_active: AtomicBool::new(false),
            started: started_tx,
            release: std::sync::Mutex::new(release_rx),
        });

        let mut svc = VaultService::new().with_challenge_response(
            Arc::clone(&cr) as Arc<dyn mykeepass_core::ChallengeResponseProvider>
        );
        svc.create_with_config(
            "OffLock",
            DatabaseConfig::fast_test_v4_1(),
            MasterCredentials::from_password("test-only").with_challenge_response_slot(1),
        );
        let remote_bytes = svc.export_bytes()?;
        let vault = Arc::new(Mutex::new(svc));

        // Arm the KDF/CR gate and start remote decryption on a background task.
        cr.gate_active.store(true, Ordering::SeqCst);
        let vault_for_sync = Arc::clone(&vault);
        let decrypt_task = tokio::spawn(async move {
            decrypt_remote_and_snapshot_local(&vault_for_sync, "remote.kdbx".into(), remote_bytes)
                .await
        });

        tokio::time::timeout(Duration::from_secs(5), started_rx.recv())
            .await?
            .ok_or("decrypt KDF/CR hook never started")?;

        // While remote KDF/decryption is blocked, the vault mutex MUST remain free for UI queries!
        assert!(
            vault.try_lock().is_ok(),
            "vault mutex must not be held while sync runs KDF/decryption"
        );

        release_tx.send(())?;
        let (_local, _rev, remote_db) = decrypt_task.await??;
        assert_eq!(remote_db.meta.database_name, "OffLock");
        Ok(())
    }
}
