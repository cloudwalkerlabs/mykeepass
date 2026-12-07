//! Integration tests for `mykeepass-sync` engine and unlocked-only background orchestrator.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use jiff::Timestamp;
use mykeepass_core::{BackupStore, LocalBackupStore, MasterCredentials, VaultService};
use mykeepass_kdbx::{DatabaseConfig, Entry, FIELD_PASSWORD, FIELD_TITLE};
use mykeepass_sync::{
    RemoteBlob, RemoteMetadata, RemoteStorage, ServerCapabilities, SyncAction, SyncConfig,
    SyncError, SyncOrchestrator, SyncStatus, UploadCondition,
};
use secrecy::SecretString;
use tokio::sync::Mutex;

struct StoredFile {
    bytes: Vec<u8>,
    etag: String,
    version: u64,
}

/// In-memory `RemoteStorage` double supporting ETag preconditions, offline toggling,
/// and deterministic 412 conflict injection.
#[derive(Default)]
struct MemoryRemote {
    files: Mutex<HashMap<String, StoredFile>>,
    offline: AtomicBool,
    fail_upload: AtomicBool,
    inject_conflicts: AtomicUsize,
    upload_count: AtomicUsize,
    stat_count: AtomicUsize,
}

impl MemoryRemote {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn set_offline(&self, offline: bool) {
        self.offline.store(offline, Ordering::SeqCst);
    }

    fn inject_next_conflicts(&self, n: usize) {
        self.inject_conflicts.store(n, Ordering::SeqCst);
    }

    fn uploads(&self) -> usize {
        self.upload_count.load(Ordering::SeqCst)
    }

    async fn put_raw(&self, path: &str, bytes: Vec<u8>) -> String {
        let mut files = self.files.lock().await;
        let next_ver = files.get(path).map_or(1, |f| f.version + 1);
        let etag = format!("\"v{next_ver}\"");
        files.insert(
            path.to_owned(),
            StoredFile {
                bytes,
                etag: etag.clone(),
                version: next_ver,
            },
        );
        etag
    }

    async fn get_bytes(&self, path: &str) -> Option<Vec<u8>> {
        self.files.lock().await.get(path).map(|f| f.bytes.clone())
    }
}

#[async_trait]
impl RemoteStorage for MemoryRemote {
    async fn test_connection(&self) -> Result<ServerCapabilities, SyncError> {
        if self.offline.load(Ordering::SeqCst) {
            return Err(SyncError::Transport("simulated offline".into()));
        }
        Ok(ServerCapabilities {
            server_info: Some("MemoryRemote/1.0".into()),
            supports_etag_concurrency: true,
            supports_atomic_move: true,
        })
    }

    async fn stat(&self, path: &str) -> Result<Option<RemoteMetadata>, SyncError> {
        self.stat_count.fetch_add(1, Ordering::SeqCst);
        if self.offline.load(Ordering::SeqCst) {
            return Err(SyncError::Transport("simulated offline".into()));
        }
        let files = self.files.lock().await;
        Ok(files.get(path).map(|f| RemoteMetadata {
            etag: Some(f.etag.clone()),
            last_modified: Some(Timestamp::now()),
            content_length: Some(u64::try_from(f.bytes.len()).unwrap_or(0)),
        }))
    }

    async fn download(&self, path: &str) -> Result<RemoteBlob, SyncError> {
        if self.offline.load(Ordering::SeqCst) {
            return Err(SyncError::Transport("simulated offline".into()));
        }
        let files = self.files.lock().await;
        let file = files
            .get(path)
            .ok_or_else(|| SyncError::NotFound(path.to_owned()))?;
        Ok(RemoteBlob {
            bytes: file.bytes.clone(),
            metadata: RemoteMetadata {
                etag: Some(file.etag.clone()),
                last_modified: Some(Timestamp::now()),
                content_length: Some(u64::try_from(file.bytes.len()).unwrap_or(0)),
            },
        })
    }

    async fn upload_atomic(
        &self,
        path: &str,
        bytes: Vec<u8>,
        condition: UploadCondition,
    ) -> Result<RemoteMetadata, SyncError> {
        if self.fail_upload.load(Ordering::SeqCst) {
            return Err(SyncError::Transport("publication interrupted".into()));
        }
        if self.offline.load(Ordering::SeqCst) {
            return Err(SyncError::Transport("simulated offline".into()));
        }
        loop {
            let cur = self.inject_conflicts.load(Ordering::SeqCst);
            if cur == 0 {
                break;
            }
            if self
                .inject_conflicts
                .compare_exchange(cur, cur - 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return Err(SyncError::Conflict);
            }
        }

        let mut files = self.files.lock().await;
        match condition {
            UploadCondition::IfNoneMatchAny => {
                if files.contains_key(path) {
                    return Err(SyncError::Conflict);
                }
            }
            UploadCondition::IfMatch(expected) => match files.get(path) {
                Some(existing) if existing.etag == expected => {}
                _ => return Err(SyncError::Conflict),
            },
            UploadCondition::Unconditional => {}
        }

        let next_ver = files.get(path).map_or(1, |f| f.version + 1);
        let etag = format!("\"v{next_ver}\"");
        let len = u64::try_from(bytes.len()).unwrap_or(0);
        files.insert(
            path.to_owned(),
            StoredFile {
                bytes,
                etag: etag.clone(),
                version: next_ver,
            },
        );
        self.upload_count.fetch_add(1, Ordering::SeqCst);

        Ok(RemoteMetadata {
            etag: Some(etag),
            last_modified: Some(Timestamp::now()),
            content_length: Some(len),
        })
    }
}

fn fast_config(path: &str) -> SyncConfig {
    SyncConfig {
        managed: None,
        remote_path: path.to_owned(),
        debounce_duration: Duration::from_millis(60),
        poll_interval: Duration::from_secs(60),
        backoff_initial: Duration::from_millis(40),
        backoff_max: Duration::from_millis(200),
        max_conflict_retries: 5,
        merge_options: mykeepass_merge::MergeOptions::default(),
    }
}

fn temp_dir(prefix: &str) -> std::path::PathBuf {
    let id = uuid::Uuid::new_v4();
    std::env::temp_dir().join(format!("mykeepass-sync-test-{prefix}-{id}"))
}

#[tokio::test]
async fn locked_vault_pauses_sync_and_unlock_triggers_initial_upload()
-> Result<(), Box<dyn std::error::Error>> {
    let vault = Arc::new(Mutex::new(VaultService::new()));
    let remote = MemoryRemote::new();

    let handle = SyncOrchestrator::spawn(
        Arc::clone(&vault),
        remote.clone(),
        None,
        fast_config("vault.kdbx"),
    );

    // Locked vault stays PausedLocked and refuses manual sync.
    let err = handle.sync_now().await;
    assert!(matches!(err, Err(SyncError::VaultLocked)));
    assert_eq!(handle.snapshot().status, SyncStatus::PausedLocked);

    // Unlock vault with an entry and notify orchestrator.
    {
        let mut guard = vault.lock().await;
        guard.create_with_config(
            "SyncVault",
            DatabaseConfig::fast_test_v4_1(),
            MasterCredentials::from_password("test-pass"),
        );
        let root_uuid = guard.database()?.root.uuid;
        let mut entry = Entry::new();
        entry.set_plain_field(FIELD_TITLE, "InitialEntry");
        guard.add_entry(root_uuid, entry)?;
    }

    handle.notify_unlocked().await;

    // Wait until status transitions to Idle with UploadedInitial outcome.
    let mut rx = handle.subscribe();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let snap = rx.borrow().clone();
            if snap.status == SyncStatus::Idle
                && snap
                    .last_outcome
                    .as_ref()
                    .is_some_and(|o| o.action == SyncAction::UploadedInitial)
            {
                break;
            }
            if rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await?;

    assert!(remote.get_bytes("vault.kdbx").await.is_some());

    // Locking pauses sync again.
    {
        vault.lock().await.lock();
    }
    handle.notify_locked().await;
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if rx.borrow().status == SyncStatus::PausedLocked {
                break;
            }
            if rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await?;

    handle.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn conflict_412_retry_merges_concurrent_edits_and_writes_pre_merge_backup()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("conflict");
    std::fs::create_dir_all(&dir)?;
    let local_path = dir.join("vault.kdbx");
    let backup_store = Arc::new(LocalBackupStore::with_default_retention(
        dir.join("backups"),
    ));
    let remote = MemoryRemote::new();

    // Seed shared base vault with 1 entry and save locally + remotely.
    let mut base_svc = VaultService::new();
    base_svc.create_with_config(
        "Shared",
        DatabaseConfig::fast_test_v4_1(),
        MasterCredentials::from_password("shared-secret"),
    );
    let root_uuid = base_svc.database()?.root.uuid;
    let mut base_entry = Entry::new();
    base_entry.set_plain_field(FIELD_TITLE, "SharedLogin");
    base_entry.set_protected_field(FIELD_PASSWORD, SecretString::from("v1-pass"));
    let shared_uuid = base_entry.uuid;
    base_svc.add_entry(root_uuid, base_entry)?;
    base_svc.save_as(&local_path)?;
    let base_bytes = std::fs::read(&local_path)?;
    remote.put_raw("shared.kdbx", base_bytes.clone()).await;

    // Device B modifies the entry and adds a remote-only entry.
    let mut device_b = VaultService::new();
    device_b.open_bytes(
        &base_bytes,
        MasterCredentials::from_password("shared-secret"),
    )?;
    device_b.update_entry(shared_uuid, |e| {
        e.set_protected_field(FIELD_PASSWORD, SecretString::from("device-b-pass"));
    })?;
    let mut b_only = Entry::new();
    b_only.set_plain_field(FIELD_TITLE, "FromDeviceB");
    let b_only_uuid = b_only.uuid;
    device_b.add_entry(root_uuid, b_only)?;
    let remote_v2 = device_b.export_bytes()?;
    remote.put_raw("shared.kdbx", remote_v2).await;

    // Device A (local) concurrently modifies the same entry + adds a local-only entry.
    let mut local_svc = VaultService::new();
    local_svc.open_file(
        &local_path,
        MasterCredentials::from_password("shared-secret"),
    )?;
    local_svc.update_entry(shared_uuid, |e| {
        e.set_protected_field(FIELD_PASSWORD, SecretString::from("device-a-pass"));
    })?;
    let mut a_only = Entry::new();
    a_only.set_plain_field(FIELD_TITLE, "FromDeviceA");
    let a_only_uuid = a_only.uuid;
    local_svc.add_entry(root_uuid, a_only)?;
    let vault_id = local_svc.database_hash_hex()?;

    // Inject two 412 conflicts before allowing upload to succeed!
    remote.inject_next_conflicts(2);

    let vault = Arc::new(Mutex::new(local_svc));
    let mut session = mykeepass_sync::SyncSessionState::default();
    let outcome = mykeepass_sync::sync_once(
        &vault,
        remote.as_ref(),
        "shared.kdbx",
        &mut session,
        Some(backup_store.clone()),
        mykeepass_sync::SyncCycleOptions::default(),
    )
    .await?;
    assert_eq!(outcome.action, SyncAction::MergedAndUploaded);
    assert_eq!(outcome.retries, 2);
    assert_eq!(outcome.merge_report.entries_added, 1);
    assert_eq!(outcome.merge_report.conflicts_preserved, 1);

    // Verify local vault has both entries AND preserved conflicting password in history!
    {
        let guard = vault.lock().await;
        let db = guard.database()?;
        assert!(db.find_entry(a_only_uuid).is_some());
        assert!(db.find_entry(b_only_uuid).is_some());
        let merged = db
            .find_entry(shared_uuid)
            .ok_or("missing shared entry after merge")?;
        let mut all_passwords: Vec<String> = merged
            .history
            .iter()
            .filter_map(|h| h.password().map(str::to_owned))
            .collect();
        if let Some(p) = merged.password() {
            all_passwords.push(p.to_owned());
        }
        assert!(all_passwords.iter().any(|p| p == "device-a-pass"));
        assert!(all_passwords.iter().any(|p| p == "device-b-pass"));
    }

    // Verify rolling pre-merge backup was written!
    let backups = backup_store.list_backups(&vault_id)?;
    assert!(!backups.is_empty(), "expected pre-merge backup snapshot");

    // Verify remote copy also decrypts with both entries present.
    let remote_final = remote
        .get_bytes("shared.kdbx")
        .await
        .ok_or("missing remote bytes")?;
    let mut verify = VaultService::new();
    verify.open_bytes(
        &remote_final,
        MasterCredentials::from_password("shared-secret"),
    )?;
    assert!(verify.database()?.find_entry(a_only_uuid).is_some());
    assert!(verify.database()?.find_entry(b_only_uuid).is_some());

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn periodic_poll_pulls_remote_changes_while_unlocked()
-> Result<(), Box<dyn std::error::Error>> {
    let remote = MemoryRemote::new();

    let mut svc = VaultService::new();
    svc.create_with_config(
        "PollVault",
        DatabaseConfig::fast_test_v4_1(),
        MasterCredentials::from_password("poll-pw"),
    );
    let root_uuid = svc.database()?.root.uuid;
    let initial_bytes = svc.export_bytes()?;
    remote.put_raw("poll.kdbx", initial_bytes.clone()).await;

    let vault = Arc::new(Mutex::new(svc));
    let mut cfg = fast_config("poll.kdbx");
    cfg.poll_interval = Duration::from_millis(80);
    let handle = SyncOrchestrator::spawn(Arc::clone(&vault), remote.clone(), None, cfg);

    // Wait for initial sync.
    let _ = handle.sync_now().await?;

    // Another device pushes a new entry to remote.
    let mut device_b = VaultService::new();
    device_b.open_bytes(&initial_bytes, MasterCredentials::from_password("poll-pw"))?;
    let mut remote_entry = Entry::new();
    remote_entry.set_plain_field(FIELD_TITLE, "AddedRemotely");
    let remote_entry_uuid = remote_entry.uuid;
    device_b.add_entry(root_uuid, remote_entry)?;
    remote.put_raw("poll.kdbx", device_b.export_bytes()?).await;

    // Periodic poll should automatically pull `remote_entry_uuid` within a few hundred ms.
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if vault
                .lock()
                .await
                .database()
                .is_ok_and(|db| db.find_entry(remote_entry_uuid).is_some())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await?;

    handle.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn debounced_local_edits_coalesce_and_offline_queue_recovers_via_backoff()
-> Result<(), Box<dyn std::error::Error>> {
    let remote = MemoryRemote::new();
    let mut svc = VaultService::new();
    svc.create_with_config(
        "Debounced",
        DatabaseConfig::fast_test_v4_1(),
        MasterCredentials::from_password("pw"),
    );
    let root_uuid = svc.database()?.root.uuid;
    let vault = Arc::new(Mutex::new(svc));

    let handle = SyncOrchestrator::spawn(
        Arc::clone(&vault),
        remote.clone(),
        None,
        fast_config("debounced.kdbx"),
    );

    // Wait for initial sync to finish.
    let _ = handle.sync_now().await?;
    let uploads_after_init = remote.uploads();
    let mut rx = handle.subscribe();

    // Perform 3 rapid edits within the 60ms debounce window -> should coalesce into 1 upload!
    for i in 0..3 {
        let mut guard = vault.lock().await;
        let mut e = Entry::new();
        e.set_plain_field(FIELD_TITLE, format!("Burst-{i}"));
        guard.add_entry(root_uuid, e)?;
        drop(guard);
        handle.notify_local_change().await;
    }

    tokio::time::timeout(
        Duration::from_secs(3),
        rx.wait_for(|snapshot| {
            snapshot.status == SyncStatus::Idle
                && !snapshot.pending_local_changes
                && remote.uploads() > uploads_after_init
        }),
    )
    .await??;
    assert_eq!(remote.uploads(), uploads_after_init + 1);

    // Now simulate going offline and making a local edit -> queues edit + enters OfflineBackoff.
    remote.set_offline(true);
    let offline_uuid = {
        let mut guard = vault.lock().await;
        let mut e = Entry::new();
        e.set_plain_field(FIELD_TITLE, "OfflineQueuedEntry");
        guard.add_entry(root_uuid, e)?
    };
    handle.notify_local_change().await;

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let snap = rx.borrow().clone();
            if snap.status == SyncStatus::OfflineBackoff && snap.consecutive_failures >= 1 {
                break;
            }
            if rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await?;

    // Bring remote back online -> exponential backoff timer automatically syncs queued entry!
    remote.set_offline(false);
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let snap = rx.borrow().clone();
            if snap.status == SyncStatus::Idle && !snap.pending_local_changes {
                break;
            }
            if rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await?;

    let remote_bytes = remote
        .get_bytes("debounced.kdbx")
        .await
        .ok_or("missing remote bytes after recovery")?;
    let mut verify = VaultService::new();
    verify.open_bytes(&remote_bytes, MasterCredentials::from_password("pw"))?;
    assert!(verify.database()?.find_entry(offline_uuid).is_some());

    handle.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn master_key_mismatch_aborts_safely_and_preserves_local_vault()
-> Result<(), Box<dyn std::error::Error>> {
    let remote = MemoryRemote::new();

    // Remote vault encrypted with password A.
    let mut remote_svc = VaultService::new();
    remote_svc.create_with_config(
        "RemoteVault",
        DatabaseConfig::fast_test_v4_1(),
        MasterCredentials::from_password("remote-master-password"),
    );
    remote
        .put_raw("mismatch.kdbx", remote_svc.export_bytes()?)
        .await;

    // Local vault encrypted with password B and holding a precious entry.
    let mut local_svc = VaultService::new();
    local_svc.create_with_config(
        "LocalVault",
        DatabaseConfig::fast_test_v4_1(),
        MasterCredentials::from_password("local-different-password"),
    );
    let root_uuid = local_svc.database()?.root.uuid;
    let mut precious = Entry::new();
    precious.set_plain_field(FIELD_TITLE, "DoNotLoseMe");
    let precious_uuid = precious.uuid;
    local_svc.add_entry(root_uuid, precious)?;

    let vault = Arc::new(Mutex::new(local_svc));
    let handle = SyncOrchestrator::spawn(
        Arc::clone(&vault),
        remote.clone(),
        None,
        fast_config("mismatch.kdbx"),
    );

    let err = handle.sync_now().await;
    assert!(matches!(err, Err(SyncError::MasterKeyMismatch)));
    assert_eq!(handle.snapshot().status, SyncStatus::MasterKeyMismatch);

    // Local vault must remain completely intact!
    {
        let guard = vault.lock().await;
        assert!(guard.database()?.find_entry(precious_uuid).is_some());
        assert_eq!(guard.database()?.meta.database_name, "LocalVault");
    }

    handle.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn failed_publication_preserves_merged_private_copy_across_restart()
-> Result<(), Box<dyn std::error::Error>> {
    use mykeepass_core::managed::{ManagedVaultStore, StorageBinding};
    use mykeepass_sync::{SyncCycleOptions, SyncSessionState, managed::ManagedSync};
    let dir = temp_dir("durable-publication");
    let store = ManagedVaultStore::open(dir.join("managed"))?;
    let mut record = store.allocate(
        "Durable".into(),
        StorageBinding::LocalFile(dir.join("external.kdbx")),
    )?;
    let path = store.working_path(&record.id)?;
    let mut local = VaultService::new();
    local.create_with_config(
        "Durable",
        DatabaseConfig::fast_test_v4_1(),
        MasterCredentials::from_password("test"),
    );
    local.save_as(&path)?;
    record.initial_publication = false;
    store.save(&record)?;
    let remote = MemoryRemote::new();
    let mut external = VaultService::new();
    external.open_file(&path, MasterCredentials::from_password("test"))?;
    let root = external.database()?.root.uuid;
    let mut entry = Entry::new();
    entry.set_plain_field(FIELD_TITLE, "External change");
    let remote_id = external.add_entry(root, entry)?;
    remote.put_raw("vault.kdbx", external.export_bytes()?).await;
    let mut entry = Entry::new();
    entry.set_plain_field(FIELD_TITLE, "Offline change");
    let local_id = local.add_entry(root, entry)?;
    let vault = Arc::new(Mutex::new(local));
    let managed = ManagedSync {
        store: store.clone(),
        record,
    };
    remote.fail_upload.store(true, Ordering::SeqCst);
    assert!(
        managed
            .reconcile(
                &vault,
                remote.as_ref(),
                "vault.kdbx",
                &mut SyncSessionState::default(),
                None,
                SyncCycleOptions::default()
            )
            .await
            .is_err()
    );
    vault.lock().await.lock();
    let mut reopened = VaultService::new();
    reopened.open_file(&path, MasterCredentials::from_password("test"))?;
    assert!(reopened.database()?.find_entry(local_id).is_some());
    assert!(reopened.database()?.find_entry(remote_id).is_some());
    let record = store.list()?.remove(0);
    assert!(store.pending(&record)?);
    remote.fail_upload.store(false, Ordering::SeqCst);
    let managed = ManagedSync {
        store: store.clone(),
        record,
    };
    let vault = Arc::new(Mutex::new(reopened));
    managed
        .reconcile(
            &vault,
            remote.as_ref(),
            "vault.kdbx",
            &mut SyncSessionState::default(),
            None,
            SyncCycleOptions::default(),
        )
        .await?;
    let record = store.list()?.remove(0);
    assert!(!store.pending(&record)?);
    remote.files.lock().await.clear();
    let mut session = SyncSessionState::default();
    assert!(matches!(
        ManagedSync {
            store: store.clone(),
            record
        }
        .reconcile(
            &vault,
            remote.as_ref(),
            "vault.kdbx",
            &mut session,
            None,
            SyncCycleOptions::default()
        )
        .await,
        Err(SyncError::NotFound(_))
    ));
    assert!(remote.files.lock().await.is_empty());
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

#[tokio::test]
async fn local_provider_uses_lossless_merge_and_preserves_missing_target()
-> Result<(), Box<dyn std::error::Error>> {
    use mykeepass_sync::{SyncCycleOptions, SyncSessionState, local::LocalFileStorage, sync_once};
    let dir = temp_dir("local-merge");
    std::fs::create_dir_all(&dir)?;
    let private = dir.join("private.kdbx");
    let target = dir.join("target.kdbx");
    let mut local = VaultService::new();
    local.create_with_config(
        "Shared",
        DatabaseConfig::fast_test_v4_1(),
        MasterCredentials::from_password("test"),
    );
    let root = local.database()?.root.uuid;
    let entry = Entry::new();
    let id = local.add_entry(root, entry)?;
    local.save_as(&private)?;
    std::fs::copy(&private, &target)?;
    let mut external = VaultService::new();
    external.open_file(&target, MasterCredentials::from_password("test"))?;
    external.update_entry(id, |entry| entry.set_plain_field(FIELD_TITLE, "External"))?;
    external.attach_file(id, "remote.txt", b"remote attachment".to_vec(), true)?;
    let mut external_db = external.database()?.clone();
    external_db
        .find_entry_mut(id)
        .ok_or("missing entry")?
        .times
        .last_modification_time = Some((Timestamp::now() + Duration::from_secs(2)).into());
    let bytes = external.encrypt_with_active_credentials(&mut external_db)?;
    mykeepass_kdbx::atomic_write(&target, &bytes)?;
    let mut entry = Entry::new();
    entry.set_plain_field(FIELD_TITLE, "Offline");
    let offline = local.add_entry(root, entry)?;
    let vault = Arc::new(Mutex::new(local));
    let provider = LocalFileStorage::coordinated();
    let mut session = SyncSessionState {
        target_registered: true,
        ..SyncSessionState::default()
    };
    sync_once(
        &vault,
        &provider,
        &target.display().to_string(),
        &mut session,
        None,
        SyncCycleOptions::default(),
    )
    .await?;
    external.open_file(&target, MasterCredentials::from_password("test"))?;
    assert!(external.database()?.find_entry(offline).is_some());
    assert_eq!(
        external.read_attachment(id, "remote.txt")?.data.as_slice(),
        b"remote attachment"
    );
    assert_eq!(
        vault
            .lock()
            .await
            .database()?
            .find_entry(id)
            .and_then(Entry::title),
        Some("External")
    );
    std::fs::remove_file(&target)?;
    assert!(matches!(
        sync_once(
            &vault,
            &provider,
            &target.display().to_string(),
            &mut session,
            None,
            SyncCycleOptions::default()
        )
        .await,
        Err(SyncError::NotFound(_))
    ));
    assert!(!target.exists());
    std::fs::remove_dir_all(dir)?;
    Ok(())
}
