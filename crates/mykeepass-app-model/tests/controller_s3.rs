//! S3 managed storage, clipboard, biometrics, and settings parity tests.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mykeepass_app_config::{
    AppConfig, AppPaths, ThemePreference, WebDavAuthKind, WebDavSyncSettings,
};
use mykeepass_app_model::{
    AppCommand, AppController, AppEvent, AutoSyncConfig, ClipboardPort, ControllerConfig,
    EntryDraftInput, ManagedVaultTarget, MemoryClipboardPort, PickedBytes, StorageDestination,
    SyncStatusKind,
};
use mykeepass_core::{BiometricGate, PlatformError, SecretStore};
use secrecy::SecretString;
use tokio::sync::mpsc::UnboundedReceiver;
use zeroize::Zeroizing;

#[derive(Default)]
struct MemorySecretStore {
    map: Mutex<HashMap<String, Vec<u8>>>,
    deletion_gate: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    deleted: tokio::sync::Notify,
}

impl SecretStore for MemorySecretStore {
    fn get_secret(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> {
        let guard = self
            .map
            .lock()
            .map_err(|_| PlatformError::Unavailable("lock poisoned".into()))?;
        Ok(guard.get(key).cloned().map(Zeroizing::new))
    }

    fn set_secret(&self, key: &str, value: &[u8]) -> Result<(), PlatformError> {
        let mut guard = self
            .map
            .lock()
            .map_err(|_| PlatformError::Unavailable("lock poisoned".into()))?;
        guard.insert(key.to_owned(), value.to_vec());
        Ok(())
    }

    fn delete_secret(&self, key: &str) -> Result<(), PlatformError> {
        let mut guard = self
            .map
            .lock()
            .map_err(|_| PlatformError::Unavailable("lock poisoned".into()))?;
        if let Some(gate) = self
            .deletion_gate
            .lock()
            .ok()
            .and_then(|mut gate| gate.take())
        {
            gate.recv_timeout(Duration::from_secs(10))
                .map_err(|_| PlatformError::Unavailable("deletion stalled".into()))?;
        }
        guard.remove(key);
        self.deleted.notify_one();
        Ok(())
    }
}

#[derive(Default)]
struct FakeSealedStore {
    inner: MemorySecretStore,
    cancelled: AtomicBool,
}

impl SecretStore for FakeSealedStore {
    fn get_secret(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(PlatformError::Cancelled);
        }
        self.inner.get_secret(key)
    }

    fn contains_secret(&self, key: &str) -> Result<bool, PlatformError> {
        Ok(self.inner.get_secret(key)?.is_some())
    }

    fn set_secret(&self, key: &str, value: &[u8]) -> Result<(), PlatformError> {
        self.inner.set_secret(key, value)
    }

    fn delete_secret(&self, key: &str) -> Result<(), PlatformError> {
        self.inner.delete_secret(key)
    }
}

struct FakeBiometrics {
    available: bool,
    allow_verify: bool,
}

impl BiometricGate for FakeBiometrics {
    fn is_available(&self) -> bool {
        self.available
    }

    fn verify(&self, _reason: &str) -> Result<(), PlatformError> {
        if self.allow_verify {
            Ok(())
        } else {
            Err(PlatformError::Cancelled)
        }
    }
}

/// Fault-injecting clipboard wrapper to verify clear-failure ownership retention & retry.
struct FaultyClearClipboard {
    inner: MemoryClipboardPort,
    fail_clear: AtomicBool,
}

impl FaultyClearClipboard {
    fn new() -> Self {
        Self {
            inner: MemoryClipboardPort::default(),
            fail_clear: AtomicBool::new(true),
        }
    }
}

impl ClipboardPort for FaultyClearClipboard {
    fn write_secret(&self, secret: &SecretString) -> Result<(), String> {
        self.inner.write_secret(secret)
    }

    fn read_text_sha256(&self) -> Result<Option<[u8; 32]>, String> {
        self.inner.read_text_sha256()
    }

    fn clear(&self) -> Result<(), String> {
        if self.fail_clear.load(Ordering::Acquire) {
            Err("simulated X11 clipboard clear failure".into())
        } else {
            self.inner.clear()
        }
    }
}

async fn recv_timeout(rx: &mut UnboundedReceiver<AppEvent>) -> Result<AppEvent, String> {
    tokio::time::timeout(Duration::from_secs(15), rx.recv())
        .await
        .map_err(|_| "Timed out waiting for AppEvent".to_owned())?
        .ok_or_else(|| "AppEvent channel closed".to_owned())
}

#[test]
fn anonymous_webdav_leaves_the_secret_store_untouched() -> Result<(), Box<dyn std::error::Error>> {
    let settings = WebDavSyncSettings {
        base_url: "https://vault.example.invalid/".into(),
        auth_kind: WebDavAuthKind::None,
        ..WebDavSyncSettings::default()
    };
    let credential_key = settings.credential_key.clone();
    let binding = mykeepass_app_model::build_storage_binding(StorageDestination::WebDav(settings))?;
    let secrets = MemorySecretStore::default();
    let (_, resource) = mykeepass_app_model::provider::prepare_storage_provider(
        &binding,
        &secrets,
        &SecretString::default(),
        None,
    )?;
    assert_eq!(resource, "vault.kdbx");
    assert!(!secrets.contains_secret(&credential_key)?);
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn managed_sync_change_storage_and_unsynced_removal_warning()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let paths = AppPaths::from_data_dir(dir.path().join("data"));
    let vault_a = dir.path().join("storage-a.kdbx");
    let vault_b = dir.path().join("storage-b.kdbx");
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::default());

    let mut cfg = ControllerConfig::new(paths, secrets);
    cfg.use_fast_test_kdf = true;
    cfg.auto_sync.enabled = false;
    let (controller, mut rx) = AppController::with_channel(cfg)?;

    controller.submit(AppCommand::CreateManagedVault {
        name: "StorageTest".into(),
        destination: StorageDestination::LocalFile(vault_a.clone()),
        password: SecretString::from("sync-pw-1".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::from(String::new()),
    });
    let (vault_id, root_uuid) = match recv_timeout(&mut rx).await? {
        AppEvent::VaultOpened {
            result: Ok(summary),
            ..
        } => (summary.vault_id, summary.workspace.groups[0].uuid),
        other => return Err(format!("Unexpected open: {other:?}").into()),
    };

    // Add an entry locally (makes private copy ahead of external storage).
    controller.submit(AppCommand::SaveEntry(EntryDraftInput {
        editing_uuid: None,
        group_uuid: root_uuid,
        title: "Synced Secret".into(),
        username: "sync-user".into(),
        password: SecretString::from("p@ss".to_owned()),
        url: String::new(),
        tags: String::new(),
        notes: String::new(),
        custom_fields: Vec::new(),
    }));
    match recv_timeout(&mut rx).await? {
        AppEvent::MutationApplied { .. } => {}
        other => return Err(format!("Unexpected mutation: {other:?}").into()),
    }

    // Attempt to remove without `force_unsynced` MUST warn and refuse!
    controller.submit(AppCommand::RemoveRegisteredVault {
        vault_id: vault_id.clone(),
        force_unsynced: false,
    });
    match recv_timeout(&mut rx).await? {
        AppEvent::VaultRemoved {
            result: Err(warning),
            ..
        } => {
            assert!(
                warning.contains("unsynced private changes"),
                "got: {warning}"
            );
        }
        other => return Err(format!("Expected unsynced warning, got {other:?}").into()),
    }

    // SyncNow emits live SyncStatusChanged(Syncing) progress before publishing to vault_a.
    controller.submit(AppCommand::SyncNow {
        webdav_secret: SecretString::from(String::new()),
    });
    let mut saw_syncing = false;
    loop {
        match recv_timeout(&mut rx).await? {
            AppEvent::SyncStatusChanged { status, .. } => {
                assert_eq!(status.kind, mykeepass_app_model::SyncStatusKind::Syncing);
                saw_syncing = true;
            }
            AppEvent::StorageSynced {
                sync_status,
                result: Ok((_, page)),
                ..
            } => {
                assert!(saw_syncing, "SyncNow must report live Syncing status");
                assert_eq!(
                    sync_status.kind,
                    mykeepass_app_model::SyncStatusKind::Synced
                );
                assert_eq!(page.total_entry_count, 1);
                break;
            }
            other => return Err(format!("Unexpected sync result: {other:?}").into()),
        }
    }

    // ChangeStorageBinding reconciles and publishes to vault_b BEFORE switching!
    controller.submit(AppCommand::ChangeStorageBinding {
        destination: StorageDestination::LocalFile(vault_b.clone()),
        webdav_secret: SecretString::from(String::new()),
    });
    let mut saw_switching_sync = false;
    loop {
        match recv_timeout(&mut rx).await? {
            AppEvent::SyncStatusChanged { status, .. } => {
                assert_eq!(status.kind, mykeepass_app_model::SyncStatusKind::Syncing);
                saw_switching_sync = true;
            }
            AppEvent::StorageChanged {
                result: Ok((label, _, page)),
                ..
            } => {
                assert!(saw_switching_sync);
                assert_eq!(label, "Local file");
                assert_eq!(page.total_entry_count, 1);
                assert!(vault_b.is_file());
                break;
            }
            other => return Err(format!("Unexpected change storage result: {other:?}").into()),
        }
    }

    // Cross-provider switching (LocalFile -> WebDAV) MUST be rejected!
    let dav = WebDavSyncSettings {
        base_url: "https://dav.example.invalid/files".into(),
        remote_path: "vault.kdbx".into(),
        ..WebDavSyncSettings::default()
    };
    controller.submit(AppCommand::ChangeStorageBinding {
        destination: StorageDestination::WebDav(dav),
        webdav_secret: SecretString::from("pw".to_owned()),
    });
    match recv_timeout(&mut rx).await? {
        AppEvent::StorageChanged {
            storage: None,
            result: Err(err),
            ..
        } => {
            assert!(
                err.contains("Cannot switch storage provider type"),
                "expected cross-provider rejection, got: {err}"
            );
        }
        other => return Err(format!("Expected cross-provider rejection, got {other:?}").into()),
    }

    // Lock and remove the synced vault — succeeds without force and preserves BOTH user files!
    controller.submit(AppCommand::LockVault);
    let _ = recv_timeout(&mut rx).await?;

    controller.submit(AppCommand::RemoveRegisteredVault {
        vault_id: vault_id.clone(),
        force_unsynced: false,
    });
    match recv_timeout(&mut rx).await? {
        AppEvent::VaultRemoved {
            result: Ok(removed_id),
            ..
        } => {
            assert_eq!(removed_id, vault_id);
        }
        other => return Err(format!("Unexpected removal result: {other:?}").into()),
    }
    assert!(vault_a.is_file(), "User storage A must never be deleted");
    assert!(vault_b.is_file(), "User storage B must never be deleted");

    Ok(())
}

#[tokio::test]
async fn clipboard_ownership_expiry_external_overwrite_and_clear_retry()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let paths = AppPaths::from_data_dir(dir.path().join("data"));
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::default());

    // 1. External clipboard content is preserved on clear.
    let mem_clip = Arc::new(MemoryClipboardPort::default());
    let mut cfg = ControllerConfig::new(paths.clone(), Arc::clone(&secrets));
    cfg.clipboard = Some(Arc::clone(&mem_clip) as Arc<dyn ClipboardPort>);
    let (controller, mut rx) = AppController::with_channel(cfg)?;

    controller.submit(AppCommand::CopyToClipboard {
        label: "Password".into(),
        secret: SecretString::from("my-secret-pw".to_owned()),
        ttl_secs: 60,
    });
    match recv_timeout(&mut rx).await? {
        AppEvent::ClipboardUpdated { status } => {
            assert!(status.owned);
            assert_eq!(status.label, "Password");
            assert_eq!(mem_clip.current().as_deref(), Some("my-secret-pw"));
        }
        other => return Err(format!("Unexpected copy event: {other:?}").into()),
    }

    // Simulate user copying something else; ClearClipboard must NOT erase user's content!
    mem_clip.set_external("user's own clipboard text");
    controller.submit(AppCommand::ClearClipboard);
    match recv_timeout(&mut rx).await? {
        AppEvent::ClipboardUpdated { status } => {
            assert!(!status.owned);
            assert_eq!(
                mem_clip.current().as_deref(),
                Some("user's own clipboard text")
            );
        }
        other => return Err(format!("Unexpected clear event: {other:?}").into()),
    }

    // 2. Clear failure preserves ownership for retry, then retry succeeds!
    let faulty = Arc::new(FaultyClearClipboard::new());
    let mut cfg2 = ControllerConfig::new(paths, secrets);
    cfg2.clipboard = Some(Arc::clone(&faulty) as Arc<dyn ClipboardPort>);
    let (ctrl2, mut rx2) = AppController::with_channel(cfg2)?;

    ctrl2.submit(AppCommand::CopyToClipboard {
        label: "Password".into(),
        secret: SecretString::from("retry-secret".to_owned()),
        ttl_secs: 60,
    });
    let _ = recv_timeout(&mut rx2).await?;

    ctrl2.submit(AppCommand::LockVault);
    match recv_timeout(&mut rx2).await? {
        AppEvent::ClipboardUpdated { status } => {
            assert!(status.owned, "Ownership must survive clear failure");
            assert!(status.error.is_some());
        }
        other => return Err(format!("Expected clear failure status: {other:?}").into()),
    }

    assert!(matches!(
        recv_timeout(&mut rx2).await?,
        AppEvent::VaultLocked { result: Err(_), .. }
    ));
    faulty.fail_clear.store(false, Ordering::Release);
    ctrl2.submit(AppCommand::LockVault);
    match recv_timeout(&mut rx2).await? {
        AppEvent::ClipboardUpdated { status } => {
            assert!(!status.owned);
            assert!(status.error.is_none());
            assert_eq!(faulty.inner.current(), None);
        }
        other => return Err(format!("Expected retry clear success: {other:?}").into()),
    }
    assert!(matches!(
        recv_timeout(&mut rx2).await?,
        AppEvent::VaultLocked { result: Ok(_), .. }
    ));

    Ok(())
}

#[tokio::test]
async fn lock_revokes_access_and_retries_a_failed_save() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let paths = AppPaths::from_data_dir(dir.path().join("data"));
    let mut cfg = ControllerConfig::new(paths, Arc::new(MemorySecretStore::default()));
    cfg.use_fast_test_kdf = true;
    cfg.auto_sync.enabled = false;
    let (controller, mut rx) = AppController::with_channel(cfg)?;
    controller.submit(AppCommand::CreateManagedVault {
        name: "Lock retry".into(),
        destination: StorageDestination::LocalFile(dir.path().join("external.kdbx")),
        password: SecretString::from("disposable"),
        keyfile: None,
        webdav_secret: SecretString::from(""),
    });
    assert!(matches!(
        recv_timeout(&mut rx).await?,
        AppEvent::VaultOpened { result: Ok(_), .. }
    ));
    let active = controller.active_vault().ok_or("missing active vault")?;
    let mut vault = active.lock().await;
    let private = vault.path().ok_or("missing working copy")?.to_path_buf();
    let backup = private.with_file_name("pre-failure.kdbx");
    let root = vault.database()?.root.uuid;
    let mut entry = mykeepass_kdbx::Entry::new();
    entry.set_plain_field(mykeepass_kdbx::FIELD_TITLE, "Must survive retry");
    let id = vault.add_entry(root, entry)?;
    std::fs::rename(&private, &backup)?;
    std::fs::create_dir(&private)?;

    controller.submit(AppCommand::LockVault);
    assert!(controller.active_vault().is_none());
    assert!(
        rx.try_recv().is_err(),
        "lock must wait for the admitted vault worker"
    );
    drop(vault);
    assert!(matches!(
        recv_timeout(&mut rx).await?,
        AppEvent::VaultLocked { result: Err(_), .. }
    ));

    std::fs::remove_dir(&private)?;
    std::fs::rename(backup, &private)?;
    controller.submit(AppCommand::LockVault);
    assert!(matches!(
        recv_timeout(&mut rx).await?,
        AppEvent::VaultLocked { result: Ok(_), .. }
    ));
    assert!(!active.lock().await.is_unlocked());
    let mut reopened = mykeepass_core::VaultService::new();
    reopened.open_file(
        private,
        mykeepass_core::MasterCredentials::from_password("disposable"),
    )?;
    assert!(reopened.database()?.find_entry(id).is_some());
    Ok(())
}

#[tokio::test]
async fn biometrics_enroll_revoke_and_settings_persistence()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let paths = AppPaths::from_data_dir(dir.path().join("data"));
    let vault_file = dir.path().join("bio.kdbx");
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::default());

    let mut cfg = ControllerConfig::new(paths, secrets);
    cfg.use_fast_test_kdf = true;
    cfg.biometrics = Some(Arc::new(FakeBiometrics {
        available: true,
        allow_verify: true,
    }));
    let (controller, mut rx) = AppController::with_channel(cfg)?;

    controller.submit(AppCommand::CreateManagedVault {
        name: "BioVault".into(),
        destination: StorageDestination::LocalFile(vault_file),
        password: SecretString::from("bio-pw".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::from(String::new()),
    });
    let _ = recv_timeout(&mut rx).await?;

    controller.submit(AppCommand::CheckBiometricStatus);
    match recv_timeout(&mut rx).await? {
        AppEvent::BiometricStatusUpdated {
            result: Ok(status), ..
        } => {
            assert!(status.available);
            assert!(!status.enrolled);
        }
        other => return Err(format!("Unexpected bio status: {other:?}").into()),
    }

    controller.submit(AppCommand::EnrollBiometric {
        password: SecretString::from("bio-pw".to_owned()),
    });
    match recv_timeout(&mut rx).await? {
        AppEvent::BiometricStatusUpdated {
            result: Ok(status), ..
        } => {
            assert!(status.enrolled);
        }
        other => return Err(format!("Unexpected bio enroll: {other:?}").into()),
    }

    controller.submit(AppCommand::RevokeBiometric);
    match recv_timeout(&mut rx).await? {
        AppEvent::BiometricStatusUpdated {
            result: Ok(status), ..
        } => {
            assert!(!status.enrolled);
        }
        other => return Err(format!("Unexpected bio revoke: {other:?}").into()),
    }

    // Settings persistence round-trip
    let updated = AppConfig {
        theme: ThemePreference::Dark,
        clipboard_clear_seconds: 45,
        auto_lock_minutes: 10,
        ..AppConfig::default()
    };
    controller.submit(AppCommand::SaveSettings(updated));
    match recv_timeout(&mut rx).await? {
        AppEvent::SettingsSaved {
            result: Ok(saved), ..
        } => {
            assert_eq!(saved.theme, ThemePreference::Dark);
            assert_eq!(saved.clipboard_clear_seconds, 45);
        }
        other => return Err(format!("Unexpected settings save: {other:?}").into()),
    }

    controller.submit(AppCommand::LoadSettings);
    match recv_timeout(&mut rx).await? {
        AppEvent::SettingsLoaded {
            result: Ok(loaded), ..
        } => {
            assert_eq!(loaded.theme, ThemePreference::Dark);
            assert_eq!(loaded.clipboard_clear_seconds, 45);
            assert_eq!(loaded.auto_lock_minutes, 10);
        }
        other => return Err(format!("Unexpected settings load: {other:?}").into()),
    }

    Ok(())
}

#[tokio::test]
async fn scoped_keyfile_unlocks_keepassxc_fixture_and_blocks_biometric_enrollment()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let vault = dir.path().join("keyfile.kdbx");
    std::fs::write(
        &vault,
        include_bytes!("../../../tests/fixtures/keepassxc-v41-keyfile.kdbx"),
    )?;
    let mut config = ControllerConfig::new(
        AppPaths::from_data_dir(dir.path().join("data")),
        Arc::new(MemorySecretStore::default()),
    );
    config.biometrics = Some(Arc::new(FakeBiometrics {
        available: true,
        allow_verify: false,
    }));
    let sealed = Arc::new(FakeSealedStore::default());
    config.biometric_secrets = Some(sealed.clone());
    let (controller, mut rx) = AppController::with_channel(config)?;
    controller.submit(AppCommand::OpenScopedVault {
        target: ManagedVaultTarget::OpenExternal {
            destination: StorageDestination::LocalFile(vault),
        },
        password: SecretString::from("keyfile-pass-42"),
        keyfile: Some(Arc::new(PickedBytes {
            display_name: "fixture.keyx".into(),
            bytes: Zeroizing::new(
                include_bytes!("../../../tests/fixtures/keepassxc-v41.keyx").to_vec(),
            ),
        })),
        webdav_secret: SecretString::default(),
    });
    let AppEvent::VaultOpened {
        result: Ok(opened), ..
    } = recv_timeout(&mut rx).await?
    else {
        return Err("Expected KeePassXC fixture to unlock with a scoped keyfile".into());
    };

    assert_eq!(opened.sync_status.kind, SyncStatusKind::Synced);
    controller.submit(AppCommand::EnrollVerifiedBiometric);
    assert!(matches!(
        recv_timeout(&mut rx).await?,
        AppEvent::BiometricStatusUpdated { result: Err(error), .. } if error.contains("password-only")
    ));
    assert!(!sealed.contains_secret(&format!("quick-unlock:{}", opened.vault_id))?);
    Ok(())
}

#[tokio::test]
async fn sealed_quick_unlock_uses_the_verified_password_and_falls_back_after_cancellation()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let keys = Arc::new(MemorySecretStore::default());
    let mut config = ControllerConfig::new(
        AppPaths::from_data_dir(dir.path().join("data")),
        keys.clone(),
    );
    config.biometrics = Some(Arc::new(FakeBiometrics {
        available: true,
        allow_verify: false,
    }));
    let sealed = Arc::new(FakeSealedStore::default());
    config.biometric_secrets = Some(sealed.clone());
    config.use_fast_test_kdf = true;
    let (controller, mut rx) = AppController::with_channel(config)?;
    controller.submit(AppCommand::CreateManagedVault {
        name: "Sealed".into(),
        destination: StorageDestination::LocalFile(dir.path().join("vault.kdbx")),
        password: SecretString::from("fixture-password"),
        keyfile: None,
        webdav_secret: SecretString::default(),
    });
    let AppEvent::VaultOpened {
        result: Ok(opened), ..
    } = recv_timeout(&mut rx).await?
    else {
        return Err("Expected the vault to open".into());
    };
    let vault_id = opened.vault_id;

    controller.submit(AppCommand::EnrollVerifiedBiometric);
    assert!(matches!(recv_timeout(&mut rx).await?,
        AppEvent::BiometricStatusUpdated { result: Ok(status), .. } if status.enrolled
    ));
    controller.submit(AppCommand::LockVault);
    while !matches!(recv_timeout(&mut rx).await?, AppEvent::VaultLocked { .. }) {}

    controller.submit(AppCommand::CheckRegisteredBiometrics {
        vault_id: vault_id.clone(),
    });
    assert!(matches!(recv_timeout(&mut rx).await?,
        AppEvent::BiometricStatusUpdated { result: Ok(status), .. } if status.enrolled
    ));
    controller.set_os_session_unlocked(true);
    sealed.cancelled.store(true, Ordering::Release);
    controller.submit(AppCommand::UnlockWithBiometric {
        vault_id: vault_id.clone(),
    });
    assert!(matches!(recv_timeout(&mut rx).await?,
        AppEvent::VaultOpened { result: Err(error), .. } if error.contains("master password")
    ));
    assert!(controller.active_vault().is_none());

    assert!(!controller.has_session_key(&vault_id));
    sealed.cancelled.store(false, Ordering::Release);
    controller.submit(AppCommand::UnlockWithBiometric {
        vault_id: vault_id.clone(),
    });
    assert!(matches!(
        recv_timeout(&mut rx).await?,
        AppEvent::VaultOpened { result: Ok(_), .. }
    ));

    // An idle lock preserves the session key even if a new OS prompt would fail.
    sealed.cancelled.store(true, Ordering::Release);
    controller.submit(AppCommand::IdleLockVault);
    assert!(matches!(
        recv_timeout(&mut rx).await?,
        AppEvent::VaultLocked { result: Ok(_), .. }
    ));
    assert!(controller.has_session_key(&vault_id));
    controller.submit(AppCommand::UnlockWithSessionKey {
        vault_id: vault_id.clone(),
    });
    assert!(matches!(
        recv_timeout(&mut rx).await?,
        AppEvent::VaultOpened { result: Ok(_), .. }
    ));

    // Losing the keyring share must stop repeated automatic unlock attempts.
    controller.submit(AppCommand::IdleLockVault);
    assert!(matches!(
        recv_timeout(&mut rx).await?,
        AppEvent::VaultLocked { result: Ok(_), .. }
    ));
    keys.delete_secret(&format!("session-master-key:{vault_id}"))?;
    controller.submit(AppCommand::UnlockWithSessionKey {
        vault_id: vault_id.clone(),
    });
    assert!(matches!(
        recv_timeout(&mut rx).await?,
        AppEvent::VaultOpened { result: Err(_), .. }
    ));
    assert!(!controller.has_session_key(&vault_id));
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn background_auto_sync_handles_local_edits_and_external_file_changes()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let paths = AppPaths::from_data_dir(dir.path().join("data"));
    let vault_file = dir.path().join("auto-sync.kdbx");
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::default());

    let mut cfg = ControllerConfig::new(paths, secrets);
    cfg.use_fast_test_kdf = true;
    cfg.auto_sync = AutoSyncConfig {
        enabled: true,
        initial_delay: Duration::from_secs(60),
        debounce_duration: Duration::from_millis(80),
        poll_interval: Duration::from_secs(60),
        local_watch_interval: Duration::from_millis(100),
    };
    let (controller, mut rx) = AppController::with_channel(cfg)?;

    controller.submit(AppCommand::CreateManagedVault {
        name: "AutoSyncVault".into(),
        destination: StorageDestination::LocalFile(vault_file.clone()),
        password: SecretString::from("auto-pw-1".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::from(String::new()),
    });
    let root_uuid = match recv_timeout(&mut rx).await? {
        AppEvent::VaultOpened {
            result: Ok(summary),
            ..
        } => summary.workspace.groups[0].uuid,
        other => return Err(format!("Unexpected open: {other:?}").into()),
    };

    // A save made while a system activity covers the vault stays local until resume.
    controller.set_sync_foreground(false);
    let previous_bytes = std::fs::read(&vault_file)?;
    controller.submit(AppCommand::SaveEntry(EntryDraftInput {
        editing_uuid: None,
        group_uuid: root_uuid,
        title: "Auto Synced Entry".into(),
        username: "auto-user".into(),
        password: SecretString::from("secret-1".to_owned()),
        url: String::new(),
        tags: String::new(),
        notes: String::new(),
        custom_fields: Vec::new(),
    }));
    assert!(matches!(
        recv_timeout(&mut rx).await?,
        AppEvent::MutationApplied { .. }
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(250), rx.recv())
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&vault_file)?, previous_bytes);
    controller.set_sync_foreground(true);

    loop {
        match recv_timeout(&mut rx).await? {
            AppEvent::MutationApplied { .. } | AppEvent::SyncStatusChanged { .. } => {}
            AppEvent::StorageSynced {
                is_background: true,
                sync_status,
                result: Ok((_, page)),
                ..
            } => {
                assert_eq!(
                    sync_status.kind,
                    mykeepass_app_model::SyncStatusKind::Synced
                );
                assert_eq!(page.total_entry_count, 1);
                break;
            }
            other => return Err(format!("Unexpected auto-sync event: {other:?}").into()),
        }
    }

    // 2. External modification of the local .kdbx file triggers automatic pull/merge!
    let mut external = mykeepass_core::VaultService::new();
    external.open_file(
        &vault_file,
        mykeepass_core::MasterCredentials::new()
            .with_password(SecretString::from("auto-pw-1".to_owned())),
    )?;
    let ext_root = external.database()?.root.uuid;
    let mut ext_entry = mykeepass_kdbx::Entry::new();
    ext_entry.set_field(
        mykeepass_kdbx::FIELD_TITLE,
        mykeepass_kdbx::EntryValue::Plain(Zeroizing::new("External Entry".to_owned())),
    );
    external.add_entry(ext_root, ext_entry)?;
    external.save()?;

    loop {
        match recv_timeout(&mut rx).await? {
            AppEvent::SyncStatusChanged { .. } => {}
            AppEvent::StorageSynced {
                is_background: true,
                sync_status,
                result: Ok((_, page)),
                ..
            } => {
                assert_eq!(
                    sync_status.kind,
                    mykeepass_app_model::SyncStatusKind::Synced
                );
                if page.total_entry_count == 2 {
                    break;
                }
            }
            other => return Err(format!("Unexpected external watch event: {other:?}").into()),
        }
    }

    controller.submit(AppCommand::LockVault);
    loop {
        if matches!(recv_timeout(&mut rx).await?, AppEvent::VaultLocked { .. }) {
            break;
        }
    }
    Ok(())
}

#[tokio::test]
async fn session_key_reopens_a_password_and_keyfile_vault_until_explicit_or_os_lock()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let paths = AppPaths::from_data_dir(dir.path().join("data"));
    let keys = Arc::new(MemorySecretStore::default());
    let mut config = ControllerConfig::new(paths, keys.clone());
    config.use_fast_test_kdf = true;
    config.auto_sync.enabled = false;
    let (controller, mut events) = AppController::with_channel(config)?;
    controller.set_os_session_unlocked(true);

    let keyfile = dir.path().join("test.keyx");
    let (_, xml) = mykeepass_kdbx::KeyFile::generate_v2();
    std::fs::write(&keyfile, xml)?;
    controller.submit(AppCommand::CreateManagedVault {
        name: "Session test".into(),
        destination: StorageDestination::LocalFile(dir.path().join("test.kdbx")),
        password: SecretString::from("test-password"),
        keyfile: Some(keyfile.clone()),
        webdav_secret: SecretString::default(),
    });
    let AppEvent::VaultOpened {
        result: Ok(vault), ..
    } = recv_timeout(&mut events).await?
    else {
        return Err("expected successful vault creation".into());
    };
    let vault_id = vault.vault_id;
    let keyring_entry = format!("session-master-key:{vault_id}");
    assert!(controller.has_session_key(&vault_id));
    assert!(keys.get_secret(&keyring_entry)?.is_some());

    controller.submit(AppCommand::IdleLockVault);
    assert!(matches!(
        recv_timeout(&mut events).await?,
        AppEvent::VaultLocked { result: Ok(_), .. }
    ));
    assert!(controller.has_session_key(&vault_id));

    controller.submit(AppCommand::UnlockWithSessionKey {
        vault_id: vault_id.clone(),
    });
    assert!(matches!(
        recv_timeout(&mut events).await?,
        AppEvent::VaultOpened { result: Ok(_), .. }
    ));

    // The lock receipt must not depend on the OS keyring responding.
    let (release, gate) = std::sync::mpsc::channel();
    *keys.deletion_gate.lock().map_err(|_| "gate poisoned")? = Some(gate);
    controller.submit(AppCommand::LockVault);
    assert!(!controller.has_session_key(&vault_id));
    assert!(matches!(
        recv_timeout(&mut events).await?,
        AppEvent::VaultLocked { result: Ok(_), .. }
    ));
    release.send(())?;
    tokio::time::timeout(Duration::from_secs(3), keys.deleted.notified()).await?;
    assert!(keys.get_secret(&keyring_entry)?.is_none());

    controller.submit(AppCommand::UnlockWithSessionKey {
        vault_id: vault_id.clone(),
    });
    assert!(matches!(
        recv_timeout(&mut events).await?,
        AppEvent::VaultOpened { result: Err(_), .. }
    ));
    controller.submit(AppCommand::UnlockRegisteredVault {
        vault_id: vault_id.clone(),
        password: SecretString::from("test-password"),
        keyfile: Some(keyfile),
        webdav_secret: SecretString::default(),
        recover: false,
    });
    assert!(matches!(
        recv_timeout(&mut events).await?,
        AppEvent::VaultOpened { result: Ok(_), .. }
    ));

    controller.set_os_session_unlocked(false);
    assert!(!controller.has_session_key(&vault_id));
    assert!(matches!(
        recv_timeout(&mut events).await?,
        AppEvent::VaultLocked { result: Ok(_), .. }
    ));
    controller.set_os_session_unlocked(true);
    assert!(!controller.has_session_key(&vault_id));
    tokio::time::timeout(Duration::from_secs(3), keys.deleted.notified()).await?;
    assert!(keys.get_secret(&keyring_entry)?.is_none());
    Ok(())
}
