//! S1 managed-vault vertical-slice controller tests.
//!
//! Invokes typed Rust APIs directly on [`AppController`] without any JSON-RPC,
//! native bridge, or UI toolkit. Uses isolated `tempfile` directories, an
//! in-memory [`SecretStore`], and ephemeral `127.0.0.1:0` loopback WebDAV.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mykeepass_app_config::{AppPaths, WebDavAuthKind, WebDavSyncSettings};
use mykeepass_app_model::{
    AppCommand, AppController, AppEvent, ControllerConfig, ENTRY_PAGE_SIZE, EntryFilter,
    StorageDestination,
};
use mykeepass_core::managed::ManagedVaultStore;
use mykeepass_core::{MasterCredentials, PlatformError, SecretStore, VaultService};
use mykeepass_kdbx::{
    DatabaseConfig, Entry, EntryValue, FIELD_PASSWORD, FIELD_TITLE, FIELD_URL, FIELD_USERNAME,
};
use secrecy::SecretString;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc::UnboundedReceiver;
use zeroize::Zeroizing;

#[derive(Default)]
struct MemorySecretStore {
    map: Mutex<HashMap<String, Vec<u8>>>,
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
        guard.remove(key);
        Ok(())
    }
}

fn plain(value: impl Into<String>) -> EntryValue {
    EntryValue::Plain(Zeroizing::new(value.into()))
}

fn protected(value: impl Into<String>) -> EntryValue {
    EntryValue::Protected(SecretString::from(value.into()))
}

async fn recv_timeout(rx: &mut UnboundedReceiver<AppEvent>) -> Result<AppEvent, String> {
    // Debug builds serialize the real fixture and production KDFs across these tests.
    tokio::time::timeout(Duration::from_secs(45), rx.recv())
        .await
        .map_err(|_| "Timed out waiting for AppEvent".to_owned())?
        .ok_or_else(|| "AppEvent channel closed".to_owned())
}

#[tokio::test]
async fn local_create_lock_and_offline_reopen_with_production_kdf()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let paths = AppPaths::from_data_dir(dir.path().join("data"));
    let user_storage = dir.path().join("user-storage");
    std::fs::create_dir_all(&user_storage)?;
    let vault_file = user_storage.join("personal.kdbx");
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::default());

    // Production KDF defaults (`use_fast_test_kdf = false`).
    let (controller, mut rx) =
        AppController::with_channel(ControllerConfig::new(paths.clone(), secrets))?;

    controller.submit(AppCommand::CreateManagedVault {
        name: "Personal".into(),
        destination: StorageDestination::LocalFile(vault_file.clone()),
        password: SecretString::from("prod-pass-123".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::from(String::new()),
    });

    let vault_id = match recv_timeout(&mut rx).await? {
        AppEvent::VaultOpened {
            result: Ok(summary),
            ..
        } => {
            assert!(summary.new_registration);
            assert_eq!(summary.vault_name, "Personal");
            assert_eq!(summary.workspace.format_label, "KDBX 4.1");
            assert!(!summary.workspace.is_legacy_v3);
            summary.vault_id
        }
        other => return Err(format!("Unexpected event: {other:?}").into()),
    };

    // Initial local create must have published the user-owned KDBX file.
    assert!(vault_file.is_file());

    // Lock the vault and remove the external file to prove returning unlock works offline.
    controller.submit(AppCommand::LockVault);
    match recv_timeout(&mut rx).await? {
        AppEvent::VaultLocked { result: Ok(_), .. } => {}
        other => return Err(format!("Unexpected lock event: {other:?}").into()),
    }
    std::fs::remove_file(&vault_file)?;

    // Startup registry lists the returning vault.
    controller.submit(AppCommand::LoadStartup { page: 0 });
    match recv_timeout(&mut rx).await? {
        AppEvent::StartupLoaded {
            result: Ok(snapshot),
            ..
        } => {
            assert_eq!(snapshot.vaults.len(), 1);
            assert_eq!(snapshot.vaults[0].id, vault_id);
            assert!(snapshot.vaults[0].offline_copy_present);
        }
        other => return Err(format!("Unexpected startup event: {other:?}").into()),
    }

    // Wrong password fails safely.
    controller.submit(AppCommand::UnlockRegisteredVault {
        vault_id: vault_id.clone(),
        password: SecretString::from("wrong-password".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::from(String::new()),
        recover: false,
    });
    match recv_timeout(&mut rx).await? {
        AppEvent::VaultOpened { result: Err(_), .. } => {}
        other => return Err(format!("Expected unlock failure, got {other:?}").into()),
    }

    // Correct password unlocks offline from the private copy.
    controller.submit(AppCommand::UnlockRegisteredVault {
        vault_id,
        password: SecretString::from("prod-pass-123".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::from(String::new()),
        recover: false,
    });
    match recv_timeout(&mut rx).await? {
        AppEvent::VaultOpened {
            result: Ok(summary),
            ..
        } => {
            assert!(!summary.new_registration);
            assert_eq!(summary.vault_name, "Personal");
        }
        other => return Err(format!("Unexpected reopen event: {other:?}").into()),
    }

    // Missing private copy fails explicitly unless `recover: true` is chosen.
    controller.submit(AppCommand::LockVault);
    let _ = recv_timeout(&mut rx).await?;
    let store = ManagedVaultStore::open(paths.managed_dir)?;
    let records = store.list()?;
    std::fs::remove_file(store.working_path(&records[0].id)?)?;

    controller.submit(AppCommand::UnlockRegisteredVault {
        vault_id: records[0].id.clone(),
        password: SecretString::from("prod-pass-123".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::from(String::new()),
        recover: false,
    });
    match recv_timeout(&mut rx).await? {
        AppEvent::VaultOpened {
            result: Err(err), ..
        } => {
            assert!(err.contains("Local vault data is missing"), "got: {err}");
        }
        other => return Err(format!("Expected missing-copy error, got {other:?}").into()),
    }

    Ok(())
}

#[tokio::test]
async fn keepassxc_fixture_and_plain_passkey_private_key_excluded_from_ui()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let paths = AppPaths::from_data_dir(dir.path().join("data"));
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::default());

    // Build a KDBX 4.1 file with a passkey entry whose private key is marked PLAIN
    // (simulating an imported XML quirk) plus a normal custom field.
    let fixture_path = dir.path().join("passkey-vault.kdbx");
    {
        let mut vault = VaultService::new();
        vault.create_with_config(
            "Fixture",
            DatabaseConfig::fast_test_v4_1(),
            MasterCredentials::new().with_password(SecretString::from("fixture-pw".to_owned())),
        );
        let root_uuid = vault.database()?.root.uuid;
        let mut entry = Entry::new();
        entry.set_field(FIELD_TITLE, plain("GitHub Passkey"));
        entry.set_field(FIELD_USERNAME, plain("octocat"));
        entry.set_field(FIELD_PASSWORD, protected("super-secret-password"));
        entry.set_field(FIELD_URL, plain("https://github.com/login"));
        entry.set_field("KPEX_PASSKEY_RELYING_PARTY", plain("github.com"));
        entry.set_field("KPEX_PASSKEY_USERNAME", plain("octocat"));
        entry.set_field(
            "KPEX_PASSKEY_CREDENTIAL_ID",
            plain("cred-id-0123456789abcdef0123456789"),
        );
        // Even if marked Plain in imported XML, private key PEM must NEVER enter UI models!
        entry.set_field(
            "KPEX_PASSKEY_PRIVATE_KEY_PEM",
            plain("-----BEGIN PRIVATE KEY-----LEAK_ME_NOT-----END PRIVATE KEY-----"),
        );
        entry.set_field("RecoveryCode", plain("ABCD-1234"));
        vault.add_entry(root_uuid, entry)?;
        vault.save_as(&fixture_path)?;
    }

    let mut cfg = ControllerConfig::new(paths, secrets);
    cfg.use_fast_test_kdf = true;
    let (controller, mut rx) = AppController::with_channel(cfg)?;

    controller.submit(AppCommand::OpenManagedVault {
        destination: StorageDestination::LocalFile(fixture_path),
        password: SecretString::from("fixture-pw".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::from(String::new()),
    });

    match recv_timeout(&mut rx).await? {
        AppEvent::VaultOpened {
            result: Ok(summary),
            ..
        } => {
            assert_eq!(summary.workspace.entries.len(), 1);
            assert!(summary.workspace.entries[0].has_passkey);
            let detail = summary
                .workspace
                .selected_entry
                .as_ref()
                .ok_or("Expected selected entry")?;
            let pk = detail.passkey.as_ref().ok_or("Expected passkey summary")?;
            assert_eq!(pk.relying_party, "github.com");
            assert_eq!(pk.username, "octocat");
            // Custom fields must include RecoveryCode and NEVER any KPEX_PASSKEY_* field!
            assert_eq!(detail.custom_fields.len(), 1);
            assert_eq!(detail.custom_fields[0].key, "RecoveryCode");
            assert!(
                !detail
                    .custom_fields
                    .iter()
                    .any(|f| f.key.starts_with("KPEX_PASSKEY_"))
            );
        }
        other => return Err(format!("Unexpected open event: {other:?}").into()),
    }

    Ok(())
}

#[tokio::test]
async fn real_keepassxc_v3_1_fixture_opens_and_flags_legacy_format()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/keepassxc_v3_1.kdbx");
    if !fixture.is_file() {
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    let paths = AppPaths::from_data_dir(dir.path().join("data"));
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::default());
    let (controller, mut rx) = AppController::with_channel(ControllerConfig::new(paths, secrets))?;

    controller.submit(AppCommand::OpenManagedVault {
        destination: StorageDestination::LocalFile(fixture),
        password: SecretString::from("testpass123".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::from(String::new()),
    });

    match recv_timeout(&mut rx).await? {
        AppEvent::VaultOpened {
            result: Ok(summary),
            ..
        } => {
            assert!(summary.workspace.is_legacy_v3);
            assert_eq!(summary.workspace.format_label, "KDBX 3.1");
        }
        other => return Err(format!("Unexpected KDBX 3.1 open event: {other:?}").into()),
    }
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn loopback_webdav_open_and_offline_return() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let paths = AppPaths::from_data_dir(dir.path().join("data"));
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::default());

    let temp_kdbx = dir.path().join("seed.kdbx");
    {
        let mut vault = VaultService::new();
        vault.create_with_config(
            "RemoteVault",
            DatabaseConfig::fast_test_v4_1(),
            MasterCredentials::new().with_password(SecretString::from("dav-secret".to_owned())),
        );
        let root_uuid = vault.database()?.root.uuid;
        let mut entry = Entry::new();
        entry.set_field(FIELD_TITLE, plain("Cloud Login"));
        entry.set_field(FIELD_USERNAME, plain("alice@example.com"));
        vault.add_entry(root_uuid, entry)?;
        vault.save_as(&temp_kdbx)?;
    }
    let kdbx_bytes = Arc::new(std::fs::read(&temp_kdbx)?);

    // Ephemeral loopback WebDAV server on 127.0.0.1:0.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let bytes_clone = Arc::clone(&kdbx_bytes);
    let server = tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0_u8; 2048];
            let _ = socket.read(&mut buf).await;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nETag: \"v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bytes_clone.len()
            );
            let _ = socket.write_all(header.as_bytes()).await;
            let _ = socket.write_all(&bytes_clone).await;
            let _ = socket.shutdown().await;
        }
    });

    let dav = WebDavSyncSettings {
        base_url: format!("http://{addr}/dav"),
        remote_path: "remote.kdbx".into(),
        auth_kind: WebDavAuthKind::None,
        ..WebDavSyncSettings::default()
    };

    let mut cfg = ControllerConfig::new(paths, secrets);
    cfg.use_fast_test_kdf = true;
    cfg.auto_sync.enabled = false;
    let (controller, mut rx) = AppController::with_channel(cfg)?;

    controller.submit(AppCommand::OpenManagedVault {
        destination: StorageDestination::WebDav(dav),
        password: SecretString::from("dav-secret".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::from(String::new()),
    });

    let vault_id = match recv_timeout(&mut rx).await? {
        AppEvent::VaultOpened {
            result: Ok(summary),
            ..
        } => {
            assert_eq!(summary.vault_name, "RemoteVault");
            assert_eq!(summary.provider_label, "WebDAV");
            assert_eq!(summary.workspace.entries.len(), 1);
            assert_eq!(summary.workspace.entries[0].title, "Cloud Login");
            summary.vault_id
        }
        other => return Err(format!("Unexpected WebDAV open event: {other:?}").into()),
    };
    let _ = server.await;

    // Server is now stopped; lock and reopen strictly offline from the private copy!
    controller.submit(AppCommand::LockVault);
    let _ = recv_timeout(&mut rx).await?;

    controller.submit(AppCommand::UnlockRegisteredVault {
        vault_id,
        password: SecretString::from("dav-secret".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::from(String::new()),
        recover: false,
    });
    match recv_timeout(&mut rx).await? {
        AppEvent::VaultOpened {
            result: Ok(summary),
            ..
        } => {
            assert_eq!(summary.vault_name, "RemoteVault");
            assert_eq!(summary.workspace.entries.len(), 1);
        }
        other => return Err(format!("Unexpected offline WebDAV reopen: {other:?}").into()),
    }

    let op = controller.submit(AppCommand::SyncNow {
        webdav_secret: SecretString::default(),
    });
    loop {
        if let AppEvent::StorageSynced {
            op_id,
            sync_status,
            result,
            ..
        } = recv_timeout(&mut rx).await?
        {
            assert_eq!(op_id, op);
            assert_eq!(
                sync_status.kind,
                mykeepass_app_model::SyncStatusKind::Offline
            );
            assert!(result.is_err());
            assert!(controller.active_vault().is_some());
            break;
        }
    }

    Ok(())
}

#[tokio::test]
async fn lock_during_unlock_revokes_late_delivery() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let paths = AppPaths::from_data_dir(dir.path().join("data"));
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::default());

    let vault_path = dir.path().join("slow-prod.kdbx");
    {
        let mut vault = VaultService::new();
        vault.create_with_config(
            "Slow",
            DatabaseConfig::default_v4_1(),
            MasterCredentials::new().with_password(SecretString::from("slow-pw".to_owned())),
        );
        vault.save_as(&vault_path)?;
    }

    let (controller, mut rx) = AppController::with_channel(ControllerConfig::new(paths, secrets))?;
    let initial_epoch = controller.session_epoch();

    controller.submit(AppCommand::OpenManagedVault {
        destination: StorageDestination::LocalFile(vault_path),
        password: SecretString::from("slow-pw".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::from(String::new()),
    });
    // Immediately lock while unlock is in flight.
    controller.submit(AppCommand::LockVault);

    match recv_timeout(&mut rx).await? {
        AppEvent::VaultLocked {
            epoch,
            result: Ok(_),
        } => {
            assert!(epoch > initial_epoch);
        }
        other => return Err(format!("Expected VaultLocked, got {other:?}").into()),
    }

    // Confirm no late VaultOpened leaks through after lock.
    let late = tokio::time::timeout(Duration::from_millis(600), rx.recv()).await;
    if let Ok(Some(AppEvent::VaultOpened { result: Ok(_), .. })) = late {
        return Err("Late VaultOpened leaked after LockVault!".into());
    }
    Ok(())
}

#[tokio::test]
async fn ten_thousand_entry_search_is_bounded_and_responsive()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let paths = AppPaths::from_data_dir(dir.path().join("data"));
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::default());

    let big_path = dir.path().join("ten-k.kdbx");
    {
        let mut vault = VaultService::new();
        vault.create_with_config(
            "TenK",
            DatabaseConfig::fast_test_v4_1(),
            MasterCredentials::new().with_password(SecretString::from("big-pw".to_owned())),
        );
        let root_uuid = vault.database()?.root.uuid;
        for i in 0..10_000_u32 {
            let mut entry = Entry::new();
            entry.set_field(FIELD_TITLE, plain(format!("Service Account {i:05}")));
            entry.set_field(FIELD_USERNAME, plain(format!("user{i}@corp.example")));
            if i == 7777 {
                entry.set_field(FIELD_TITLE, plain("Needle Special Vault Entry"));
            }
            vault.add_entry(root_uuid, entry)?;
        }
        vault.save_as(&big_path)?;
    }

    let mut cfg = ControllerConfig::new(paths, secrets);
    cfg.use_fast_test_kdf = true;
    let (controller, mut rx) = AppController::with_channel(cfg)?;

    controller.submit(AppCommand::OpenManagedVault {
        destination: StorageDestination::LocalFile(big_path),
        password: SecretString::from("big-pw".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::from(String::new()),
    });

    match recv_timeout(&mut rx).await? {
        AppEvent::VaultOpened {
            result: Ok(summary),
            ..
        } => {
            assert_eq!(summary.workspace.total_entry_count, 10_000);
            assert_eq!(summary.workspace.entries.len(), ENTRY_PAGE_SIZE);
            assert_eq!(summary.workspace.pages, 50);
        }
        other => return Err(format!("Unexpected 10k open event: {other:?}").into()),
    }

    let started = Instant::now();
    controller.submit(AppCommand::QueryWorkspace {
        group: None,
        selected: None,
        query: "Needle Special".into(),
        filter: EntryFilter::All,
        page: 0,
    });

    match recv_timeout(&mut rx).await? {
        AppEvent::WorkspaceProjected { page, .. } => {
            let elapsed = started.elapsed();
            assert_eq!(page.total_matching, 1);
            assert_eq!(page.entries.len(), 1);
            assert_eq!(page.entries[0].title, "Needle Special Vault Entry");
            assert!(
                elapsed < Duration::from_secs(2),
                "10k search took unexpectedly long: {elapsed:?}"
            );
        }
        other => return Err(format!("Unexpected search event: {other:?}").into()),
    }

    Ok(())
}
