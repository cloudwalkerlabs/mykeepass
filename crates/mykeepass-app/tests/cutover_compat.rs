//! S5 cutover compatibility test: verifies that a persisted Iced-created
//! managed registry, private working copy, and pending offline changes open
//! and synchronize cleanly under the Slint `mykeepass-app` default shell.

use std::sync::Arc;
use std::time::Duration;

use mykeepass_app::IsolatedMemorySecrets;
use mykeepass_app_model::{AppCommand, AppController, AppEvent, ControllerConfig};
use mykeepass_core::managed::{ManagedVaultStore, StorageBinding};
use mykeepass_core::{MasterCredentials, SecretStore, VaultService};
use mykeepass_desktop_config::{AppConfig, AppPaths, ThemePreference};
use mykeepass_kdbx::{DatabaseConfig, Entry, EntryValue, FIELD_TITLE, FIELD_USERNAME};
use secrecy::SecretString;
use zeroize::Zeroizing;

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn persisted_pre_cutover_managed_state_with_pending_offline_changes_opens_and_syncs()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let data_dir = dir.path().join("data");
    let paths = AppPaths::from_data_dir(data_dir.clone());
    let external_kdbx = dir.path().join("user-vault.kdbx");

    // 1. Simulate persisted pre-cutover (Iced) config + managed registry with
    //    an unacknowledged offline edit in the private working copy.
    let cfg = AppConfig {
        theme: ThemePreference::Dark,
        clipboard_clear_seconds: 25,
        auto_lock_minutes: 10,
        ..AppConfig::default()
    };
    cfg.save(&paths.config_file)?;

    let store = ManagedVaultStore::open(paths.managed_dir.clone())?;
    let record = store.allocate(
        "Iced Legacy Vault".into(),
        StorageBinding::LocalFile(external_kdbx.clone()),
    )?;
    let working_path = store.working_path(&record.id)?;

    {
        let mut vault = VaultService::new();
        vault.create_with_config(
            "Iced Legacy Vault",
            DatabaseConfig::fast_test_v4_1(),
            MasterCredentials::new().with_password(SecretString::from("cutover-pw".to_owned())),
        );
        let root_uuid = vault.database()?.root.uuid;
        let mut e = Entry::new();
        e.set_field(
            FIELD_TITLE,
            EntryValue::Plain(Zeroizing::new("Offline Pending Entry".into())),
        );
        e.set_field(
            FIELD_USERNAME,
            EntryValue::Plain(Zeroizing::new("migrated@example.com".into())),
        );
        vault.add_entry(root_uuid, e)?;
        vault.save_as(&working_path)?;
    }
    store.save(&record)?;

    // 2. Boot the cutover Slint controller against the exact same data_dir.
    let secrets: Arc<dyn SecretStore> = Arc::new(IsolatedMemorySecrets::default());
    let (controller, mut rx) = AppController::with_channel(ControllerConfig::new(paths, secrets))?;

    controller.submit(AppCommand::LoadStartup { page: 0 });
    let startup = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await?
        .ok_or("Channel closed")?;
    match startup {
        AppEvent::StartupLoaded {
            result: Ok(snapshot),
            ..
        } => {
            assert!(snapshot.dark, "Persisted theme must survive cutover");
            assert_eq!(snapshot.vaults.len(), 1);
            assert_eq!(snapshot.vaults[0].id, record.id);
            assert!(snapshot.vaults[0].offline_copy_present);
            assert!(snapshot.vaults[0].has_pending_changes);
        }
        other => return Err(format!("Unexpected startup: {other:?}").into()),
    }

    // 3. Unlock offline and publish the pending change to external_kdbx.
    controller.submit(AppCommand::UnlockRegisteredVault {
        vault_id: record.id.clone(),
        password: SecretString::from("cutover-pw".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::from(String::new()),
        recover: false,
    });
    match tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await?
        .ok_or("Channel closed")?
    {
        AppEvent::VaultOpened {
            result: Ok(summary),
            ..
        } => {
            assert_eq!(summary.workspace.total_entry_count, 1);
            assert_eq!(summary.workspace.entries[0].title, "Offline Pending Entry");
        }
        other => return Err(format!("Unexpected unlock: {other:?}").into()),
    }

    controller.submit(AppCommand::SyncNow {
        webdav_secret: SecretString::from(String::new()),
    });
    let mut saw_syncing = false;
    loop {
        match tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await?
            .ok_or("Channel closed")?
        {
            AppEvent::SyncStatusChanged { status, .. } => {
                assert_eq!(status.kind, mykeepass_app_model::SyncStatusKind::Syncing);
                saw_syncing = true;
            }
            AppEvent::StorageSynced {
                sync_status,
                result: Ok(_),
                ..
            } => {
                assert!(saw_syncing);
                assert_eq!(
                    sync_status.kind,
                    mykeepass_app_model::SyncStatusKind::Synced
                );
                assert!(
                    external_kdbx.is_file(),
                    "Pending offline vault must publish to user storage"
                );
                break;
            }
            other => return Err(format!("Unexpected sync: {other:?}").into()),
        }
    }

    Ok(())
}
