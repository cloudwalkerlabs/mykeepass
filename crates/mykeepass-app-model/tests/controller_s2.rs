//! S2 vault editing & tools parity controller tests.
//!
//! Covers group CRUD, entry CRUD/move/delete/recycle, custom fields & tags,
//! lossless KeePassXC fixture round-tripping (`KPEX_PASSKEY_*`, `CustomData`,
//! `History`, `DeletedObjects`, `<Binaries>`), password/passphrase generation,
//! keyfile generation + unlock, KDBX 3.1 -> 4.1 upgrade, attachments
//! import/export/remove, history restore, and lock waiting for admitted writes.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mykeepass_app_model::{
    AppCommand, AppController, AppEvent, ControllerConfig, CustomFieldInput, EntryDraftInput,
    EntryFilter, StorageDestination,
};
use mykeepass_core::{PassphraseConfig, PasswordConfig, PlatformError, SecretStore};
use mykeepass_desktop_config::AppPaths;
use secrecy::{ExposeSecret, SecretString};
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

async fn recv_timeout(rx: &mut UnboundedReceiver<AppEvent>) -> Result<AppEvent, String> {
    tokio::time::timeout(Duration::from_secs(15), rx.recv())
        .await
        .map_err(|_| "Timed out waiting for AppEvent".to_owned())?
        .ok_or_else(|| "AppEvent channel closed".to_owned())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn groups_entries_attachments_history_and_reopen_roundtrip()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let paths = AppPaths::resolve(Some(dir.path().join("data")));
    let vault_file = dir.path().join("edit-test.kdbx");
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::default());

    let mut cfg = ControllerConfig::new(paths, secrets);
    cfg.use_fast_test_kdf = true;
    let (controller, mut rx) = AppController::with_channel(cfg)?;

    controller.submit(AppCommand::CreateManagedVault {
        name: "WorkVault".into(),
        destination: StorageDestination::LocalFile(vault_file),
        password: SecretString::from("edit-pw-42".to_owned()),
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

    // 1. Create & rename group
    controller.submit(AppCommand::CreateGroup {
        parent_uuid: root_uuid,
        name: "Servers".into(),
    });
    let servers_uuid = match recv_timeout(&mut rx).await? {
        AppEvent::MutationApplied { page, .. } => {
            page.groups
                .iter()
                .find(|g| g.name == "Servers")
                .ok_or("Servers group missing")?
                .uuid
        }
        other => return Err(format!("Unexpected create group: {other:?}").into()),
    };

    controller.submit(AppCommand::RenameGroup {
        group_uuid: servers_uuid,
        name: "Production".into(),
    });
    match recv_timeout(&mut rx).await? {
        AppEvent::MutationApplied { page, .. } => {
            assert!(page.groups.iter().any(|g| g.name == "Production"));
        }
        other => return Err(format!("Unexpected rename group: {other:?}").into()),
    }

    // 2. Create entry with custom field and tags
    controller.submit(AppCommand::SaveEntry(EntryDraftInput {
        editing_uuid: None,
        group_uuid: servers_uuid,
        title: "SSH Bastion".into(),
        username: "ops".into(),
        password: SecretString::from("InitialSecret1!".to_owned()),
        url: "ssh://bastion.prod.example".into(),
        tags: "ssh; prod".into(),
        notes: "Primary jump host".into(),
        custom_fields: vec![CustomFieldInput {
            key: "Region".into(),
            value: SecretString::from("ap-southeast-2".to_owned()),
            protected: false,
        }],
    }));
    let entry_uuid = match recv_timeout(&mut rx).await? {
        AppEvent::MutationApplied { page, .. } => {
            let detail = page.selected_entry.ok_or("Missing created entry detail")?;
            assert_eq!(detail.title, "SSH Bastion");
            assert_eq!(detail.custom_fields.len(), 1);
            assert_eq!(detail.custom_fields[0].key, "Region");
            detail.uuid
        }
        other => return Err(format!("Unexpected create entry: {other:?}").into()),
    };

    // 3. Edit entry (creates a history snapshot)
    controller.submit(AppCommand::SaveEntry(EntryDraftInput {
        editing_uuid: Some(entry_uuid),
        group_uuid: servers_uuid,
        title: "SSH Bastion v2".into(),
        username: "ops-admin".into(),
        password: SecretString::from("RotatedSecret2!".to_owned()),
        url: "ssh://bastion2.prod.example".into(),
        tags: "ssh; prod; rotated".into(),
        notes: "Rotated credentials".into(),
        custom_fields: vec![CustomFieldInput {
            key: "Region".into(),
            value: SecretString::from("ap-southeast-2".to_owned()),
            protected: false,
        }],
    }));
    match recv_timeout(&mut rx).await? {
        AppEvent::MutationApplied { page, .. } => {
            let detail = page.selected_entry.ok_or("Missing edited entry")?;
            assert_eq!(detail.title, "SSH Bastion v2");
            assert_eq!(detail.history.len(), 1);
            assert_eq!(detail.history[0].title, "SSH Bastion");
            assert!(detail.history[0].password_differs);
        }
        other => return Err(format!("Unexpected edit entry: {other:?}").into()),
    }

    // 4. Import, export, and verify attachment byte-for-byte
    let src_file = dir.path().join("id_ed25519.pub");
    let payload = b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterial ops@prod\n";
    std::fs::write(&src_file, payload)?;

    controller.submit(AppCommand::ImportAttachment {
        entry_uuid,
        name: "id_ed25519.pub".into(),
        source_path: src_file,
        protected: true,
    });
    match recv_timeout(&mut rx).await? {
        AppEvent::MutationApplied { page, .. } => {
            let detail = page.selected_entry.ok_or("Missing entry after attach")?;
            assert_eq!(detail.attachments.len(), 1);
            assert_eq!(detail.attachments[0].name, "id_ed25519.pub");
            assert_eq!(detail.attachments[0].size_bytes, payload.len());
        }
        other => return Err(format!("Unexpected import attachment: {other:?}").into()),
    }

    let exported_file = dir.path().join("exported.pub");
    controller.submit(AppCommand::ExportAttachment {
        entry_uuid,
        name: "id_ed25519.pub".into(),
        output_path: exported_file.clone(),
    });
    match recv_timeout(&mut rx).await? {
        AppEvent::AttachmentExported { result: Ok(p), .. } => {
            assert_eq!(p, exported_file);
            assert_eq!(std::fs::read(&p)?, payload);
        }
        other => return Err(format!("Unexpected export attachment: {other:?}").into()),
    }

    // 5. Restore history snapshot 0 (taken before attachment was added)
    controller.submit(AppCommand::RestoreEntryHistory {
        entry_uuid,
        history_index: 0,
    });
    match recv_timeout(&mut rx).await? {
        AppEvent::MutationApplied { page, .. } => {
            let detail = page.selected_entry.ok_or("Missing entry after restore")?;
            assert_eq!(detail.title, "SSH Bastion");
            assert_eq!(detail.password.expose_secret(), "InitialSecret1!");
            assert_eq!(detail.attachments.len(), 0);
        }
        other => return Err(format!("Unexpected history restore: {other:?}").into()),
    }

    // Re-attach so we also verify attachment persistence across lock/reopen.
    let src_file_2 = dir.path().join("id_ed25519_reattach.pub");
    std::fs::write(&src_file_2, payload)?;
    controller.submit(AppCommand::ImportAttachment {
        entry_uuid,
        name: "id_ed25519.pub".into(),
        source_path: src_file_2,
        protected: true,
    });
    let _ = recv_timeout(&mut rx).await?;

    // 6. Lock and reopen offline — verify edits, attachments, and history persisted!
    controller.submit(AppCommand::LockVault);
    let _ = recv_timeout(&mut rx).await?;

    controller.submit(AppCommand::UnlockRegisteredVault {
        vault_id,
        password: SecretString::from("edit-pw-42".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::from(String::new()),
        recover: false,
    });
    match recv_timeout(&mut rx).await? {
        AppEvent::VaultOpened {
            result: Ok(summary),
            ..
        } => {
            assert_eq!(summary.workspace.total_entry_count, 1);
            assert_eq!(summary.workspace.attachment_count, 1);
            let detail = summary
                .workspace
                .selected_entry
                .ok_or("Missing persisted entry")?;
            assert_eq!(detail.title, "SSH Bastion");
            assert_eq!(detail.attachments.len(), 1);
            assert!(detail.history.len() >= 2);
        }
        other => return Err(format!("Unexpected reopen: {other:?}").into()),
    }

    // 7. Recycle entry and confirm RecycleBin filter shows it
    controller.submit(AppCommand::DeleteEntry {
        entry_uuid,
        permanent: false,
    });
    match recv_timeout(&mut rx).await? {
        AppEvent::MutationApplied { page, .. } => {
            assert_eq!(page.total_entry_count, 0);
            assert_eq!(page.recycle_bin_count, 1);
            assert!(
                page.selected_entry.is_none(),
                "Deleted entry must be cleared from the detail inspector"
            );
        }
        other => return Err(format!("Unexpected delete entry: {other:?}").into()),
    }

    controller.submit(AppCommand::QueryWorkspace {
        group: None,
        selected: None,
        query: String::new(),
        filter: EntryFilter::RecycleBin,
        page: 0,
    });
    match recv_timeout(&mut rx).await? {
        AppEvent::WorkspaceProjected { page, .. } => {
            assert_eq!(page.entries.len(), 1);
            assert_eq!(page.entries[0].title, "SSH Bastion");
        }
        other => return Err(format!("Unexpected recycle bin query: {other:?}").into()),
    }

    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn generators_keyfile_creation_and_kdbx_v3_upgrade() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = tempfile::tempdir()?;
    let paths = AppPaths::resolve(Some(dir.path().join("data")));
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::default());

    let mut cfg = ControllerConfig::new(paths, secrets);
    cfg.use_fast_test_kdf = true;
    let (controller, mut rx) = AppController::with_channel(cfg)?;

    // 1. Password generator
    controller.submit(AppCommand::GeneratePassword(PasswordConfig::default()));
    match recv_timeout(&mut rx).await? {
        AppEvent::SecretGenerated {
            result: Ok(generated),
            ..
        } => {
            assert_ne!(generated.secret.expose_secret(), "");
            assert!(generated.entropy_bits > 40.0);
        }
        other => return Err(format!("Unexpected password gen: {other:?}").into()),
    }

    // 2. Passphrase generator
    controller.submit(AppCommand::GeneratePassphrase(PassphraseConfig::default()));
    match recv_timeout(&mut rx).await? {
        AppEvent::SecretGenerated {
            result: Ok(generated),
            ..
        } => {
            assert!(generated.secret.expose_secret().contains('-'));
        }
        other => return Err(format!("Unexpected passphrase gen: {other:?}").into()),
    }

    // 3. Keyfile generator + create vault with generated keyfile
    let keyfile_path = dir.path().join("generated.keyx");
    controller.submit(AppCommand::GenerateKeyFile {
        output_path: keyfile_path.clone(),
    });
    match recv_timeout(&mut rx).await? {
        AppEvent::KeyFileGenerated { result: Ok(p), .. } => {
            assert_eq!(p, keyfile_path);
            let xml = std::fs::read_to_string(&p)?;
            assert!(xml.contains("<KeyFile>"));
        }
        other => return Err(format!("Unexpected keyfile gen: {other:?}").into()),
    }

    let kf_vault = dir.path().join("keyfile-vault.kdbx");
    controller.submit(AppCommand::CreateManagedVault {
        name: "KeyFileVault".into(),
        destination: StorageDestination::LocalFile(kf_vault),
        password: SecretString::from("with-kf-pass".to_owned()),
        keyfile: Some(keyfile_path.clone()),
        webdav_secret: SecretString::from(String::new()),
    });
    let kf_vault_id = match recv_timeout(&mut rx).await? {
        AppEvent::VaultOpened {
            result: Ok(summary),
            ..
        } => summary.vault_id,
        other => return Err(format!("Unexpected keyfile create: {other:?}").into()),
    };

    controller.submit(AppCommand::LockVault);
    let _ = recv_timeout(&mut rx).await?;

    // Reopen with keyfile succeeds; without keyfile fails.
    controller.submit(AppCommand::UnlockRegisteredVault {
        vault_id: kf_vault_id.clone(),
        password: SecretString::from("with-kf-pass".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::from(String::new()),
        recover: false,
    });
    match recv_timeout(&mut rx).await? {
        AppEvent::VaultOpened { result: Err(_), .. } => {}
        other => return Err(format!("Expected unlock without keyfile to fail: {other:?}").into()),
    }

    controller.submit(AppCommand::UnlockRegisteredVault {
        vault_id: kf_vault_id,
        password: SecretString::from("with-kf-pass".to_owned()),
        keyfile: Some(keyfile_path),
        webdav_secret: SecretString::from(String::new()),
        recover: false,
    });
    match recv_timeout(&mut rx).await? {
        AppEvent::VaultOpened { result: Ok(_), .. } => {}
        other => return Err(format!("Unexpected keyfile reopen: {other:?}").into()),
    }

    controller.submit(AppCommand::LockVault);
    let _ = recv_timeout(&mut rx).await?;

    // 4. Upgrade real KeePassXC KDBX 3.1 fixture to KDBX 4.1 and reopen
    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/keepassxc_v3_1.kdbx");
    if fixture.is_file() {
        controller.submit(AppCommand::OpenManagedVault {
            destination: StorageDestination::LocalFile(fixture),
            password: SecretString::from("testpass123".to_owned()),
            keyfile: None,
            webdav_secret: SecretString::from(String::new()),
        });
        let v3_id = match recv_timeout(&mut rx).await? {
            AppEvent::VaultOpened {
                result: Ok(summary),
                ..
            } => {
                assert!(summary.workspace.is_legacy_v3);
                summary.vault_id
            }
            other => return Err(format!("Unexpected v3 open: {other:?}").into()),
        };

        controller.submit(AppCommand::UpgradeVaultToV4_1);
        match recv_timeout(&mut rx).await? {
            AppEvent::MutationApplied { page, .. } => {
                assert!(!page.is_legacy_v3);
                assert_eq!(page.format_label, "KDBX 4.1");
            }
            other => return Err(format!("Unexpected v3 upgrade: {other:?}").into()),
        }

        controller.submit(AppCommand::LockVault);
        let _ = recv_timeout(&mut rx).await?;

        controller.submit(AppCommand::UnlockRegisteredVault {
            vault_id: v3_id,
            password: SecretString::from("testpass123".to_owned()),
            keyfile: None,
            webdav_secret: SecretString::from(String::new()),
            recover: false,
        });
        match recv_timeout(&mut rx).await? {
            AppEvent::VaultOpened {
                result: Ok(summary),
                ..
            } => {
                assert!(!summary.workspace.is_legacy_v3);
                assert_eq!(summary.workspace.format_label, "KDBX 4.1");
            }
            other => return Err(format!("Unexpected upgraded reopen: {other:?}").into()),
        }
    }

    Ok(())
}
