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

use mykeepass_app_config::AppPaths;
use mykeepass_app_model::{
    AppCommand, AppController, AppEvent, ControllerConfig, CustomFieldInput, EntryDraftInput,
    EntryFilter, StorageDestination,
};
use mykeepass_core::{PassphraseConfig, PasswordConfig, PlatformError, SecretStore};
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
    let paths = AppPaths::from_data_dir(dir.path().join("data"));
    let vault_file = dir.path().join("edit-test.kdbx");
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::default());

    let mut cfg = ControllerConfig::new(paths, secrets);
    cfg.use_fast_test_kdf = true;
    cfg.auto_sync.enabled = false;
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

    for command in [
        AppCommand::MoveEntry {
            entry_uuid,
            target_group_uuid: servers_uuid,
        },
        AppCommand::DeleteGroup {
            group_uuid: servers_uuid,
            permanent: false,
        },
        AppCommand::MoveGroup {
            group_uuid: servers_uuid,
            target_parent_uuid: root_uuid,
        },
        AppCommand::DeleteGroup {
            group_uuid: servers_uuid,
            permanent: false,
        },
        AppCommand::EmptyRecycleBin,
    ] {
        controller.submit(command);
        assert!(matches!(
            recv_timeout(&mut rx).await?,
            AppEvent::MutationApplied { .. }
        ));
    }
    let active = controller.active_vault().ok_or("Missing active vault")?;
    let service = active.lock().await;
    let db = service.database()?;
    for uuid in [entry_uuid, servers_uuid] {
        assert!(
            db.deleted_objects
                .iter()
                .any(|tombstone| tombstone.uuid == uuid)
        );
    }
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn generators_keyfile_creation_and_kdbx_v3_upgrade() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = tempfile::tempdir()?;
    let paths = AppPaths::from_data_dir(dir.path().join("data"));
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::default());

    let mut cfg = ControllerConfig::new(paths, secrets);
    cfg.use_fast_test_kdf = true;
    cfg.auto_sync.enabled = false;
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
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/keepassxc-v31-legacy.kdbx");
    controller.submit(AppCommand::OpenManagedVault {
        destination: StorageDestination::LocalFile(fixture),
        password: SecretString::from("legacy-v31-pass".to_owned()),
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
        password: SecretString::from("legacy-v31-pass".to_owned()),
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

    Ok(())
}

/// Writes only to granted names within the test's isolated output directory.
struct TestOutput(PathBuf);

impl mykeepass_app_model::FilePickerPort for TestOutput {
    fn pick_open_vault(&self) -> Result<Option<mykeepass_app_model::PickedDocument>, String> {
        Ok(None)
    }

    fn pick_create_vault(
        &self,
        _: &str,
    ) -> Result<Option<mykeepass_app_model::PickedDocument>, String> {
        Ok(None)
    }

    fn pick_keyfile_bytes(&self) -> Result<Option<mykeepass_app_model::PickedBytes>, String> {
        Ok(None)
    }

    fn pick_import_attachment(&self) -> Result<Option<mykeepass_app_model::PickedBytes>, String> {
        Ok(None)
    }

    fn pick_output(&self, name: &str) -> Result<Option<String>, String> {
        Ok(Some(name.into()))
    }

    fn write_output(&self, id: &str, bytes: &[u8]) -> Result<(), String> {
        if !matches!(id, "output.txt" | "generated.keyx") {
            return Err("Unknown test grant".into());
        }
        std::fs::write(self.0.join(id), bytes).map_err(|error| error.to_string())
    }

    fn pick_custom_ca_pem(&self) -> Result<Option<mykeepass_app_model::PickedBytes>, String> {
        Ok(None)
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn scoped_edits_preserve_keepassxc_data_after_publish_and_reopen()
-> Result<(), Box<dyn std::error::Error>> {
    use mykeepass_app_model::PickedBytes;
    use mykeepass_kdbx::{CompositeKey, Database, EntryValue, KeyFile, XmlElement};
    use uuid::Uuid;

    let dir = tempfile::tempdir()?;
    let paths = AppPaths::from_data_dir(dir.path().join("data"));
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/keepassxc-v41-full.kdbx");
    let password = "test-master-password";
    let key = CompositeKey::from_password(password);
    let entry_uuid = Uuid::from_bytes([0x11; 16]);
    let mut before = Database::open_file(&fixture, &key)?;
    before
        .find_entry_mut(entry_uuid)
        .ok_or("Missing fixture entry")?
        .unknown_elements
        .push(XmlElement {
            name: "ProtectedPluginData".into(),
            attributes: vec![("Protected".into(), "True".into())],
            children: Vec::new(),
            protected_value: Some(SecretString::from("fixture plugin content")),
        });
    let external = dir.path().join("fixture.kdbx");
    std::fs::write(&external, before.to_bytes(&key)?)?;

    let mut config = ControllerConfig::new(paths, Arc::new(MemorySecretStore::default()));
    config.file_picker = Some(Arc::new(TestOutput(dir.path().to_owned())));
    config.use_fast_test_kdf = true;
    config.auto_sync.enabled = false;
    let (controller, mut events) = AppController::with_channel(config)?;
    controller.submit(AppCommand::OpenManagedVault {
        destination: StorageDestination::LocalFile(external.clone()),
        password: SecretString::from(password),
        keyfile: None,
        webdav_secret: SecretString::default(),
    });
    let vault_id = match recv_timeout(&mut events).await? {
        AppEvent::VaultOpened {
            result: Ok(opened), ..
        } => opened.vault_id,
        event => return Err(format!("Open failed: {event:?}").into()),
    };
    controller.submit(AppCommand::QueryWorkspace {
        group: None,
        selected: Some(entry_uuid),
        query: String::new(),
        filter: EntryFilter::All,
        page: 0,
    });
    let entry = match recv_timeout(&mut events).await? {
        AppEvent::WorkspaceProjected { page, .. } => page.selected_entry.ok_or("Missing entry")?,
        event => return Err(format!("Query failed: {event:?}").into()),
    };
    let mut draft = EntryDraftInput {
        editing_uuid: Some(entry_uuid),
        group_uuid: entry.group_uuid,
        title: "Edited fixture entry".into(),
        username: entry.username.clone(),
        password: entry.password.clone(),
        url: entry.url.clone(),
        tags: "fixture; edited".into(),
        notes: entry.notes.clone(),
        custom_fields: entry
            .custom_fields
            .iter()
            .map(|field| CustomFieldInput {
                key: field.key.clone(),
                value: field.value.clone(),
                protected: field.protected,
            })
            .collect(),
    };
    draft.custom_fields.push(CustomFieldInput {
        key: "Recovery note".into(),
        value: SecretString::from("synthetic private note"),
        protected: true,
    });
    controller.submit(AppCommand::SaveEntry(draft));
    assert!(matches!(
        recv_timeout(&mut events).await?,
        AppEvent::MutationApplied { .. }
    ));

    let payload = b"added via scoped attachment import";
    controller.submit(AppCommand::ImportScopedAttachment {
        entry_uuid,
        file: PickedBytes {
            display_name: "new.txt".into(),
            bytes: Zeroizing::new(payload.to_vec()),
        },
    });
    assert!(matches!(
        recv_timeout(&mut events).await?,
        AppEvent::MutationApplied { .. }
    ));
    controller.submit(AppCommand::ExportScopedAttachment {
        entry_uuid,
        name: "new.txt".into(),
        destination: "output.txt".into(),
    });
    assert!(matches!(
        recv_timeout(&mut events).await?,
        AppEvent::ScopedOutputWritten { result: Ok(()), .. }
    ));
    assert_eq!(std::fs::read(dir.path().join("output.txt"))?, payload);
    controller.submit(AppCommand::GenerateScopedKeyFile {
        destination: "generated.keyx".into(),
    });
    assert!(matches!(
        recv_timeout(&mut events).await?,
        AppEvent::ScopedOutputWritten { result: Ok(()), .. }
    ));
    assert_eq!(
        KeyFile::from_file(&dir.path().join("generated.keyx"))?.format(),
        mykeepass_kdbx::KeyFileFormat::XmlV2
    );

    let original = before
        .find_entry(entry_uuid)
        .ok_or("Missing original entry")?;
    let active = controller.active_vault().ok_or("Missing active vault")?;
    let working_path = active
        .lock()
        .await
        .path()
        .ok_or("Missing private copy path")?
        .to_owned();
    let saved_copy = Database::open_file(&working_path, &key)?;
    let saved_entry = saved_copy
        .find_entry(entry_uuid)
        .ok_or("Missing entry in saved private copy")?;
    assert!(saved_entry.history.starts_with(&original.history));

    let sync = controller.submit(AppCommand::SyncNow {
        webdav_secret: SecretString::default(),
    });
    loop {
        if let AppEvent::StorageSynced { op_id, result, .. } = recv_timeout(&mut events).await?
            && op_id == sync
        {
            result?;
            break;
        }
    }
    controller.submit(AppCommand::LockVault);
    assert!(matches!(
        recv_timeout(&mut events).await?,
        AppEvent::VaultLocked { result: Ok(_), .. }
    ));
    controller.submit(AppCommand::UnlockRegisteredVault {
        vault_id,
        password: SecretString::from(password),
        keyfile: None,
        webdav_secret: SecretString::default(),
        recover: false,
    });
    assert!(matches!(
        recv_timeout(&mut events).await?,
        AppEvent::VaultOpened { result: Ok(_), .. }
    ));

    let reopened = Database::open_file(&external, &key)?;
    let edited = reopened
        .find_entry(entry_uuid)
        .ok_or("Missing edited entry")?;
    assert_eq!(edited.title(), Some("Edited fixture entry"));
    assert_eq!(edited.tags, "fixture; edited");
    assert!(
        edited
            .get_field("Recovery note")
            .is_some_and(EntryValue::is_protected)
    );
    assert_eq!(original.unknown_elements, edited.unknown_elements);
    assert_eq!(original.custom_data, edited.custom_data);
    assert_eq!(
        original.get_field("KPEX_PASSKEY_PRIVATE_KEY_PEM"),
        edited.get_field("KPEX_PASSKEY_PRIVATE_KEY_PEM"),
    );
    // Publication sorts history and may remap binary pool indices.
    for snapshot in &original.history {
        assert!(edited.history.iter().any(|candidate| {
            snapshot.times.last_modification_time == candidate.times.last_modification_time
                && snapshot.strings == candidate.strings
                && snapshot.tags == candidate.tags
                && snapshot.unknown_elements == candidate.unknown_elements
                && snapshot.custom_data == candidate.custom_data
        }));
    }
    for file in &original.binaries {
        let before_blob = before
            .binaries
            .get(file.ref_id)
            .ok_or("Missing fixture binary")?;
        let published_ref = edited
            .binaries
            .iter()
            .find(|item| item.key == file.key)
            .ok_or("Lost attachment reference")?;
        let after_blob = reopened
            .binaries
            .get(published_ref.ref_id)
            .ok_or("Lost fixture binary")?;
        assert_eq!(before_blob.data, after_blob.data);
    }
    assert_eq!(before.root.custom_data, reopened.root.custom_data);
    assert_eq!(before.meta.custom_data, reopened.meta.custom_data);
    assert_eq!(before.deleted_objects, reopened.deleted_objects);
    Ok(())
}
