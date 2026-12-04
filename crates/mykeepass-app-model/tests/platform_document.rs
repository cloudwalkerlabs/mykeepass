#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::missing_errors_doc
)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mykeepass_app_config::AppPaths;
use mykeepass_app_model::{
    AppCommand, AppController, AppEvent, AutoSyncConfig, ControllerConfig, DocumentStorageFactory,
    EntryDraftInput, StorageDestination,
};
use mykeepass_core::managed::StorageBinding;
use mykeepass_core::{PlatformError, SecretStore};
use mykeepass_sync::StorageProvider;
use mykeepass_sync::local::LocalFileStorage;
use secrecy::SecretString;
use tempfile::TempDir;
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

struct PrepGate {
    started: std::sync::mpsc::Sender<()>,
    resume: std::sync::mpsc::Receiver<()>,
}

struct FakeDocumentFactory {
    gate: Mutex<Option<PrepGate>>,
    docs: Mutex<HashMap<String, PathBuf>>,
}

impl FakeDocumentFactory {
    fn new(id: &str, backing_path: PathBuf) -> Self {
        let mut docs = HashMap::new();
        docs.insert(id.to_owned(), backing_path);
        Self {
            gate: Mutex::new(None),
            docs: Mutex::new(docs),
        }
    }
}

impl DocumentStorageFactory for FakeDocumentFactory {
    fn open_document(
        &self,
        id: &str,
        _display_name: &str,
        _provider_hint: &str,
    ) -> Result<(Arc<dyn StorageProvider>, String), String> {
        let gate = self.gate.lock().map_err(|e| e.to_string())?.take();
        if let Some(gate) = gate {
            gate.started.send(()).map_err(|e| e.to_string())?;
            gate.resume
                .recv_timeout(Duration::from_secs(10))
                .map_err(|e| e.to_string())?;
        }
        let guard = self
            .docs
            .lock()
            .map_err(|_| "fake document lock poisoned".to_owned())?;
        let path = guard
            .get(id)
            .cloned()
            .ok_or_else(|| format!("Scoped document permission revoked for {id}"))?;
        Ok((
            Arc::new(LocalFileStorage::coordinated()),
            path.display().to_string(),
        ))
    }
}

fn recv_matching<F>(rx: &std::sync::mpsc::Receiver<AppEvent>, mut pred: F) -> AppEvent
where
    F: FnMut(&AppEvent) -> bool,
{
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for expected AppEvent"
        );
        let ev = rx.recv_timeout(remaining).expect("event channel closed");
        if pred(&ev) {
            return ev;
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn platform_document_create_sync_and_reopen_round_trip() {
    let dir = TempDir::new().expect("temp dir");
    let doc_id = "content://com.android.externalstorage.documents/document/primary%3Avault.kdbx";
    let backing_path = dir.path().join("scoped-doc.kdbx");
    let factory = Arc::new(FakeDocumentFactory::new(doc_id, backing_path.clone()));

    let (tx, rx) = std::sync::mpsc::channel();
    let mut cfg = ControllerConfig::new(
        AppPaths::from_data_dir(dir.path().join("device-a")),
        Arc::new(MemorySecretStore::default()),
    );
    cfg.document_storage = Some(Arc::clone(&factory) as Arc<dyn DocumentStorageFactory>);
    cfg.auto_sync = AutoSyncConfig {
        enabled: false,
        ..AutoSyncConfig::default()
    };
    cfg.use_fast_test_kdf = true;

    let ctrl = AppController::new(
        cfg,
        Arc::new(move |ev| {
            let _ = tx.send(ev);
        }),
    )
    .expect("controller");

    ctrl.submit(AppCommand::CreateManagedVault {
        name: "Mobile Personal".into(),
        destination: StorageDestination::PlatformDocument {
            id: doc_id.into(),
            display_name: "vault.kdbx".into(),
            provider_hint: "Android SAF".into(),
        },
        password: SecretString::from("mobile-pass-123".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::from(String::new()),
    });

    let opened = recv_matching(&rx, |e| matches!(e, AppEvent::VaultOpened { .. }));
    let (vault_id, root_group) = match opened {
        AppEvent::VaultOpened { result: Ok(s), .. } => {
            assert_eq!(s.provider_label, "Android SAF");
            assert!(matches!(s.storage, StorageBinding::PlatformDocument { .. }));
            (s.vault_id, s.workspace.groups[0].uuid)
        }
        other => panic!("expected VaultOpened Ok, got {other:?}"),
    };
    assert!(backing_path.is_file(), "document provider should have KDBX");

    // Verify startup snapshot lists the PlatformDocument vault with its provider hint.
    ctrl.submit(AppCommand::LoadStartup { page: 0 });
    let startup = recv_matching(&rx, |e| matches!(e, AppEvent::StartupLoaded { .. }));
    match startup {
        AppEvent::StartupLoaded {
            result: Ok(snap), ..
        } => {
            assert_eq!(snap.vaults.len(), 1);
            assert_eq!(snap.vaults[0].id, vault_id);
            assert_eq!(snap.vaults[0].provider_label, "Android SAF");
            assert!(!snap.vaults[0].is_webdav);
        }
        other => panic!("expected StartupLoaded Ok, got {other:?}"),
    }

    // Add an entry and sync back to the scoped document provider.
    ctrl.submit(AppCommand::SaveEntry(EntryDraftInput {
        editing_uuid: None,
        group_uuid: root_group,
        title: "Bank Login".into(),
        username: "alice".into(),
        password: SecretString::from("s3cr3t!".to_owned()),
        url: "https://bank.example".into(),
        notes: "created on mobile".into(),
        tags: "finance".into(),
        custom_fields: Vec::new(),
    }));
    let _ = recv_matching(&rx, |e| matches!(e, AppEvent::MutationApplied { .. }));

    ctrl.submit(AppCommand::SyncNow {
        webdav_secret: SecretString::from(String::new()),
    });
    let synced = recv_matching(&rx, |e| matches!(e, AppEvent::StorageSynced { .. }));
    match synced {
        AppEvent::StorageSynced { result: Ok(_), .. } => {}
        other => panic!("expected StorageSynced Ok, got {other:?}"),
    }

    // Reopen from a second isolated device using the same PlatformDocument factory.
    let (tx2, rx2) = std::sync::mpsc::channel();
    let mut cfg2 = ControllerConfig::new(
        AppPaths::from_data_dir(dir.path().join("device-b")),
        Arc::new(MemorySecretStore::default()),
    );
    cfg2.document_storage = Some(factory);
    cfg2.auto_sync = AutoSyncConfig {
        enabled: false,
        ..AutoSyncConfig::default()
    };
    cfg2.use_fast_test_kdf = true;

    let ctrl2 = AppController::new(
        cfg2,
        Arc::new(move |ev| {
            let _ = tx2.send(ev);
        }),
    )
    .expect("controller 2");

    ctrl2.submit(AppCommand::OpenManagedVault {
        destination: StorageDestination::PlatformDocument {
            id: doc_id.into(),
            display_name: "vault.kdbx".into(),
            provider_hint: "Android SAF".into(),
        },
        password: SecretString::from("mobile-pass-123".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::from(String::new()),
    });

    let reopened = recv_matching(&rx2, |e| matches!(e, AppEvent::VaultOpened { .. }));
    match reopened {
        AppEvent::VaultOpened { result: Ok(s), .. } => {
            assert_eq!(s.workspace.entries.len(), 1);
            assert_eq!(s.workspace.entries[0].title, "Bank Login");
        }
        other => panic!("expected reopened VaultOpened Ok, got {other:?}"),
    }
}

#[test]
fn platform_document_without_factory_fails_explicitly() {
    let dir = TempDir::new().expect("temp dir");
    let (tx, rx) = std::sync::mpsc::channel();
    let cfg = ControllerConfig::new(
        AppPaths::from_data_dir(dir.path().join("no-factory")),
        Arc::new(MemorySecretStore::default()),
    );
    let ctrl = AppController::new(
        cfg,
        Arc::new(move |ev| {
            let _ = tx.send(ev);
        }),
    )
    .expect("controller");

    ctrl.submit(AppCommand::OpenManagedVault {
        destination: StorageDestination::PlatformDocument {
            id: "content://example/vault.kdbx".into(),
            display_name: "vault.kdbx".into(),
            provider_hint: "SAF".into(),
        },
        password: SecretString::from("pass".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::from(String::new()),
    });

    let ev = recv_matching(&rx, |e| matches!(e, AppEvent::VaultOpened { .. }));
    match ev {
        AppEvent::VaultOpened {
            result: Err(err), ..
        } => {
            assert!(
                err.contains("not available"),
                "unexpected error message: {err}"
            );
        }
        other => panic!("expected VaultOpened Err, got {other:?}"),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn scoped_switch_requires_reconciliation_and_keeps_registered_target_on_failure() {
    let dir = TempDir::new().expect("temp dir");
    let original = dir.path().join("original.kdbx");
    let new_file = dir.path().join("switched.kdbx");
    let doc = "content://test/document/switched";
    let destination = || StorageDestination::PlatformDocument {
        id: doc.into(),
        display_name: "switched.kdbx".into(),
        provider_hint: "Android SAF".into(),
    };
    let password = || SecretString::from("synthetic password".to_owned());
    let paths = AppPaths::from_data_dir(dir.path().join("data"));
    let mut cfg = ControllerConfig::new(paths.clone(), Arc::new(MemorySecretStore::default()));
    cfg.document_storage = Some(Arc::new(FakeDocumentFactory::new(doc, new_file.clone())));
    cfg.use_fast_test_kdf = true;
    cfg.auto_sync.enabled = false;
    let (tx, rx) = std::sync::mpsc::channel();
    let ctrl = AppController::new(
        cfg,
        Arc::new(move |event| {
            let _ = tx.send(event);
        }),
    )
    .expect("controller");
    let store =
        mykeepass_core::managed::ManagedVaultStore::open(paths.managed_dir).expect("registry");

    ctrl.submit(AppCommand::CreateManagedVault {
        name: "Scoped switch".into(),
        destination: StorageDestination::LocalFile(original.clone()),
        password: password(),
        keyfile: None,
        webdav_secret: SecretString::default(),
    });
    let AppEvent::VaultOpened {
        result: Ok(opened), ..
    } = recv_matching(&rx, |event| matches!(event, AppEvent::VaultOpened { .. }))
    else {
        panic!("vault should open");
    };
    let original_bytes = std::fs::read(&original).expect("original vault");

    let switch = |existing_document| {
        let op = ctrl.submit(AppCommand::UpdateScopedStorage {
            destination: destination(),
            webdav_secret: SecretString::default(),
            existing_document,
        });
        recv_matching(
            &rx,
            |event| matches!(event, AppEvent::StorageChanged { op_id, .. } if *op_id == op),
        )
    };
    assert!(matches!(
        switch(true),
        AppEvent::StorageChanged {
            result: Err(_),
            storage: None,
            ..
        }
    ));
    assert_eq!(
        store.list().expect("registered vault")[0].storage,
        StorageBinding::LocalFile(original.clone())
    );
    assert!(!new_file.exists());

    assert!(matches!(
        switch(false),
        AppEvent::StorageChanged {
            result: Ok(_),
            storage: Some(StorageBinding::PlatformDocument { .. }),
            last_success: Some(_),
            ..
        }
    ));
    assert!(new_file.is_file());
    assert_eq!(
        std::fs::read(&original).expect("original vault"),
        original_bytes
    );

    std::fs::remove_file(&new_file).expect("simulate deleted provider document");
    assert!(matches!(
        switch(true),
        AppEvent::StorageChanged { result: Err(_), .. }
    ));
    assert!(
        !new_file.exists(),
        "access repair must never recreate a registered document"
    );

    ctrl.submit(AppCommand::LockVault);
    let _ = recv_matching(&rx, |event| {
        matches!(event, AppEvent::VaultLocked { result: Ok(_), .. })
    });
    ctrl.submit(AppCommand::UnlockRegisteredVault {
        vault_id: opened.vault_id,
        password: password(),
        keyfile: None,
        recover: false,
        webdav_secret: SecretString::default(),
    });
    assert!(matches!(
        recv_matching(&rx, |event| matches!(event, AppEvent::VaultOpened { .. })),
        AppEvent::VaultOpened { result: Ok(summary), .. } if matches!(summary.storage, StorageBinding::PlatformDocument { ref id, .. } if id == doc)
    ));
}

#[test]
fn lock_revokes_sync_waiting_on_a_scoped_provider() {
    let dir = TempDir::new().expect("temp dir");
    let backing_path = dir.path().join("gated.kdbx");
    let doc = "content://test/document/gated";
    let factory = Arc::new(FakeDocumentFactory::new(doc, backing_path.clone()));
    let mut cfg = ControllerConfig::new(
        AppPaths::from_data_dir(dir.path().join("data")),
        Arc::new(MemorySecretStore::default()),
    );
    cfg.document_storage = Some(factory.clone());
    cfg.use_fast_test_kdf = true;
    cfg.auto_sync.enabled = false;
    let (tx, rx) = std::sync::mpsc::channel();
    let ctrl = AppController::new(
        cfg,
        Arc::new(move |event| {
            let _ = tx.send(event);
        }),
    )
    .expect("controller");
    ctrl.submit(AppCommand::CreateManagedVault {
        name: "Scoped lock".into(),
        destination: StorageDestination::PlatformDocument {
            id: doc.into(),
            display_name: "gated.kdbx".into(),
            provider_hint: "Android SAF".into(),
        },
        password: SecretString::from("synthetic password".to_owned()),
        keyfile: None,
        webdav_secret: SecretString::default(),
    });
    let AppEvent::VaultOpened {
        result: Ok(opened), ..
    } = recv_matching(&rx, |event| matches!(event, AppEvent::VaultOpened { .. }))
    else {
        panic!("vault should open");
    };
    let original_bytes = std::fs::read(&backing_path).expect("published vault");
    ctrl.submit(AppCommand::CreateGroup {
        parent_uuid: opened.workspace.groups[0].uuid,
        name: "Private change".into(),
    });
    let _ = recv_matching(&rx, |event| {
        matches!(event, AppEvent::MutationApplied { .. })
    });

    let (started, started_rx) = std::sync::mpsc::channel();
    let (resume, resume_rx) = std::sync::mpsc::channel();
    *factory.gate.lock().expect("prep gate") = Some(PrepGate {
        started,
        resume: resume_rx,
    });
    ctrl.submit(AppCommand::SyncNow {
        webdav_secret: SecretString::default(),
    });
    started_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("sync started");
    ctrl.submit(AppCommand::LockVault);
    let _ = recv_matching(&rx, |event| {
        matches!(event, AppEvent::VaultLocked { result: Ok(_), .. })
    });
    resume.send(()).expect("release provider");
    assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
    assert_eq!(
        std::fs::read(&backing_path).expect("published vault"),
        original_bytes
    );
}
