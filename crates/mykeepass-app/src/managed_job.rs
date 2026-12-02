//! Managed-vault onboarding and provider preparation, off the UI thread.
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use mykeepass_core::{
    SecretStore,
    managed::{ManagedVault, ManagedVaultStore, StorageBinding},
};
use mykeepass_platform_desktop::{AppConfig, WebDavSyncSettings};
use mykeepass_sync::{StorageProvider, local::LocalFileStorage, managed::ManagedSync};
use secrecy::SecretString;

use crate::{
    settings_job::{build_client, resolve_auth},
    vault_job::{UnlockRequest, UnlockedVault},
};

pub(crate) fn binding(
    config: &AppConfig,
    webdav: bool,
    path: PathBuf,
) -> Result<StorageBinding, String> {
    if !webdav {
        return Ok(StorageBinding::LocalFile(path));
    }
    let mut options = std::collections::BTreeMap::new();
    options.insert(
        "settings".into(),
        serde_json::to_string(&config.webdav).map_err(|e| e.to_string())?,
    );
    Ok(StorageBinding::WebDav {
        base_url: config.webdav.base_url.clone(),
        resource: config.webdav.remote_path.clone(),
        credential_key: config.webdav.credential_key.clone(),
        options,
    })
}

pub(crate) fn restore_config(
    binding: &StorageBinding,
    config: &mut AppConfig,
) -> Result<(), String> {
    match binding {
        StorageBinding::LocalFile(_) => config.webdav.enabled = false,
        StorageBinding::WebDav {
            base_url,
            resource,
            options,
            credential_key,
        } => {
            config.webdav = match options.get("settings") {
                Some(value) => {
                    serde_json::from_str::<WebDavSyncSettings>(value).map_err(|e| e.to_string())?
                }
                None => WebDavSyncSettings::default(),
            };
            config.webdav.base_url.clone_from(base_url);
            config.webdav.remote_path.clone_from(resource);
            config.webdav.credential_key.clone_from(credential_key);
            config.webdav.enabled = true;
        }
    }
    Ok(())
}

pub(crate) fn provider(
    binding: &StorageBinding,
    secrets: &dyn SecretStore,
    input: &SecretString,
) -> Result<(Arc<dyn StorageProvider>, String), String> {
    match binding {
        StorageBinding::LocalFile(path) => Ok((
            Arc::new(LocalFileStorage::coordinated()),
            path.display().to_string(),
        )),
        StorageBinding::WebDav { .. } => {
            let mut config = AppConfig::default();
            restore_config(binding, &mut config)?;
            let auth = resolve_auth(&config, input, secrets)?;
            let client = build_client(&config, auth.clone())?;
            auth.save_to_secret_store(secrets, &config.webdav.credential_key)
                .map_err(|e| e.to_string())?;
            Ok((client.0, config.webdav.remote_path))
        }
    }
}

/// Owns an unregistered directory until onboarding succeeds.
struct Staging {
    store: ManagedVaultStore,
    id: String,
    retain: bool,
    path: Option<PathBuf>,
}
impl Drop for Staging {
    fn drop(&mut self) {
        let store = self.store.clone();
        let id = self.id.clone();
        let remove_directory = !self.retain;
        let path = self.path.take();
        std::thread::spawn(move || {
            if let Some(path) = path {
                let _ = std::fs::remove_file(path);
            }
            if remove_directory {
                let _ = store.remove(&id);
            }
        });
    }
}

pub(crate) struct OpenManaged {
    pub root: PathBuf,
    pub existing: Option<ManagedVault>,
    pub storage: StorageBinding,
    pub request: UnlockRequest,
    pub secrets: Arc<dyn SecretStore>,
    pub secret_input: SecretString,
    pub cancelled: Arc<AtomicBool>,
    pub recover: bool,
}

impl OpenManaged {
    #[allow(clippy::too_many_lines, clippy::collapsible_if)]
    pub async fn run(mut self) -> Result<UnlockedVault, String> {
        let existing = self.existing.is_some();
        let root = self.root.clone();
        let name = self.request.create.as_ref().map_or_else(
            || {
                self.request
                    .path
                    .file_stem()
                    .map_or("Vault".into(), |s| s.to_string_lossy().into_owned())
            },
            |(name, _)| name.clone(),
        );
        let (store, record, missing) = tokio::task::spawn_blocking(move || {
            let store = ManagedVaultStore::open(root).map_err(|e| e.to_string())?;
            let record = if let Some(record) = self.existing {
                record
            } else {
                store
                    .allocate(name, self.storage)
                    .map_err(|e| e.to_string())?
            };
            let path = store.working_path(&record.id).map_err(|e| e.to_string())?;
            let missing = !path.is_file();
            Ok::<_, String>((store, record, missing))
        })
        .await
        .map_err(|e| e.to_string())??;
        if existing && missing && !self.recover {
            return Err(
                "The offline copy is missing. Choose Recover from storage to download it again."
                    .into(),
            );
        }
        let mut cleanup = Staging {
            store: store.clone(),
            id: record.id.clone(),
            retain: existing,
            path: None,
        };
        let needs_fetch = (!existing && self.request.create.is_none()) || (missing && existing);
        let is_create = self.request.create.is_some();
        let mut prepared = None;
        if !existing || needs_fetch {
            let binding = record.storage.clone();
            let secrets = self.secrets;
            let input = self.secret_input;
            let result =
                tokio::task::spawn_blocking(move || provider(&binding, secrets.as_ref(), &input))
                    .await
                    .map_err(|e| e.to_string())?;
            match result {
                Ok((provider, path)) => {
                    if is_create {
                        if let Ok(Some(_)) = provider.stat(&path).await {
                            return Err("A vault already exists at this location. Open it or choose another location.".into());
                        }
                    }
                    if needs_fetch {
                        let bytes = provider
                            .download(&path)
                            .await
                            .map_err(|e| e.to_string())?
                            .bytes;
                        let staging = store
                            .working_path(&record.id)
                            .map_err(|e| e.to_string())?
                            .with_file_name(format!("incoming-{}.kdbx", uuid::Uuid::new_v4()));
                        cleanup.path = Some(staging.clone());
                        self.request.staged = Some(staging.clone());
                        tokio::task::spawn_blocking(move || {
                            mykeepass_kdbx::atomic_write(&staging, &bytes)
                        })
                        .await
                        .map_err(|e| e.to_string())?
                        .map_err(|e| e.to_string())?;
                    }
                    prepared = Some((provider, path));
                }
                Err(error) => return Err(error),
            }
        }
        if self.cancelled.load(Ordering::Acquire) {
            return Err("Opening cancelled".into());
        }
        self.request.path = store.working_path(&record.id).map_err(|e| e.to_string())?;
        let cancelled = self.cancelled.clone();
        let store_copy = store.clone();
        let mut record_copy = record.clone();
        let mut opened = tokio::task::spawn_blocking(move || {
            let mut opened = self.request.run()?;
            if cancelled.load(Ordering::Acquire) {
                return Err("Opening cancelled".into());
            }
            if !is_create {
                record_copy.initial_publication = false;
            }
            store_copy.save(&record_copy).map_err(|e| e.to_string())?;
            opened.managed = Some(Box::new(ManagedSync {
                store: store_copy,
                record: record_copy,
            }));
            opened.new_registration = !existing;
            Ok::<_, String>(opened)
        })
        .await
        .map_err(|e| e.to_string())??;
        cleanup.retain = true;
        // Local create can complete its first create-only publish before returning.
        // Network publication is left to the orchestrator, so an offline server
        // cannot hold a newly created vault's workspace hostage.
        if is_create
            && let Some((provider, path)) = prepared
            && matches!(record.storage, StorageBinding::LocalFile(_))
        {
            if let Some(managed) = &opened.managed {
                let _ = managed
                    .reconcile(
                        &opened.vault,
                        provider.as_ref(),
                        &path,
                        &mut mykeepass_sync::SyncSessionState::default(),
                        None,
                        mykeepass_sync::SyncCycleOptions::default(),
                    )
                    .await;
                let context = managed.clone();
                opened.managed = tokio::task::spawn_blocking(move || {
                    let record = context
                        .store
                        .list()
                        .ok()?
                        .into_iter()
                        .find(|r| r.id == context.record.id)?;
                    Some(Box::new(ManagedSync {
                        store: context.store,
                        record,
                    }))
                })
                .await
                .map_err(|e| e.to_string())?;
            }
        }
        Ok(opened)
    }
}
