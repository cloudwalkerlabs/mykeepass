//! Shared managed-storage provider resolution (local file & WebDAV).
//!
//! Pure Rust and toolkit-independent; always invoked on blocking workers,
//! never on UI threads.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use mykeepass_app_config::{AppConfig, WebDavAuthKind, WebDavSyncSettings, WebDavUploadMode};
use mykeepass_core::SecretStore;
use mykeepass_core::managed::StorageBinding;
use mykeepass_sync::{StorageProvider, local::LocalFileStorage};
use mykeepass_sync_webdav::{UploadStrategy, WebDavAuth, WebDavClient, WebDavConfig};
use secrecy::{ExposeSecret, SecretString};

/// User-selected storage destination when onboarding a vault.
#[derive(Debug, Clone)]
pub enum StorageDestination {
    /// Local `.kdbx` file (including cloud-synced folders).
    LocalFile(PathBuf),
    /// Remote WebDAV server destination.
    WebDav(WebDavSyncSettings),
    /// Scoped platform document (Android SAF `content://` URI or future iOS security-scoped bookmark).
    PlatformDocument {
        /// Opaque platform document identifier.
        id: String,
        /// User-facing document filename.
        display_name: String,
        /// Non-secret provider label (e.g. `"Device / Cloud File"`).
        provider_hint: String,
    },
}

/// Platform factory that resolves a [`StorageBinding::PlatformDocument`] into a
/// [`StorageProvider`] and provider resource identifier.
///
/// Android shells inject an SAF `ContentResolver` factory; future iOS shells inject
/// an `NSFileCoordinator` + security-scoped bookmark factory; tests inject fakes.
pub trait DocumentStorageFactory: Send + Sync {
    /// Opens a [`StorageProvider`] for the given platform document binding.
    ///
    /// Returns `(provider, resource_id)` passed to [`StorageProvider`] operations.
    ///
    /// # Errors
    /// Returns a user-actionable error if permission was revoked or the backend is unavailable.
    fn open_document(
        &self,
        id: &str,
        display_name: &str,
        provider_hint: &str,
    ) -> Result<(Arc<dyn StorageProvider>, String), String>;
}

/// Converts a [`StorageDestination`] into a persisted [`StorageBinding`].
///
/// # Errors
/// Returns an error if WebDAV settings cannot be serialized or required fields are empty.
pub fn build_storage_binding(destination: StorageDestination) -> Result<StorageBinding, String> {
    match destination {
        StorageDestination::LocalFile(path) => {
            if path.as_os_str().is_empty() {
                return Err("Please choose a local vault file path".into());
            }
            Ok(StorageBinding::LocalFile(path))
        }
        StorageDestination::WebDav(settings) => {
            if settings.base_url.trim().is_empty() {
                return Err("Please enter a WebDAV server URL".into());
            }
            if settings.remote_path.trim().is_empty() {
                return Err("Please enter a remote vault path".into());
            }
            let mut options = BTreeMap::new();
            options.insert(
                "settings".into(),
                serde_json::to_string(&settings).map_err(|e| e.to_string())?,
            );
            Ok(StorageBinding::WebDav {
                base_url: settings.base_url,
                resource: settings.remote_path,
                credential_key: settings.credential_key,
                options,
            })
        }
        StorageDestination::PlatformDocument {
            id,
            display_name,
            provider_hint,
        } => {
            if id.trim().is_empty() {
                return Err("Please select a vault file".into());
            }
            let display_name = if display_name.trim().is_empty() {
                "Vault.kdbx".to_owned()
            } else {
                display_name
            };
            let provider_hint = if provider_hint.trim().is_empty() {
                "Device / Cloud File".to_owned()
            } else {
                provider_hint
            };
            Ok(StorageBinding::PlatformDocument {
                id,
                display_name,
                provider_hint,
            })
        }
    }
}

/// Restores [`AppConfig::webdav`] from a persisted [`StorageBinding`].
///
/// # Errors
/// Returns an error if stored WebDAV metadata JSON is malformed.
pub fn restore_webdav_config(
    binding: &StorageBinding,
    config: &mut AppConfig,
) -> Result<(), String> {
    match binding {
        StorageBinding::LocalFile(_) | StorageBinding::PlatformDocument { .. } => {
            config.webdav.enabled = false;
        }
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

/// Resolves WebDAV authentication from explicit input or the injected [`SecretStore`].
///
/// # Errors
/// Returns an error if credentials are required but neither entered nor stored.
pub fn resolve_webdav_auth(
    config: &AppConfig,
    input: &SecretString,
    secrets: &dyn SecretStore,
) -> Result<WebDavAuth, String> {
    if config.webdav.auth_kind == WebDavAuthKind::None {
        return Ok(WebDavAuth::None);
    }
    let password = if input.expose_secret().is_empty() {
        match WebDavAuth::load_from_secret_store(secrets, &config.webdav.credential_key)
            .map_err(|e| e.to_string())?
        {
            Some(
                WebDavAuth::Basic { password, .. }
                | WebDavAuth::Digest { password, .. }
                | WebDavAuth::Auto { password, .. }
                | WebDavAuth::Bearer(password),
            ) => password,
            _ => return Err("Please enter a WebDAV password or token".into()),
        }
    } else {
        input.clone()
    };
    let username = config.webdav.username.clone();
    Ok(match config.webdav.auth_kind {
        WebDavAuthKind::None => WebDavAuth::None,
        WebDavAuthKind::Basic => WebDavAuth::Basic { username, password },
        WebDavAuthKind::Digest => WebDavAuth::Digest { username, password },
        WebDavAuthKind::Auto => WebDavAuth::Auto { username, password },
        WebDavAuthKind::Bearer => WebDavAuth::Bearer(password),
    })
}

/// Builds a pure-Rust [`WebDavClient`] from [`AppConfig`] and [`WebDavAuth`].
///
/// # Errors
/// Reports invalid URLs, unreadable custom CA PEM files, or TLS client build failures.
pub fn build_webdav_client(
    config: &AppConfig,
    auth: WebDavAuth,
) -> Result<Arc<WebDavClient>, String> {
    let webdav = &config.webdav;
    if webdav.base_url.trim().is_empty() {
        return Err("WebDAV base URL is required".into());
    }
    let strategy = match webdav.upload_strategy {
        WebDavUploadMode::DirectPut => UploadStrategy::DirectPut,
        WebDavUploadMode::TempPutThenMove => UploadStrategy::TempPutThenMove,
    };
    let mut cfg = WebDavConfig::new(webdav.base_url.trim())
        .with_auth(auth)
        .with_upload_strategy(strategy)
        .pin_custom_root_cas_only(webdav.pin_custom_ca_only)
        .with_accept_invalid_certs(webdav.accept_invalid_certs);
    if let Some(path) = &webdav.custom_ca_path {
        cfg = cfg.with_custom_root_ca_pem(
            std::fs::read(path).map_err(|e| format!("Failed to read custom root CA PEM: {e}"))?,
        );
    }
    WebDavClient::new(cfg)
        .map(Arc::new)
        .map_err(|e| e.to_string())
}

/// Prepares the [`StorageProvider`] and provider resource path for `binding`.
///
/// # Errors
/// Reports invalid WebDAV config, missing credentials, missing platform document factory,
/// or secret-store errors.
pub fn prepare_storage_provider(
    binding: &StorageBinding,
    secrets: &dyn SecretStore,
    input: &SecretString,
    document_factory: Option<&dyn DocumentStorageFactory>,
) -> Result<(Arc<dyn StorageProvider>, String), String> {
    let prepared = resolve_storage_provider(binding, secrets, input, document_factory)?;
    if !input.expose_secret().is_empty()
        && let Some(auth) = prepared.webdav_credentials
    {
        auth.save(secrets)?;
    }
    Ok((prepared.provider, prepared.resource))
}

pub(crate) struct PreparedStorage {
    pub(crate) provider: Arc<dyn StorageProvider>,
    pub(crate) resource: String,
    pub(crate) webdav_credentials: Option<WebDavCredentials>,
}

pub(crate) struct WebDavCredentials {
    key: String,
    auth: WebDavAuth,
}

impl WebDavCredentials {
    pub(crate) fn save(self, secrets: &dyn SecretStore) -> Result<(), String> {
        self.auth
            .save_to_secret_store(secrets, &self.key)
            .map_err(|e| e.to_string())
    }
}

pub(crate) fn resolve_storage_provider(
    binding: &StorageBinding,
    secrets: &dyn SecretStore,
    input: &SecretString,
    document_factory: Option<&dyn DocumentStorageFactory>,
) -> Result<PreparedStorage, String> {
    match binding {
        StorageBinding::LocalFile(path) => Ok(PreparedStorage {
            provider: Arc::new(LocalFileStorage::coordinated()),
            resource: path.display().to_string(),
            webdav_credentials: None,
        }),
        StorageBinding::WebDav { .. } => {
            let mut config = AppConfig::default();
            restore_webdav_config(binding, &mut config)?;
            let auth = resolve_webdav_auth(&config, input, secrets)?;
            let client = build_webdav_client(&config, auth.clone())?;
            let webdav_credentials = match auth {
                WebDavAuth::None => None,
                auth => Some(WebDavCredentials {
                    key: config.webdav.credential_key,
                    auth,
                }),
            };
            Ok(PreparedStorage {
                provider: client,
                resource: config.webdav.remote_path,
                webdav_credentials,
            })
        }
        StorageBinding::PlatformDocument {
            id,
            display_name,
            provider_hint,
        } => {
            let factory = document_factory.ok_or_else(|| {
                "Platform document storage is not available in this shell".to_owned()
            })?;
            let (provider, resource) = factory.open_document(id, display_name, provider_hint)?;
            Ok(PreparedStorage {
                provider,
                resource,
                webdav_credentials: None,
            })
        }
    }
}
