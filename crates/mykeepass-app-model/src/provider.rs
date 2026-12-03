//! Shared managed-storage provider resolution (local file & WebDAV).
//!
//! Pure Rust and toolkit-independent; always invoked on blocking workers,
//! never on UI threads.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use mykeepass_core::SecretStore;
use mykeepass_core::managed::StorageBinding;
use mykeepass_desktop_config::{AppConfig, WebDavAuthKind, WebDavSyncSettings, WebDavUploadMode};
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
/// Reports invalid WebDAV config, missing credentials, or secret-store errors.
pub fn prepare_storage_provider(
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
            restore_webdav_config(binding, &mut config)?;
            let auth = resolve_webdav_auth(&config, input, secrets)?;
            let client = build_webdav_client(&config, auth.clone())?;
            auth.save_to_secret_store(secrets, &config.webdav.credential_key)
                .map_err(|e| e.to_string())?;
            Ok((client, config.webdav.remote_path))
        }
    }
}
