//! Serialized settings I/O. Commands are admitted before their futures are polled.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};

use mykeepass_core::SecretStore;
use mykeepass_platform_desktop::{AppConfig, WebDavAuthKind, WebDavUploadMode};
use mykeepass_sync_webdav::{UploadStrategy, WebDavAuth, WebDavClient, WebDavConfig};
use secrecy::SecretString;
use tokio::sync::oneshot;

type Job = Box<dyn FnOnce(&mut AppConfig, &dyn SecretStore, &std::path::Path) + Send>;

pub(crate) struct SettingsWorker {
    sender: Option<mpsc::SyncSender<Job>>,
    pending: Arc<AtomicUsize>,
}

impl SettingsWorker {
    pub(crate) fn new(config: AppConfig, path: PathBuf, secrets: Arc<dyn SecretStore>) -> Self {
        let (sender, receiver) = mpsc::sync_channel::<Job>(16);
        let started = std::thread::Builder::new()
            .name("settings-io".into())
            .spawn(move || {
                let mut config = config;
                for job in receiver {
                    job(&mut config, secrets.as_ref(), &path);
                }
            });
        Self {
            sender: started.ok().map(|_| sender),
            pending: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub(crate) fn pending(&self) -> bool {
        self.pending.load(Ordering::Acquire) > 0
    }

    pub(crate) fn submit<T: Send + 'static>(
        &self,
        job: impl FnOnce(&mut AppConfig, &dyn SecretStore, &std::path::Path) -> Result<T, String>
        + Send
        + 'static,
    ) -> impl Future<Output = Result<T, String>> + Send + 'static {
        let (sender, receiver) = oneshot::channel();
        let queued = if let Some(queue) = &self.sender {
            let pending = Arc::clone(&self.pending);
            pending.fetch_add(1, Ordering::AcqRel);
            let worker_pending = Arc::clone(&pending);
            let result = queue.try_send(Box::new(move |config, secrets, path| {
                let result = job(config, secrets, path);
                worker_pending.fetch_sub(1, Ordering::AcqRel);
                let _ = sender.send(result);
            }));
            if result.is_err() {
                pending.fetch_sub(1, Ordering::AcqRel);
            }
            result.is_ok()
        } else {
            false
        };
        async move {
            if !queued {
                return Err("Settings worker unavailable or busy; try again".into());
            }
            receiver
                .await
                .unwrap_or_else(|_| Err("Settings worker unavailable".into()))
        }
    }
}

pub(crate) fn credential_present(
    secrets: &dyn SecretStore,
    config: &AppConfig,
) -> Result<bool, String> {
    Ok(
        WebDavAuth::load_from_secret_store(secrets, &config.webdav.credential_key)
            .map_err(|e| e.to_string())?
            .is_some_and(|auth| !matches!(auth, WebDavAuth::None)),
    )
}

pub(crate) fn resolve_auth(
    config: &AppConfig,
    input: &SecretString,
    secrets: &dyn SecretStore,
) -> Result<WebDavAuth, String> {
    use secrecy::ExposeSecret as _;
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

/// A prepared HTTP client; debug output deliberately omits credentials.
#[derive(Clone)]
pub struct PreparedClient(pub(crate) Arc<dyn mykeepass_sync::StorageProvider>);

impl std::fmt::Debug for PreparedClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PreparedClient")
    }
}

pub(crate) fn build_client(config: &AppConfig, auth: WebDavAuth) -> Result<PreparedClient, String> {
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
        .pin_custom_root_cas_only(webdav.pin_custom_ca_only);
    if let Some(path) = &webdav.custom_ca_path {
        cfg = cfg.with_custom_root_ca_pem(
            std::fs::read(path).map_err(|e| format!("Failed to read custom root CA PEM: {e}"))?,
        );
    }
    WebDavClient::new(cfg)
        .map(|client| PreparedClient(Arc::new(client)))
        .map_err(|e| e.to_string())
}
