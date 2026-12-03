//! Cross-platform user-private local IPC listener (`interprocess`) for `mykeepass-proxy`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use interprocess::local_socket::tokio::prelude::*;
use interprocess::local_socket::{GenericFilePath, ListenerOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tracing::{debug, warn};

use crate::BrowserError;
use crate::crypto::BrowserSession;
use crate::protocol::BrowserProtocolHandler;

/// Maximum native messaging / IPC frame size (4 MiB).
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Default local IPC endpoint path for the current user.
///
/// Kept short (under `$XDG_RUNTIME_DIR` or `/tmp`) to stay well below the 107-byte
/// Unix domain socket path limit.
#[must_use]
pub fn default_socket_path() -> PathBuf {
    #[cfg(unix)]
    {
        if let Ok(runtime) = std::env::var("XDG_RUNTIME_DIR")
            && !runtime.is_empty()
        {
            return PathBuf::from(runtime).join("mykeepass-browser.sock");
        }
        std::env::temp_dir().join("mykeepass-browser.sock")
    }
    #[cfg(windows)]
    {
        let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_owned());
        PathBuf::from(format!(r"\\.\pipe\mykeepass-browser-{user}"))
    }
}

/// Reads one 4-byte native-endian length-prefixed UTF-8 frame from an async reader.
///
/// Returns `Ok(None)` on clean EOF.
///
/// # Errors
///
/// Returns [`BrowserError::Ipc`] if the frame exceeds [`MAX_FRAME_BYTES`], is truncated,
/// or is not valid UTF-8.
pub async fn read_ipc_frame<R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> Result<Option<String>, BrowserError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(BrowserError::Ipc(format!("IPC read length failed: {e}"))),
    }
    let len = u32::from_ne_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(BrowserError::Ipc(format!(
            "invalid IPC frame length: {len} bytes"
        )));
    }
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|e| BrowserError::Ipc(format!("IPC read payload failed: {e}")))?;
    String::from_utf8(payload)
        .map(Some)
        .map_err(|e| BrowserError::Ipc(format!("IPC frame is not UTF-8: {e}")))
}

/// Writes one 4-byte native-endian length-prefixed UTF-8 frame to an async writer.
///
/// # Errors
///
/// Returns [`BrowserError::Ipc`] if the payload exceeds [`MAX_FRAME_BYTES`] or writing fails.
pub async fn write_ipc_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    payload: &str,
) -> Result<(), BrowserError> {
    let bytes = payload.as_bytes();
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(BrowserError::Ipc(format!(
            "outgoing IPC frame too large: {} bytes",
            bytes.len()
        )));
    }
    let len = u32::try_from(bytes.len())
        .map_err(|_| BrowserError::Ipc("outgoing IPC frame length overflow".into()))?;
    writer
        .write_all(&len.to_ne_bytes())
        .await
        .map_err(|e| BrowserError::Ipc(format!("IPC write length failed: {e}")))?;
    writer
        .write_all(bytes)
        .await
        .map_err(|e| BrowserError::Ipc(format!("IPC write payload failed: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| BrowserError::Ipc(format!("IPC flush failed: {e}")))
}

/// Running local IPC server handle. Dropping or calling [`Self::shutdown`] stops the listener.
pub struct BrowserIpcServer {
    socket_path: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl BrowserIpcServer {
    /// Starts a user-private local IPC listener at `socket_path` serving `handler`.
    ///
    /// # Errors
    ///
    /// Returns [`BrowserError::Ipc`] if binding the socket fails.
    pub fn bind(
        socket_path: PathBuf,
        handler: Arc<BrowserProtocolHandler>,
    ) -> Result<Self, BrowserError> {
        #[cfg(unix)]
        {
            if let Some(parent) = socket_path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    BrowserError::Ipc(format!("failed to create socket parent dir: {e}"))
                })?;
            }
            if socket_path.exists() {
                let _ = std::fs::remove_file(&socket_path);
            }
        }

        let name = socket_path
            .as_os_str()
            .to_fs_name::<GenericFilePath>()
            .map_err(|e| BrowserError::Ipc(format!("invalid socket path: {e}")))?;

        let listener = ListenerOptions::new()
            .name(name)
            .create_tokio()
            .map_err(|e| BrowserError::Ipc(format!("failed to bind browser IPC listener: {e}")))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if let Err(e) =
                std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
            {
                warn!("failed to set 0600 permissions on browser IPC socket: {e}");
            }
        }

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        #[cfg(unix)]
        let path_for_cleanup = socket_path.clone();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        debug!("browser IPC server shutting down");
                        break;
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok(stream) => {
                                let h = Arc::clone(&handler);
                                tokio::spawn(async move {
                                    handle_connection(stream, h).await;
                                });
                            }
                            Err(e) => {
                                warn!("browser IPC accept error: {e}");
                            }
                        }
                    }
                }
            }
            #[cfg(unix)]
            {
                let _ = std::fs::remove_file(&path_for_cleanup);
            }
        });

        Ok(Self {
            socket_path,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    /// Returns the bound local socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Gracefully shuts down the listener and removes the socket file on Unix.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for BrowserIpcServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

async fn handle_connection(
    stream: interprocess::local_socket::tokio::Stream,
    handler: Arc<BrowserProtocolHandler>,
) {
    let mut reader = &stream;
    let mut writer = &stream;
    let mut session = BrowserSession::new();
    loop {
        match read_ipc_frame(&mut reader).await {
            Ok(Some(raw_json)) => {
                let response = handler.handle_frame(&mut session, &raw_json).await;
                if let Ok(resp_str) = serde_json::to_string(&response)
                    && let Err(e) = write_ipc_frame(&mut writer, &resp_str).await
                {
                    debug!("browser IPC write closed: {e}");
                    break;
                }
            }
            Ok(None) => break,
            Err(e) => {
                debug!("browser IPC read ended: {e}");
                break;
            }
        }
    }
}
