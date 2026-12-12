//! Cross-platform user-private local IPC listener (`interprocess`) for `mykeepass-proxy`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use interprocess::local_socket::tokio::prelude::*;
use interprocess::local_socket::{GenericFilePath, ListenerOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tracing::{debug, warn};

use crate::BrowserError;
use crate::crypto::BrowserSession;
use crate::protocol::{
    BrowserProtocolHandler, BrowserVaultPort, ERR_DATABASE_NOT_OPENED, error_response,
};

/// Maximum native messaging / IPC frame size (4 MiB).
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONNECTIONS: usize = 16;
const MAX_IN_FLIGHT_FRAMES: usize = 32;
const MAX_PER_ACTION_IN_FLIGHT: usize = 8;
const FRAME_DEADLINE: Duration = Duration::from_secs(10);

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
            return PathBuf::from(runtime)
                .join("mykeepass-browser")
                .join("browser.sock");
        }
        let uid = rustix::process::geteuid().as_raw();
        std::env::temp_dir()
            .join(format!("mkp-browser-{uid}"))
            .join("browser.sock")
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
    let first = reader
        .read(&mut len_buf[..1])
        .await
        .map_err(|e| BrowserError::Ipc(format!("IPC read length failed: {e}")))?;
    if first == 0 {
        return Ok(None);
    }
    tokio::time::timeout(FRAME_DEADLINE, async {
        reader
            .read_exact(&mut len_buf[1..])
            .await
            .map_err(|e| BrowserError::Ipc(format!("IPC read length failed: {e}")))?;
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
            .map_err(|_| BrowserError::Ipc("IPC frame is not UTF-8".into()))
    })
    .await
    .map_err(|_| BrowserError::Ipc("IPC frame read timed out".into()))?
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
    shutdown_tx: watch::Sender<bool>,
    vault_status: watch::Sender<bool>,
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
        let endpoint_lock = reserve_socket_path(&socket_path)?;

        let name = socket_path
            .as_os_str()
            .to_fs_name::<GenericFilePath>()
            .map_err(|e| BrowserError::Ipc(format!("invalid socket path: {e}")))?;

        let options = ListenerOptions::new().name(name);
        #[cfg(windows)]
        let options = {
            use interprocess::os::windows::local_socket::ListenerOptionsExt as _;
            use interprocess::os::windows::security_descriptor::SecurityDescriptor;
            let descriptor =
                SecurityDescriptor::deserialize(widestring::u16cstr!("D:P(A;;GA;;;OW)")).map_err(
                    |e| BrowserError::Ipc(format!("invalid browser pipe security descriptor: {e}")),
                )?;
            options.security_descriptor(descriptor)
        };
        let listener = options
            .create_tokio()
            .map_err(|e| BrowserError::Ipc(format!("failed to bind browser IPC listener: {e}")))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if let Err(e) =
                std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
            {
                return Err(BrowserError::Ipc(format!(
                    "failed to secure browser IPC socket: {e}"
                )));
            }
        }

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let (vault_status, status_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            #[cfg(unix)]
            let _endpoint_lock = endpoint_lock;
            let listener = listener;
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        debug!("browser IPC server shutting down");
                        break;
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {}
                    accepted = listener.accept() => {
                        match accepted {
                            Ok(stream) if connections.len() < MAX_CONNECTIONS => {
                                let h = Arc::clone(&handler);
                                let mut revoked = shutdown_rx.clone();
                                let status_rx = status_rx.clone();
                                connections.spawn(async move {
                                    tokio::select! {
                                        biased;
                                        _ = revoked.wait_for(|revoked| *revoked) => {}
                                        () = handle_connection(stream, h, status_rx) => {}
                                    }
                                });
                            }
                            Ok(_) => {}
                            Err(e) => {
                                warn!("browser IPC accept error: {e}");
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }
                        }
                    }
                }
            }
            drop(listener);
            connections.shutdown().await;
        });

        Ok(Self {
            socket_path,
            shutdown_tx,
            vault_status,
            task: Some(task),
        })
    }

    /// Returns the bound local socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Notifies connected extensions when the active database locks or opens.
    pub fn notify_vault_status(&self, unlocked: bool) {
        self.vault_status.send_replace(unlocked);
    }

    /// Gracefully shuts down the listener and removes the socket file on Unix.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

#[cfg(unix)]
fn reserve_socket_path(path: &Path) -> Result<std::fs::File, BrowserError> {
    use std::os::unix::fs::{
        DirBuilderExt as _, FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _,
    };

    let parent = path
        .parent()
        .ok_or_else(|| BrowserError::Ipc("browser socket has no parent directory".into()))?;
    match std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)
    {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => {
            return Err(BrowserError::Ipc(format!(
                "cannot create browser socket directory: {error}"
            )));
        }
    }
    let metadata = parent.symlink_metadata().map_err(|error| {
        BrowserError::Ipc(format!("cannot inspect browser socket directory: {error}"))
    })?;
    if !metadata.is_dir()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
    {
        return Err(BrowserError::Ipc(
            "browser socket directory must be private and owned by the current user".into(),
        ));
    }
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(path.with_extension("lock"))
        .map_err(|error| {
            BrowserError::Ipc(format!("cannot open browser endpoint lock: {error}"))
        })?;
    lock.try_lock()
        .map_err(|error| BrowserError::Ipc(format!("cannot reserve browser endpoint: {error}")))?;

    match path.symlink_metadata() {
        Ok(metadata) if metadata.file_type().is_socket() => {
            std::fs::remove_file(path).map_err(|error| {
                BrowserError::Ipc(format!("cannot remove stale browser socket: {error}"))
            })?;
        }
        Ok(_) => {
            return Err(BrowserError::Ipc(
                "browser endpoint is occupied by a non-socket file".into(),
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(BrowserError::Ipc(format!(
                "cannot inspect browser endpoint: {error}"
            )));
        }
    }
    Ok(lock)
}

impl Drop for BrowserIpcServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

struct QueuedReply {
    action: &'static str,
    payload: String,
    vault_guard: Option<Arc<dyn BrowserVaultPort>>,
}

fn action_ordering_bucket(raw_json: &str) -> &'static str {
    let action = serde_json::from_str::<serde_json::Value>(raw_json)
        .ok()
        .and_then(|v| {
            v.get("action")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        });
    match action.as_deref() {
        Some("change-public-keys") => "change-public-keys",
        Some("get-databasehash") => "get-databasehash",
        Some("associate") => "associate",
        Some("test-associate") => "test-associate",
        Some("lock-database") => "lock-database",
        Some("get-logins") => "get-logins",
        Some("set-login") => "set-login",
        Some("generate-password") => "generate-password",
        Some("get-database-groups") => "get-database-groups",
        Some("create-new-group") => "create-new-group",
        Some("passkeys-register") => "passkeys-register",
        Some("passkeys-get") => "passkeys-get",
        _ => "__other__",
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_connection(
    stream: interprocess::local_socket::tokio::Stream,
    handler: Arc<BrowserProtocolHandler>,
    mut vault_status: watch::Receiver<bool>,
) {
    let stream = Arc::new(stream);
    let session = Arc::new(tokio::sync::Mutex::new(BrowserSession::new()));
    let total_slots = Arc::new(Semaphore::new(MAX_IN_FLIGHT_FRAMES));
    let (frame_tx, mut frame_rx) = mpsc::channel::<(
        String,
        &'static str,
        tokio::sync::OwnedSemaphorePermit,
        tokio::sync::OwnedSemaphorePermit,
    )>(MAX_IN_FLIGHT_FRAMES);
    let (resp_tx, mut resp_rx) = mpsc::channel::<Option<QueuedReply>>(MAX_IN_FLIGHT_FRAMES);

    let reader_stream = Arc::clone(&stream);
    let reader_total_slots = Arc::clone(&total_slots);
    let reader_fut = async move {
        let mut reader = reader_stream.as_ref();
        let mut action_slots: HashMap<&'static str, Arc<Semaphore>> = HashMap::new();
        loop {
            match read_ipc_frame(&mut reader).await {
                Ok(Some(raw_json)) => {
                    let bucket = action_ordering_bucket(&raw_json);
                    let per_action = action_slots
                        .entry(bucket)
                        .or_insert_with(|| Arc::new(Semaphore::new(MAX_PER_ACTION_IN_FLIGHT)));
                    let Ok(action_permit) = Arc::clone(per_action).try_acquire_owned() else {
                        warn!(
                            action = bucket,
                            "browser IPC per-action queue overloaded; closing connection"
                        );
                        break;
                    };
                    let Ok(total_permit) = Arc::clone(&reader_total_slots).try_acquire_owned()
                    else {
                        warn!("browser IPC connection overloaded; closing connection");
                        break;
                    };
                    if frame_tx
                        .try_send((raw_json, bucket, action_permit, total_permit))
                        .is_err()
                    {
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
    };

    let writer_stream = Arc::clone(&stream);
    let writer_fut = async move {
        let mut writer = writer_stream.as_ref();
        // Start from the current state without sending an initial notification.
        // send_replace also wakes us for repeated states, so clients can see
        // duplicate notifications. Rapid updates may coalesce.
        vault_status.borrow_and_update();
        loop {
            let payload = tokio::select! {
                reply = resp_rx.recv() => {
                    let Some(Some(reply)) = reply else { break };
                    if reply.vault_guard.as_ref().is_some_and(|vault| !vault.is_current()) {
                        error_response(reply.action, ERR_DATABASE_NOT_OPENED, "Vault session ended")
                            .to_string()
                    } else {
                        reply.payload
                    }
                }
                result = vault_status.changed() => {
                    if result.is_err() {
                        break;
                    }
                    if *vault_status.borrow_and_update() {
                        r#"{"action":"database-unlocked"}"#.to_owned()
                    } else {
                        r#"{"action":"database-locked"}"#.to_owned()
                    }
                }
            };
            if !matches!(
                tokio::time::timeout(FRAME_DEADLINE, write_ipc_frame(&mut writer, &payload)).await,
                Ok(Ok(()))
            ) {
                debug!("browser IPC write closed or timed out");
                break;
            }
        }
    };

    let dispatch_fut = async move {
        let mut in_flight: JoinSet<()> = JoinSet::new();
        let mut action_tails: HashMap<&'static str, oneshot::Receiver<()>> = HashMap::new();
        loop {
            tokio::select! {
                biased;
                _ = in_flight.join_next(), if !in_flight.is_empty() => {}
                received = frame_rx.recv() => {
                    let Some((raw_json, bucket, action_permit, total_permit)) = received else {
                        break;
                    };
                    let prev_done = action_tails.remove(bucket);
                    let (done_tx, done_rx) = oneshot::channel::<()>();
                    action_tails.insert(bucket, done_rx);

                    let h = Arc::clone(&handler);
                    let s = Arc::clone(&session);
                    let tx = resp_tx.clone();
                    in_flight.spawn(async move {
                        let _action_permit = action_permit;
                        let _total_permit = total_permit;
                        if let Some(prev) = prev_done {
                            let _ = prev.await;
                        }
                        let (response, vault_guard) =
                            h.handle_frame_shared_with_vault(&s, &raw_json).await;
                        let Ok(payload) = serde_json::to_string(&response) else {
                            let _ = tx.send(None).await;
                            let _ = done_tx.send(());
                            return;
                        };
                        let _ = tx.send(Some(QueuedReply { action: bucket, payload, vault_guard })).await;
                        let _ = done_tx.send(());
                    });
                }
            }
        }
        in_flight.shutdown().await;
    };

    tokio::select! {
        biased;
        () = writer_fut => {}
        () = reader_fut => {}
        () = dispatch_fut => {}
    }
}
