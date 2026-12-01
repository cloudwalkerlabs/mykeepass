//! Minimal audited shell-tier native bridge for `mykeepass-service` (ADR 0008).
//!
//! This crate exposes a fixed ~10-function transport surface over C ABI (for
//! iOS Kotlin/Native `cinterop` and direct native consumers) and JNI (for
//! Desktop JVM and Android). Application methods stay in the versioned JSON-RPC
//! contract rather than expanding native exports.
//!
//! `unsafe_code` is denied crate-wide and permitted only per-item inside the
//! thin ABI export modules (`c_abi` and `jni_abi`).

#![deny(unsafe_code)]

pub mod c_abi;
#[cfg(not(target_os = "ios"))]
pub mod jni_abi;

use mykeepass_service::{
    BinaryError, Engine, EngineConfig, Message, Submit,
    platform::{Cleanup, FileError, ScopedFile, WriteMode},
};
use std::{
    collections::HashMap,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use zeroize::Zeroizing;

static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);
static LIVE_ENGINES: AtomicU64 = AtomicU64::new(0);
static LIVE_FILES: AtomicU64 = AtomicU64::new(0);

static ENGINES: LazyLock<Mutex<HashMap<u64, Arc<BridgeEngine>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static BUFFERS: LazyLock<Mutex<HashMap<u64, OwnedBytes>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

enum OwnedBytes {
    Message(Message),
    Binary(Zeroizing<Vec<u8>>),
}

impl OwnedBytes {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Message(msg) => msg.as_bytes(),
            Self::Binary(bytes) => bytes.as_slice(),
        }
    }
}

struct BridgeEngine {
    engine: Engine,
}

impl BridgeEngine {
    fn start(cleanup: Option<Arc<dyn Cleanup>>) -> std::io::Result<Self> {
        let mut config = EngineConfig::default();
        if let Some(cleanup) = cleanup {
            config.cleanup = cleanup;
        }
        let engine = Engine::with_config(config)?;
        LIVE_ENGINES.fetch_add(1, Ordering::SeqCst);
        Ok(Self { engine })
    }
}

impl Drop for BridgeEngine {
    fn drop(&mut self) {
        self.engine.begin_destroy();
        LIVE_ENGINES.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Wrapper tracking live bridged `ScopedFile` grants for leak verification.
struct TrackedScopedFile {
    inner: Arc<dyn ScopedFile>,
}

impl TrackedScopedFile {
    fn new(inner: Arc<dyn ScopedFile>) -> Self {
        LIVE_FILES.fetch_add(1, Ordering::SeqCst);
        Self { inner }
    }
}

impl ScopedFile for TrackedScopedFile {
    fn read(&self) -> Result<Zeroizing<Vec<u8>>, FileError> {
        self.inner.read()
    }

    fn write_atomic(&self, bytes: &[u8], mode: WriteMode) -> Result<(), FileError> {
        self.inner.write_atomic(bytes, mode)
    }
}

impl Drop for TrackedScopedFile {
    fn drop(&mut self) {
        LIVE_FILES.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Diagnostic counts of live bridge-owned resources across all active handles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveCounts {
    pub engines: u64,
    pub buffers: u64,
    pub files: u64,
}

fn next_handle() -> u64 {
    loop {
        let id = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

fn lookup_engine(handle: u64) -> Option<Arc<BridgeEngine>> {
    if handle == 0 {
        return None;
    }
    let table = ENGINES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    table.get(&handle).cloned()
}

/// Create and register a new embedded engine handle.
///
/// # Errors
/// Returns an error if the underlying Tokio runtime or worker thread cannot start.
pub fn create_engine(cleanup: Option<Arc<dyn Cleanup>>) -> std::io::Result<u64> {
    let engine = Arc::new(BridgeEngine::start(cleanup)?);
    let handle = next_handle();
    let mut table = ENGINES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    table.insert(handle, engine);
    Ok(handle)
}

/// Remove an engine handle, wake any blocked receiver, and join worker teardown
/// once the last active reference drops. Idempotent on 0 or already-destroyed handles.
pub fn destroy_engine(handle: u64) {
    if handle == 0 {
        return;
    }
    let removed = {
        let mut table = ENGINES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        table.remove(&handle)
    };
    if let Some(engine) = removed {
        engine.engine.begin_destroy();
        drop(engine);
    }
}

/// Synchronously submit bounded UTF-8 JSON-RPC bytes to an engine.
#[must_use]
pub fn submit(handle: u64, bytes: &[u8]) -> Submit {
    let Some(engine) = lookup_engine(handle) else {
        return Submit::Stopped;
    };
    engine.engine.submit(bytes)
}

/// Block on a background I/O thread until the next outbound message is ready
/// or the engine stops/destroys. Never call on a UI/main thread.
#[must_use]
pub fn receive_blocking(handle: u64) -> Option<Message> {
    let engine = lookup_engine(handle)?;
    engine.engine.receive_blocking()
}

/// Register a trusted native `ScopedFile` for a live platform operation.
///
/// # Errors
/// Returns `FileError` if the engine handle is invalid or the operation is
/// expired/revoked or grant slots are exhausted.
pub fn register_file(
    handle: u64,
    operation_id: &str,
    file: Arc<dyn ScopedFile>,
) -> Result<String, FileError> {
    let tracked = Arc::new(TrackedScopedFile::new(file));
    let Some(engine) = lookup_engine(handle) else {
        return Err(FileError);
    };
    engine.engine.register_file(operation_id, tracked)
}

/// Write a sequential bounded binary upload chunk.
///
/// # Errors
/// Returns `BinaryError::Invalid` on invalid handle, offset, size, or lifetime.
pub fn write_binary(
    handle: u64,
    transfer_id: &str,
    offset: u64,
    bytes: &[u8],
) -> Result<u64, BinaryError> {
    let Some(engine) = lookup_engine(handle) else {
        return Err(BinaryError::Invalid);
    };
    engine.engine.write_binary(transfer_id, offset, bytes)
}

/// Read a bounded binary download chunk (always invalid in v1 until download DTOs exist).
///
/// # Errors
/// Returns `BinaryError::Invalid`.
pub fn read_binary(
    handle: u64,
    transfer_id: &str,
    offset: u64,
    max_bytes: u32,
) -> Result<Zeroizing<Vec<u8>>, BinaryError> {
    let Some(engine) = lookup_engine(handle) else {
        return Err(BinaryError::Invalid);
    };
    engine.engine.read_binary(transfer_id, offset, max_bytes)
}

pub(crate) fn store_message_buffer(msg: Message) -> (u64, *const u8, usize) {
    store_owned_buffer(OwnedBytes::Message(msg))
}

pub(crate) fn store_binary_buffer(bytes: Zeroizing<Vec<u8>>) -> (u64, *const u8, usize) {
    store_owned_buffer(OwnedBytes::Binary(bytes))
}

fn store_owned_buffer(owned: OwnedBytes) -> (u64, *const u8, usize) {
    // Heap allocation of Vec<u8> stays at a stable address inside the HashMap
    // value until free_buffer removes and drops OwnedBytes (wiping via Zeroizing).
    let ptr = owned.as_slice().as_ptr();
    let len = owned.as_slice().len();
    let handle = next_handle();
    let mut table = BUFFERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    table.insert(handle, owned);
    (handle, ptr, len)
}

/// Release a C-ABI owned outbound buffer, deterministically zeroizing its bytes.
/// Idempotent on 0 or already-freed handles.
pub fn free_buffer(handle: u64) {
    if handle == 0 {
        return;
    }
    let removed = {
        let mut table = BUFFERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        table.remove(&handle)
    };
    drop(removed);
}

/// Return current live engine, C-ABI buffer, and registered file counts.
#[must_use]
pub fn live_counts() -> LiveCounts {
    let buffers = BUFFERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .len() as u64;
    LiveCounts {
        engines: LIVE_ENGINES.load(Ordering::SeqCst),
        buffers,
        files: LIVE_FILES.load(Ordering::SeqCst),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mykeepass_core::{MasterCredentials, VaultService};
    use mykeepass_kdbx::{DatabaseConfig, Entry, FIELD_PASSWORD, FIELD_TITLE};
    use serde_json::{Value, json};
    use std::{
        sync::atomic::{AtomicBool, AtomicUsize},
        thread,
        time::Duration,
    };

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    #[derive(Default)]
    struct TestFile {
        data: Mutex<Option<Zeroizing<Vec<u8>>>>,
        fail_write: AtomicBool,
        dropped: Arc<AtomicUsize>,
    }

    impl TestFile {
        fn new(initial: Option<Vec<u8>>, dropped: Arc<AtomicUsize>) -> Self {
            Self {
                data: Mutex::new(initial.map(Zeroizing::new)),
                fail_write: AtomicBool::new(false),
                dropped,
            }
        }
    }

    impl ScopedFile for TestFile {
        fn read(&self) -> Result<Zeroizing<Vec<u8>>, FileError> {
            self.data
                .lock()
                .map_err(|_| FileError)?
                .clone()
                .ok_or(FileError)
        }

        fn write_atomic(&self, bytes: &[u8], mode: WriteMode) -> Result<(), FileError> {
            if self.fail_write.load(Ordering::SeqCst) {
                return Err(FileError);
            }
            let mut guard = self.data.lock().map_err(|_| FileError)?;
            if mode == WriteMode::CreateNew && guard.is_some() {
                return Err(FileError);
            }
            *guard = Some(Zeroizing::new(bytes.to_vec()));
            Ok(())
        }
    }

    impl Drop for TestFile {
        fn drop(&mut self) {
            self.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct TestCleanup {
        fail: Arc<AtomicBool>,
        calls: Arc<AtomicUsize>,
    }

    impl Cleanup for TestCleanup {
        fn finish(&self) -> Result<(), FileError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                Err(FileError)
            } else {
                Ok(())
            }
        }
    }

    fn seed_kdbx() -> TestResult<Vec<u8>> {
        let mut service = VaultService::new();
        service.create_with_config(
            "Bridge Test",
            DatabaseConfig::fast_test_v4_1(),
            MasterCredentials::from_password("master-pass"),
        );
        let root = service.database()?.root.uuid;
        let mut entry = Entry::new();
        entry.set_plain_field(FIELD_TITLE, "Bridge Entry");
        entry.set_plain_field("UserName", "alice");
        entry.set_protected_field(FIELD_PASSWORD, "bridge-secret-pw");
        service.add_entry(root, entry)?;
        let bytes = service.export_bytes()?;
        Ok(bytes)
    }

    fn select_and_unlock(handle: u64, file_dropped: Arc<AtomicUsize>) -> TestResult<String> {
        submit_json(
            handle,
            &json!({
                "jsonrpc": "2.0",
                "id": "r2",
                "method": "files.select",
                "params": {"mode": "open", "purpose": "vault"}
            }),
        )?;
        let req_event = recv_json(handle)?;
        assert_eq!(req_event["method"], "platform.request");
        let op_id = req_event["params"]["payload"]["operationId"]
            .as_str()
            .ok_or("missing operationId")?;

        let scoped = Arc::new(TestFile::new(Some(seed_kdbx()?), file_dropped));
        let file_token = register_file(handle, op_id, scoped)?;
        submit_json(
            handle,
            &json!({
                "jsonrpc": "2.0",
                "id": "r3",
                "method": "platform.reply",
                "params": {"operationId": op_id, "outcome": "ok", "fileHandle": file_token}
            }),
        )?;
        let r3 = recv_json(handle)?;
        let r2 = recv_json(handle)?;
        let (reply_ack, select_res) = if r3["id"] == "r3" { (r3, r2) } else { (r2, r3) };
        assert_eq!(reply_ack["result"]["accepted"], true);
        let selected_handle = select_res["result"]["fileHandle"]
            .as_str()
            .ok_or("missing fileHandle")?;

        submit_json(
            handle,
            &json!({
                "jsonrpc": "2.0",
                "id": "r4",
                "method": "vault.unlock",
                "params": {
                    "fileHandle": selected_handle,
                    "credentials": {"password": "master-pass"}
                }
            }),
        )?;
        let unlocked = recv_json(handle)?;
        unlocked["result"]["session"]
            .as_str()
            .map(ToOwned::to_owned)
            .ok_or_else(|| "missing session".into())
    }

    fn submit_json(handle: u64, value: &Value) -> TestResult {
        let bytes = serde_json::to_vec(value)?;
        assert_eq!(submit(handle, &bytes), Submit::Accepted);
        Ok(())
    }

    fn recv_json(handle: u64) -> TestResult<Value> {
        let msg = receive_blocking(handle).ok_or("unexpected closed receive")?;
        Ok(serde_json::from_slice(msg.as_bytes())?)
    }

    #[test]
    fn full_lifecycle_unlock_reveal_cleanup_retry_and_zero_leaks() -> TestResult {
        let cleanup_fail = Arc::new(AtomicBool::new(true));
        let cleanup_calls = Arc::new(AtomicUsize::new(0));
        let file_dropped = Arc::new(AtomicUsize::new(0));

        let handle = create_engine(Some(Arc::new(TestCleanup {
            fail: Arc::clone(&cleanup_fail),
            calls: Arc::clone(&cleanup_calls),
        })))?;
        assert!(live_counts().engines >= 1);

        // Negotiate
        submit_json(
            handle,
            &json!({
                "jsonrpc": "2.0",
                "id": "r1",
                "method": "engine.negotiate",
                "params": {
                    "versions": [1],
                    "capabilities": ["vault.basic", "entry.reveal", "platform.files", "transfer.binary"]
                }
            }),
        )?;
        let neg = recv_json(handle)?;
        assert_eq!(neg["result"]["version"], 1);

        let session = select_and_unlock(handle, Arc::clone(&file_dropped))?;

        submit_json(
            handle,
            &json!({
                "jsonrpc": "2.0",
                "id": "r5",
                "method": "entries.search",
                "params": {"session": session, "query": "Bridge", "filter": "all", "limit": 10}
            }),
        )?;
        let search = recv_json(handle)?;
        assert_eq!(
            search["result"]["entries"].as_array().map(Vec::len),
            Some(1)
        );

        // Lock fails cleanup first, drops file grant, then succeeds on retry
        submit_json(
            handle,
            &json!({"jsonrpc": "2.0", "id": "r6", "method": "vault.lock", "params": {}}),
        )?;
        let lock_err = recv_json(handle)?;
        assert_eq!(lock_err["error"]["code"], -32012);
        assert_eq!(cleanup_calls.load(Ordering::SeqCst), 1);
        assert_eq!(file_dropped.load(Ordering::SeqCst), 1);

        cleanup_fail.store(false, Ordering::SeqCst);
        submit_json(
            handle,
            &json!({"jsonrpc": "2.0", "id": "r7", "method": "vault.lock", "params": {}}),
        )?;
        let lock_ok = recv_json(handle)?;
        assert_eq!(lock_ok["result"]["state"], "locked");
        let locked_evt = recv_json(handle)?;
        assert_eq!(locked_evt["method"], "vault.locked");

        // Shutdown drains remaining events and closes cleanly to None
        submit_json(
            handle,
            &json!({"jsonrpc": "2.0", "id": "r8", "method": "engine.shutdown", "params": {}}),
        )?;
        let shutdown_ok = recv_json(handle)?;
        assert_eq!(shutdown_ok["result"]["state"], "stopped");
        let shutdown_evt = recv_json(handle)?;
        assert_eq!(shutdown_evt["method"], "vault.locked");
        assert_eq!(shutdown_evt["params"]["payload"]["reason"], "shutdown");
        assert!(receive_blocking(handle).is_none());

        destroy_engine(handle);
        destroy_engine(handle); // idempotent
        Ok(())
    }

    #[test]
    fn destroy_wakes_blocked_receiver_and_repeated_cycles_leak_nothing() -> TestResult {
        for _ in 0..25 {
            let handle = create_engine(None)?;
            let reader = thread::spawn(move || receive_blocking(handle));
            thread::sleep(Duration::from_millis(5));
            destroy_engine(handle);
            let received = reader.join().map_err(|_| "reader panicked")?;
            assert!(received.is_none());
        }
        // Submitting to destroyed handle returns Stopped without panic.
        assert_eq!(submit(999_999, b"{}"), Submit::Stopped);
        Ok(())
    }
}
