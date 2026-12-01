//! Thin audited C ABI exports for `mykeepass-bridge` (ADR 0008).
//!
//! Consumed directly by Kotlin/Native `cinterop` on iOS and native C callers.
//! Every extern entry point catches Rust panics before returning across FFI,
//! validates pointers/slices explicitly, and keeps all resource ownership behind
//! opaque handle tables in `crate`.

use mykeepass_service::{
    Submit,
    platform::{Cleanup, FileError, ScopedFile, WriteMode},
};
use std::{
    ffi::c_void,
    panic::{AssertUnwindSafe, catch_unwind},
    slice,
    sync::Arc,
};
use zeroize::Zeroizing;

pub const MYKEEPASS_SUBMIT_ACCEPTED: i32 = 0;
pub const MYKEEPASS_SUBMIT_BACKPRESSURE: i32 = 1;
pub const MYKEEPASS_SUBMIT_INVALID_SIZE: i32 = 2;
pub const MYKEEPASS_SUBMIT_STOPPED: i32 = 3;

pub const MYKEEPASS_RECV_MESSAGE: i32 = 0;
pub const MYKEEPASS_RECV_CLOSED: i32 = 1;
pub const MYKEEPASS_RECV_ERROR: i32 = 2;

pub const MYKEEPASS_WRITE_CREATE_NEW: u8 = 0;
pub const MYKEEPASS_WRITE_REPLACE: u8 = 1;

pub const MYKEEPASS_OK: i32 = 0;
pub const MYKEEPASS_ERR: i32 = -1;

const MAX_READ_BYTES: usize = 256 * 1024 * 1024;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct MyKeePassBuffer {
    pub handle: u64,
    pub ptr: *const u8,
    pub len: usize,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MyKeePassLiveCounts {
    pub engines: u64,
    pub buffers: u64,
    pub files: u64,
}

pub type MyKeePassFinishFn = extern "C" fn(user_data: *mut c_void) -> i32;
pub type MyKeePassDropFn = extern "C" fn(user_data: *mut c_void);
pub type MyKeePassReadSinkFn =
    extern "C" fn(sink_ctx: *mut c_void, data: *const u8, len: usize) -> i32;
pub type MyKeePassReadFn = extern "C" fn(
    user_data: *mut c_void,
    sink_ctx: *mut c_void,
    sink_fn: MyKeePassReadSinkFn,
) -> i32;
pub type MyKeePassWriteAtomicFn =
    extern "C" fn(user_data: *mut c_void, data: *const u8, len: usize, mode: u8) -> i32;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MyKeePassCleanupCallbacks {
    pub user_data: *mut c_void,
    pub finish_fn: Option<MyKeePassFinishFn>,
    pub drop_fn: Option<MyKeePassDropFn>,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MyKeePassScopedFileCallbacks {
    pub user_data: *mut c_void,
    pub read_fn: Option<MyKeePassReadFn>,
    pub write_atomic_fn: Option<MyKeePassWriteAtomicFn>,
    pub drop_fn: Option<MyKeePassDropFn>,
}

struct CCleanup {
    user_data: usize,
    finish_fn: Option<MyKeePassFinishFn>,
    drop_fn: Option<MyKeePassDropFn>,
}

impl Cleanup for CCleanup {
    fn finish(&self) -> Result<(), FileError> {
        let Some(finish_fn) = self.finish_fn else {
            return Ok(());
        };
        let status = finish_fn(self.user_data as *mut c_void);
        if status == MYKEEPASS_OK {
            Ok(())
        } else {
            Err(FileError)
        }
    }
}

impl Drop for CCleanup {
    fn drop(&mut self) {
        if let Some(drop_fn) = self.drop_fn {
            drop_fn(self.user_data as *mut c_void);
        }
    }
}

struct CScopedFile {
    user_data: usize,
    read_fn: Option<MyKeePassReadFn>,
    write_atomic_fn: Option<MyKeePassWriteAtomicFn>,
    drop_fn: Option<MyKeePassDropFn>,
}

struct ReadSinkState {
    bytes: Zeroizing<Vec<u8>>,
    failed: bool,
}

#[allow(unsafe_code)]
extern "C" fn read_sink_trampoline(sink_ctx: *mut c_void, data: *const u8, len: usize) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if sink_ctx.is_null() {
            return MYKEEPASS_ERR;
        }
        // SAFETY: `sink_ctx` is a valid `&mut ReadSinkState` created on the stack
        // of `CScopedFile::read` and invoked synchronously on that same call frame.
        let state = unsafe { &mut *sink_ctx.cast::<ReadSinkState>() };
        if state.failed {
            return MYKEEPASS_ERR;
        }
        if len == 0 {
            return MYKEEPASS_OK;
        }
        if data.is_null()
            || state
                .bytes
                .len()
                .checked_add(len)
                .is_none_or(|total| total > MAX_READ_BYTES)
        {
            state.failed = true;
            return MYKEEPASS_ERR;
        }
        // SAFETY: caller guarantees `data` points to `len` readable bytes for the
        // duration of this synchronous callback.
        let slice = unsafe { slice::from_raw_parts(data, len) };
        if state.bytes.try_reserve(len).is_err() {
            state.failed = true;
            return MYKEEPASS_ERR;
        }
        state.bytes.extend_from_slice(slice);
        MYKEEPASS_OK
    }))
    .unwrap_or(MYKEEPASS_ERR)
}

impl ScopedFile for CScopedFile {
    fn read(&self) -> Result<Zeroizing<Vec<u8>>, FileError> {
        let read_fn = self.read_fn.ok_or(FileError)?;
        let mut state = ReadSinkState {
            bytes: Zeroizing::new(Vec::new()),
            failed: false,
        };
        let status = read_fn(
            self.user_data as *mut c_void,
            (&raw mut state).cast::<c_void>(),
            read_sink_trampoline,
        );
        if status == MYKEEPASS_OK && !state.failed {
            Ok(state.bytes)
        } else {
            Err(FileError)
        }
    }

    fn write_atomic(&self, bytes: &[u8], mode: WriteMode) -> Result<(), FileError> {
        let write_fn = self.write_atomic_fn.ok_or(FileError)?;
        let mode_code = match mode {
            WriteMode::CreateNew => MYKEEPASS_WRITE_CREATE_NEW,
            WriteMode::Replace => MYKEEPASS_WRITE_REPLACE,
        };
        let status = write_fn(
            self.user_data as *mut c_void,
            bytes.as_ptr(),
            bytes.len(),
            mode_code,
        );
        if status == MYKEEPASS_OK {
            Ok(())
        } else {
            Err(FileError)
        }
    }
}

impl Drop for CScopedFile {
    fn drop(&mut self) {
        if let Some(drop_fn) = self.drop_fn {
            drop_fn(self.user_data as *mut c_void);
        }
    }
}

fn map_submit(status: Submit) -> i32 {
    match status {
        Submit::Accepted => MYKEEPASS_SUBMIT_ACCEPTED,
        Submit::Backpressure => MYKEEPASS_SUBMIT_BACKPRESSURE,
        Submit::InvalidSize => MYKEEPASS_SUBMIT_INVALID_SIZE,
        Submit::Stopped => MYKEEPASS_SUBMIT_STOPPED,
    }
}

#[allow(unsafe_code)]
fn read_bytes<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() {
        return None;
    }
    // SAFETY: caller guarantees `ptr` is valid for `len` bytes during the FFI call.
    Some(unsafe { slice::from_raw_parts(ptr, len) })
}

/// Create an embedded engine. Returns a nonzero handle on success, or 0 on failure.
///
/// # Safety
/// `cleanup` must be either null or a valid pointer to `MyKeePassCleanupCallbacks`
/// whose function pointers and `user_data` remain thread-safe until `drop_fn` runs.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mykeepass_engine_create(cleanup: *const MyKeePassCleanupCallbacks) -> u64 {
    catch_unwind(AssertUnwindSafe(|| {
        let cleanup_arc: Option<Arc<dyn Cleanup>> = if cleanup.is_null() {
            None
        } else {
            // SAFETY: caller provides either NULL or a valid `MyKeePassCleanupCallbacks`
            // pointer for the duration of this call; we copy its function pointers and
            // opaque context by value before returning.
            let cb = unsafe { *cleanup };
            Some(Arc::new(CCleanup {
                user_data: cb.user_data as usize,
                finish_fn: cb.finish_fn,
                drop_fn: cb.drop_fn,
            }))
        };
        crate::create_engine(cleanup_arc).unwrap_or(0)
    }))
    .unwrap_or(0)
}

/// Destroy an engine handle, waking any blocked receiver and joining worker teardown.
// SAFETY: Exported C ABI symbol per `include/mykeepass_bridge.h` (ADR 0008).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn mykeepass_engine_destroy(engine_handle: u64) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        crate::destroy_engine(engine_handle);
    }));
}

/// Synchronously submit bounded UTF-8 JSON-RPC bytes.
///
/// # Safety
/// When `len > 0`, `bytes` must point to `len` readable bytes for the duration of this call.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mykeepass_engine_submit(
    engine_handle: u64,
    bytes: *const u8,
    len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(slice) = read_bytes(bytes, len) else {
            return MYKEEPASS_SUBMIT_INVALID_SIZE;
        };
        map_submit(crate::submit(engine_handle, slice))
    }))
    .unwrap_or(MYKEEPASS_SUBMIT_STOPPED)
}

/// Block off the UI thread until the next outbound message arrives or engine closes.
///
/// # Safety
/// `out_buffer` must be a valid writable pointer to `MyKeePassBuffer`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mykeepass_engine_receive(
    engine_handle: u64,
    out_buffer: *mut MyKeePassBuffer,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out_buffer.is_null() {
            return MYKEEPASS_RECV_ERROR;
        }
        // SAFETY: caller provides a valid writable `MyKeePassBuffer` pointer.
        let out = unsafe { &mut *out_buffer };
        *out = MyKeePassBuffer {
            handle: 0,
            ptr: std::ptr::null(),
            len: 0,
        };
        let Some(msg) = crate::receive_blocking(engine_handle) else {
            return MYKEEPASS_RECV_CLOSED;
        };
        let (handle, ptr, len) = crate::store_message_buffer(msg);
        *out = MyKeePassBuffer { handle, ptr, len };
        MYKEEPASS_RECV_MESSAGE
    }))
    .unwrap_or(MYKEEPASS_RECV_ERROR)
}

/// Release an owned outbound buffer, deterministically zeroizing its bytes.
// SAFETY: Exported C ABI symbol per `include/mykeepass_bridge.h` (ADR 0008).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn mykeepass_buffer_free(buffer_handle: u64) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        crate::free_buffer(buffer_handle);
    }));
}

/// Register a trusted host `ScopedFile` for a live platform operation.
///
/// # Safety
/// `operation_id` must be valid for `operation_id_len` bytes, `out_token_buf`
/// must be writable for `out_token_cap` bytes, `out_token_len` must be a valid
/// writable pointer, and `callbacks` must remain thread-safe until `drop_fn` runs.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mykeepass_engine_register_file(
    engine_handle: u64,
    operation_id: *const u8,
    operation_id_len: usize,
    callbacks: MyKeePassScopedFileCallbacks,
    out_token_buf: *mut u8,
    out_token_cap: usize,
    out_token_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        // Wrap callbacks immediately so drop_fn runs on every error return path.
        let file = Arc::new(CScopedFile {
            user_data: callbacks.user_data as usize,
            read_fn: callbacks.read_fn,
            write_atomic_fn: callbacks.write_atomic_fn,
            drop_fn: callbacks.drop_fn,
        });
        if out_token_buf.is_null() || out_token_len.is_null() {
            return MYKEEPASS_ERR;
        }
        let Some(op_bytes) = read_bytes(operation_id, operation_id_len) else {
            return MYKEEPASS_ERR;
        };
        let Ok(op_str) = std::str::from_utf8(op_bytes) else {
            return MYKEEPASS_ERR;
        };
        let Ok(token) = crate::register_file(engine_handle, op_str, file) else {
            return MYKEEPASS_ERR;
        };
        let token_bytes = token.as_bytes();
        if token_bytes.len() > out_token_cap {
            return MYKEEPASS_ERR;
        }
        // SAFETY: caller provides writable `out_token_buf` of `out_token_cap` bytes
        // and valid writable `out_token_len`.
        unsafe {
            let dst = slice::from_raw_parts_mut(out_token_buf, out_token_cap);
            dst[..token_bytes.len()].copy_from_slice(token_bytes);
            if token_bytes.len() < out_token_cap {
                dst[token_bytes.len()] = 0;
            }
            *out_token_len = token_bytes.len();
        }
        MYKEEPASS_OK
    }))
    .unwrap_or(MYKEEPASS_ERR)
}

/// Write a sequential bounded binary upload chunk.
///
/// # Safety
/// `transfer_id` must be readable for `transfer_id_len` bytes, `bytes` for `len`
/// bytes when `len > 0`, and `out_next_offset` must be a valid writable pointer.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mykeepass_engine_write_binary(
    engine_handle: u64,
    transfer_id: *const u8,
    transfer_id_len: usize,
    offset: u64,
    bytes: *const u8,
    len: usize,
    out_next_offset: *mut u64,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out_next_offset.is_null() {
            return MYKEEPASS_ERR;
        }
        let Some(id_bytes) = read_bytes(transfer_id, transfer_id_len) else {
            return MYKEEPASS_ERR;
        };
        let Ok(id_str) = std::str::from_utf8(id_bytes) else {
            return MYKEEPASS_ERR;
        };
        let Some(chunk) = read_bytes(bytes, len) else {
            return MYKEEPASS_ERR;
        };
        let Ok(next) = crate::write_binary(engine_handle, id_str, offset, chunk) else {
            return MYKEEPASS_ERR;
        };
        // SAFETY: caller provides a valid writable `out_next_offset` pointer.
        unsafe {
            *out_next_offset = next;
        }
        MYKEEPASS_OK
    }))
    .unwrap_or(MYKEEPASS_ERR)
}

/// Read a bounded binary download chunk (denied in v1 until download DTOs exist).
///
/// # Safety
/// `transfer_id` must be readable for `transfer_id_len` bytes and `out_buffer`
/// must be a valid writable pointer.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mykeepass_engine_read_binary(
    engine_handle: u64,
    transfer_id: *const u8,
    transfer_id_len: usize,
    offset: u64,
    max_bytes: u32,
    out_buffer: *mut MyKeePassBuffer,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out_buffer.is_null() {
            return MYKEEPASS_ERR;
        }
        // SAFETY: caller provides a valid writable `MyKeePassBuffer` pointer.
        let out = unsafe { &mut *out_buffer };
        *out = MyKeePassBuffer {
            handle: 0,
            ptr: std::ptr::null(),
            len: 0,
        };
        let Some(id_bytes) = read_bytes(transfer_id, transfer_id_len) else {
            return MYKEEPASS_ERR;
        };
        let Ok(id_str) = std::str::from_utf8(id_bytes) else {
            return MYKEEPASS_ERR;
        };
        let Ok(data) = crate::read_binary(engine_handle, id_str, offset, max_bytes) else {
            return MYKEEPASS_ERR;
        };
        let (handle, ptr, len) = crate::store_binary_buffer(data);
        *out = MyKeePassBuffer { handle, ptr, len };
        MYKEEPASS_OK
    }))
    .unwrap_or(MYKEEPASS_ERR)
}

/// Return live bridge resource counts for lifecycle leak verification.
// SAFETY: Exported C ABI symbol per `include/mykeepass_bridge.h` (ADR 0008).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn mykeepass_live_counts() -> MyKeePassLiveCounts {
    catch_unwind(AssertUnwindSafe(|| {
        let counts = crate::live_counts();
        MyKeePassLiveCounts {
            engines: counts.engines,
            buffers: counts.buffers,
            files: counts.files,
        }
    }))
    .unwrap_or(MyKeePassLiveCounts {
        engines: 0,
        buffers: 0,
        files: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[allow(unsafe_code)]
    #[test]
    fn c_abi_roundtrip_buffer_free_and_callback_disposal() {
        static DROPS: AtomicUsize = AtomicUsize::new(0);

        extern "C" fn noop_finish(_ctx: *mut c_void) -> i32 {
            MYKEEPASS_OK
        }
        extern "C" fn count_drop(_ctx: *mut c_void) {
            DROPS.fetch_add(1, Ordering::SeqCst);
        }

        let before_drops = DROPS.load(Ordering::SeqCst);
        let callbacks = MyKeePassCleanupCallbacks {
            user_data: std::ptr::null_mut(),
            finish_fn: Some(noop_finish),
            drop_fn: Some(count_drop),
        };
        // SAFETY: `callbacks` points to a valid stack struct for the duration of the call.
        let handle = unsafe { mykeepass_engine_create(&raw const callbacks) };
        assert_ne!(handle, 0);

        let req = br#"{"jsonrpc":"2.0","id":"c1","method":"engine.status","params":{}}"#;
        // SAFETY: `req` is valid for `req.len()` bytes.
        let status = unsafe { mykeepass_engine_submit(handle, req.as_ptr(), req.len()) };
        assert_eq!(status, MYKEEPASS_SUBMIT_ACCEPTED);

        let mut buf = MyKeePassBuffer {
            handle: 0,
            ptr: std::ptr::null(),
            len: 0,
        };
        // SAFETY: `buf` is a valid writable stack struct.
        let recv_status = unsafe { mykeepass_engine_receive(handle, &raw mut buf) };
        assert_eq!(recv_status, MYKEEPASS_RECV_MESSAGE);
        assert_ne!(buf.handle, 0);
        assert!(buf.len > 0);
        assert!(!buf.ptr.is_null());

        // Buffer free is idempotent and releases the handle from BUFFERS.
        mykeepass_buffer_free(buf.handle);
        mykeepass_buffer_free(buf.handle);

        // Read binary is denied in v1.
        let mut bin_buf = MyKeePassBuffer {
            handle: 0,
            ptr: std::ptr::null(),
            len: 0,
        };
        // SAFETY: pointers are valid for their lengths.
        let read_status = unsafe {
            mykeepass_engine_read_binary(handle, b"t_invalid".as_ptr(), 9, 0, 64, &raw mut bin_buf)
        };
        assert_eq!(read_status, MYKEEPASS_ERR);

        // Failed file registration still disposes callbacks.
        let file_cb = MyKeePassScopedFileCallbacks {
            user_data: std::ptr::null_mut(),
            read_fn: None,
            write_atomic_fn: None,
            drop_fn: Some(count_drop),
        };
        let mut token_buf = [0u8; 128];
        let mut token_len = 0usize;
        // SAFETY: buffers are valid stack arrays.
        let reg_status = unsafe {
            mykeepass_engine_register_file(
                handle,
                b"op_missing".as_ptr(),
                10,
                file_cb,
                token_buf.as_mut_ptr(),
                token_buf.len(),
                &raw mut token_len,
            )
        };
        assert_eq!(reg_status, MYKEEPASS_ERR);

        mykeepass_engine_destroy(handle);
        // Both cleanup and failed file callbacks ran drop_fn.
        assert!(DROPS.load(Ordering::SeqCst) >= before_drops + 2);
    }
}
