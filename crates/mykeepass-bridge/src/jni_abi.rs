//! Thin audited JNI exports for Desktop JVM and Android (ADR 0008).
//!
//! Target Kotlin class: `com.cloudwalkerlabs.mykeepass.bridge.NativeBridge`.
//! Outbound `Message` buffers are copied into a fresh JVM `ByteArray` and
//! immediately dropped in Rust (wiping via `Zeroizing<Vec<u8>>`) before
//! returning across JNI.

use crate::c_abi::{
    MYKEEPASS_SUBMIT_ACCEPTED, MYKEEPASS_SUBMIT_BACKPRESSURE, MYKEEPASS_SUBMIT_INVALID_SIZE,
    MYKEEPASS_SUBMIT_STOPPED,
};
use jni::{
    JNIEnv, JavaVM,
    objects::{GlobalRef, JByteArray, JClass, JObject, JString, JValue},
    sys::{jbyteArray, jint, jlong, jlongArray, jstring},
};
use mykeepass_service::{
    Submit,
    platform::{Cleanup, FileError, ScopedFile, WriteMode},
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
    sync::Arc,
};
use zeroize::Zeroizing;

struct JniCleanup {
    vm: JavaVM,
    callback: GlobalRef,
}

impl Cleanup for JniCleanup {
    fn finish(&self) -> Result<(), FileError> {
        let Ok(mut env) = self.vm.attach_current_thread() else {
            return Err(FileError);
        };
        let result = env
            .call_method(&self.callback, "finish", "()Z", &[])
            .and_then(jni::objects::JValueGen::z);
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
            return Err(FileError);
        }
        match result {
            Ok(true) => Ok(()),
            _ => Err(FileError),
        }
    }
}

struct JniScopedFile {
    vm: JavaVM,
    callback: GlobalRef,
}

impl ScopedFile for JniScopedFile {
    fn read(&self) -> Result<Zeroizing<Vec<u8>>, FileError> {
        let Ok(mut env) = self.vm.attach_current_thread() else {
            return Err(FileError);
        };
        let result = env
            .call_method(&self.callback, "read", "()[B", &[])
            .and_then(jni::objects::JValueGen::l);
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
            return Err(FileError);
        }
        let Ok(obj) = result else {
            return Err(FileError);
        };
        if obj.is_null() {
            return Err(FileError);
        }
        let array = JByteArray::from(obj);
        let bytes = env.convert_byte_array(&array).map_err(|_| FileError)?;
        Ok(Zeroizing::new(bytes))
    }

    fn write_atomic(&self, bytes: &[u8], mode: WriteMode) -> Result<(), FileError> {
        let Ok(mut env) = self.vm.attach_current_thread() else {
            return Err(FileError);
        };
        let Ok(array) = env.byte_array_from_slice(bytes) else {
            let _ = env.exception_clear();
            return Err(FileError);
        };
        let create_new = u8::from(mode == WriteMode::CreateNew);
        let result = env
            .call_method(
                &self.callback,
                "writeAtomic",
                "([BZ)Z",
                &[JValue::Object(&array), JValue::Bool(create_new)],
            )
            .and_then(jni::objects::JValueGen::z);
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
            return Err(FileError);
        }
        match result {
            Ok(true) => Ok(()),
            _ => Err(FileError),
        }
    }
}

impl Drop for JniScopedFile {
    fn drop(&mut self) {
        if let Ok(mut env) = self.vm.attach_current_thread() {
            let _ = env.call_method(&self.callback, "onRelease", "()V", &[]);
            if env.exception_check().unwrap_or(false) {
                let _ = env.exception_clear();
            }
        }
    }
}

fn map_submit(status: Submit) -> jint {
    match status {
        Submit::Accepted => MYKEEPASS_SUBMIT_ACCEPTED,
        Submit::Backpressure => MYKEEPASS_SUBMIT_BACKPRESSURE,
        Submit::InvalidSize => MYKEEPASS_SUBMIT_INVALID_SIZE,
        Submit::Stopped => MYKEEPASS_SUBMIT_STOPPED,
    }
}

fn to_u64_handle(raw: jlong) -> Option<u64> {
    u64::try_from(raw).ok().filter(|&h| h != 0)
}

// SAFETY: Exported JNI entry point matching NativeBridge.nativeCreate (ADR 0008).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cloudwalkerlabs_mykeepass_bridge_NativeBridge_nativeCreate<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    cleanup: JObject<'local>,
) -> jlong {
    catch_unwind(AssertUnwindSafe(|| {
        let cleanup_arc: Option<Arc<dyn Cleanup>> = if cleanup.is_null() {
            None
        } else {
            let Ok(vm) = env.get_java_vm() else {
                return 0;
            };
            let Ok(global) = env.new_global_ref(cleanup) else {
                return 0;
            };
            Some(Arc::new(JniCleanup {
                vm,
                callback: global,
            }))
        };
        crate::create_engine(cleanup_arc)
            .ok()
            .and_then(|h| jlong::try_from(h).ok())
            .unwrap_or(0)
    }))
    .unwrap_or(0)
}

// SAFETY: Exported JNI entry point matching NativeBridge.nativeDestroy (ADR 0008).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cloudwalkerlabs_mykeepass_bridge_NativeBridge_nativeDestroy<
    'local,
>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
    engine_handle: jlong,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(handle) = to_u64_handle(engine_handle) {
            crate::destroy_engine(handle);
        }
    }));
}

// SAFETY: Exported JNI entry point matching NativeBridge.nativeSubmit (ADR 0008).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cloudwalkerlabs_mykeepass_bridge_NativeBridge_nativeSubmit<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    engine_handle: jlong,
    bytes: JByteArray<'local>,
) -> jint {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(handle) = to_u64_handle(engine_handle) else {
            return MYKEEPASS_SUBMIT_STOPPED;
        };
        if bytes.is_null() {
            return MYKEEPASS_SUBMIT_INVALID_SIZE;
        }
        let Ok(copy) = env.convert_byte_array(&bytes).map(Zeroizing::new) else {
            return MYKEEPASS_SUBMIT_INVALID_SIZE;
        };
        map_submit(crate::submit(handle, &copy))
    }))
    .unwrap_or(MYKEEPASS_SUBMIT_STOPPED)
}

// SAFETY: Exported JNI entry point matching NativeBridge.nativeReceive (ADR 0008).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cloudwalkerlabs_mykeepass_bridge_NativeBridge_nativeReceive<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    engine_handle: jlong,
) -> jbyteArray {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(handle) = to_u64_handle(engine_handle) else {
            return ptr::null_mut();
        };
        let Some(msg) = crate::receive_blocking(handle) else {
            return ptr::null_mut();
        };
        let array = env.byte_array_from_slice(msg.as_bytes());
        // Deterministically wipe Rust's Message buffer before returning to JVM.
        drop(msg);
        match array {
            Ok(arr) => arr.into_raw(),
            Err(_) => ptr::null_mut(),
        }
    }))
    .unwrap_or(ptr::null_mut())
}

// SAFETY: Exported JNI entry point matching NativeBridge.nativeRegisterFile (ADR 0008).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cloudwalkerlabs_mykeepass_bridge_NativeBridge_nativeRegisterFile<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    engine_handle: jlong,
    operation_id: JString<'local>,
    file: JObject<'local>,
) -> jstring {
    catch_unwind(AssertUnwindSafe(|| {
        if file.is_null() {
            return ptr::null_mut();
        }
        let Ok(vm) = env.get_java_vm() else {
            return ptr::null_mut();
        };
        let Ok(global) = env.new_global_ref(file) else {
            return ptr::null_mut();
        };
        // Wrap immediately so Drop notifies onRelease() if registration fails.
        let scoped = Arc::new(JniScopedFile {
            vm,
            callback: global,
        });
        let Some(handle) = to_u64_handle(engine_handle) else {
            return ptr::null_mut();
        };
        if operation_id.is_null() {
            return ptr::null_mut();
        }
        let Ok(op_str) = env.get_string(&operation_id) else {
            return ptr::null_mut();
        };
        let op: String = op_str.into();
        let Ok(token) = crate::register_file(handle, &op, scoped) else {
            return ptr::null_mut();
        };
        match env.new_string(&token) {
            Ok(s) => s.into_raw(),
            Err(_) => ptr::null_mut(),
        }
    }))
    .unwrap_or(ptr::null_mut())
}

// SAFETY: Exported JNI entry point matching NativeBridge.nativeWriteBinary (ADR 0008).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cloudwalkerlabs_mykeepass_bridge_NativeBridge_nativeWriteBinary<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    engine_handle: jlong,
    transfer_id: JString<'local>,
    offset: jlong,
    bytes: JByteArray<'local>,
) -> jlong {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(handle) = to_u64_handle(engine_handle) else {
            return -1;
        };
        let Ok(offset_u64) = u64::try_from(offset) else {
            return -1;
        };
        if transfer_id.is_null() || bytes.is_null() {
            return -1;
        }
        let Ok(id_str) = env.get_string(&transfer_id) else {
            return -1;
        };
        let id: String = id_str.into();
        let Ok(copy) = env.convert_byte_array(&bytes).map(Zeroizing::new) else {
            return -1;
        };
        let Ok(next) = crate::write_binary(handle, &id, offset_u64, &copy) else {
            return -1;
        };
        jlong::try_from(next).unwrap_or(-1)
    }))
    .unwrap_or(-1)
}

// SAFETY: Exported JNI entry point matching NativeBridge.nativeReadBinary (ADR 0008).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cloudwalkerlabs_mykeepass_bridge_NativeBridge_nativeReadBinary<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    engine_handle: jlong,
    transfer_id: JString<'local>,
    offset: jlong,
    max_bytes: jint,
) -> jbyteArray {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(handle) = to_u64_handle(engine_handle) else {
            return ptr::null_mut();
        };
        let (Ok(offset_u64), Ok(max_u32)) = (u64::try_from(offset), u32::try_from(max_bytes))
        else {
            return ptr::null_mut();
        };
        if transfer_id.is_null() {
            return ptr::null_mut();
        }
        let Ok(id_str) = env.get_string(&transfer_id) else {
            return ptr::null_mut();
        };
        let id: String = id_str.into();
        let Ok(data) = crate::read_binary(handle, &id, offset_u64, max_u32) else {
            return ptr::null_mut();
        };
        let array = env.byte_array_from_slice(&data);
        drop(data);
        match array {
            Ok(arr) => arr.into_raw(),
            Err(_) => ptr::null_mut(),
        }
    }))
    .unwrap_or(ptr::null_mut())
}

// SAFETY: Exported JNI entry point matching NativeBridge.nativeLiveCounts (ADR 0008).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cloudwalkerlabs_mykeepass_bridge_NativeBridge_nativeLiveCounts<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jlongArray {
    catch_unwind(AssertUnwindSafe(|| {
        let counts = crate::live_counts();
        let Ok(arr) = env.new_long_array(3) else {
            return ptr::null_mut();
        };
        let values = [
            jlong::try_from(counts.engines).unwrap_or(jlong::MAX),
            jlong::try_from(counts.buffers).unwrap_or(jlong::MAX),
            jlong::try_from(counts.files).unwrap_or(jlong::MAX),
        ];
        if env.set_long_array_region(&arr, 0, &values).is_err() {
            return ptr::null_mut();
        }
        arr.into_raw()
    }))
    .unwrap_or(ptr::null_mut())
}
