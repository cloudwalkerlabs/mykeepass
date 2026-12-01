@file:OptIn(ExperimentalForeignApi::class, kotlin.concurrent.atomics.ExperimentalAtomicApi::class)

package com.cloudwalkerlabs.mykeepass.bridge

import com.cloudwalkerlabs.mykeepass.bridge.cabi.MYKEEPASS_ERR
import com.cloudwalkerlabs.mykeepass.bridge.cabi.MYKEEPASS_OK
import com.cloudwalkerlabs.mykeepass.bridge.cabi.MYKEEPASS_RECV_MESSAGE
import com.cloudwalkerlabs.mykeepass.bridge.cabi.MYKEEPASS_WRITE_CREATE_NEW
import com.cloudwalkerlabs.mykeepass.bridge.cabi.MyKeePassBuffer
import com.cloudwalkerlabs.mykeepass.bridge.cabi.MyKeePassCleanupCallbacks
import com.cloudwalkerlabs.mykeepass.bridge.cabi.MyKeePassReadSinkFn
import com.cloudwalkerlabs.mykeepass.bridge.cabi.MyKeePassScopedFileCallbacks
import com.cloudwalkerlabs.mykeepass.bridge.cabi.mykeepass_buffer_free
import com.cloudwalkerlabs.mykeepass.bridge.cabi.mykeepass_engine_create
import com.cloudwalkerlabs.mykeepass.bridge.cabi.mykeepass_engine_destroy
import com.cloudwalkerlabs.mykeepass.bridge.cabi.mykeepass_engine_read_binary
import com.cloudwalkerlabs.mykeepass.bridge.cabi.mykeepass_engine_receive
import com.cloudwalkerlabs.mykeepass.bridge.cabi.mykeepass_engine_register_file
import com.cloudwalkerlabs.mykeepass.bridge.cabi.mykeepass_engine_submit
import com.cloudwalkerlabs.mykeepass.bridge.cabi.mykeepass_engine_write_binary
import com.cloudwalkerlabs.mykeepass.bridge.cabi.mykeepass_live_counts
import com.cloudwalkerlabs.mykeepass.protocol.MyKeePassTransportException
import kotlinx.cinterop.COpaquePointer
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.UByteVar
import kotlinx.cinterop.ULongVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.allocArray
import kotlinx.cinterop.asStableRef
import kotlinx.cinterop.cValue
import kotlinx.cinterop.get
import kotlinx.cinterop.invoke
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.readBytes
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.staticCFunction
import kotlinx.cinterop.useContents
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import platform.posix.size_tVar
import kotlin.concurrent.atomics.AtomicBoolean

private fun cleanupFinishTrampoline(userData: COpaquePointer?): Int {
    if (userData == null) return MYKEEPASS_OK
    return try {
        val cleanup = userData.asStableRef<HostCleanup>().get()
        if (cleanup.finish()) MYKEEPASS_OK else MYKEEPASS_ERR
    } catch (_: Throwable) {
        MYKEEPASS_ERR
    }
}

private fun cleanupDropTrampoline(userData: COpaquePointer?) {
    if (userData == null) return
    try {
        userData.asStableRef<HostCleanup>().dispose()
    } catch (_: Throwable) {
        // Never throw across C FFI.
    }
}

private fun scopedFileReadTrampoline(
    userData: COpaquePointer?,
    sinkCtx: COpaquePointer?,
    sinkFn: MyKeePassReadSinkFn?,
): Int {
    if (userData == null || sinkCtx == null || sinkFn == null) return MYKEEPASS_ERR
    return try {
        val file = userData.asStableRef<HostScopedFile>().get()
        val data = file.read() ?: return MYKEEPASS_ERR
        if (data.isEmpty()) {
            sinkFn.invoke(sinkCtx, null, 0UL)
        } else {
            data.usePinned { pinned ->
                sinkFn.invoke(sinkCtx, pinned.addressOf(0).reinterpret(), data.size.toULong())
            }
        }
    } catch (_: Throwable) {
        MYKEEPASS_ERR
    }
}

private fun scopedFileWriteTrampoline(
    userData: COpaquePointer?,
    data: CPointer<UByteVar>?,
    len: ULong,
    mode: UByte,
): Int {
    if (userData == null) return MYKEEPASS_ERR
    return try {
        val file = userData.asStableRef<HostScopedFile>().get()
        val size = len.toInt()
        val bytes = if (size == 0) {
            ByteArray(0)
        } else {
            if (data == null) return MYKEEPASS_ERR
            data.readBytes(size)
        }
        val writeMode = if (mode.toInt() == MYKEEPASS_WRITE_CREATE_NEW) {
            WriteMode.CREATE_NEW
        } else {
            WriteMode.REPLACE
        }
        if (file.writeAtomic(bytes, writeMode)) MYKEEPASS_OK else MYKEEPASS_ERR
    } catch (_: Throwable) {
        MYKEEPASS_ERR
    }
}

private fun scopedFileDropTrampoline(userData: COpaquePointer?) {
    if (userData == null) return
    try {
        val ref = userData.asStableRef<HostScopedFile>()
        try {
            ref.get().onRelease()
        } finally {
            ref.dispose()
        }
    } catch (_: Throwable) {
        // Never throw across C FFI.
    }
}

internal class CInteropNativeTransport(
    private val handle: ULong,
) : NativeEngineTransport {
    private val destroyed = AtomicBoolean(false)

    override fun submit(bytes: ByteArray): SubmitStatus {
        if (destroyed.load()) return SubmitStatus.STOPPED
        val code = if (bytes.isEmpty()) {
            mykeepass_engine_submit(handle, null, 0UL)
        } else {
            bytes.usePinned { pinned ->
                mykeepass_engine_submit(handle, pinned.addressOf(0).reinterpret(), bytes.size.toULong())
            }
        }
        return SubmitStatus.fromCode(code)
    }

    override fun receiveBlocking(): ByteArray? = memScoped {
        val out = allocArray<MyKeePassBuffer>(1)
        val status = mykeepass_engine_receive(handle, out)
        if (status != MYKEEPASS_RECV_MESSAGE) {
            return null
        }
        val bufHandle = out[0].handle
        return try {
            val len = out[0].len.toInt()
            if (len == 0) {
                ByteArray(0)
            } else {
                val dataPtr = out[0].ptr ?: return null
                dataPtr.readBytes(len)
            }
        } finally {
            mykeepass_buffer_free(bufHandle)
        }
    }

    override fun registerFile(operationId: String, file: HostScopedFile): String? {
        if (destroyed.load()) {
            file.onRelease()
            return null
        }
        val opBytes = operationId.encodeToByteArray()
        val ref = kotlinx.cinterop.StableRef.create(file)
        return memScoped {
            val callbacks = cValue<MyKeePassScopedFileCallbacks> {
                user_data = ref.asCPointer()
                read_fn = staticCFunction(::scopedFileReadTrampoline)
                write_atomic_fn = staticCFunction(::scopedFileWriteTrampoline)
                drop_fn = staticCFunction(::scopedFileDropTrampoline)
            }
            val tokenCap = 256
            val tokenBuf = allocArray<UByteVar>(tokenCap)
            val tokenLen = alloc<size_tVar>()
            val status = opBytes.usePinned { pinned ->
                mykeepass_engine_register_file(
                    handle,
                    if (opBytes.isEmpty()) null else pinned.addressOf(0).reinterpret(),
                    opBytes.size.toULong(),
                    callbacks,
                    tokenBuf,
                    tokenCap.toULong(),
                    tokenLen.ptr,
                )
            }
            if (status != MYKEEPASS_OK) {
                // Rust already disposed callbacks (and StableRef) on error return.
                return null
            }
            val len = tokenLen.value.toInt()
            tokenBuf.readBytes(len).decodeToString()
        }
    }

    override fun writeBinary(transferId: String, offset: Long, bytes: ByteArray): Long {
        if (destroyed.load() || offset < 0L) return -1L
        val idBytes = transferId.encodeToByteArray()
        return memScoped {
            val nextOffset = alloc<ULongVar>()
            val status = idBytes.usePinned { idPinned ->
                if (bytes.isEmpty()) {
                    mykeepass_engine_write_binary(
                        handle,
                        if (idBytes.isEmpty()) null else idPinned.addressOf(0).reinterpret(),
                        idBytes.size.toULong(),
                        offset.toULong(),
                        null,
                        0UL,
                        nextOffset.ptr,
                    )
                } else {
                    bytes.usePinned { dataPinned ->
                        mykeepass_engine_write_binary(
                            handle,
                            if (idBytes.isEmpty()) null else idPinned.addressOf(0).reinterpret(),
                            idBytes.size.toULong(),
                            offset.toULong(),
                            dataPinned.addressOf(0).reinterpret(),
                            bytes.size.toULong(),
                            nextOffset.ptr,
                        )
                    }
                }
            }
            if (status == MYKEEPASS_OK) nextOffset.value.toLong() else -1L
        }
    }

    override fun readBinary(transferId: String, offset: Long, maxBytes: Int): ByteArray? {
        if (destroyed.load() || offset < 0L || maxBytes < 0) return null
        val idBytes = transferId.encodeToByteArray()
        return memScoped {
            val out = allocArray<MyKeePassBuffer>(1)
            val status = idBytes.usePinned { idPinned ->
                mykeepass_engine_read_binary(
                    handle,
                    if (idBytes.isEmpty()) null else idPinned.addressOf(0).reinterpret(),
                    idBytes.size.toULong(),
                    offset.toULong(),
                    maxBytes.toUInt(),
                    out,
                )
            }
            if (status != MYKEEPASS_OK) return null
            val bufHandle = out[0].handle
            try {
                val len = out[0].len.toInt()
                if (len == 0) ByteArray(0) else out[0].ptr?.readBytes(len)
            } finally {
                mykeepass_buffer_free(bufHandle)
            }
        }
    }

    override fun destroy() {
        if (destroyed.compareAndSet(expectedValue = false, newValue = true)) {
            mykeepass_engine_destroy(handle)
        }
    }
}

actual object PlatformNativeBridge {
    actual fun create(cleanup: HostCleanup?): NativeEngineTransport {
        val handle = if (cleanup == null) {
            mykeepass_engine_create(null)
        } else {
            val ref = kotlinx.cinterop.StableRef.create(cleanup)
            memScoped {
                val callbacks = alloc<MyKeePassCleanupCallbacks>()
                callbacks.user_data = ref.asCPointer()
                callbacks.finish_fn = staticCFunction(::cleanupFinishTrampoline)
                callbacks.drop_fn = staticCFunction(::cleanupDropTrampoline)
                mykeepass_engine_create(callbacks.ptr)
            }
        }
        if (handle == 0UL) {
            throw MyKeePassTransportException(
                MyKeePassTransportException.Reason.BRIDGE_UNAVAILABLE,
                "failed to create embedded Rust engine",
            )
        }
        return CInteropNativeTransport(handle)
    }

    actual fun liveCounts(): LiveBridgeCounts = mykeepass_live_counts().useContents {
        LiveBridgeCounts(
            engines = engines.toLong(),
            buffers = buffers.toLong(),
            files = files.toLong(),
        )
    }

    actual val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
}
