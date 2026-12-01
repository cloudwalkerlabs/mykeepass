package com.cloudwalkerlabs.mykeepass.bridge

import com.cloudwalkerlabs.mykeepass.protocol.MyKeePassTransportException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import java.util.concurrent.atomic.AtomicBoolean

internal class JniNativeTransport(
    private val handle: Long,
) : NativeEngineTransport {
    private val destroyed = AtomicBoolean(false)

    override fun submit(bytes: ByteArray): SubmitStatus {
        if (destroyed.get()) return SubmitStatus.STOPPED
        return SubmitStatus.fromCode(NativeBridge.nativeSubmit(handle, bytes))
    }

    override fun receiveBlocking(): ByteArray? = NativeBridge.nativeReceive(handle)

    override fun registerFile(operationId: String, file: HostScopedFile): String? {
        if (destroyed.get()) {
            file.onRelease()
            return null
        }
        val adapter = object : NativeScopedFileCallback {
            override fun read(): ByteArray? = file.read()
            override fun writeAtomic(bytes: ByteArray, createNew: Boolean): Boolean =
                file.writeAtomic(bytes, if (createNew) WriteMode.CREATE_NEW else WriteMode.REPLACE)
            override fun onRelease() {
                file.onRelease()
            }
        }
        return NativeBridge.nativeRegisterFile(handle, operationId, adapter)
    }

    override fun writeBinary(transferId: String, offset: Long, bytes: ByteArray): Long {
        if (destroyed.get()) return -1L
        return NativeBridge.nativeWriteBinary(handle, transferId, offset, bytes)
    }

    override fun readBinary(transferId: String, offset: Long, maxBytes: Int): ByteArray? {
        if (destroyed.get()) return null
        return NativeBridge.nativeReadBinary(handle, transferId, offset, maxBytes)
    }

    override fun destroy() {
        if (destroyed.compareAndSet(false, true)) {
            NativeBridge.nativeDestroy(handle)
        }
    }
}

actual object PlatformNativeBridge {
    actual fun create(cleanup: HostCleanup?): NativeEngineTransport {
        ensureJniLibraryLoaded()
        val adapter = cleanup?.let {
            object : NativeCleanupCallback {
                override fun finish(): Boolean = it.finish()
            }
        }
        val handle = NativeBridge.nativeCreate(adapter)
        if (handle == 0L) {
            throw MyKeePassTransportException(
                MyKeePassTransportException.Reason.BRIDGE_UNAVAILABLE,
                "failed to create embedded Rust engine",
            )
        }
        return JniNativeTransport(handle)
    }

    actual fun liveCounts(): LiveBridgeCounts {
        ensureJniLibraryLoaded()
        val counts = NativeBridge.nativeLiveCounts()
        return LiveBridgeCounts(
            engines = counts.getOrElse(0) { 0L },
            buffers = counts.getOrElse(1) { 0L },
            files = counts.getOrElse(2) { 0L },
        )
    }

    actual val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
}
