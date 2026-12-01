package com.cloudwalkerlabs.mykeepass.bridge

/**
 * JNI callback invoked by Rust on lock/shutdown cleanup barriers.
 */
interface NativeCleanupCallback {
    fun finish(): Boolean
}

/**
 * JNI callback invoked by Rust's blocking vault worker for scoped file reads/writes.
 */
interface NativeScopedFileCallback {
    fun read(): ByteArray?
    fun writeAtomic(bytes: ByteArray, createNew: Boolean): Boolean
    fun onRelease()
}

/**
 * Direct JNI entry points backed by `crates/mykeepass-bridge/src/jni_abi.rs`.
 * Shared between Desktop JVM and Android.
 */
internal object NativeBridge {
    @JvmStatic
    external fun nativeCreate(cleanup: NativeCleanupCallback?): Long

    @JvmStatic
    external fun nativeDestroy(engineHandle: Long)

    @JvmStatic
    external fun nativeSubmit(engineHandle: Long, bytes: ByteArray): Int

    @JvmStatic
    external fun nativeReceive(engineHandle: Long): ByteArray?

    @JvmStatic
    external fun nativeRegisterFile(
        engineHandle: Long,
        operationId: String,
        file: NativeScopedFileCallback,
    ): String?

    @JvmStatic
    external fun nativeWriteBinary(
        engineHandle: Long,
        transferId: String,
        offset: Long,
        bytes: ByteArray,
    ): Long

    @JvmStatic
    external fun nativeReadBinary(
        engineHandle: Long,
        transferId: String,
        offset: Long,
        maxBytes: Int,
    ): ByteArray?

    @JvmStatic
    external fun nativeLiveCounts(): LongArray
}

internal expect fun ensureJniLibraryLoaded()
