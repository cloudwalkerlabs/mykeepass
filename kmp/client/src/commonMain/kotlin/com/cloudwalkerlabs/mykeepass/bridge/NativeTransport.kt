package com.cloudwalkerlabs.mykeepass.bridge

import kotlinx.coroutines.CoroutineDispatcher

enum class SubmitStatus(val code: Int) {
    ACCEPTED(0),
    BACKPRESSURE(1),
    INVALID_SIZE(2),
    STOPPED(3);

    companion object {
        fun fromCode(code: Int): SubmitStatus =
            entries.firstOrNull { it.code == code } ?: STOPPED
    }
}

enum class WriteMode(val createNew: Boolean) {
    CREATE_NEW(true),
    REPLACE(false),
}

data class LiveBridgeCounts(
    val engines: Long,
    val buffers: Long,
    val files: Long,
)

/**
 * Host-owned scoped vault file capability registered with Rust for a live platform operation.
 *
 * `read` and `writeAtomic` run on Rust's serialized blocking vault worker.
 * `onRelease` MUST be nonblocking (schedule platform resource release for `HostCleanup.finish`).
 */
interface HostScopedFile {
    fun read(): ByteArray?
    fun writeAtomic(bytes: ByteArray, mode: WriteMode): Boolean
    fun onRelease() {}
}

/**
 * Host cleanup barrier awaited by Rust on `vault.lock` and `engine.shutdown` outside the vault mutex.
 */
fun interface HostCleanup {
    fun finish(): Boolean
}

/**
 * Low-level in-process transport to one embedded Rust `Engine` instance.
 * Screens never use this directly; use `MyKeePassClient`.
 */
interface NativeEngineTransport {
    fun submit(bytes: ByteArray): SubmitStatus
    fun receiveBlocking(): ByteArray?
    fun registerFile(operationId: String, file: HostScopedFile): String?
    fun writeBinary(transferId: String, offset: Long, bytes: ByteArray): Long
    fun readBinary(transferId: String, offset: Long, maxBytes: Int): ByteArray?
    fun destroy()
}

expect object PlatformNativeBridge {
    fun create(cleanup: HostCleanup? = null): NativeEngineTransport
    fun liveCounts(): LiveBridgeCounts
    val ioDispatcher: CoroutineDispatcher
}
