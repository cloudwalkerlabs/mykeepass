@file:OptIn(
    ExperimentalForeignApi::class,
    kotlinx.cinterop.BetaInteropApi::class,
    kotlin.concurrent.atomics.ExperimentalAtomicApi::class,
)

package com.cloudwalkerlabs.mykeepass.bridge

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned
import platform.Foundation.NSData
import platform.Foundation.NSDataWritingAtomic
import platform.Foundation.NSDataWritingWithoutOverwriting
import platform.Foundation.NSURL
import platform.Foundation.create
import platform.Foundation.dataWithContentsOfURL
import platform.Foundation.writeToURL
import platform.posix.memcpy
import kotlin.concurrent.atomics.AtomicBoolean

/**
 * iOS security-scoped `NSURL` implementation of `HostScopedFile`.
 *
 * Acquires security-scoped access for the lifetime of the file capability and
 * releases it nonblockingly via `onRelease()` (tracked by `HostCleanup`).
 */
class IosScopedFile(
    private val url: NSURL,
    private val securityScoped: Boolean = true,
    private val onReleased: () -> Unit = {},
) : HostScopedFile {
    private val released = AtomicBoolean(false)
    private val accessStarted: Boolean =
        if (securityScoped) url.startAccessingSecurityScopedResource() else false

    override fun read(): ByteArray? {
        if (released.load()) return null
        val data = NSData.dataWithContentsOfURL(url) ?: return null
        val len = data.length.toInt()
        if (len == 0) return ByteArray(0)
        val out = ByteArray(len)
        val bytesPtr = data.bytes ?: return null
        out.usePinned { pinned ->
            memcpy(pinned.addressOf(0), bytesPtr, data.length)
        }
        return out
    }

    override fun writeAtomic(bytes: ByteArray, mode: WriteMode): Boolean {
        if (released.load()) return false
        val data = if (bytes.isEmpty()) {
            NSData()
        } else {
            bytes.usePinned { pinned ->
                NSData.create(bytes = pinned.addressOf(0), length = bytes.size.toULong())
            }
        }
        val options = when (mode) {
            WriteMode.CREATE_NEW -> NSDataWritingWithoutOverwriting
            WriteMode.REPLACE -> NSDataWritingAtomic
        }
        return data.writeToURL(url = url, options = options, error = null)
    }

    override fun onRelease() {
        if (released.compareAndSet(expectedValue = false, newValue = true)) {
            if (accessStarted) {
                url.stopAccessingSecurityScopedResource()
            }
            onReleased()
        }
    }
}
