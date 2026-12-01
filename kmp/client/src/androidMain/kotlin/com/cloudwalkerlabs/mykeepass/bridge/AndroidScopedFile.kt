package com.cloudwalkerlabs.mykeepass.bridge

import android.content.ContentResolver
import android.net.Uri
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Android Storage Access Framework (SAF) `ContentResolver` implementation of `HostScopedFile`.
 *
 * Uses URI-scoped descriptors rather than assuming filesystem paths. For `CreateNew`,
 * refuses overwriting non-empty targets (the native `ACTION_CREATE_DOCUMENT` picker
 * yields a freshly created zero-byte document URI).
 */
class AndroidScopedFile(
    private val contentResolver: ContentResolver,
    private val uri: Uri,
    private val onReleased: () -> Unit = {},
) : HostScopedFile {
    private val released = AtomicBoolean(false)

    override fun read(): ByteArray? = try {
        contentResolver.openInputStream(uri)?.use { it.readBytes() }
    } catch (_: IOException) {
        null
    } catch (_: SecurityException) {
        null
    }

    override fun writeAtomic(bytes: ByteArray, mode: WriteMode): Boolean = try {
        if (mode == WriteMode.CREATE_NEW) {
            val existingSize = contentResolver.openAssetFileDescriptor(uri, "r")?.use { it.length } ?: 0L
            if (existingSize > 0L) {
                return false
            }
        }
        contentResolver.openFileDescriptor(uri, "wt")?.use { pfd ->
            java.io.FileOutputStream(pfd.fileDescriptor).use { out ->
                out.write(bytes)
                out.flush()
                pfd.fileDescriptor.sync()
            }
            true
        } ?: false
    } catch (_: IOException) {
        false
    } catch (_: SecurityException) {
        false
    }

    override fun onRelease() {
        if (released.compareAndSet(false, true)) {
            onReleased()
        }
    }
}
