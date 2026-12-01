package com.cloudwalkerlabs.mykeepass.bridge

import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Atomic desktop filesystem implementation of `HostScopedFile`.
 *
 * Enforces race-free `CreateNew` (never overwrites an existing file) and
 * write-to-sibling-temp + fsync + atomic rename on `Replace`.
 */
class DesktopScopedFile(
    private val path: Path,
    private val onReleased: () -> Unit = {},
) : HostScopedFile {
    private val released = AtomicBoolean(false)

    override fun read(): ByteArray? = try {
        Files.readAllBytes(path)
    } catch (_: IOException) {
        null
    }

    override fun writeAtomic(bytes: ByteArray, mode: WriteMode): Boolean {
        val parent = path.toAbsolutePath().parent ?: return false
        return try {
            Files.createDirectories(parent)
            when (mode) {
                WriteMode.CREATE_NEW -> {
                    // Atomically claim the destination path so races fail without overwriting.
                    try {
                        FileChannel.open(
                            path,
                            StandardOpenOption.CREATE_NEW,
                            StandardOpenOption.WRITE,
                        ).use { channel ->
                            writeFully(channel, bytes)
                            channel.force(true)
                        }
                        true
                    } catch (_: FileAlreadyExistsException) {
                        false
                    }
                }
                WriteMode.REPLACE -> {
                    val tmp = Files.createTempFile(parent, ".mykeepass-", ".tmp")
                    try {
                        FileChannel.open(
                            tmp,
                            StandardOpenOption.WRITE,
                            StandardOpenOption.TRUNCATE_EXISTING,
                        ).use { channel ->
                            writeFully(channel, bytes)
                            channel.force(true)
                        }
                        try {
                            Files.move(
                                tmp,
                                path,
                                StandardCopyOption.ATOMIC_MOVE,
                                StandardCopyOption.REPLACE_EXISTING,
                            )
                        } catch (_: AtomicMoveNotSupportedException) {
                            Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING)
                        }
                        true
                    } finally {
                        Files.deleteIfExists(tmp)
                    }
                }
            }
        } catch (_: IOException) {
            false
        }
    }

    override fun onRelease() {
        if (released.compareAndSet(false, true)) {
            onReleased()
        }
    }

    private fun writeFully(channel: FileChannel, bytes: ByteArray) {
        val buf = ByteBuffer.wrap(bytes)
        while (buf.hasRemaining()) {
            channel.write(buf)
        }
    }
}
