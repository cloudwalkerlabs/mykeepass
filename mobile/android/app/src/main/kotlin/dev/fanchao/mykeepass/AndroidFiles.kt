package dev.fanchao.mykeepass

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Looper
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import java.io.FileNotFoundException
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException

internal class AndroidFiles(private val activity: MainActivity) {
    companion object {
        const val PUBLISHED = 0
        const val REVISION_CHANGED = 1
        const val WRITE_GRANT_REQUIRED = 2
        private val managedWrites = Any()
    }

    private data class Selection(val uri: Uri, val flags: Int)

    private data class Request(
        val code: Int,
        val result: CompletableFuture<Selection?>,
    )

    private val resolver get() = activity.contentResolver
    private var request: Request? = null
    private var nextCode = 0x1000

    fun pick(name: String?, persist: Boolean): String? {
        check(Looper.myLooper() != Looper.getMainLooper())
        val result = CompletableFuture<Selection?>()
        activity.runOnUiThread {
            if (activity.isDestroyed || activity.isFinishing || request != null) {
                result.completeExceptionally(IllegalStateException("Document picker unavailable"))
                return@runOnUiThread
            }
            val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or
                Intent.FLAG_GRANT_WRITE_URI_PERMISSION or Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION
            val intent = Intent(if (name == null) Intent.ACTION_OPEN_DOCUMENT else Intent.ACTION_CREATE_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType(if (name == null) "*/*" else "application/octet-stream")
                .addFlags(flags)
            if (name != null) intent.putExtra(Intent.EXTRA_TITLE, name)
            val code = nextCode++
            if (nextCode == 0x2000) nextCode = 0x1000
            request = Request(code, result)
            try {
                @Suppress("DEPRECATION") // NativeActivity does not host an ActivityResultRegistry.
                activity.startActivityForResult(intent, code)
            } catch (error: Exception) {
                request = null
                result.completeExceptionally(error)
            }
        }

        return try {
            val selection = result.get() ?: return null
            if (persist) {
                val modes = selection.flags and
                    (Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
                check(modes and Intent.FLAG_GRANT_READ_URI_PERMISSION != 0)
                check(DocumentsContract.isDocumentUri(activity, selection.uri))
                resolver.takePersistableUriPermission(selection.uri, modes)
            }
            selection.uri.toString()
        } catch (error: ExecutionException) {
            throw error.cause ?: error
        } catch (error: InterruptedException) {
            activity.runOnUiThread { if (request?.result === result) cancel() }
            Thread.currentThread().interrupt()
            throw error
        }
    }

    fun onActivityResult(code: Int, resultCode: Int, data: Intent?) {
        val pending = request ?: return
        if (pending.code != code) return
        request = null
        if (resultCode != Activity.RESULT_OK) {
            pending.result.complete(null)
            return
        }

        try {
            val uri = checkNotNull(data?.data)
            check(uri.scheme == "content")
            pending.result.complete(Selection(uri, data.flags))
        } catch (error: Exception) {
            pending.result.completeExceptionally(error)
        }
    }

    fun cancel() {
        val pending = request ?: return
        request = null
        pending.result.complete(null)
    }

    fun displayName(id: String): String? {
        val uri = parse(id)
        val columns = arrayOf(OpenableColumns.DISPLAY_NAME)
        return resolver.query(uri, columns, null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) cursor.getString(0) else null
        }
    }

    fun hasReadGrant(id: String): Boolean {
        val uri = parse(id)
        return resolver.persistedUriPermissions.any { it.uri == uri && it.isReadPermission }
    }

    fun read(id: String, limit: Int, mode: Int): ByteArray? {
        val uri = parse(id)
        if (mode != 0) check(hasReadGrant(id))
        val stream = try {
            checkNotNull(resolver.openInputStream(uri))
        } catch (_: FileNotFoundException) {
            return null
        }

        val digest = if (mode == 2) MessageDigest.getInstance("SHA-256") else null
        val chunks = ArrayList<ByteArray>()
        val buffer = ByteArray(32 * 1024)
        var size = 0
        try {
            stream.use {
                while (true) {
                    val count = it.read(buffer, 0, minOf(buffer.size, limit - size + 1))
                    if (count < 0) break
                    size += count
                    check(size <= limit) { "Document exceeds size limit" }
                    if (digest == null) chunks.add(buffer.copyOf(count)) else digest.update(buffer, 0, count)
                }
            }
            if (digest != null) {
                return ByteBuffer.allocate(8 + 32).putLong(size.toLong()).put(digest.digest()).array()
            }
            val bytes = ByteArray(size)
            var offset = 0
            for (chunk in chunks) {
                chunk.copyInto(bytes, offset)
                offset += chunk.size
            }
            return bytes
        } finally {
            buffer.fill(0)
            chunks.forEach { it.fill(0) }
        }
    }

    fun publish(id: String, limit: Int, expected: ByteArray, bytes: ByteArray): Int {
        try {
            return synchronized(managedWrites) {
                val uri = parse(id)
                if (resolver.persistedUriPermissions.none {
                    it.uri == uri && it.isReadPermission && it.isWritePermission
                }) {
                    return WRITE_GRANT_REQUIRED
                }
                check(bytes.isNotEmpty() && bytes.size <= limit)
                val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
                val published = ByteBuffer.allocate(Long.SIZE_BYTES + digest.size)
                    .putLong(bytes.size.toLong()).put(digest).array()
                val current = read(id, limit, 2)
                if (current == null || !current.copyOfRange(Long.SIZE_BYTES, current.size).contentEquals(expected)) {
                    return REVISION_CHANGED
                }
                // SAF cannot combine the digest check and truncate/write in one operation.
                // Verify the closed stream before acknowledging publication to managed sync.
                export(id, bytes)
                check(read(id, limit, 2)?.contentEquals(published) == true) {
                    "Android document did not verify after publication"
                }
                PUBLISHED
            }
        } finally {
            bytes.fill(0)
        }
    }

    fun export(id: String, bytes: ByteArray) {
        try {
            val uri = parse(id)
            checkNotNull(resolver.openOutputStream(uri, "wt")).use { it.write(bytes) }
        } finally {
            bytes.fill(0)
        }
    }

    private fun parse(id: String): Uri = Uri.parse(id).also { check(it.scheme == "content") }
}
