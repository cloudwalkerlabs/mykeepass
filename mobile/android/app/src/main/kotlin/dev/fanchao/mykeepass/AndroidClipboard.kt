package dev.fanchao.mykeepass

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.os.Build
import android.os.PersistableBundle
import java.security.MessageDigest
import java.util.UUID

internal class AndroidClipboard(private val activity: MainActivity) {
    private companion object {
        const val OWNER = "dev.fanchao.mykeepass.clipboard-owner"
    }

    private val clipboard get() = activity.getSystemService(ClipboardManager::class.java)
    private var token: String? = null

    @Synchronized
    fun write(bytes: ByteArray) {
        try {
            check(activity.hasClipboardFocus)
            val nextToken = UUID.randomUUID().toString()
            val clip = ClipData.newPlainText("MyKeePass", bytes.toString(Charsets.UTF_8))
            val sensitivity = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                ClipDescription.EXTRA_IS_SENSITIVE
            } else {
                "android.content.extra.IS_SENSITIVE"
            }
            clip.description.extras = PersistableBundle().apply {
                putBoolean(sensitivity, true)
                putString(OWNER, nextToken)
            }
            clipboard.setPrimaryClip(clip)
            token = nextToken
        } finally {
            bytes.fill(0)
        }
    }

    @Synchronized
    fun hash(): ByteArray? {
        check(activity.hasClipboardFocus)
        val clip = clipboard.primaryClip ?: return null
        if (!owns(clip.description) || clip.itemCount != 1) return null
        val bytes = clip.getItemAt(0).text?.toString()?.toByteArray(Charsets.UTF_8) ?: return null
        return try {
            MessageDigest.getInstance("SHA-256").digest(bytes)
        } finally {
            bytes.fill(0)
        }
    }

    @Synchronized
    fun clear() {
        check(activity.hasClipboardFocus)
        if (clipboard.primaryClipDescription?.let(::owns) == true) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                clipboard.clearPrimaryClip()
            } else {
                clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
            }
        }
        token = null
    }

    private fun owns(description: ClipDescription): Boolean =
        token != null && description.extras?.getString(OWNER) == token
}
