package dev.fanchao.mykeepass

import android.app.Activity
import android.app.Instrumentation
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.view.KeyEvent
import android.view.WindowManager
import android.view.accessibility.AccessibilityNodeInfo
import java.io.File
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.CancellationException
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** Uses an isolated device and synthetic inputs only. */
class AdapterInstrumentation : Instrumentation() {
    private val worker = Executors.newSingleThreadExecutor()
    private var capture = false
    private var requireBiometrics = false
    private var requireHardwareKeystore = false

    override fun onCreate(arguments: Bundle) {
        super.onCreate(arguments)
        capture = arguments.getString("capture") == "true"
        requireBiometrics = arguments.getString("biometrics") == "required"
        requireHardwareKeystore = arguments.getString("hardwareKeystore") == "required"
        start()
    }

    override fun onStart() {
        val result = Bundle()
        var activity: MainActivity? = null
        try {
            val app = startActivitySync(
                Intent(targetContext, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            ) as MainActivity
            activity = app
            await { app.hasClipboardFocus }
            val flags = app.window.attributes.flags
            check(flags and WindowManager.LayoutParams.FLAG_SECURE != 0)
            await { uiAutomation.rootInActiveWindow?.packageName == app.packageName }
            capture("screen-privacy")
            result.putString("screenPrivacy", "passed")
            val hardwareBacked = keystore(app)
            result.putString("keystore", if (hardwareBacked) "round trip passed" else "software-backed key refused")
            pickerAndDigest(app)
            result.putString("saf", "passed")
            result.putString("biometricCancellation", biometricCancellation(app, hardwareBacked))
            await { app.hasClipboardFocus }
            clipboard(app)
            result.putString("clipboard", "passed")
            result.putString("stream", "Android adapter checks passed\n${result}\n")
            finish(Activity.RESULT_OK, result)
        } catch (error: Throwable) {
            result.putString("stream", "Android adapter check failed\n${error.stackTraceToString()}")
            finish(Activity.RESULT_CANCELED, result)
        } finally {
            activity?.finish()
            worker.shutdownNow()
        }
    }

    private fun keystore(app: MainActivity): Boolean {
        val name = "instrumentation-${UUID.randomUUID()}"
        val expected = byteArrayOf(1, -1, 0, 44)
        try {
            check(!app.secretContains(name, false))
            val input = expected.copyOf()
            app.secretSet(name, input, false)
            check(input.all { it == 0.toByte() })
            check(app.secretContains(name, false))
            check(app.secretGet(name, false)?.contentEquals(expected) == true)
            app.secretSet(name, byteArrayOf(99), false)
            check(app.secretGet(name, false)?.contentEquals(byteArrayOf(99)) == true)
        } catch (error: HardwareKeystoreUnavailable) {
            if (requireHardwareKeystore) throw error
            check(!app.secretContains(name, false))
            return false
        } finally {
            app.secretDelete(name, false)
        }
        check(app.secretGet(name, false) == null)
        return true
    }

    private fun clipboard(app: MainActivity) {
        val manager = app.getSystemService(ClipboardManager::class.java)
        val fixture = "instrumentation clipboard"
        val expected = MessageDigest.getInstance("SHA-256").digest(fixture.toByteArray())
        try {
            app.clipboardWrite(fixture.toByteArray())
            check(manager.primaryClipDescription?.extras?.getBoolean("android.content.extra.IS_SENSITIVE") == true)
            check(app.clipboardHash()?.contentEquals(expected) == true)
            app.clipboardClear()
            check(!manager.hasPrimaryClip() || manager.primaryClip?.getItemAt(0)?.text == "")

            app.clipboardWrite(fixture.toByteArray())
            manager.setPrimaryClip(ClipData.newPlainText("Unowned", fixture))
            check(app.clipboardHash() == null)
            app.clipboardClear()
            check(manager.primaryClipDescription?.label == "Unowned")
        } finally {
            manager.clearPrimaryClip()
        }
    }

    private fun pickerAndDigest(app: MainActivity) {
        val cancelled = worker.submit<String?> { app.pickDocument(null, false) }
        await { uiAutomation.rootInActiveWindow?.packageName?.endsWith("documentsui") == true }
        capture("android-document-picker")
        pressBack()
        check(cancelled.get(20, TimeUnit.SECONDS) == null)
        await { app.hasClipboardFocus }

        val fixture = worker.submit<String?> { app.pickDocument("mykeepass-m1-fixture.kdbx", true) }
        await { saveButton() != null }
        capture("android-create-document")
        check(saveButton()?.performAction(AccessibilityNodeInfo.ACTION_CLICK) == true)
        val id = checkNotNull(fixture.get(20, TimeUnit.SECONDS))
        val uri = android.net.Uri.parse(id)
        try {
            check(app.documentHasReadGrant(id))
            check(app.documentName(id)?.startsWith("mykeepass-m1-fixture") == true)
            val bytes = "encrypted-vault fixture".toByteArray()
            val emptyRevision = MessageDigest.getInstance("SHA-256").digest(byteArrayOf())
            val initialWrite = bytes.copyOf()
            check(app.documentPublish(id, 1024, emptyRevision, initialWrite) == AndroidFiles.PUBLISHED)
            check(initialWrite.all { it == 0.toByte() })
            check(app.documentPublish(id, 1024, emptyRevision, byteArrayOf(99)) == AndroidFiles.REVISION_CHANGED)
            check(app.documentRead(id, 1024, 1)?.contentEquals(bytes) == true)
            val stat = ByteBuffer.wrap(checkNotNull(app.documentRead(id, 1024, 2)))
            check(stat.long == bytes.size.toLong())
            val digest = ByteArray(32)
            stat.get(digest)
            check(digest.contentEquals(MessageDigest.getInstance("SHA-256").digest(bytes)))
            check(runCatching { app.documentRead(id, 1, 1) }.isFailure)
            check(app.documentPublish(id, 1024, digest, byteArrayOf(0)) == AndroidFiles.PUBLISHED)
            check(app.documentRead(id, 1024, 1)?.contentEquals(byteArrayOf(0)) == true)
            check(app.documentPublish(id, 1024, digest, byteArrayOf(1)) == AndroidFiles.REVISION_CHANGED)
            check(app.documentRead(id, 1024, 1)?.contentEquals(byteArrayOf(0)) == true)
        } finally {
            android.provider.DocumentsContract.deleteDocument(app.contentResolver, uri)
            app.contentResolver.persistedUriPermissions.find { it.uri == uri }?.let {
                val modes = Intent.FLAG_GRANT_READ_URI_PERMISSION or
                    if (it.isWritePermission) Intent.FLAG_GRANT_WRITE_URI_PERMISSION else 0
                app.contentResolver.releasePersistableUriPermission(uri, modes)
            }
        }
        check(!app.documentHasReadGrant(id))
        val deniedWrite = byteArrayOf(7)
        check(app.documentPublish(id, 1024, ByteArray(32), deniedWrite) == AndroidFiles.WRITE_GRANT_REQUIRED)
        check(deniedWrite.all { it == 0.toByte() })
        check(runCatching { app.documentRead(id, 1024, 2) }.isFailure)
    }

    private fun saveButton(): AccessibilityNodeInfo? =
        uiAutomation.rootInActiveWindow?.findAccessibilityNodeInfosByText("Save")
            .orEmpty().firstOrNull { it.isEnabled && it.isClickable }

    private fun biometricCancellation(app: MainActivity, sealed: Boolean): String {
        if (!app.biometricAvailable()) {
            check(!requireBiometrics) { "No strong biometric enrolled on the test device" }
            return "skipped (no strong biometric enrolled)"
        }
        val name = "instrumentation-${UUID.randomUUID()}"
        val bytes = byteArrayOf(6, 7, 8)
        if (!sealed) check(!requireBiometrics) { "Hardware-backed biometric key unavailable" }
        val title = if (sealed) "Enable MyKeePass biometric unlock" else "Verify MyKeePass biometrics"
        val pending = worker.submit {
            if (sealed) app.secretSet(name, bytes, true) else app.biometricVerify(title)
        }
        try {
            await {
                uiAutomation.rootInActiveWindow
                    ?.findAccessibilityNodeInfosByText(title)
                    .orEmpty().isNotEmpty()
            }
            capture("biometric-prompt")
            pressBack()
            val error = runCatching { pending.get(20, TimeUnit.SECONDS) }.exceptionOrNull()
            check((error as? ExecutionException)?.cause is CancellationException)
            if (sealed) {
                check(bytes.all { it == 0.toByte() })
                check(!app.secretContains(name, true))
            }
            return if (sealed) "CryptoObject cancellation passed" else "prompt cancellation passed (no hardware key)"
        } finally {
            app.secretDelete(name, true)
        }
    }

    private fun pressBack() {
        val now = SystemClock.uptimeMillis()
        check(uiAutomation.injectInputEvent(KeyEvent(now, now, KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_BACK, 0), true))
        check(uiAutomation.injectInputEvent(KeyEvent(now, now, KeyEvent.ACTION_UP, KeyEvent.KEYCODE_BACK, 0), true))
    }

    private fun await(condition: () -> Boolean) {
        val stop = SystemClock.uptimeMillis() + 30_000
        while (SystemClock.uptimeMillis() < stop) {
            if (condition()) return
            SystemClock.sleep(200)
        }
        error("Android window did not reach the expected state")
    }

    private fun capture(name: String) {
        if (!capture) return
        uiAutomation.waitForIdle(500, 5_000)
        val descriptor = uiAutomation.executeShellCommand("screencap -p")
        ParcelFileDescriptor.AutoCloseInputStream(descriptor).use { screenshot ->
            File(targetContext.cacheDir, "$name.png").outputStream().use {
                check(screenshot.copyTo(it) > 0)
            }
        }
    }
}
