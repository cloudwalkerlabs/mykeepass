package dev.fanchao.mykeepass

import android.app.NativeActivity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.WindowInsetsController
import android.view.WindowManager

/**
 * Thin Android NativeActivity shell hosting `libmykeepass_android.so` (Slint).
 *
 * Security invariants enforced from M0:
 * - FLAG_SECURE blocks screenshots and OS recents thumbnails.
 * - android:allowBackup="false" prevents plaintext/metadata cloud backup leakage.
 */
class MainActivity : NativeActivity() {
    private val biometrics = AndroidBiometrics(this)
    private val secrets = AndroidSecretStore(this)
    private val sealedSecrets = AndroidSecretStore(this, biometrics)
    private val files = AndroidFiles(this)
    private val secretClipboard = AndroidClipboard(this)

    @Volatile
    internal var hasClipboardFocus = false
        private set

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        hasClipboardFocus = hasFocus
        super.onWindowFocusChanged(hasFocus)
    }

    fun clipboardWrite(bytes: ByteArray) = secretClipboard.write(bytes)
    fun clipboardHash(): ByteArray? = secretClipboard.hash()
    fun clipboardClear() = secretClipboard.clear()

    fun pickDocument(name: String?, persist: Boolean): String? = files.pick(name, persist)
    fun documentName(id: String): String? = files.displayName(id)
    fun documentHasReadGrant(id: String): Boolean = files.hasReadGrant(id)
    fun documentRead(id: String, limit: Int, mode: Int): ByteArray? = files.read(id, limit, mode)
    fun documentExport(id: String, bytes: ByteArray) = files.export(id, bytes)
    fun documentPublish(id: String, limit: Int, expected: ByteArray, bytes: ByteArray): Int =
        files.publish(id, limit, expected, bytes)

    @Suppress("DEPRECATION")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        files.onActivityResult(requestCode, resultCode, data)
    }

    fun secretGet(name: String, sealed: Boolean): ByteArray? = store(sealed).get(name)
    fun secretSet(name: String, bytes: ByteArray, sealed: Boolean) = store(sealed).set(name, bytes)
    fun secretContains(name: String, sealed: Boolean): Boolean = store(sealed).contains(name)
    fun secretDelete(name: String, sealed: Boolean) = store(sealed).delete(name)

    fun biometricAvailable(): Boolean = biometrics.available()
    fun biometricVerify(reason: String) {
        biometrics.authenticate(reason)
    }

    private fun store(sealed: Boolean) = if (sealed) sealedSecrets else secrets

    override fun onStop() {
        biometrics.cancel()
        super.onStop()
    }

    override fun onDestroy() {
        files.cancel()
        biometrics.cancel()
        super.onDestroy()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            window.insetsController?.setSystemBarsAppearance(
                WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
                    WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS,
                WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
                    WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS,
            )
        }
    }
}
