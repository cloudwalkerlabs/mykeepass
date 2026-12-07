package dev.fanchao.mykeepass

import android.annotation.TargetApi
import android.app.AlertDialog
import android.app.NativeActivity
import android.content.Intent
import android.content.res.Configuration
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.view.WindowManager
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher

/**
 * Thin Android NativeActivity shell hosting `libmykeepass_android.so` (Slint).
 *
 * Security invariants enforced from M0:
 * - FLAG_SECURE blocks screenshots and OS recents thumbnails.
 * - android:allowBackup="false" prevents plaintext/metadata cloud backup leakage.
 */
class MainActivity : NativeActivity() {
    companion object {
        init {
            // NativeActivity loads the entry point. ART also needs the library for the JNI callback.
            System.loadLibrary("mykeepass_android")
        }
    }

    private val biometrics = AndroidBiometrics(this)
    private val secrets = AndroidSecretStore(this)
    private val sealedSecrets = AndroidSecretStore(this, biometrics)
    private val files = AndroidFiles(this)
    private val secretClipboard = AndroidClipboard(this)
    private var licensesDialog: AlertDialog? = null
    private var handlesBack = false
    private var systemBack: SystemBack? = null

    private external fun dispatchBackToSlint()
    private external fun dispatchInsetsToSlint(
        top: Int,
        bottom: Int,
        left: Int,
        right: Int,
        imeBottom: Int,
    )

    fun setHandlesBack(enabled: Boolean) = runOnUiThread {
        if (!isDestroyed && handlesBack != enabled) {
            handlesBack = enabled
            systemBack?.update(enabled)
        }
    }

    @Suppress("DEPRECATION", "OVERRIDE_DEPRECATION")
    override fun onBackPressed() {
        // On Android 12 and earlier, the Activity receives Back after the IME.
        if (handlesBack) dispatchBackToSlint() else super.onBackPressed()
    }

    @Volatile
    internal var hasClipboardFocus = false
        private set

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        hasClipboardFocus = hasFocus
        super.onWindowFocusChanged(hasFocus)
    }

    fun openWebLink(value: String) {
        val uri = Uri.parse(value)
        require(uri.scheme == "http" || uri.scheme == "https")
        startActivity(Intent(Intent.ACTION_VIEW, uri).addCategory(Intent.CATEGORY_BROWSABLE))
    }

    fun showLicenses() = runOnUiThread {
        if (isFinishing || isDestroyed || licensesDialog != null) return@runOnUiThread

        val asset = "file:///android_asset/THIRD_PARTY_LICENSES.html"
        val webView = WebView(this).apply {
            settings.blockNetworkLoads = true
            settings.allowContentAccess = false
            settings.allowFileAccess = false
            settings.setSupportZoom(true)
            settings.builtInZoomControls = true
            settings.displayZoomControls = false
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest) =
                    request.url.toString().substringBefore('#') != asset
            }
        }
        val dialog = AlertDialog.Builder(this)
            .setTitle(R.string.third_party_licenses)
            .setView(webView)
            .setPositiveButton(android.R.string.ok, null)
            .create()
        dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        dialog.setOnDismissListener {
            licensesDialog = null
            webView.destroy()
        }
        licensesDialog = dialog
        dialog.show()
        webView.loadUrl(asset)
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
        licensesDialog?.dismiss()
        biometrics.cancel()
        super.onStop()
    }

    override fun onDestroy() {
        if (handlesBack) systemBack?.update(false)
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
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            systemBack = SystemBack(onBackInvokedDispatcher, ::dispatchBackToSlint)
        }
        installWindowInsetsListener()
        updateSystemBars(resources.configuration)
    }

    private fun installWindowInsetsListener() {
        val decorView = window.decorView
        decorView.setOnApplyWindowInsetsListener { view, insets ->
            forwardWindowInsets(insets)
            view.onApplyWindowInsets(insets)
        }
        decorView.requestApplyInsets()
    }

    private fun forwardWindowInsets(insets: WindowInsets) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val bars = insets.getInsets(
                WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout(),
            )
            val ime = insets.getInsets(WindowInsets.Type.ime())
            dispatchInsetsToSlint(bars.top, bars.bottom, bars.left, bars.right, ime.bottom)
        } else {
            @Suppress("DEPRECATION")
            val top = insets.systemWindowInsetTop
            @Suppress("DEPRECATION")
            val bottom = insets.systemWindowInsetBottom
            @Suppress("DEPRECATION")
            val left = insets.systemWindowInsetLeft
            @Suppress("DEPRECATION")
            val right = insets.systemWindowInsetRight
            @Suppress("DEPRECATION")
            val stableBottom = insets.stableInsetBottom
            val imeBottom = if (bottom > stableBottom) bottom else 0
            dispatchInsetsToSlint(top, stableBottom, left, right, imeBottom)
        }
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        updateSystemBars(newConfig)
    }

    private fun updateSystemBars(config: Configuration) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val lightBars = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
                WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
            val dark = config.uiMode and Configuration.UI_MODE_NIGHT_MASK == Configuration.UI_MODE_NIGHT_YES
            window.insetsController?.setSystemBarsAppearance(if (dark) 0 else lightBars, lightBars)
        }
    }

    @TargetApi(Build.VERSION_CODES.TIRAMISU)
    private class SystemBack(
        private val dispatcher: OnBackInvokedDispatcher,
        onBack: () -> Unit,
    ) {
        private val callback = OnBackInvokedCallback { onBack() }

        fun update(enabled: Boolean) {
            if (enabled) {
                dispatcher.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, callback)
            } else {
                dispatcher.unregisterOnBackInvokedCallback(callback)
            }
        }
    }
}
