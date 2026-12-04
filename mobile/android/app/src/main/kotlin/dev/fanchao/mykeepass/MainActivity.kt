package dev.fanchao.mykeepass

import android.app.NativeActivity
import android.os.Bundle
import android.view.WindowManager

/**
 * Thin Android NativeActivity shell hosting `libmykeepass_android.so` (Slint).
 *
 * Security invariants enforced from M0:
 * - FLAG_SECURE blocks screenshots and OS recents thumbnails.
 * - android:allowBackup="false" prevents plaintext/metadata cloud backup leakage.
 */
class MainActivity : NativeActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
        super.onCreate(savedInstanceState)
    }
}
