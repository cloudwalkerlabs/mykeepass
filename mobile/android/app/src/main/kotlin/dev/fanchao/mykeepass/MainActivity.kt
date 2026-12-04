package dev.fanchao.mykeepass

import android.app.NativeActivity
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
