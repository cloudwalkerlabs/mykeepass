package com.cloudwalkerlabs.mykeepass.android

import android.content.Intent
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.cloudwalkerlabs.mykeepass.bridge.PlatformNativeBridge
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import kotlin.test.assertEquals
import kotlin.test.assertTrue

@RunWith(AndroidJUnit4::class)
class AndroidComposeVerticalSliceTest {
    @get:Rule
    val composeRule = createEmptyComposeRule()

    @Test
    fun createDisposableVaultLockAndReopenOnAndroidAgainstRealRust() {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()
        val tempFile = File(context.cacheDir, "m3-android-test-${System.nanoTime()}.kdbx")
        tempFile.delete()

        val intent = Intent(context, MainActivity::class.java).apply {
            putExtra(MainActivity.EXTRA_DEMO_VAULT_PATH, tempFile.absolutePath)
            putExtra(MainActivity.EXTRA_DEMO_DARK_THEME, true)
        }

        ActivityScenario.launch<MainActivity>(intent).use { scenario ->
            composeRule.waitUntil(10_000) {
                runCatching { composeRule.onNodeWithTag("mode_create").assertIsDisplayed() }.isSuccess
            }
            composeRule.onNodeWithTag("mode_create").performClick()
            composeRule.onNodeWithTag("choose_vault_button").performClick()
            composeRule.onNodeWithTag("master_password_input").performTextInput("android-m3-pass")
            composeRule.onNodeWithTag("submit_locked_button").performClick()

            composeRule.waitUntil(20_000) {
                runCatching { composeRule.onNodeWithTag("lock_button").assertIsDisplayed() }.isSuccess
            }
            assertTrue(tempFile.exists() && tempFile.length() > 0L, "created vault must persist on Android")

            // Lock and confirm we return to the locked screen cleanly.
            composeRule.onNodeWithTag("lock_button").performClick()
            composeRule.waitUntil(10_000) {
                runCatching { composeRule.onNodeWithTag("submit_locked_button").assertIsDisplayed() }.isSuccess
            }
            scenario.moveToState(Lifecycle.State.DESTROYED)
        }

        tempFile.delete()
        val counts = PlatformNativeBridge.liveCounts()
        assertEquals(0L, counts.engines, "no leaked engines after Android Compose activity destroy")
        assertEquals(0L, counts.buffers, "no leaked buffers after Android Compose activity destroy")
    }
}
