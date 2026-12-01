package com.cloudwalkerlabs.mykeepass

import android.net.Uri
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.cloudwalkerlabs.mykeepass.bridge.AndroidScopedFile
import com.cloudwalkerlabs.mykeepass.bridge.LiveBridgeCounts
import com.cloudwalkerlabs.mykeepass.bridge.PlatformNativeBridge
import com.cloudwalkerlabs.mykeepass.client.MyKeePassClient
import com.cloudwalkerlabs.mykeepass.client.PlatformFileHandler
import com.cloudwalkerlabs.mykeepass.client.PlatformSelectionOutcome
import com.cloudwalkerlabs.mykeepass.protocol.Credentials
import com.cloudwalkerlabs.mykeepass.protocol.EngineLifecycleState
import com.cloudwalkerlabs.mykeepass.protocol.FilesSelectMode
import com.cloudwalkerlabs.mykeepass.protocol.FilesSelectPurpose
import com.cloudwalkerlabs.mykeepass.protocol.ProtocolCounter
import com.cloudwalkerlabs.mykeepass.protocol.ProtocolToken
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * Real-Rust Android ARM64 instrumentation smoke test exercising `libmykeepass_bridge.so`
 * packaged in the library over JNI (`AndroidScopedFile` + `MyKeePassClient`).
 */
@RunWith(AndroidJUnit4::class)
class AndroidBridgeSmokeTest {
    @Test
    fun realRustCreateUnlockLockAndZeroLeaksOnAndroid() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val tempFile = File.createTempFile("mykeepass-android-smoke-", ".kdbx", context.cacheDir)
        // `CreateNew` requires target to be empty/zero-byte for freshly created document URIs.
        val uri = Uri.fromFile(tempFile)
        val client = MyKeePassClient.start(
            platformFileHandler = PlatformFileHandler {
                PlatformSelectionOutcome.Selected(
                    AndroidScopedFile(context.contentResolver, uri),
                )
            },
        )
        try {
            val neg = client.negotiate()
            assertEquals(1, neg.version)

            val sel = client.selectFile(FilesSelectMode.CREATE, FilesSelectPurpose.VAULT)
            val created = client.createVault(
                fileHandle = sel.fileHandle,
                name = "Android Smoke Vault",
                credentials = Credentials(password = "android-smoke-pass"),
                mutationId = ProtocolToken("android_smoke_mut_000001"),
            )
            assertFalse(created.dirty)
            assertEquals(ProtocolCounter(1UL), created.committedRevision)
            assertTrue(tempFile.length() > 64L)

            val status = client.status()
            assertEquals(EngineLifecycleState.UNLOCKED, status.state)

            val locked = client.lockVault()
            assertEquals("locked", locked.state)

            val stopped = client.shutdownAndDestroy()
            assertEquals("stopped", stopped.state)
        } finally {
            client.close()
            tempFile.delete()
        }
        assertEquals(LiveBridgeCounts(0, 0, 0), PlatformNativeBridge.liveCounts())
    }
}
