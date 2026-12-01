@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package com.cloudwalkerlabs.mykeepass

import com.cloudwalkerlabs.mykeepass.bridge.IosScopedFile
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
import platform.Foundation.NSFileManager
import platform.Foundation.NSTemporaryDirectory
import platform.Foundation.NSURL
import platform.Foundation.NSUUID
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse

/**
 * Real-Rust iOS Simulator smoke test over Kotlin/Native `cinterop` (`libmykeepass_bridge.a`).
 */
class IosBridgeSmokeTest {
    @Test
    fun realRustCreateUnlockLockAndZeroLeaksOverCInterop() = runBlocking {
        val tempPath = "${NSTemporaryDirectory()}mykeepass-ios-smoke-${NSUUID().UUIDString}.kdbx"
        val fileUrl = NSURL.fileURLWithPath(tempPath)
        val client = MyKeePassClient.start(
            platformFileHandler = PlatformFileHandler {
                PlatformSelectionOutcome.Selected(
                    IosScopedFile(url = fileUrl, securityScoped = false),
                )
            },
        )
        try {
            val neg = client.negotiate()
            assertEquals(1, neg.version)

            val sel = client.selectFile(FilesSelectMode.CREATE, FilesSelectPurpose.VAULT)
            val created = client.createVault(
                fileHandle = sel.fileHandle,
                name = "iOS Smoke Vault",
                credentials = Credentials(password = "ios-smoke-pass"),
                mutationId = ProtocolToken("ios_smoke_mutation_00001"),
            )
            assertFalse(created.dirty)
            assertEquals(ProtocolCounter(1UL), created.committedRevision)

            val status = client.status()
            assertEquals(EngineLifecycleState.UNLOCKED, status.state)

            val locked = client.lockVault()
            assertEquals("locked", locked.state)

            val stopped = client.shutdownAndDestroy()
            assertEquals("stopped", stopped.state)
        } finally {
            client.close()
            NSFileManager.defaultManager.removeItemAtURL(fileUrl, null)
        }
        assertEquals(LiveBridgeCounts(0, 0, 0), PlatformNativeBridge.liveCounts())
    }
}
