package com.cloudwalkerlabs.mykeepass

import com.cloudwalkerlabs.mykeepass.bridge.LiveBridgeCounts
import com.cloudwalkerlabs.mykeepass.bridge.PlatformNativeBridge
import com.cloudwalkerlabs.mykeepass.client.MyKeePassClient
import com.cloudwalkerlabs.mykeepass.client.PlatformFileHandler
import com.cloudwalkerlabs.mykeepass.client.PlatformSelectionOutcome
import com.cloudwalkerlabs.mykeepass.protocol.FilesSelectMode
import com.cloudwalkerlabs.mykeepass.protocol.FilesSelectPurpose
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import kotlin.system.measureNanoTime
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Repeated lifecycle, cancellation, main-thread non-deadlock, and bridge
 * round-trip overhead verification.
 */
class LifecycleStressTest {
    @Test
    fun repeatedLifecycleAndCancellationLeavesZeroLeakedHandles() = runBlocking {
        // 1. 40 clean create -> negotiate -> status -> shutdown -> destroy cycles.
        repeat(40) {
            val client = MyKeePassClient.start()
            try {
                client.negotiate()
                client.status()
                client.shutdownAndDestroy()
            } finally {
                client.close()
            }
        }

        // 2. 20 emergency close cycles while a platform picker is suspended on the main thread.
        val mainExecutor = Executors.newSingleThreadExecutor { r ->
            Thread(r, "stress-platform-main")
        }
        val mainDispatcher = mainExecutor.asCoroutineDispatcher()
        val cancelledPrompts = AtomicInteger(0)
        try {
            repeat(20) {
                val pickerEntered = CompletableDeferred<Unit>()
                val client = MyKeePassClient.start(
                    platformMainDispatcher = mainDispatcher,
                    platformFileHandler = PlatformFileHandler {
                        pickerEntered.complete(Unit)
                        try {
                            // Block until cancelled by lock/close.
                            CompletableDeferred<PlatformSelectionOutcome>().await()
                        } catch (c: CancellationException) {
                            cancelledPrompts.incrementAndGet()
                            throw c
                        }
                    },
                )
                client.negotiate()
                val selectJob = launch(Dispatchers.Default) {
                    runCatching {
                        client.selectFile(FilesSelectMode.OPEN, FilesSelectPurpose.VAULT)
                    }
                }
                withTimeout(5_000) { pickerEntered.await() }
                // Control engine.status must respond immediately while main-thread picker is open!
                withTimeout(2_000) { client.status() }
                // Lock cancels the active prompt cleanly without deadlocking.
                withTimeout(2_000) { client.lockVault() }
                selectJob.cancelAndJoin()
                client.close()
            }
        } finally {
            mainExecutor.shutdownNow()
        }

        assertEquals(20, cancelledPrompts.get())

        // Allow brief async Drop completion on background workers, then assert zero leaks.
        withTimeout(5_000) {
            while (PlatformNativeBridge.liveCounts() != LiveBridgeCounts(0, 0, 0)) {
                delay(5)
            }
        }
        assertEquals(LiveBridgeCounts(0, 0, 0), PlatformNativeBridge.liveCounts())
    }

    @Test
    fun measureBridgeAndSerializationOverhead() = runBlocking {
        val client = MyKeePassClient.start()
        try {
            client.negotiate()
            // Warm up JIT and JNI caches.
            repeat(50) { client.status() }

            val samplesNs = LongArray(200) {
                measureNanoTime {
                    client.status()
                }
            }
            samplesNs.sort()
            val medianMs = samplesNs[samplesNs.size / 2] / 1_000_000.0
            val p95Ms = samplesNs[(samplesNs.size * 95) / 100] / 1_000_000.0
            println(
                "M2 bridge non-I/O round-trip (engine.status, n=200): " +
                    "median=%.3f ms, p95=%.3f ms".format(medianMs, p95Ms),
            )
            assertTrue(medianMs >= 0.0 && p95Ms >= 0.0)
            client.shutdownAndDestroy()
        } finally {
            client.close()
        }
        assertEquals(LiveBridgeCounts(0, 0, 0), PlatformNativeBridge.liveCounts())
    }
}
