package com.cloudwalkerlabs.mykeepass

import com.cloudwalkerlabs.mykeepass.bridge.DesktopScopedFile
import com.cloudwalkerlabs.mykeepass.bridge.HostCleanup
import com.cloudwalkerlabs.mykeepass.bridge.HostScopedFile
import com.cloudwalkerlabs.mykeepass.bridge.LiveBridgeCounts
import com.cloudwalkerlabs.mykeepass.bridge.PlatformNativeBridge
import com.cloudwalkerlabs.mykeepass.bridge.WriteMode
import com.cloudwalkerlabs.mykeepass.client.MyKeePassClient
import com.cloudwalkerlabs.mykeepass.client.PlatformFileHandler
import com.cloudwalkerlabs.mykeepass.client.PlatformSelectionOutcome
import com.cloudwalkerlabs.mykeepass.protocol.CancelOutcome
import com.cloudwalkerlabs.mykeepass.protocol.Credentials
import com.cloudwalkerlabs.mykeepass.protocol.EngineLifecycleState
import com.cloudwalkerlabs.mykeepass.protocol.EntryPatch
import com.cloudwalkerlabs.mykeepass.protocol.FilesSelectMode
import com.cloudwalkerlabs.mykeepass.protocol.FilesSelectPurpose
import com.cloudwalkerlabs.mykeepass.protocol.MutationContext
import com.cloudwalkerlabs.mykeepass.protocol.MutationStatusState
import com.cloudwalkerlabs.mykeepass.protocol.MyKeePassRpcException
import com.cloudwalkerlabs.mykeepass.protocol.PlatformReplyOutcome
import com.cloudwalkerlabs.mykeepass.protocol.ProtocolCounter
import com.cloudwalkerlabs.mykeepass.protocol.ProtocolEvent
import com.cloudwalkerlabs.mykeepass.protocol.ProtocolToken
import com.cloudwalkerlabs.mykeepass.protocol.RpcErrorKind
import com.cloudwalkerlabs.mykeepass.protocol.SearchFilter
import com.cloudwalkerlabs.mykeepass.protocol.TransferDirection
import com.cloudwalkerlabs.mykeepass.protocol.TransferPurpose
import com.cloudwalkerlabs.mykeepass.protocol.VaultLockReason
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.filterIsInstance
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Real-Rust Kotlin client conformance tests exercising the frozen v1 protocol
 * scenarios over the actual JNI bridge, real KeePassXC KDBX 4.1/keyfile fixtures,
 * scoped file lifetimes, main-thread native selection, binary upload cleanup,
 * and lock/shutdown/cleanup barriers.
 */
class ConformanceTest {
    private val fixturesDir: File = File(
        System.getProperty("mykeepass.fixturesDir")
            ?: error("mykeepass.fixturesDir system property not set"),
    )

    private fun fullKdbxBytes(): ByteArray =
        fixturesDir.resolve("keepassxc-v41-full.kdbx").readBytes()

    private fun keyfileKdbxBytes(): ByteArray =
        fixturesDir.resolve("keepassxc-v41-keyfile.kdbx").readBytes()

    private fun keyfileBytes(): ByteArray =
        fixturesDir.resolve("keepassxc-v41.keyx").readBytes()

    private class MemoryScopedFile(
        initial: ByteArray? = null,
    ) : HostScopedFile {
        val data = AtomicReference<ByteArray?>(initial?.copyOf())
        val failWrite = AtomicBoolean(false)
        val writeCount = AtomicInteger(0)
        val released = AtomicBoolean(false)
        @Volatile var readEntered: CountDownLatch? = null
        @Volatile var readRelease: CountDownLatch? = null
        @Volatile var writeEntered: CountDownLatch? = null
        @Volatile var writeRelease: CountDownLatch? = null

        override fun read(): ByteArray? {
            readEntered?.countDown()
            readRelease?.await(10, TimeUnit.SECONDS)
            return data.get()?.copyOf()
        }

        override fun writeAtomic(bytes: ByteArray, mode: WriteMode): Boolean {
            writeEntered?.countDown()
            writeRelease?.await(10, TimeUnit.SECONDS)
            if (failWrite.get()) return false
            if (mode == WriteMode.CREATE_NEW && data.get() != null) return false
            data.set(bytes.copyOf())
            writeCount.incrementAndGet()
            return true
        }

        override fun onRelease() {
            released.set(true)
        }
    }

    @Test
    fun negotiateUnsupportedVersionAndRealVaultLifecycle() = runBlocking {
        // Unsupported version fails cleanly and accepts no domain work.
        val badClient = MyKeePassClient.start()
        try {
            val err = assertFailsWith<MyKeePassRpcException> {
                badClient.negotiate(versions = listOf(99), capabilities = emptyList())
            }
            assertEquals(RpcErrorKind.UNSUPPORTED_VERSION, err.kind)
            badClient.shutdownAndDestroy()
        } finally {
            badClient.close()
        }

        // Main-thread file selection + real KeePassXC v4.1 fixture unlock, search,
        // details redaction, password reveal, private-key export denial, edit/save recovery,
        // duplicate mutation idempotency, revision conflict, stale session & cleanup retry.
        val mainExecutor = Executors.newSingleThreadExecutor { r ->
            Thread(r, "test-platform-main")
        }
        val mainDispatcher = mainExecutor.asCoroutineDispatcher()
        val cleanupFail = AtomicBoolean(true)
        val cleanupCalls = AtomicInteger(0)
        val cleanup = HostCleanup {
            cleanupCalls.incrementAndGet()
            !cleanupFail.get()
        }

        val tempDir = Files.createTempDirectory("mykeepass-kmp-conformance-")
        try {
            val kdbxCopy = tempDir.resolve("vault-copy.kdbx")
            Files.write(kdbxCopy, fullKdbxBytes())
            val fileReleased = AtomicBoolean(false)
            val pickerThreadName = AtomicReference<String?>()

            val handler = PlatformFileHandler { _ ->
                pickerThreadName.set(Thread.currentThread().name)
                PlatformSelectionOutcome.Selected(
                    DesktopScopedFile(kdbxCopy) { fileReleased.set(true) },
                )
            }

            val client = MyKeePassClient.start(
                cleanup = cleanup,
                platformMainDispatcher = mainDispatcher,
                platformFileHandler = handler,
            )
            try {
                val neg = client.negotiate()
                assertEquals(1, neg.version)
                assertTrue("vault.basic" in neg.capabilities)
                assertTrue("entry.reveal" in neg.capabilities)
                assertTrue("platform.files" in neg.capabilities)
                assertTrue("transfer.binary" in neg.capabilities)

                val selected = client.selectFile(FilesSelectMode.OPEN, FilesSelectPurpose.VAULT)
                assertTrue(
                    pickerThreadName.get()?.startsWith("test-platform-main") == true,
                    "expected picker on main thread, got ${pickerThreadName.get()}",
                )

                val unlocked = client.unlockVault(
                    fileHandle = selected.fileHandle,
                    credentials = Credentials(password = "test-master-password"),
                )
                assertFalse(unlocked.dirty)
                val session = unlocked.session

                // Search returns metadata without protected values.
                val search = client.searchEntries(session = session, query = "", filter = SearchFilter.ALL, limit = 50)
                assertTrue(search.entries.isNotEmpty())
                val passkeyEntry = search.entries.firstOrNull { it.hasPasskey }
                    ?: error("expected passkey entry in keepassxc-v41-full.kdbx")
                val targetEntry = search.entries.first { it.hasPassword }

                // Details redacts protected fields (including Password and KPEX_PASSKEY_*).
                val details = client.entryDetails(session, passkeyEntry.id)
                val protectedFields = details.entry.fields.filter { it.protected }
                assertTrue(protectedFields.isNotEmpty())
                assertTrue(protectedFields.all { it.value == null })
                val passkeyField = details.entry.fields.first { it.name.startsWith("KPEX_PASSKEY_") }
                assertTrue(passkeyField.protected)
                assertNull(passkeyField.value)

                // Private key material NEVER leaves Rust.
                val pkErr = assertFailsWith<MyKeePassRpcException> {
                    client.revealField(session, passkeyEntry.id, passkeyField.name)
                }
                assertEquals(RpcErrorKind.CAPABILITY_MISSING, pkErr.kind)

                // Negotiated explicit reveal returns Password.
                val revealed = client.revealField(session, targetEntry.id, "Password")
                assertTrue(revealed.value.isNotEmpty())

                // Update entry & test duplicate mutation idempotency.
                val mutId = ProtocolToken("kotlin_mutation_00000001")
                val updated = client.updateEntry(
                    mutation = MutationContext(session, unlocked.committedRevision, mutId),
                    entryId = targetEntry.id,
                    patch = EntryPatch(title = "Updated Via Kotlin JNI"),
                )
                assertEquals(unlocked.committedRevision.value + 1UL, updated.committedRevision.value)
                assertFalse(updated.dirty)

                val duplicate = client.updateEntry(
                    mutation = MutationContext(session, unlocked.committedRevision, mutId),
                    entryId = targetEntry.id,
                    patch = EntryPatch(title = "Updated Via Kotlin JNI"),
                )
                assertEquals(updated.committedRevision, duplicate.committedRevision)

                // Revision conflict rejects stale expectedRevision.
                val conflictErr = assertFailsWith<MyKeePassRpcException> {
                    client.updateEntry(
                        mutation = MutationContext(
                            session = session,
                            expectedRevision = unlocked.committedRevision,
                            mutationId = ProtocolToken("kotlin_mutation_00000002"),
                        ),
                        entryId = targetEntry.id,
                        patch = EntryPatch(title = "Stale Edit"),
                    )
                }
                assertEquals(RpcErrorKind.REVISION_CONFLICT, conflictErr.kind)

                // Lock barrier fails cleanup first (dropping file grant), then succeeds on retry.
                val cleanupErr = assertFailsWith<MyKeePassRpcException> {
                    client.lockVault()
                }
                assertEquals(RpcErrorKind.CLEANUP_FAILED, cleanupErr.kind)
                assertEquals(1, cleanupCalls.get())
                assertTrue(fileReleased.get())
                assertEquals(EngineLifecycleState.CLEANUP_FAILED, client.status().state)

                cleanupFail.set(false)
                val lockedEventDeferred = async(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) {
                    withTimeout(5_000) {
                        client.events.filterIsInstance<ProtocolEvent.VaultLocked>().first()
                    }
                }
                val lockOk = client.lockVault()
                assertEquals("locked", lockOk.state)
                val lockedEvt = lockedEventDeferred.await()
                assertEquals(VaultLockReason.USER, lockedEvt.payload.reason)

                // Stale session is rejected after lock.
                val staleErr = assertFailsWith<MyKeePassRpcException> {
                    client.entryDetails(session, targetEntry.id)
                }
                assertEquals(RpcErrorKind.STALE_SESSION, staleErr.kind)

                val shutdown = client.shutdownAndDestroy()
                assertEquals("stopped", shutdown.state)
            } finally {
                client.close()
            }
        } finally {
            mainExecutor.shutdownNow()
            tempDir.toFile().deleteRecursively()
        }
        assertEquals(LiveBridgeCounts(0, 0, 0), PlatformNativeBridge.liveCounts())
    }

    @Test
    fun saveFailureRecoveryCancelAdmittedSaveAndMutationPending() = runBlocking {
        val file = MemoryScopedFile(fullKdbxBytes())
        val client = MyKeePassClient.start(
            platformFileHandler = PlatformFileHandler { PlatformSelectionOutcome.Selected(file) },
        )
        try {
            client.negotiate()
            val selected = client.selectFile(FilesSelectMode.OPEN, FilesSelectPurpose.VAULT)
            val unlocked = client.unlockVault(
                selected.fileHandle,
                Credentials(password = "test-master-password"),
            )
            val session = unlocked.session
            val entryId = client.searchEntries(session, "", limit = 10).entries.first().id

            // 1. Save-failure recovery retains dirty state and lets explicit vault.save finish.
            file.failWrite.set(true)
            val saveErr = assertFailsWith<MyKeePassRpcException> {
                client.updateEntry(
                    mutation = MutationContext(
                        session = session,
                        expectedRevision = unlocked.committedRevision,
                        mutationId = ProtocolToken("save_fail_mutation_00001"),
                    ),
                    entryId = entryId,
                    patch = EntryPatch(title = "Dirty Title"),
                )
            }
            assertEquals(RpcErrorKind.SAVE_FAILED, saveErr.kind)
            val receipt = assertNotNull(saveErr.receipt)
            assertTrue(receipt.dirty)
            assertEquals(unlocked.committedRevision.value + 1UL, receipt.committedRevision.value)

            file.failWrite.set(false)
            val saved = client.saveVault(
                MutationContext(
                    session = session,
                    expectedRevision = receipt.committedRevision,
                    mutationId = ProtocolToken("save_retry_mutation_0001"),
                ),
            )
            assertFalse(saved.dirty)
            assertEquals(receipt.committedRevision, saved.persistedRevision)

            // 2. Cancel admitted save & mutation.status reports pending while writer is blocked.
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            file.writeEntered = entered
            file.writeRelease = release

            val mutId = ProtocolToken("admitted_save_mut_000001")
            val saveJob = async(Dispatchers.Default) {
                client.callWithExplicitId(
                    id = "admitted-save-req",
                    method = "vault.save",
                    params = com.cloudwalkerlabs.mykeepass.protocol.VaultSaveParams(
                        MutationContext(session, saved.committedRevision, mutId),
                    ),
                    paramsSerializer = com.cloudwalkerlabs.mykeepass.protocol.VaultSaveParams.serializer(),
                    resultSerializer = com.cloudwalkerlabs.mykeepass.protocol.Revisions.serializer(),
                )
            }
            assertTrue(entered.await(5, TimeUnit.SECONDS))

            val pendingStatus = client.mutationStatus(session, mutId)
            assertEquals(MutationStatusState.PENDING, pendingStatus.state)

            val cancelRes = client.cancel("admitted-save-req")
            assertEquals(CancelOutcome.ADMITTED, cancelRes.outcome)

            release.countDown()
            val completedSave = saveJob.await()
            assertFalse(completedSave.dirty)

            val doneStatus = client.mutationStatus(session, mutId)
            assertEquals(MutationStatusState.COMPLETED, doneStatus.state)
            assertNotNull(doneStatus.receipt)

            client.shutdownAndDestroy()
        } finally {
            client.close()
        }
        assertEquals(LiveBridgeCounts(0, 0, 0), PlatformNativeBridge.liveCounts())
    }

    @Test
    fun lockDuringUnlockPlatformUserCancelAndQueueSaturation() = runBlocking {
        // 1. Platform user cancel fails files.select with platformCancelled (-32011).
        val cancelClient = MyKeePassClient.start(
            platformFileHandler = PlatformFileHandler { PlatformSelectionOutcome.Cancelled },
        )
        try {
            cancelClient.negotiate()
            val err = assertFailsWith<MyKeePassRpcException> {
                cancelClient.selectFile(FilesSelectMode.OPEN, FilesSelectPurpose.VAULT)
            }
            assertEquals(RpcErrorKind.PLATFORM_CANCELLED, err.kind)
            cancelClient.shutdownAndDestroy()
        } finally {
            cancelClient.close()
        }

        // 2. Lock during unlock revokes unlock with cancelled (-32006) while control stays responsive.
        val gatedFile = MemoryScopedFile(fullKdbxBytes())
        val readEntered = CountDownLatch(1)
        val readRelease = CountDownLatch(1)
        gatedFile.readEntered = readEntered
        gatedFile.readRelease = readRelease

        val raceClient = MyKeePassClient.start(
            platformFileHandler = PlatformFileHandler { PlatformSelectionOutcome.Selected(gatedFile) },
        )
        try {
            raceClient.negotiate()
            val sel = raceClient.selectFile(FilesSelectMode.OPEN, FilesSelectPurpose.VAULT)
            val unlockJob = async(Dispatchers.Default) {
                runCatching {
                    raceClient.unlockVault(sel.fileHandle, Credentials(password = "test-master-password"))
                }
            }
            assertTrue(readEntered.await(5, TimeUnit.SECONDS))
            val lockJob = async(Dispatchers.Default) { raceClient.lockVault() }
            // Wait until engine enters locking state before releasing the read barrier.
            withTimeout(5_000) {
                while (raceClient.status().state != EngineLifecycleState.LOCKING) {
                    delay(5)
                }
            }
            readRelease.countDown()
            val unlockResult = unlockJob.await()
            val unlockErr = unlockResult.exceptionOrNull() as? MyKeePassRpcException
            assertNotNull(unlockErr)
            assertEquals(RpcErrorKind.CANCELLED, unlockErr.kind)
            assertEquals("locked", lockJob.await().state)
            raceClient.shutdownAndDestroy()
        } finally {
            raceClient.close()
        }

        // 3. Queue saturation rejects 18th normal vault job with busy (-32005) while control succeeds.
        val qFile = MemoryScopedFile(fullKdbxBytes())
        val qClient = MyKeePassClient.start(
            platformFileHandler = PlatformFileHandler { PlatformSelectionOutcome.Selected(qFile) },
        )
        try {
            qClient.negotiate()
            val sel = qClient.selectFile(FilesSelectMode.OPEN, FilesSelectPurpose.VAULT)
            val unlocked = qClient.unlockVault(sel.fileHandle, Credentials(password = "test-master-password"))
            val entryId = qClient.searchEntries(unlocked.session, "", limit = 10).entries.first().id

            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            qFile.writeEntered = entered
            qFile.writeRelease = release

            val blocker = async(Dispatchers.Default) {
                qClient.saveVault(
                    MutationContext(
                        unlocked.session,
                        unlocked.committedRevision,
                        ProtocolToken("queue_blocker_mut_000001"),
                    ),
                )
            }
            assertTrue(entered.await(5, TimeUnit.SECONDS))

            val queuedJobs = (0 until 16).map {
                async(Dispatchers.Default) { qClient.entryDetails(unlocked.session, entryId) }
            }
            // Control status synchronizes that all 16 queued jobs were ingested ahead of the 17th.
            withTimeout(5_000) {
                delay(50)
                qClient.status()
            }
            val busyErr = assertFailsWith<MyKeePassRpcException> {
                qClient.entryDetails(unlocked.session, entryId)
            }
            assertEquals(RpcErrorKind.BUSY, busyErr.kind)

            release.countDown()
            blocker.await()
            queuedJobs.forEach { it.await() }
            qClient.shutdownAndDestroy()
        } finally {
            qClient.close()
        }
        assertEquals(LiveBridgeCounts(0, 0, 0), PlatformNativeBridge.liveCounts())
    }

    @Test
    fun binaryKeyfileUploadRealUnlockAndInterruptedTransferAbortCleanup() = runBlocking {
        val file = MemoryScopedFile(keyfileKdbxBytes())
        val client = MyKeePassClient.start(
            platformFileHandler = PlatformFileHandler { PlatformSelectionOutcome.Selected(file) },
        )
        try {
            client.negotiate()

            // 1. Interrupted upload mid-transfer automatically calls transfer.abort to free slot.
            val multiChunk = ByteArray(150_000) { (it % 251).toByte() }
            assertFailsWith<CancellationException> {
                client.uploadKeyfile(multiChunk) { offset ->
                    if (offset > 0) throw CancellationException("simulated transfer interruption")
                }
            }
            // Repeat twice to prove the 2-transfer cap was never leaked by interrupted uploads.
            assertFailsWith<CancellationException> {
                client.uploadKeyfile(multiChunk) { offset ->
                    if (offset > 0) throw CancellationException("simulated transfer interruption 2")
                }
            }

            // 2. Explicit abort is idempotent and readBinary is denied in v1.
            val begun = client.beginTransfer(TransferPurpose.KEYFILE, TransferDirection.UPLOAD, 3)
            assertNull(client.readBinaryRaw(begun.transferId.value, 0L, 16))
            assertTrue(client.abortTransfer(begun.transferId).aborted)

            // 3. Upload real KeePassXC XML v2.0 keyfile and unlock keepassxc-v41-keyfile.kdbx!
            val keyfileTransfer = client.uploadKeyfile(keyfileBytes())
            val sel = client.selectFile(FilesSelectMode.OPEN, FilesSelectPurpose.VAULT)
            val unlocked = client.unlockVault(
                fileHandle = sel.fileHandle,
                credentials = Credentials(
                    password = "keyfile-pass-42",
                    keyfileTransfer = keyfileTransfer,
                ),
            )
            assertFalse(unlocked.dirty)
            val snap = client.reconcile()
            assertEquals(EngineLifecycleState.UNLOCKED, snap.status.state)
            assertNotNull(snap.snapshot)

            client.shutdownAndDestroy()
        } finally {
            client.close()
        }
        assertEquals(LiveBridgeCounts(0, 0, 0), PlatformNativeBridge.liveCounts())
    }

    @Test
    fun vaultCreateNeverOverwritesExistingDesktopFile() = runBlocking {
        val tempDir = Files.createTempDirectory("mykeepass-kmp-create-")
        try {
            val newVaultPath = tempDir.resolve("brand-new.kdbx")
            val existingPath = tempDir.resolve("already-exists.kdbx")
            Files.write(existingPath, byteArrayOf(1, 2, 3, 4))

            var pickExisting = true
            val client = MyKeePassClient.start(
                platformFileHandler = PlatformFileHandler {
                    val target = if (pickExisting) existingPath else newVaultPath
                    PlatformSelectionOutcome.Selected(DesktopScopedFile(target))
                },
            )
            try {
                client.negotiate()

                // Attempting to create over an existing file MUST fail atomically without overwriting.
                val existingSel = client.selectFile(FilesSelectMode.CREATE, FilesSelectPurpose.VAULT)
                val failErr = assertFailsWith<MyKeePassRpcException> {
                    client.createVault(
                        fileHandle = existingSel.fileHandle,
                        name = "Should Not Overwrite",
                        credentials = Credentials(password = "create-pass"),
                        mutationId = ProtocolToken("create_existing_mut_0001"),
                    )
                }
                assertEquals(RpcErrorKind.INTERNAL, failErr.kind)
                assertTrue(Files.readAllBytes(existingPath).contentEquals(byteArrayOf(1, 2, 3, 4)))

                // Creating at a fresh path succeeds and writes a valid KDBX 4.1 file.
                pickExisting = false
                val freshSel = client.selectFile(FilesSelectMode.CREATE, FilesSelectPurpose.VAULT)
                val created = client.createVault(
                    fileHandle = freshSel.fileHandle,
                    name = "Fresh Kotlin Vault",
                    credentials = Credentials(password = "create-pass"),
                    mutationId = ProtocolToken("create_fresh_mut_0000001"),
                )
                assertFalse(created.dirty)
                assertEquals(ProtocolCounter(1UL), created.committedRevision)
                assertTrue(Files.size(newVaultPath) > 64L)

                client.shutdownAndDestroy()
            } finally {
                client.close()
            }
        } finally {
            tempDir.toFile().deleteRecursively()
        }
        assertEquals(LiveBridgeCounts(0, 0, 0), PlatformNativeBridge.liveCounts())
    }
}
