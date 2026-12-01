@file:OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)

package com.cloudwalkerlabs.mykeepass.client

import com.cloudwalkerlabs.mykeepass.bridge.HostCleanup
import com.cloudwalkerlabs.mykeepass.bridge.HostScopedFile
import com.cloudwalkerlabs.mykeepass.bridge.NativeEngineTransport
import com.cloudwalkerlabs.mykeepass.bridge.PlatformNativeBridge
import com.cloudwalkerlabs.mykeepass.bridge.SubmitStatus
import com.cloudwalkerlabs.mykeepass.protocol.Credentials
import com.cloudwalkerlabs.mykeepass.protocol.EngineCancelParams
import com.cloudwalkerlabs.mykeepass.protocol.EngineCancelResult
import com.cloudwalkerlabs.mykeepass.protocol.EngineNegotiateParams
import com.cloudwalkerlabs.mykeepass.protocol.EngineNegotiateResult
import com.cloudwalkerlabs.mykeepass.protocol.EngineStatusParams
import com.cloudwalkerlabs.mykeepass.protocol.EngineStatusResult
import com.cloudwalkerlabs.mykeepass.protocol.EngineShutdownParams
import com.cloudwalkerlabs.mykeepass.protocol.EngineShutdownResult
import com.cloudwalkerlabs.mykeepass.protocol.EntriesSearchParams
import com.cloudwalkerlabs.mykeepass.protocol.EntriesSearchResult
import com.cloudwalkerlabs.mykeepass.protocol.EntryDetailsParams
import com.cloudwalkerlabs.mykeepass.protocol.EntryDetailsResult
import com.cloudwalkerlabs.mykeepass.protocol.EntryPatch
import com.cloudwalkerlabs.mykeepass.protocol.EntryRevealParams
import com.cloudwalkerlabs.mykeepass.protocol.EntryRevealResult
import com.cloudwalkerlabs.mykeepass.protocol.EntryUpdateParams
import com.cloudwalkerlabs.mykeepass.protocol.FilesSelectMode
import com.cloudwalkerlabs.mykeepass.protocol.FilesSelectParams
import com.cloudwalkerlabs.mykeepass.protocol.FilesSelectPurpose
import com.cloudwalkerlabs.mykeepass.protocol.FilesSelectResult
import com.cloudwalkerlabs.mykeepass.protocol.InboundFrame
import com.cloudwalkerlabs.mykeepass.protocol.MutationContext
import com.cloudwalkerlabs.mykeepass.protocol.MutationStatusParams
import com.cloudwalkerlabs.mykeepass.protocol.MutationStatusResult
import com.cloudwalkerlabs.mykeepass.protocol.MyKeePassRpcException
import com.cloudwalkerlabs.mykeepass.protocol.MyKeePassTransportException
import com.cloudwalkerlabs.mykeepass.protocol.PlatformReplyOutcome
import com.cloudwalkerlabs.mykeepass.protocol.PlatformReplyParams
import com.cloudwalkerlabs.mykeepass.protocol.PlatformReplyResult
import com.cloudwalkerlabs.mykeepass.protocol.PlatformRequestPayload
import com.cloudwalkerlabs.mykeepass.protocol.ProtocolConstants
import com.cloudwalkerlabs.mykeepass.protocol.ProtocolCounter
import com.cloudwalkerlabs.mykeepass.protocol.ProtocolEvent
import com.cloudwalkerlabs.mykeepass.protocol.ProtocolJson
import com.cloudwalkerlabs.mykeepass.protocol.ProtocolToken
import com.cloudwalkerlabs.mykeepass.protocol.ProtocolUuid
import com.cloudwalkerlabs.mykeepass.protocol.Revisions
import com.cloudwalkerlabs.mykeepass.protocol.SearchFilter
import com.cloudwalkerlabs.mykeepass.protocol.TransferAbortParams
import com.cloudwalkerlabs.mykeepass.protocol.TransferAbortResult
import com.cloudwalkerlabs.mykeepass.protocol.TransferBeginParams
import com.cloudwalkerlabs.mykeepass.protocol.TransferBeginResult
import com.cloudwalkerlabs.mykeepass.protocol.TransferDirection
import com.cloudwalkerlabs.mykeepass.protocol.TransferFinishParams
import com.cloudwalkerlabs.mykeepass.protocol.TransferFinishResult
import com.cloudwalkerlabs.mykeepass.protocol.TransferPurpose
import com.cloudwalkerlabs.mykeepass.protocol.VaultCreateParams
import com.cloudwalkerlabs.mykeepass.protocol.VaultLockParams
import com.cloudwalkerlabs.mykeepass.protocol.VaultLockResult
import com.cloudwalkerlabs.mykeepass.protocol.VaultSaveParams
import com.cloudwalkerlabs.mykeepass.protocol.VaultSnapshotParams
import com.cloudwalkerlabs.mykeepass.protocol.VaultSnapshotResult
import com.cloudwalkerlabs.mykeepass.protocol.VaultUnlockParams
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.KSerializer
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.AtomicLong
import kotlin.math.min

/**
 * Outcome returned by a host platform file picker invoked on the main thread.
 */
sealed interface PlatformSelectionOutcome {
    data class Selected(val file: HostScopedFile) : PlatformSelectionOutcome
    data object Cancelled : PlatformSelectionOutcome
    data object Failed : PlatformSelectionOutcome
}

/**
 * Native file picker handler invoked on `platformMainDispatcher` without holding
 * any Rust or client mutex.
 */
fun interface PlatformFileHandler {
    suspend fun selectFile(request: PlatformRequestPayload): PlatformSelectionOutcome
}

/**
 * Atomic reconciliation result returned after sequence gaps or `engine.reconcile`.
 */
data class ReconciliationSnapshot(
    val status: EngineStatusResult,
    val snapshot: VaultSnapshotResult?,
)

/**
 * Typed suspending Kotlin Multiplatform client over the embedded Rust service.
 *
 * - Decodes all inbound JSON frames off the UI thread on `ioDispatcher`.
 * - Zeroes temporary received `ByteArray` buffers after decoding.
 * - Maps Kotlin coroutine cancellation on normal requests to an explicit
 *   `engine.cancel` control request so Rust state stays synchronized.
 * - Routes `platform.request` events to `platformMainDispatcher` and cancels
 *   active prompts on `platform.cancel`, lock, or shutdown.
 * - Streams bounded binary keyfile uploads with automatic `transfer.abort`
 *   cleanup on interruption or error.
 */
class MyKeePassClient(
    private val transport: NativeEngineTransport,
    private val ioDispatcher: CoroutineDispatcher = PlatformNativeBridge.ioDispatcher,
    private val platformMainDispatcher: CoroutineDispatcher = PlatformNativeBridge.ioDispatcher,
    private val platformFileHandler: PlatformFileHandler? = null,
) : AutoCloseable {
    private val scope = CoroutineScope(SupervisorJob() + ioDispatcher)
    private val nextRequestSeq = AtomicLong(0L)
    private val closed = AtomicBoolean(false)

    private val pendingMutex = Mutex()
    private val pendingResponses = mutableMapOf<String, CompletableDeferred<InboundFrame>>()
    private val activePlatformJobs = mutableMapOf<String, Job>()

    private val _events = MutableSharedFlow<ProtocolEvent>(
        replay = 0,
        extraBufferCapacity = ProtocolConstants.MAX_EVENTS,
        onBufferOverflow = BufferOverflow.DROP_OLDEST,
    )
    val events: SharedFlow<ProtocolEvent> = _events.asSharedFlow()

    private val _reconciliationRequired = MutableSharedFlow<ProtocolCounter>(
        replay = 0,
        extraBufferCapacity = 16,
        onBufferOverflow = BufferOverflow.DROP_OLDEST,
    )
    val reconciliationRequired: SharedFlow<ProtocolCounter> = _reconciliationRequired.asSharedFlow()

    private var lastEventSequence: ULong? = null
    private val readerJob: Job

    init {
        readerJob = scope.launch(ioDispatcher) {
            runReceiveLoop()
        }
    }

    suspend fun negotiate(
        versions: List<Int> = listOf(ProtocolConstants.PROTOCOL_MAJOR_V1),
        capabilities: List<String> = ProtocolConstants.V1_SUPPORTED_CAPABILITIES,
    ): EngineNegotiateResult = call(
        method = "engine.negotiate",
        params = EngineNegotiateParams(versions = versions, capabilities = capabilities),
        paramsSerializer = EngineNegotiateParams.serializer(),
        resultSerializer = EngineNegotiateResult.serializer(),
    )

    suspend fun status(): EngineStatusResult = call(
        method = "engine.status",
        params = EngineStatusParams(),
        paramsSerializer = EngineStatusParams.serializer(),
        resultSerializer = EngineStatusResult.serializer(),
    )

    suspend fun cancel(requestId: String): EngineCancelResult = call(
        method = "engine.cancel",
        params = EngineCancelParams(requestId = requestId),
        paramsSerializer = EngineCancelParams.serializer(),
        resultSerializer = EngineCancelResult.serializer(),
    )

    suspend fun shutdown(): EngineShutdownResult = call(
        method = "engine.shutdown",
        params = EngineShutdownParams(),
        paramsSerializer = EngineShutdownParams.serializer(),
        resultSerializer = EngineShutdownResult.serializer(),
    )

    suspend fun createVault(
        fileHandle: ProtocolToken,
        name: String,
        credentials: Credentials,
        mutationId: ProtocolToken,
    ): Revisions = call(
        method = "vault.create",
        params = VaultCreateParams(
            fileHandle = fileHandle,
            name = name,
            credentials = credentials,
            mutationId = mutationId,
        ),
        paramsSerializer = VaultCreateParams.serializer(),
        resultSerializer = Revisions.serializer(),
    )

    suspend fun unlockVault(
        fileHandle: ProtocolToken,
        credentials: Credentials,
    ): Revisions = call(
        method = "vault.unlock",
        params = VaultUnlockParams(fileHandle = fileHandle, credentials = credentials),
        paramsSerializer = VaultUnlockParams.serializer(),
        resultSerializer = Revisions.serializer(),
    )

    suspend fun lockVault(): VaultLockResult = call(
        method = "vault.lock",
        params = VaultLockParams(),
        paramsSerializer = VaultLockParams.serializer(),
        resultSerializer = VaultLockResult.serializer(),
    )

    suspend fun snapshot(session: ProtocolToken): VaultSnapshotResult = call(
        method = "vault.snapshot",
        params = VaultSnapshotParams(session = session),
        paramsSerializer = VaultSnapshotParams.serializer(),
        resultSerializer = VaultSnapshotResult.serializer(),
    )

    suspend fun searchEntries(
        session: ProtocolToken,
        query: String,
        groupId: ProtocolUuid? = null,
        filter: SearchFilter = SearchFilter.ALL,
        cursor: ProtocolToken? = null,
        limit: Int = 200,
    ): EntriesSearchResult = call(
        method = "entries.search",
        params = EntriesSearchParams(
            session = session,
            query = query,
            groupId = groupId,
            filter = filter,
            cursor = cursor,
            limit = limit,
        ),
        paramsSerializer = EntriesSearchParams.serializer(),
        resultSerializer = EntriesSearchResult.serializer(),
    )

    suspend fun entryDetails(
        session: ProtocolToken,
        entryId: ProtocolUuid,
    ): EntryDetailsResult = call(
        method = "entry.details",
        params = EntryDetailsParams(session = session, entryId = entryId),
        paramsSerializer = EntryDetailsParams.serializer(),
        resultSerializer = EntryDetailsResult.serializer(),
    )

    suspend fun revealField(
        session: ProtocolToken,
        entryId: ProtocolUuid,
        field: String,
    ): EntryRevealResult = call(
        method = "entry.reveal",
        params = EntryRevealParams(session = session, entryId = entryId, field = field),
        paramsSerializer = EntryRevealParams.serializer(),
        resultSerializer = EntryRevealResult.serializer(),
    )

    suspend fun updateEntry(
        mutation: MutationContext,
        entryId: ProtocolUuid,
        patch: EntryPatch,
    ): Revisions = call(
        method = "entry.update",
        params = EntryUpdateParams(mutation = mutation, entryId = entryId, patch = patch),
        paramsSerializer = EntryUpdateParams.serializer(),
        resultSerializer = Revisions.serializer(),
    )

    suspend fun saveVault(mutation: MutationContext): Revisions = call(
        method = "vault.save",
        params = VaultSaveParams(mutation = mutation),
        paramsSerializer = VaultSaveParams.serializer(),
        resultSerializer = Revisions.serializer(),
    )

    suspend fun mutationStatus(
        session: ProtocolToken,
        mutationId: ProtocolToken,
    ): MutationStatusResult = call(
        method = "mutation.status",
        params = MutationStatusParams(session = session, mutationId = mutationId),
        paramsSerializer = MutationStatusParams.serializer(),
        resultSerializer = MutationStatusResult.serializer(),
    )

    suspend fun selectFile(
        mode: FilesSelectMode,
        purpose: FilesSelectPurpose,
    ): FilesSelectResult = call(
        method = "files.select",
        params = FilesSelectParams(mode = mode, purpose = purpose),
        paramsSerializer = FilesSelectParams.serializer(),
        resultSerializer = FilesSelectResult.serializer(),
    )

    suspend fun replyPlatform(
        operationId: ProtocolToken,
        outcome: PlatformReplyOutcome,
        fileHandle: ProtocolToken? = null,
    ): PlatformReplyResult = call(
        method = "platform.reply",
        params = PlatformReplyParams(
            operationId = operationId,
            outcome = outcome,
            fileHandle = fileHandle,
        ),
        paramsSerializer = PlatformReplyParams.serializer(),
        resultSerializer = PlatformReplyResult.serializer(),
    )

    suspend fun beginTransfer(
        purpose: TransferPurpose,
        direction: TransferDirection,
        bytes: Int,
        session: ProtocolToken? = null,
    ): TransferBeginResult = call(
        method = "transfer.begin",
        params = TransferBeginParams(
            session = session,
            purpose = purpose,
            direction = direction,
            bytes = bytes,
        ),
        paramsSerializer = TransferBeginParams.serializer(),
        resultSerializer = TransferBeginResult.serializer(),
    )

    suspend fun finishTransfer(transferId: ProtocolToken): TransferFinishResult = call(
        method = "transfer.finish",
        params = TransferFinishParams(transferId = transferId),
        paramsSerializer = TransferFinishParams.serializer(),
        resultSerializer = TransferFinishResult.serializer(),
    )

    suspend fun abortTransfer(transferId: ProtocolToken): TransferAbortResult = call(
        method = "transfer.abort",
        params = TransferAbortParams(transferId = transferId),
        paramsSerializer = TransferAbortParams.serializer(),
        resultSerializer = TransferAbortResult.serializer(),
    )

    /**
     * Register a trusted native `HostScopedFile` for a live platform operation.
     * Used by custom/manual platform handlers and conformance harnesses.
     */
    suspend fun registerScopedFile(
        operationId: ProtocolToken,
        file: HostScopedFile,
    ): ProtocolToken? = withContext(ioDispatcher) {
        transport.registerFile(operationId.value, file)?.let { ProtocolToken(it) }
    }

    /**
     * Bounded sequential binary upload for keyfiles with automatic `transfer.abort`
     * cleanup on interruption, cancellation, or write failure.
     */
    suspend fun uploadKeyfile(
        data: ByteArray,
        beforeChunk: (suspend (offset: Int) -> Unit)? = null,
    ): ProtocolToken {
        if (data.size > ProtocolConstants.MAX_TRANSFER_BYTES) {
            throw MyKeePassTransportException(
                MyKeePassTransportException.Reason.BINARY_TRANSFER_INVALID,
                "keyfile exceeds v1 transferBytes limit",
            )
        }
        val begun = beginTransfer(
            purpose = TransferPurpose.KEYFILE,
            direction = TransferDirection.UPLOAD,
            bytes = data.size,
        )
        val transferId = begun.transferId
        try {
            var offset = 0
            while (offset < data.size) {
                beforeChunk?.invoke(offset)
                val end = min(offset + begun.chunkBytes, data.size)
                val chunk = data.copyOfRange(offset, end)
                val nextOffset = try {
                    withContext(ioDispatcher) {
                        transport.writeBinary(transferId.value, offset.toLong(), chunk)
                    }
                } finally {
                    chunk.fill(0)
                }
                if (nextOffset != end.toLong()) {
                    throw MyKeePassTransportException(
                        MyKeePassTransportException.Reason.BINARY_TRANSFER_INVALID,
                        "binary transfer chunk rejected",
                    )
                }
                offset = end
            }
            val finished = finishTransfer(transferId)
            return finished.transferId
        } catch (t: Throwable) {
            withContext(NonCancellable) {
                runCatching { abortTransfer(transferId) }
            }
            throw t
        }
    }

    /**
     * Perform the normative overflow/gap reconciliation sequence (`SEMANTICS.md`):
     * call `engine.status` and, if an active session exists, atomically fetch `vault.snapshot`.
     */
    suspend fun reconcile(): ReconciliationSnapshot {
        val currentStatus = status()
        val session = currentStatus.session
        val snap = if (session != null) snapshot(session) else null
        return ReconciliationSnapshot(status = currentStatus, snapshot = snap)
    }

    /**
     * Perform clean `engine.shutdown`, await outbound stream drain to completion,
     * and destroy the native handle.
     */
    suspend fun shutdownAndDestroy(): EngineShutdownResult {
        val result = shutdown()
        readerJob.join()
        close()
        return result
    }

    override fun close() {
        if (closed.compareAndSet(expectedValue = false, newValue = true)) {
            transport.destroy()
            scope.cancel()
        }
    }

    internal suspend fun <P, R> callWithExplicitId(
        id: String,
        method: String,
        params: P,
        paramsSerializer: KSerializer<P>,
        resultSerializer: KSerializer<R>,
    ): R {
        val frame = submitAndAwait(id, method, params, paramsSerializer)
        return when (frame) {
            is InboundFrame.SuccessResponse -> ProtocolJson.decodeResult(frame.result, resultSerializer)
            is InboundFrame.ErrorResponse -> throw MyKeePassRpcException(frame.error)
            is InboundFrame.Event -> throw MyKeePassTransportException(
                MyKeePassTransportException.Reason.PROTOCOL_VIOLATION,
                "unexpected event delivered to request waiter",
            )
        }
    }

    internal suspend fun submitRawBytes(id: String, bytes: ByteArray): InboundFrame {
        val deferred = CompletableDeferred<InboundFrame>()
        pendingMutex.withLock {
            pendingResponses[id] = deferred
        }
        val status = transport.submit(bytes)
        if (status != SubmitStatus.ACCEPTED) {
            pendingMutex.withLock { pendingResponses.remove(id) }
            throw mapSubmitError(status)
        }
        return deferred.await()
    }

    internal fun writeBinaryRaw(transferId: String, offset: Long, bytes: ByteArray): Long =
        transport.writeBinary(transferId, offset, bytes)

    internal fun readBinaryRaw(transferId: String, offset: Long, maxBytes: Int): ByteArray? =
        transport.readBinary(transferId, offset, maxBytes)

    private suspend fun <P, R> call(
        method: String,
        params: P,
        paramsSerializer: KSerializer<P>,
        resultSerializer: KSerializer<R>,
    ): R {
        val id = nextRequestId()
        return callWithExplicitId(id, method, params, paramsSerializer, resultSerializer)
    }

    private suspend fun <P> submitAndAwait(
        id: String,
        method: String,
        params: P,
        paramsSerializer: KSerializer<P>,
    ): InboundFrame {
        val bytes = withContext(ioDispatcher) {
            ProtocolJson.encodeRequest(id, method, params, paramsSerializer)
        }
        val deferred = CompletableDeferred<InboundFrame>()
        pendingMutex.withLock {
            pendingResponses[id] = deferred
        }
        val status = try {
            transport.submit(bytes)
        } finally {
            bytes.fill(0)
        }
        if (status != SubmitStatus.ACCEPTED) {
            pendingMutex.withLock { pendingResponses.remove(id) }
            throw mapSubmitError(status)
        }
        val isControl = method in ProtocolConstants.V1_CONTROL_METHODS
        return try {
            deferred.await()
        } catch (cancelEx: CancellationException) {
            withContext(NonCancellable) {
                pendingMutex.withLock { pendingResponses.remove(id) }
                if (!isControl && !closed.load()) {
                    // Explicit engine.cancel keeps Rust queue/delivery state aligned with Kotlin cancellation.
                    scope.launch {
                        runCatching { cancel(id) }
                    }
                }
            }
            throw cancelEx
        }
    }

    private suspend fun runReceiveLoop() {
        try {
            while (!closed.load()) {
                val rawBytes = transport.receiveBlocking() ?: break
                val frame = try {
                    ProtocolJson.decodeInbound(rawBytes)
                } finally {
                    rawBytes.fill(0)
                }
                when (frame) {
                    is InboundFrame.SuccessResponse -> {
                        val waiter = pendingMutex.withLock { pendingResponses.remove(frame.id) }
                        waiter?.complete(frame)
                    }
                    is InboundFrame.ErrorResponse -> {
                        val id = frame.id
                        if (id != null) {
                            val waiter = pendingMutex.withLock { pendingResponses.remove(id) }
                            waiter?.complete(frame)
                        }
                    }
                    is InboundFrame.Event -> handleEvent(frame.event)
                }
            }
        } catch (t: Throwable) {
            if (t !is CancellationException) {
                failAllPending(
                    MyKeePassTransportException(
                        MyKeePassTransportException.Reason.PROTOCOL_VIOLATION,
                        "receive loop terminated due to protocol violation",
                    ),
                )
            }
        } finally {
            withContext(NonCancellable) {
                failAllPending(
                    MyKeePassTransportException(
                        MyKeePassTransportException.Reason.STOPPED,
                        "engine receiver closed",
                    ),
                )
                cancelAllPlatformJobs()
            }
        }
    }

    private suspend fun handleEvent(event: ProtocolEvent) {
        val prev = lastEventSequence
        val current = event.sequence.value
        val gapDetected = prev != null && current != prev + 1UL
        lastEventSequence = current

        if (gapDetected || event is ProtocolEvent.EngineReconcile) {
            _reconciliationRequired.tryEmit(event.sequence)
        }
        _events.tryEmit(event)

        when (event) {
            is ProtocolEvent.PlatformRequest -> launchPlatformRequest(event.payload)
            is ProtocolEvent.PlatformCancel -> cancelPlatformRequest(event.payload.operationId.value)
            is ProtocolEvent.VaultLocked -> cancelAllPlatformJobs()
            else -> Unit
        }
    }

    private suspend fun launchPlatformRequest(payload: PlatformRequestPayload) {
        val handler = platformFileHandler ?: return
        val opKey = payload.operationId.value
        val job = scope.launch {
            try {
                val outcome = try {
                    // Dispatch native picker on the platform main thread without holding any lock.
                    withContext(platformMainDispatcher) {
                        handler.selectFile(payload)
                    }
                } catch (c: CancellationException) {
                    throw c
                } catch (_: Throwable) {
                    PlatformSelectionOutcome.Failed
                }

                when (outcome) {
                    is PlatformSelectionOutcome.Selected -> {
                        val token = withContext(ioDispatcher) {
                            transport.registerFile(opKey, outcome.file)
                        }
                        if (token == null) {
                            outcome.file.onRelease()
                            runCatching {
                                replyPlatform(payload.operationId, PlatformReplyOutcome.FAILED)
                            }
                        } else {
                            val ack = runCatching {
                                replyPlatform(
                                    operationId = payload.operationId,
                                    outcome = PlatformReplyOutcome.OK,
                                    fileHandle = ProtocolToken(token),
                                )
                            }.getOrNull()
                            if (ack == null || !ack.accepted) {
                                outcome.file.onRelease()
                            }
                        }
                    }
                    PlatformSelectionOutcome.Cancelled -> {
                        runCatching {
                            replyPlatform(payload.operationId, PlatformReplyOutcome.CANCELLED)
                        }
                    }
                    PlatformSelectionOutcome.Failed -> {
                        runCatching {
                            replyPlatform(payload.operationId, PlatformReplyOutcome.FAILED)
                        }
                    }
                }
            } finally {
                withContext(NonCancellable) {
                    pendingMutex.withLock {
                        activePlatformJobs.remove(opKey)
                    }
                }
            }
        }
        pendingMutex.withLock {
            activePlatformJobs[opKey] = job
        }
    }

    private suspend fun cancelPlatformRequest(opKey: String) {
        val job = pendingMutex.withLock { activePlatformJobs.remove(opKey) }
        job?.cancel()
    }

    private suspend fun cancelAllPlatformJobs() {
        val jobs = pendingMutex.withLock {
            val copy = activePlatformJobs.values.toList()
            activePlatformJobs.clear()
            copy
        }
        jobs.forEach { it.cancel() }
    }

    private suspend fun failAllPending(error: Throwable) {
        val waiters = pendingMutex.withLock {
            val copy = pendingResponses.values.toList()
            pendingResponses.clear()
            copy
        }
        waiters.forEach { it.completeExceptionally(error) }
    }

    private fun nextRequestId(): String = "req_${nextRequestSeq.addAndFetch(1L)}"

    private fun mapSubmitError(status: SubmitStatus): MyKeePassTransportException = when (status) {
        SubmitStatus.BACKPRESSURE -> MyKeePassTransportException(
            MyKeePassTransportException.Reason.BACKPRESSURE,
            "engine submit queue full",
        )
        SubmitStatus.INVALID_SIZE -> MyKeePassTransportException(
            MyKeePassTransportException.Reason.INVALID_SIZE,
            "request exceeds v1 jsonBytes limit",
        )
        SubmitStatus.STOPPED, SubmitStatus.ACCEPTED -> MyKeePassTransportException(
            MyKeePassTransportException.Reason.STOPPED,
            "engine stopped",
        )
    }

    companion object {
        fun start(
            cleanup: HostCleanup? = null,
            platformMainDispatcher: CoroutineDispatcher = PlatformNativeBridge.ioDispatcher,
            platformFileHandler: PlatformFileHandler? = null,
        ): MyKeePassClient = MyKeePassClient(
            transport = PlatformNativeBridge.create(cleanup),
            ioDispatcher = PlatformNativeBridge.ioDispatcher,
            platformMainDispatcher = platformMainDispatcher,
            platformFileHandler = platformFileHandler,
        )
    }
}
