@file:OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)

package com.cloudwalkerlabs.mykeepass.ui.state

import com.cloudwalkerlabs.mykeepass.bridge.PlatformNativeBridge
import com.cloudwalkerlabs.mykeepass.client.MyKeePassClient
import com.cloudwalkerlabs.mykeepass.protocol.Credentials
import com.cloudwalkerlabs.mykeepass.protocol.EntryDetail
import com.cloudwalkerlabs.mykeepass.protocol.FilesSelectMode
import com.cloudwalkerlabs.mykeepass.protocol.FilesSelectPurpose
import com.cloudwalkerlabs.mykeepass.protocol.MutationContext
import com.cloudwalkerlabs.mykeepass.protocol.MyKeePassRpcException
import com.cloudwalkerlabs.mykeepass.protocol.MyKeePassTransportException
import com.cloudwalkerlabs.mykeepass.protocol.ProtocolCounter
import com.cloudwalkerlabs.mykeepass.protocol.ProtocolEvent
import com.cloudwalkerlabs.mykeepass.protocol.ProtocolToken
import com.cloudwalkerlabs.mykeepass.protocol.ProtocolUuid
import com.cloudwalkerlabs.mykeepass.protocol.Revisions
import com.cloudwalkerlabs.mykeepass.protocol.RpcErrorKind
import com.cloudwalkerlabs.mykeepass.protocol.SearchFilter
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.concurrent.atomics.AtomicLong
import kotlin.random.Random
import kotlin.time.TimeSource

/**
 * Shared presentation controller driving the M3 Compose vertical slice over
 * [MyKeePassClient].
 *
 * Authoritative vault data stays in Rust. Every asynchronous session result is
 * gated by a monotonic [sessionGeneration] and the active opaque [ProtocolToken]
 * session so lock races and stale responses can never restore presentation secrets.
 */
class VaultAppController(
    val client: MyKeePassClient,
    mainDispatcher: CoroutineDispatcher = Dispatchers.Main.immediate,
    private val ioDispatcher: CoroutineDispatcher = PlatformNativeBridge.ioDispatcher,
    private val searchDebounceMs: Long = 100L,
    private val initialDarkTheme: Boolean = true,
    private val fileLabelProvider: (() -> String?)? = null,
    private val keyfilePicker: (suspend () -> PickedKeyfile?)? = null,
) : AutoCloseable {
    private val scope = CoroutineScope(SupervisorJob() + mainDispatcher)
    private val sessionGeneration = AtomicLong(0L)
    private val mutationCounter = AtomicLong(0L)
    private val timeSource = TimeSource.Monotonic

    private val _uiState = MutableStateFlow(VaultUiState(darkTheme = initialDarkTheme))
    val uiState: StateFlow<VaultUiState> = _uiState.asStateFlow()

    private var searchJob: Job? = null
    private var detailJob: Job? = null
    private var revealJob: Job? = null
    private var saveJob: Job? = null
    private var lifecycleJob: Job? = null

    init {
        observeEvents()
        observeReconciliation()
        initializeEngine()
    }

    fun toggleTheme() {
        _uiState.update { it.copy(darkTheme = !it.darkTheme) }
    }

    fun setDarkTheme(dark: Boolean) {
        _uiState.update { it.copy(darkTheme = dark) }
    }

    fun dismissBanner() {
        _uiState.update { it.copy(bannerError = null, bannerInfo = null) }
    }

    fun setLockedMode(mode: LockedMode) {
        _uiState.update {
            if (it.lockedMode == mode) {
                it
            } else {
                it.copy(
                    lockedMode = mode,
                    selectedVaultHandle = null,
                    selectedVaultLabel = null,
                    bannerError = null,
                    bannerInfo = null,
                )
            }
        }
    }

    fun updateCreateVaultName(name: String) {
        _uiState.update { it.copy(createVaultName = name.take(128)) }
    }

    fun updateMasterPassword(password: String) {
        _uiState.update { it.copy(masterPasswordInput = password) }
    }

    fun toggleMasterPasswordVisibility() {
        _uiState.update { it.copy(masterPasswordVisible = !it.masterPasswordVisible) }
    }

    fun clearKeyfile() {
        val currentTransfer = _uiState.value.selectedKeyfileTransfer
        _uiState.update {
            it.copy(
                selectedKeyfileLabel = null,
                selectedKeyfileTransfer = null,
            )
        }
        if (currentTransfer != null) {
            scope.launch {
                runCatching { client.abortTransfer(currentTransfer) }
            }
        }
    }

    /**
     * Request a native scoped vault file through the frozen v1 `files.select`
     * platform-request workflow.
     */
    fun selectVaultFile() {
        val state = _uiState.value
        if (state.enginePhase != EnginePhase.READY || state.isBusy || state.unlocked != null) return
        val mode = when (state.lockedMode) {
            LockedMode.UNLOCK -> FilesSelectMode.OPEN
            LockedMode.CREATE -> FilesSelectMode.CREATE
        }
        lifecycleJob?.cancel()
        lifecycleJob = scope.launch {
            _uiState.update {
                it.copy(
                    busyMessage = if (mode == FilesSelectMode.CREATE) {
                        "Choosing destination for new vault..."
                    } else {
                        "Choosing vault file..."
                    },
                    bannerError = null,
                    bannerInfo = null,
                )
            }
            try {
                val selected = client.selectFile(mode = mode, purpose = FilesSelectPurpose.VAULT)
                val label = fileLabelProvider?.invoke()?.takeIf { it.isNotBlank() }
                    ?: if (mode == FilesSelectMode.CREATE) "New scoped vault (.kdbx)" else "Selected vault (.kdbx)"
                _uiState.update {
                    it.copy(
                        selectedVaultHandle = selected.fileHandle,
                        selectedVaultLabel = label,
                        busyMessage = null,
                        bannerError = null,
                    )
                }
            } catch (c: CancellationException) {
                throw c
            } catch (t: Throwable) {
                val isCancelled = t is MyKeePassRpcException &&
                    (t.kind == RpcErrorKind.CANCELLED || t.kind == RpcErrorKind.PLATFORM_CANCELLED)
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        bannerError = if (isCancelled) null else formatUserError("Could not select vault file", t),
                    )
                }
            }
        }
    }

    /**
     * Pick a scoped keyfile off the UI thread and stream it into Rust using
     * bounded binary transfer (`transfer.begin` / `writeBinary` / `transfer.finish`).
     */
    fun selectKeyfile() {
        val picker = keyfilePicker ?: run {
            _uiState.update {
                it.copy(bannerError = "Keyfile selection is not configured on this platform.")
            }
            return
        }
        val state = _uiState.value
        if (state.enginePhase != EnginePhase.READY || state.isBusy || state.unlocked != null) return
        lifecycleJob?.cancel()
        lifecycleJob = scope.launch {
            val previousTransfer = _uiState.value.selectedKeyfileTransfer
            _uiState.update {
                it.copy(
                    busyMessage = "Loading keyfile...",
                    bannerError = null,
                    bannerInfo = null,
                )
            }
            var picked: PickedKeyfile? = null
            try {
                picked = picker()
                if (picked == null) {
                    _uiState.update { it.copy(busyMessage = null) }
                    return@launch
                }
                if (previousTransfer != null) {
                    runCatching { client.abortTransfer(previousTransfer) }
                }
                val transferId = withContext(ioDispatcher) {
                    client.uploadKeyfile(picked.bytes)
                }
                _uiState.update {
                    it.copy(
                        selectedKeyfileLabel = picked.label,
                        selectedKeyfileTransfer = transferId,
                        busyMessage = null,
                        bannerError = null,
                    )
                }
            } catch (c: CancellationException) {
                throw c
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        bannerError = formatUserError("Could not attach keyfile", t),
                    )
                }
            } finally {
                picked?.wipe()
            }
        }
    }

    /**
     * Submit either `vault.unlock` or `vault.create` for the currently selected
     * scoped file handle and credentials.
     */
    fun submitLockedForm() {
        val state = _uiState.value
        if (state.enginePhase != EnginePhase.READY || state.isBusy || state.unlocked != null) return
        val handle = state.selectedVaultHandle
        if (handle == null) {
            _uiState.update {
                it.copy(bannerError = "Choose a vault file first.")
            }
            return
        }
        if (state.masterPasswordInput.isEmpty() && state.selectedKeyfileTransfer == null) {
            _uiState.update {
                it.copy(bannerError = "Enter a master password or attach a keyfile.")
            }
            return
        }
        if (state.lockedMode == LockedMode.CREATE && state.createVaultName.isBlank()) {
            _uiState.update {
                it.copy(bannerError = "Enter a name for the new vault.")
            }
            return
        }

        val mode = state.lockedMode
        val vaultLabel = state.selectedVaultLabel ?: state.createVaultName.trim().ifEmpty { "Vault" }
        val vaultName = state.createVaultName.trim()
        val credentials = Credentials(
            password = state.masterPasswordInput,
            keyfileTransfer = state.selectedKeyfileTransfer,
        )
        val gen = sessionGeneration.addAndFetch(1L)

        lifecycleJob?.cancel()
        lifecycleJob = scope.launch {
            _uiState.update {
                it.copy(
                    busyMessage = if (mode == LockedMode.CREATE) "Creating KDBX 4.1 vault..." else "Unlocking vault...",
                    bannerError = null,
                    bannerInfo = null,
                )
            }
            try {
                val revisions = when (mode) {
                    LockedMode.CREATE -> client.createVault(
                        fileHandle = handle,
                        name = vaultName,
                        credentials = credentials,
                        mutationId = nextMutationId(),
                    )
                    LockedMode.UNLOCK -> client.unlockVault(
                        fileHandle = handle,
                        credentials = credentials,
                    )
                }
                if (sessionGeneration.load() != gen) {
                    return@launch
                }
                enterUnlockedSession(
                    revisions = revisions,
                    vaultDisplayName = if (mode == LockedMode.CREATE) vaultName else vaultLabel,
                    gen = gen,
                    infoMessage = if (mode == LockedMode.CREATE) {
                        "Created and saved \"$vaultName\" (KDBX 4.1)."
                    } else {
                        null
                    },
                )
            } catch (c: CancellationException) {
                throw c
            } catch (t: Throwable) {
                if (sessionGeneration.load() != gen) return@launch
                _uiState.update {
                    it.copy(
                        busyMessage = null,
                        // Consumed keyfile transfer tokens cannot be reused after an attempt.
                        selectedKeyfileTransfer = null,
                        selectedKeyfileLabel = if (it.selectedKeyfileTransfer != null) null else it.selectedKeyfileLabel,
                        bannerError = formatUserError(
                            if (mode == LockedMode.CREATE) "Could not create vault" else "Could not unlock vault",
                            t,
                        ),
                    )
                }
            }
        }
    }

    /**
     * Immediately clear all presentation secrets, cancel in-flight session jobs,
     * and wait for Rust's authoritative `vault.lock` barrier to complete.
     */
    fun lockVault() {
        val currentState = _uiState.value
        if (currentState.enginePhase != EnginePhase.READY) return

        val gen = sessionGeneration.addAndFetch(1L)
        cancelSessionJobs()
        lifecycleJob?.cancel()

        // Clear all presentation secrets and projections immediately before awaiting Rust lock.
        _uiState.update {
            it.copy(
                unlocked = null,
                masterPasswordInput = "",
                masterPasswordVisible = false,
                selectedKeyfileTransfer = null,
                selectedKeyfileLabel = null,
                busyMessage = if (currentState.unlocked != null) "Locking vault..." else null,
                bannerError = null,
                bannerInfo = null,
            )
        }

        lifecycleJob = scope.launch {
            try {
                client.lockVault()
                if (sessionGeneration.load() == gen) {
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            bannerInfo = if (currentState.unlocked != null) "Vault locked and secrets cleared." else null,
                        )
                    }
                }
            } catch (c: CancellationException) {
                throw c
            } catch (t: Throwable) {
                if (sessionGeneration.load() == gen) {
                    _uiState.update {
                        it.copy(
                            busyMessage = null,
                            bannerError = formatUserError("Lock reported an issue", t),
                        )
                    }
                }
            }
        }
    }

    fun updateSearchQuery(query: String) {
        val unlocked = _uiState.value.unlocked ?: return
        val clamped = query.take(1_024)
        if (unlocked.query == clamped) return
        _uiState.update { state ->
            val current = state.unlocked ?: return@update state
            state.copy(unlocked = current.copy(query = clamped))
        }
        scheduleSearch(debounceMs = searchDebounceMs)
    }

    fun updateFilter(filter: SearchFilter) {
        val unlocked = _uiState.value.unlocked ?: return
        if (unlocked.filter == filter) return
        _uiState.update { state ->
            val current = state.unlocked ?: return@update state
            state.copy(unlocked = current.copy(filter = filter))
        }
        scheduleSearch(debounceMs = 0L)
    }

    fun loadMoreEntries() {
        val unlocked = _uiState.value.unlocked ?: return
        val cursor = unlocked.nextCursor ?: return
        if (unlocked.loadingMore || unlocked.searching) return
        val gen = sessionGeneration.load()
        val session = unlocked.session
        val query = unlocked.query
        val filter = unlocked.filter

        searchJob?.cancel()
        searchJob = scope.launch {
            _uiState.update { state ->
                val cur = state.unlocked ?: return@update state
                if (cur.session != session) return@update state
                state.copy(unlocked = cur.copy(loadingMore = true))
            }
            try {
                val result = client.searchEntries(
                    session = session,
                    query = query,
                    filter = filter,
                    cursor = cursor,
                    limit = 200,
                )
                if (sessionGeneration.load() != gen) return@launch
                _uiState.update { state ->
                    val cur = state.unlocked ?: return@update state
                    if (cur.session != session || result.context.session != session) return@update state
                    val merged = (cur.entries + result.entries).distinctBy { it.id }
                    state.copy(
                        unlocked = cur.copy(
                            committedRevision = result.context.revision,
                            entries = merged,
                            nextCursor = result.nextCursor,
                            loadingMore = false,
                        ),
                    )
                }
            } catch (c: CancellationException) {
                throw c
            } catch (t: Throwable) {
                handleSessionError(gen, session, "Could not load more entries", t)
            }
        }
    }

    fun selectEntry(entryId: ProtocolUuid) {
        val unlocked = _uiState.value.unlocked ?: return
        val gen = sessionGeneration.load()
        val session = unlocked.session

        revealJob?.cancel()
        detailJob?.cancel()

        _uiState.update { state ->
            val cur = state.unlocked ?: return@update state
            if (cur.session != session) return@update state
            state.copy(
                bannerError = null,
                unlocked = cur.copy(
                    selectedEntryId = entryId,
                    selectedDetail = cur.selectedDetail?.takeIf { it.summary.id == entryId },
                    loadingDetail = true,
                    revealedFields = emptyMap(),
                    revealingField = null,
                    editor = null,
                ),
            )
        }

        detailJob = scope.launch {
            try {
                val result = client.entryDetails(session = session, entryId = entryId)
                if (sessionGeneration.load() != gen) return@launch
                _uiState.update { state ->
                    val cur = state.unlocked ?: return@update state
                    if (cur.session != session || cur.selectedEntryId != entryId || result.context.session != session) {
                        return@update state
                    }
                    state.copy(
                        unlocked = cur.copy(
                            committedRevision = result.context.revision,
                            selectedDetail = result.entry,
                            loadingDetail = false,
                        ),
                    )
                }
            } catch (c: CancellationException) {
                throw c
            } catch (t: Throwable) {
                handleSessionError(gen, session, "Could not load entry details", t)
            }
        }
    }

    fun clearSelection() {
        revealJob?.cancel()
        detailJob?.cancel()
        _uiState.update { state ->
            val cur = state.unlocked ?: return@update state
            state.copy(
                unlocked = cur.copy(
                    selectedEntryId = null,
                    selectedDetail = null,
                    loadingDetail = false,
                    revealedFields = emptyMap(),
                    revealingField = null,
                    editor = null,
                ),
            )
        }
    }

    /**
     * Explicit negotiated reveal (`entry.reveal`) for a protected field such as
     * `"Password"`. Calling again hides the revealed value from presentation state.
     */
    fun toggleRevealField(fieldName: String) {
        val unlocked = _uiState.value.unlocked ?: return
        val detail = unlocked.selectedDetail ?: return
        if (unlocked.revealedFields.containsKey(fieldName)) {
            _uiState.update { state ->
                val cur = state.unlocked ?: return@update state
                state.copy(unlocked = cur.copy(revealedFields = cur.revealedFields - fieldName))
            }
            return
        }

        val gen = sessionGeneration.load()
        val session = unlocked.session
        val entryId = detail.summary.id
        revealJob?.cancel()
        revealJob = scope.launch {
            _uiState.update { state ->
                val cur = state.unlocked ?: return@update state
                if (cur.session != session) return@update state
                state.copy(unlocked = cur.copy(revealingField = fieldName))
            }
            try {
                val result = client.revealField(session = session, entryId = entryId, field = fieldName)
                if (sessionGeneration.load() != gen) return@launch
                _uiState.update { state ->
                    val cur = state.unlocked ?: return@update state
                    if (cur.session != session || cur.selectedEntryId != entryId || result.context.session != session) {
                        return@update state
                    }
                    state.copy(
                        unlocked = cur.copy(
                            committedRevision = result.context.revision,
                            revealedFields = cur.revealedFields + (fieldName to result.value),
                            revealingField = null,
                        ),
                    )
                }
            } catch (c: CancellationException) {
                throw c
            } catch (t: Throwable) {
                handleSessionError(gen, session, "Could not reveal $fieldName", t)
            }
        }
    }

    fun startEditingSelectedEntry() {
        val unlocked = _uiState.value.unlocked ?: return
        val detail = unlocked.selectedDetail ?: return
        val revealedPassword = unlocked.revealedFields["Password"]
        _uiState.update { state ->
            val cur = state.unlocked ?: return@update state
            state.copy(
                bannerError = null,
                bannerInfo = null,
                unlocked = cur.copy(
                    editor = EntryEditorDraft(
                        entryId = detail.summary.id,
                        originalTitle = detail.summary.title,
                        title = detail.summary.title,
                        originalUsername = detail.summary.username,
                        username = detail.summary.username,
                        originalUrl = detail.summary.url,
                        url = detail.summary.url,
                        originalNotes = detail.notes ?: "",
                        notes = detail.notes ?: "",
                        originalPassword = revealedPassword,
                        password = revealedPassword ?: "",
                        passwordDirty = false,
                        passwordVisible = false,
                    ),
                ),
            )
        }
    }

    fun cancelEditing() {
        _uiState.update { state ->
            val cur = state.unlocked ?: return@update state
            state.copy(unlocked = cur.copy(editor = null))
        }
    }

    fun updateEditor(transform: (EntryEditorDraft) -> EntryEditorDraft) {
        _uiState.update { state ->
            val cur = state.unlocked ?: return@update state
            val draft = cur.editor ?: return@update state
            state.copy(unlocked = cur.copy(editor = transform(draft)))
        }
    }

    /**
     * Reveal the current password directly into the active editor draft so users
     * can inspect or modify it before saving.
     */
    fun loadCurrentPasswordIntoEditor() {
        val unlocked = _uiState.value.unlocked ?: return
        val draft = unlocked.editor ?: return
        val existing = unlocked.revealedFields["Password"]
        if (existing != null) {
            updateEditor {
                it.copy(
                    originalPassword = existing,
                    password = if (it.passwordDirty) it.password else existing,
                    passwordVisible = true,
                )
            }
            return
        }
        val gen = sessionGeneration.load()
        val session = unlocked.session
        val entryId = draft.entryId
        revealJob?.cancel()
        revealJob = scope.launch {
            try {
                val result = client.revealField(session = session, entryId = entryId, field = "Password")
                if (sessionGeneration.load() != gen) return@launch
                _uiState.update { state ->
                    val cur = state.unlocked ?: return@update state
                    val curDraft = cur.editor ?: return@update state
                    if (cur.session != session || curDraft.entryId != entryId || result.context.session != session) {
                        return@update state
                    }
                    state.copy(
                        unlocked = cur.copy(
                            revealedFields = cur.revealedFields + ("Password" to result.value),
                            editor = curDraft.copy(
                                originalPassword = result.value,
                                password = if (curDraft.passwordDirty) curDraft.password else result.value,
                                passwordVisible = true,
                            ),
                        ),
                    )
                }
            } catch (c: CancellationException) {
                throw c
            } catch (t: Throwable) {
                handleSessionError(gen, session, "Could not reveal password", t)
            }
        }
    }

    /**
     * Persist edited entry fields via `entry.update` (which also triggers Rust's
     * serialized autosave) and refresh both list projection and detail inspector.
     */
    fun saveEditedEntry() {
        val unlocked = _uiState.value.unlocked ?: return
        val draft = unlocked.editor ?: return
        if (unlocked.saving) return
        val patch = draft.toPatchOrNull()
        if (patch == null) {
            cancelEditing()
            return
        }

        val gen = sessionGeneration.load()
        val session = unlocked.session
        val expectedRevision = unlocked.committedRevision
        val entryId = draft.entryId
        val mutationId = nextMutationId()

        saveJob?.cancel()
        saveJob = scope.launch {
            _uiState.update { state ->
                val cur = state.unlocked ?: return@update state
                if (cur.session != session) return@update state
                state.copy(
                    bannerError = null,
                    bannerInfo = null,
                    unlocked = cur.copy(saving = true),
                )
            }
            try {
                val updateRev = client.updateEntry(
                    mutation = MutationContext(
                        session = session,
                        expectedRevision = expectedRevision,
                        mutationId = mutationId,
                    ),
                    entryId = entryId,
                    patch = patch,
                )
                if (sessionGeneration.load() != gen) return@launch

                val finalRev = if (updateRev.dirty) {
                    client.saveVault(
                        mutation = MutationContext(
                            session = session,
                            expectedRevision = updateRev.committedRevision,
                            mutationId = nextMutationId(),
                        ),
                    )
                } else {
                    updateRev
                }
                if (sessionGeneration.load() != gen) return@launch

                val refreshedDetail = client.entryDetails(session = session, entryId = entryId)
                if (sessionGeneration.load() != gen) return@launch

                _uiState.update { state ->
                    val cur = state.unlocked ?: return@update state
                    if (cur.session != session || finalRev.session != session) return@update state
                    state.copy(
                        bannerInfo = "Saved changes (rev ${finalRev.committedRevision.value}).",
                        unlocked = cur.copy(
                            committedRevision = finalRev.committedRevision,
                            persistedRevision = finalRev.persistedRevision,
                            dirty = finalRev.dirty,
                            selectedDetail = refreshedDetail.entry,
                            revealedFields = emptyMap(),
                            editor = null,
                            saving = false,
                        ),
                    )
                }
                scheduleSearch(debounceMs = 0L)
            } catch (c: CancellationException) {
                throw c
            } catch (t: Throwable) {
                handleSessionError(gen, session, "Could not save entry", t)
            }
        }
    }

    /**
     * Explicitly persist dirty vault changes via `vault.save` (e.g. retry after
     * an earlier persistence failure).
     */
    fun saveVaultExplicit() {
        val unlocked = _uiState.value.unlocked ?: return
        if (unlocked.saving) return
        val gen = sessionGeneration.load()
        val session = unlocked.session
        val expectedRevision = unlocked.committedRevision

        saveJob?.cancel()
        saveJob = scope.launch {
            _uiState.update { state ->
                val cur = state.unlocked ?: return@update state
                if (cur.session != session) return@update state
                state.copy(
                    bannerError = null,
                    unlocked = cur.copy(saving = true),
                )
            }
            try {
                val rev = client.saveVault(
                    mutation = MutationContext(
                        session = session,
                        expectedRevision = expectedRevision,
                        mutationId = nextMutationId(),
                    ),
                )
                if (sessionGeneration.load() != gen) return@launch
                _uiState.update { state ->
                    val cur = state.unlocked ?: return@update state
                    if (cur.session != session || rev.session != session) return@update state
                    state.copy(
                        bannerInfo = "Vault saved to disk (rev ${rev.committedRevision.value}).",
                        unlocked = cur.copy(
                            committedRevision = rev.committedRevision,
                            persistedRevision = rev.persistedRevision,
                            dirty = rev.dirty,
                            saving = false,
                        ),
                    )
                }
            } catch (c: CancellationException) {
                throw c
            } catch (t: Throwable) {
                handleSessionError(gen, session, "Could not save vault", t)
            }
        }
    }

    /**
     * Cleanly shuts down the embedded Rust engine and destroys its handle.
     */
    suspend fun shutdownAndClose() {
        sessionGeneration.addAndFetch(1L)
        cancelSessionJobs()
        lifecycleJob?.cancel()
        _uiState.update {
            it.copy(
                unlocked = null,
                masterPasswordInput = "",
                selectedKeyfileTransfer = null,
            )
        }
        runCatching { client.shutdownAndDestroy() }
        scope.cancel()
    }

    override fun close() {
        sessionGeneration.addAndFetch(1L)
        cancelSessionJobs()
        lifecycleJob?.cancel()
        client.close()
        scope.cancel()
    }

    private fun initializeEngine() {
        scope.launch {
            try {
                val negotiated = client.negotiate()
                _uiState.update {
                    it.copy(
                        enginePhase = EnginePhase.READY,
                        negotiatedVersion = negotiated.version,
                        capabilities = negotiated.capabilities,
                        bannerError = null,
                    )
                }
            } catch (c: CancellationException) {
                throw c
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(
                        enginePhase = EnginePhase.FAILED,
                        bannerError = formatUserError("Embedded Rust engine failed to initialize", t),
                    )
                }
            }
        }
    }

    private fun observeEvents() {
        scope.launch {
            client.events.collect { event ->
                when (event) {
                    is ProtocolEvent.VaultLocked -> {
                        val active = _uiState.value.unlocked
                        if (active != null && (event.payload.revokedSession == null || event.payload.revokedSession == active.session)) {
                            sessionGeneration.addAndFetch(1L)
                            cancelSessionJobs()
                            _uiState.update {
                                it.copy(
                                    unlocked = null,
                                    masterPasswordInput = "",
                                    masterPasswordVisible = false,
                                    busyMessage = null,
                                    bannerInfo = "Vault locked (${event.payload.reason.name.lowercase()}).",
                                )
                            }
                        }
                    }
                    is ProtocolEvent.VaultChanged -> {
                        val active = _uiState.value.unlocked
                        if (active != null && active.session == event.payload.context.session) {
                            _uiState.update { state ->
                                val cur = state.unlocked ?: return@update state
                                if (cur.session != event.payload.context.session) return@update state
                                state.copy(
                                    unlocked = cur.copy(
                                        committedRevision = event.payload.context.revision,
                                    ),
                                )
                            }
                        }
                    }
                    else -> Unit
                }
            }
        }
    }

    private fun observeReconciliation() {
        scope.launch {
            client.reconciliationRequired.collect {
                runCatching {
                    val rec = client.reconcile()
                    val snap = rec.snapshot
                    if (snap == null) {
                        sessionGeneration.addAndFetch(1L)
                        cancelSessionJobs()
                        _uiState.update {
                            it.copy(
                                unlocked = null,
                                masterPasswordInput = "",
                                busyMessage = null,
                            )
                        }
                    } else {
                        _uiState.update { state ->
                            val cur = state.unlocked ?: return@update state
                            if (cur.session != snap.context.session) return@update state
                            state.copy(
                                unlocked = cur.copy(
                                    committedRevision = snap.context.revision,
                                    persistedRevision = snap.persistedRevision,
                                    dirty = snap.dirty,
                                ),
                            )
                        }
                        scheduleSearch(debounceMs = 0L)
                    }
                }
            }
        }
    }

    private fun enterUnlockedSession(
        revisions: Revisions,
        vaultDisplayName: String,
        gen: Long,
        infoMessage: String?,
    ) {
        _uiState.update {
            it.copy(
                masterPasswordInput = "",
                masterPasswordVisible = false,
                selectedKeyfileTransfer = null,
                selectedKeyfileLabel = null,
                busyMessage = null,
                bannerError = null,
                bannerInfo = infoMessage,
                unlocked = UnlockedVaultState(
                    session = revisions.session,
                    vaultDisplayName = vaultDisplayName,
                    committedRevision = revisions.committedRevision,
                    persistedRevision = revisions.persistedRevision,
                    dirty = revisions.dirty,
                    searching = true,
                ),
            )
        }
        if (sessionGeneration.load() == gen) {
            scheduleSearch(debounceMs = 0L, autoSelectFirst = true)
        }
    }

    private fun scheduleSearch(
        debounceMs: Long,
        autoSelectFirst: Boolean = false,
    ) {
        val unlocked = _uiState.value.unlocked ?: return
        val gen = sessionGeneration.load()
        val session = unlocked.session
        val query = unlocked.query
        val filter = unlocked.filter

        searchJob?.cancel()
        searchJob = scope.launch {
            if (debounceMs > 0L) {
                delay(debounceMs)
            }
            if (sessionGeneration.load() != gen) return@launch
            _uiState.update { state ->
                val cur = state.unlocked ?: return@update state
                if (cur.session != session) return@update state
                state.copy(unlocked = cur.copy(searching = true))
            }
            val started = timeSource.markNow()
            try {
                val result = client.searchEntries(
                    session = session,
                    query = query,
                    filter = filter,
                    limit = 200,
                )
                val elapsedMs = started.elapsedNow().inWholeMicroseconds / 1_000.0
                if (sessionGeneration.load() != gen) return@launch
                var nextAutoSelect: ProtocolUuid? = null
                _uiState.update { state ->
                    val cur = state.unlocked ?: return@update state
                    if (cur.session != session || result.context.session != session) return@update state
                    val selectedStillPresent = cur.selectedEntryId != null &&
                        result.entries.any { it.id == cur.selectedEntryId }
                    if (autoSelectFirst && !selectedStillPresent && result.entries.isNotEmpty()) {
                        nextAutoSelect = result.entries.first().id
                    }
                    state.copy(
                        unlocked = cur.copy(
                            committedRevision = result.context.revision,
                            entries = result.entries,
                            nextCursor = result.nextCursor,
                            searching = false,
                            lastSearchDurationMs = elapsedMs,
                        ),
                    )
                }
                nextAutoSelect?.let { selectEntry(it) }
            } catch (c: CancellationException) {
                throw c
            } catch (t: Throwable) {
                handleSessionError(gen, session, "Search failed", t)
            }
        }
    }

    private fun handleSessionError(
        gen: Long,
        session: ProtocolToken,
        prefix: String,
        error: Throwable,
    ) {
        if (sessionGeneration.load() != gen) return
        val stale = error is MyKeePassRpcException && error.kind == RpcErrorKind.STALE_SESSION
        if (stale) {
            sessionGeneration.addAndFetch(1L)
            cancelSessionJobs()
            _uiState.update {
                it.copy(
                    unlocked = null,
                    masterPasswordInput = "",
                    busyMessage = null,
                    bannerError = "Session expired after lock; unlock the vault again.",
                )
            }
            return
        }
        val saveReceipt = (error as? MyKeePassRpcException)?.takeIf { it.kind == RpcErrorKind.SAVE_FAILED }?.receipt
        _uiState.update { state ->
            val cur = state.unlocked
            if (cur == null || cur.session != session) return@update state
            state.copy(
                bannerError = formatUserError(prefix, error),
                unlocked = cur.copy(
                    committedRevision = saveReceipt?.committedRevision ?: cur.committedRevision,
                    persistedRevision = saveReceipt?.persistedRevision ?: cur.persistedRevision,
                    dirty = saveReceipt?.dirty ?: cur.dirty,
                    searching = false,
                    loadingMore = false,
                    loadingDetail = false,
                    revealingField = null,
                    saving = false,
                ),
            )
        }
    }

    private fun cancelSessionJobs() {
        searchJob?.cancel()
        searchJob = null
        detailJob?.cancel()
        detailJob = null
        revealJob?.cancel()
        revealJob = null
        saveJob?.cancel()
        saveJob = null
    }

    private fun nextMutationId(): ProtocolToken {
        val seq = mutationCounter.addAndFetch(1L)
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
        val randPart = CharArray(16) { alphabet[Random.nextInt(alphabet.length)] }.concatToString()
        val seqPart = seq.toString().padStart(6, '0')
        val genPart = sessionGeneration.load().toString().padStart(4, '0')
        return ProtocolToken("mut_${randPart}_${seqPart}_${genPart}")
    }

    private fun formatUserError(prefix: String, error: Throwable): String = when (error) {
        is MyKeePassRpcException -> when (error.kind) {
            RpcErrorKind.INVALID_PARAMS -> "$prefix: ${error.rpcError.message}."
            RpcErrorKind.REVISION_CONFLICT -> "$prefix: vault changed in another operation; reload and retry."
            RpcErrorKind.STALE_SESSION -> "$prefix: session is no longer active."
            RpcErrorKind.SAVE_FAILED -> "$prefix: changes committed in memory, but writing to disk failed (use Save Vault to retry)."
            RpcErrorKind.BUSY -> "$prefix: another vault operation is already in progress."
            RpcErrorKind.CANCELLED, RpcErrorKind.PLATFORM_CANCELLED -> "$prefix: operation cancelled."
            RpcErrorKind.TRANSFER_INVALID -> "$prefix: keyfile transfer was invalid or expired."
            RpcErrorKind.CLEANUP_FAILED -> "$prefix: native cleanup failed after lock."
            else -> "$prefix (${error.kind.wireName}: ${error.rpcError.message})."
        }
        is MyKeePassTransportException -> "$prefix (${error.reason.name.lowercase()})."
        else -> "$prefix: ${error.message ?: "unexpected error"}."
    }
}
