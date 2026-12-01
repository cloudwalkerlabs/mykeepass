package com.cloudwalkerlabs.mykeepass.ui.state

import com.cloudwalkerlabs.mykeepass.protocol.EntryDetail
import com.cloudwalkerlabs.mykeepass.protocol.EntryPatch
import com.cloudwalkerlabs.mykeepass.protocol.EntrySummary
import com.cloudwalkerlabs.mykeepass.protocol.ProtocolCounter
import com.cloudwalkerlabs.mykeepass.protocol.ProtocolToken
import com.cloudwalkerlabs.mykeepass.protocol.ProtocolUuid
import com.cloudwalkerlabs.mykeepass.protocol.SearchFilter

enum class EnginePhase {
    INITIALIZING,
    READY,
    FAILED,
}

enum class LockedMode {
    UNLOCK,
    CREATE,
}

/**
 * Editable draft for the currently selected entry.
 *
 * Password changes are tracked explicitly via [passwordDirty] so editing metadata
 * without touching the password never blanks out or overwrites the stored secret.
 */
data class EntryEditorDraft(
    val entryId: ProtocolUuid,
    val originalTitle: String,
    val title: String,
    val originalUsername: String,
    val username: String,
    val originalUrl: String,
    val url: String,
    val originalNotes: String,
    val notes: String,
    val originalPassword: String?,
    val password: String,
    val passwordDirty: Boolean = false,
    val passwordVisible: Boolean = false,
) {
    val hasChanges: Boolean
        get() = title != originalTitle ||
            username != originalUsername ||
            url != originalUrl ||
            notes != originalNotes ||
            (passwordDirty && password != (originalPassword ?: ""))

    fun toPatchOrNull(): EntryPatch? {
        val nextTitle = title.takeIf { it != originalTitle }
        val nextUsername = username.takeIf { it != originalUsername }
        val nextUrl = url.takeIf { it != originalUrl }
        val nextNotes = notes.takeIf { it != originalNotes }
        val nextPassword = if (passwordDirty && password != (originalPassword ?: "")) password else null
        if (nextTitle == null && nextUsername == null && nextUrl == null && nextNotes == null && nextPassword == null) {
            return null
        }
        return EntryPatch(
            title = nextTitle,
            username = nextUsername,
            url = nextUrl,
            notes = nextNotes,
            password = nextPassword,
        )
    }

    override fun toString(): String =
        "EntryEditorDraft(entryId=$entryId, hasChanges=$hasChanges, passwordDirty=$passwordDirty)"
}

/**
 * Presentation snapshot for an unlocked vault session.
 *
 * All vault projections, revealed secrets, and editor drafts live inside this
 * object so setting [VaultUiState.unlocked] to `null` atomically clears every
 * presentation secret on lock.
 */
data class UnlockedVaultState(
    val session: ProtocolToken,
    val vaultDisplayName: String,
    val committedRevision: ProtocolCounter,
    val persistedRevision: ProtocolCounter?,
    val dirty: Boolean,
    val query: String = "",
    val filter: SearchFilter = SearchFilter.ALL,
    val entries: List<EntrySummary> = emptyList(),
    val nextCursor: ProtocolToken? = null,
    val searching: Boolean = false,
    val loadingMore: Boolean = false,
    val selectedEntryId: ProtocolUuid? = null,
    val selectedDetail: EntryDetail? = null,
    val loadingDetail: Boolean = false,
    val revealedFields: Map<String, String> = emptyMap(),
    val revealingField: String? = null,
    val editor: EntryEditorDraft? = null,
    val saving: Boolean = false,
    val lastSearchDurationMs: Double? = null,
) {
    override fun toString(): String =
        "UnlockedVaultState(vault=$vaultDisplayName, committed=$committedRevision, persisted=$persistedRevision, dirty=$dirty, entries=${entries.size}, selected=$selectedEntryId, revealedCount=${revealedFields.size}, editing=${editor != null})"
}

data class VaultUiState(
    val darkTheme: Boolean = true,
    val enginePhase: EnginePhase = EnginePhase.INITIALIZING,
    val negotiatedVersion: Int? = null,
    val capabilities: List<String> = emptyList(),
    val lockedMode: LockedMode = LockedMode.UNLOCK,
    val selectedVaultLabel: String? = null,
    val selectedVaultHandle: ProtocolToken? = null,
    val selectedKeyfileLabel: String? = null,
    val selectedKeyfileTransfer: ProtocolToken? = null,
    val createVaultName: String = "Personal Vault",
    val masterPasswordInput: String = "",
    val masterPasswordVisible: Boolean = false,
    val busyMessage: String? = null,
    val bannerError: String? = null,
    val bannerInfo: String? = null,
    val unlocked: UnlockedVaultState? = null,
) {
    val isBusy: Boolean
        get() = busyMessage != null

    override fun toString(): String =
        "VaultUiState(phase=$enginePhase, mode=$lockedMode, hasVaultHandle=${selectedVaultHandle != null}, hasKeyfile=${selectedKeyfileTransfer != null}, hasPassword=${masterPasswordInput.isNotEmpty()}, busy=$busyMessage, hasError=${bannerError != null}, unlocked=$unlocked)"
}

/**
 * Result of a host platform scoped keyfile read (always wiped after upload).
 */
class PickedKeyfile(
    val label: String,
    val bytes: ByteArray,
) {
    fun wipe() {
        bytes.fill(0)
    }
}
