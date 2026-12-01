package com.cloudwalkerlabs.mykeepass.protocol

import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class VaultContext(
    val session: ProtocolToken,
    val revision: ProtocolCounter,
) {
    override fun toString(): String = "VaultContext(session=[REDACTED], revision=$revision)"
}

@Serializable
data class MutationContext(
    val session: ProtocolToken,
    val expectedRevision: ProtocolCounter,
    val mutationId: ProtocolToken,
) {
    override fun toString(): String =
        "MutationContext(session=[REDACTED], expectedRevision=$expectedRevision, mutationId=[REDACTED])"
}

@Serializable
data class Credentials(
    val password: String,
    val keyfileTransfer: ProtocolToken? = null,
) {
    init {
        require(password.length <= 16_384) { "password exceeds v1 maxLength" }
    }

    override fun toString(): String =
        "Credentials(password=[REDACTED], hasKeyfile=${keyfileTransfer != null})"
}

@Serializable
data class EntrySummary(
    val id: ProtocolUuid,
    val groupId: ProtocolUuid,
    val title: String,
    val username: String,
    val url: String,
    val hasPassword: Boolean,
    val hasPasskey: Boolean,
    val attachmentCount: Int,
) {
    init {
        require(title.length <= 4_096) { "title exceeds maxLength" }
        require(username.length <= 4_096) { "username exceeds maxLength" }
        require(url.length <= 4_096) { "url exceeds maxLength" }
        require(attachmentCount >= 0) { "attachmentCount must be non-negative" }
    }

    override fun toString(): String =
        "EntrySummary(id=$id, groupId=$groupId, title=[REDACTED], hasPassword=$hasPassword, hasPasskey=$hasPasskey, attachmentCount=$attachmentCount)"
}

@Serializable
data class EntryField(
    val name: String,
    val protected: Boolean,
    val value: String? = null,
) {
    init {
        require(name.isNotEmpty() && name.length <= 128) { "invalid field name length" }
        if (protected) {
            require(value == null) { "protected field must omit value" }
        }
        if (value != null) {
            require(value.length <= 4_096) { "field value exceeds maxLength" }
        }
    }

    override fun toString(): String =
        "EntryField(name=$name, protected=$protected, hasValue=${value != null})"
}

@Serializable
data class EntryDetail(
    val summary: EntrySummary,
    val notes: String? = null,
    val fields: List<EntryField>,
) {
    init {
        if (notes != null) {
            require(notes.length <= 65_536) { "notes exceeds maxLength" }
        }
        require(fields.size <= 200) { "fields exceeds maxItems" }
    }

    override fun toString(): String =
        "EntryDetail(id=${summary.id}, hasNotes=${notes != null}, fieldCount=${fields.size})"
}

@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class Revisions(
    val session: ProtocolToken,
    val committedRevision: ProtocolCounter,
    @EncodeDefault(EncodeDefault.Mode.ALWAYS)
    val persistedRevision: ProtocolCounter?,
    val dirty: Boolean,
) {
    override fun toString(): String =
        "Revisions(session=[REDACTED], committed=$committedRevision, persisted=$persistedRevision, dirty=$dirty)"
}

@Serializable
data class NegotiatedLimits(
    val jsonBytes: Int,
    val normalRequests: Int,
    val controlRequests: Int,
    val events: Int,
    val chunkBytes: Int,
    val transferBytes: Int,
) {
    init {
        require(jsonBytes == ProtocolConstants.MAX_JSON_BYTES) { "unexpected jsonBytes limit" }
        require(normalRequests == ProtocolConstants.MAX_NORMAL_REQUESTS) { "unexpected normalRequests limit" }
        require(controlRequests == ProtocolConstants.MAX_CONTROL_REQUESTS) { "unexpected controlRequests limit" }
        require(events == ProtocolConstants.MAX_EVENTS) { "unexpected events limit" }
        require(chunkBytes == ProtocolConstants.MAX_CHUNK_BYTES) { "unexpected chunkBytes limit" }
        require(transferBytes == ProtocolConstants.MAX_TRANSFER_BYTES) { "unexpected transferBytes limit" }
    }
}

@Serializable
data class EngineNegotiateParams(
    val versions: List<Int>,
    val capabilities: List<String>,
) {
    init {
        require(versions.size <= 8 && versions.all { it >= 1 }) { "invalid versions" }
        require(capabilities.size <= 64 && capabilities.all { it.isNotEmpty() && it.length <= 128 }) {
            "invalid capabilities"
        }
    }
}

@Serializable
data class EngineNegotiateResult(
    val version: Int,
    val capabilities: List<String>,
    val limits: NegotiatedLimits,
) {
    init {
        require(version == ProtocolConstants.PROTOCOL_MAJOR_V1) { "unexpected negotiated version" }
        require(capabilities.size <= 64 && capabilities.all { it.isNotEmpty() && it.length <= 128 }) {
            "invalid capabilities"
        }
    }
}

@Serializable
class EngineStatusParams {
    override fun equals(other: Any?): Boolean = other is EngineStatusParams
    override fun hashCode(): Int = 1
    override fun toString(): String = "EngineStatusParams()"
}

@Serializable
enum class EngineLifecycleState {
    @SerialName("locked")
    LOCKED,

    @SerialName("unlocking")
    UNLOCKING,

    @SerialName("unlocked")
    UNLOCKED,

    @SerialName("locking")
    LOCKING,

    @SerialName("cleanupFailed")
    CLEANUP_FAILED,

    @SerialName("shuttingDown")
    SHUTTING_DOWN,
}

@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class EngineStatusResult(
    val state: EngineLifecycleState,
    @EncodeDefault(EncodeDefault.Mode.ALWAYS)
    val session: ProtocolToken?,
    @EncodeDefault(EncodeDefault.Mode.ALWAYS)
    val revision: ProtocolCounter?,
    val sequence: ProtocolCounter,
) {
    override fun toString(): String =
        "EngineStatusResult(state=$state, hasSession=${session != null}, revision=$revision, sequence=$sequence)"
}

@Serializable
data class EngineCancelParams(
    val requestId: String,
) {
    init {
        require(requestId.isNotEmpty() && requestId.length <= 128) { "invalid requestId" }
    }
}

@Serializable
enum class CancelOutcome {
    @SerialName("cancelled")
    CANCELLED,

    @SerialName("admitted")
    ADMITTED,

    @SerialName("completed")
    COMPLETED,

    @SerialName("unknown")
    UNKNOWN,
}

@Serializable
data class EngineCancelResult(
    val outcome: CancelOutcome,
)

@Serializable
class EngineShutdownParams {
    override fun equals(other: Any?): Boolean = other is EngineShutdownParams
    override fun hashCode(): Int = 2
    override fun toString(): String = "EngineShutdownParams()"
}

@Serializable
data class EngineShutdownResult(
    val state: String,
) {
    init {
        require(state == "stopped") { "unexpected shutdown state" }
    }
}

@Serializable
data class VaultCreateParams(
    val fileHandle: ProtocolToken,
    val name: String,
    val credentials: Credentials,
    val mutationId: ProtocolToken,
) {
    init {
        require(name.isNotEmpty() && name.length <= 128) { "invalid vault name length" }
    }

    override fun toString(): String =
        "VaultCreateParams(fileHandle=[REDACTED], name=[REDACTED], credentials=$credentials, mutationId=[REDACTED])"
}

@Serializable
data class VaultUnlockParams(
    val fileHandle: ProtocolToken,
    val credentials: Credentials,
) {
    override fun toString(): String =
        "VaultUnlockParams(fileHandle=[REDACTED], credentials=$credentials)"
}

@Serializable
class VaultLockParams {
    override fun equals(other: Any?): Boolean = other is VaultLockParams
    override fun hashCode(): Int = 3
    override fun toString(): String = "VaultLockParams()"
}

@Serializable
data class VaultLockResult(
    val state: String,
    val sequence: ProtocolCounter,
) {
    init {
        require(state == "locked") { "unexpected lock state" }
    }
}

@Serializable
data class VaultSnapshotParams(
    val session: ProtocolToken,
) {
    override fun toString(): String = "VaultSnapshotParams(session=[REDACTED])"
}

@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class VaultSnapshotResult(
    val context: VaultContext,
    @EncodeDefault(EncodeDefault.Mode.ALWAYS)
    val persistedRevision: ProtocolCounter?,
    val dirty: Boolean,
    val sequence: ProtocolCounter,
    val rootGroupId: ProtocolUuid,
) {
    override fun toString(): String =
        "VaultSnapshotResult(context=$context, persisted=$persistedRevision, dirty=$dirty, sequence=$sequence, rootGroupId=$rootGroupId)"
}

@Serializable
enum class SearchFilter {
    @SerialName("all")
    ALL,

    @SerialName("passkeys")
    PASSKEYS,

    @SerialName("attachments")
    ATTACHMENTS,

    @SerialName("recycleBin")
    RECYCLE_BIN,
}

@Serializable
data class EntriesSearchParams(
    val session: ProtocolToken,
    val query: String,
    val groupId: ProtocolUuid? = null,
    val filter: SearchFilter,
    val cursor: ProtocolToken? = null,
    val limit: Int,
) {
    init {
        require(query.length <= 1_024) { "query exceeds maxLength" }
        require(limit in 1..200) { "limit out of range 1..200" }
    }

    override fun toString(): String =
        "EntriesSearchParams(session=[REDACTED], queryLen=${query.length}, groupId=$groupId, filter=$filter, hasCursor=${cursor != null}, limit=$limit)"
}

@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class EntriesSearchResult(
    val context: VaultContext,
    val entries: List<EntrySummary>,
    @EncodeDefault(EncodeDefault.Mode.ALWAYS)
    val nextCursor: ProtocolToken?,
) {
    init {
        require(entries.size <= 200) { "entries exceeds maxItems" }
    }

    override fun toString(): String =
        "EntriesSearchResult(context=$context, entryCount=${entries.size}, hasNextCursor=${nextCursor != null})"
}

@Serializable
data class EntryDetailsParams(
    val session: ProtocolToken,
    val entryId: ProtocolUuid,
) {
    override fun toString(): String = "EntryDetailsParams(session=[REDACTED], entryId=$entryId)"
}

@Serializable
data class EntryDetailsResult(
    val context: VaultContext,
    val entry: EntryDetail,
) {
    override fun toString(): String = "EntryDetailsResult(context=$context, entry=$entry)"
}

@Serializable
data class EntryRevealParams(
    val session: ProtocolToken,
    val entryId: ProtocolUuid,
    val field: String,
) {
    init {
        require(field.isNotEmpty() && field.length <= 128) { "invalid reveal field length" }
    }

    override fun toString(): String =
        "EntryRevealParams(session=[REDACTED], entryId=$entryId, field=$field)"
}

@Serializable
data class EntryRevealResult(
    val context: VaultContext,
    val value: String,
) {
    init {
        require(value.length <= 65_536) { "revealed value exceeds maxLength" }
    }

    override fun toString(): String = "EntryRevealResult(context=$context, value=[REDACTED])"
}

@Serializable
data class EntryPatch(
    val title: String? = null,
    val username: String? = null,
    val url: String? = null,
    val notes: String? = null,
    val password: String? = null,
) {
    init {
        require(title != null || username != null || url != null || notes != null || password != null) {
            "patch must include at least one property"
        }
        if (title != null) require(title.length <= 4_096) { "title exceeds maxLength" }
        if (username != null) require(username.length <= 4_096) { "username exceeds maxLength" }
        if (url != null) require(url.length <= 4_096) { "url exceeds maxLength" }
        if (notes != null) require(notes.length <= 65_536) { "notes exceeds maxLength" }
        if (password != null) require(password.length <= 16_384) { "password exceeds maxLength" }
    }

    override fun toString(): String =
        "EntryPatch(hasTitle=${title != null}, hasUsername=${username != null}, hasUrl=${url != null}, hasNotes=${notes != null}, hasPassword=${password != null})"
}

@Serializable
data class EntryUpdateParams(
    val mutation: MutationContext,
    val entryId: ProtocolUuid,
    val patch: EntryPatch,
) {
    override fun toString(): String =
        "EntryUpdateParams(mutation=$mutation, entryId=$entryId, patch=$patch)"
}

@Serializable
data class VaultSaveParams(
    val mutation: MutationContext,
) {
    override fun toString(): String = "VaultSaveParams(mutation=$mutation)"
}

@Serializable
data class MutationStatusParams(
    val session: ProtocolToken,
    val mutationId: ProtocolToken,
) {
    override fun toString(): String =
        "MutationStatusParams(session=[REDACTED], mutationId=[REDACTED])"
}

@Serializable
enum class MutationStatusState {
    @SerialName("pending")
    PENDING,

    @SerialName("completed")
    COMPLETED,

    @SerialName("unknown")
    UNKNOWN,
}

@Serializable
data class MutationStatusResult(
    val state: MutationStatusState,
    val receipt: Revisions? = null,
    val error: RpcError? = null,
) {
    init {
        when (state) {
            MutationStatusState.COMPLETED -> require((receipt != null) xor (error != null)) {
                "completed mutation status requires exactly one of receipt or error"
            }
            MutationStatusState.PENDING, MutationStatusState.UNKNOWN -> require(receipt == null && error == null) {
                "pending/unknown mutation status must omit receipt and error"
            }
        }
    }

    override fun toString(): String =
        "MutationStatusResult(state=$state, hasReceipt=${receipt != null}, hasError=${error != null})"
}

@Serializable
enum class FilesSelectMode {
    @SerialName("open")
    OPEN,

    @SerialName("create")
    CREATE,
}

@Serializable
enum class FilesSelectPurpose {
    @SerialName("vault")
    VAULT,

    @SerialName("keyfile")
    KEYFILE,
}

@Serializable
data class FilesSelectParams(
    val mode: FilesSelectMode,
    val purpose: FilesSelectPurpose,
)

@Serializable
data class FilesSelectResult(
    val fileHandle: ProtocolToken,
) {
    override fun toString(): String = "FilesSelectResult(fileHandle=[REDACTED])"
}

@Serializable
enum class PlatformReplyOutcome {
    @SerialName("ok")
    OK,

    @SerialName("cancelled")
    CANCELLED,

    @SerialName("failed")
    FAILED,
}

@Serializable
data class PlatformReplyParams(
    val operationId: ProtocolToken,
    val outcome: PlatformReplyOutcome,
    val fileHandle: ProtocolToken? = null,
) {
    init {
        when (outcome) {
            PlatformReplyOutcome.OK -> require(fileHandle != null) { "ok platform reply requires fileHandle" }
            PlatformReplyOutcome.CANCELLED, PlatformReplyOutcome.FAILED -> require(fileHandle == null) {
                "cancelled/failed platform reply must omit fileHandle"
            }
        }
    }

    override fun toString(): String =
        "PlatformReplyParams(operationId=[REDACTED], outcome=$outcome, hasFileHandle=${fileHandle != null})"
}

@Serializable
data class PlatformReplyResult(
    val accepted: Boolean,
)

@Serializable
enum class TransferPurpose {
    @SerialName("keyfile")
    KEYFILE,

    @SerialName("attachmentImport")
    ATTACHMENT_IMPORT,

    @SerialName("attachmentExport")
    ATTACHMENT_EXPORT,
}

@Serializable
enum class TransferDirection {
    @SerialName("upload")
    UPLOAD,

    @SerialName("download")
    DOWNLOAD,
}

@Serializable
data class TransferBeginParams(
    val session: ProtocolToken? = null,
    val purpose: TransferPurpose,
    val direction: TransferDirection,
    val bytes: Int,
) {
    init {
        require(bytes in 0..ProtocolConstants.MAX_TRANSFER_BYTES) { "transfer bytes out of range" }
        if (purpose == TransferPurpose.ATTACHMENT_IMPORT || purpose == TransferPurpose.ATTACHMENT_EXPORT) {
            require(session != null) { "attachment transfer requires session" }
        }
    }

    override fun toString(): String =
        "TransferBeginParams(hasSession=${session != null}, purpose=$purpose, direction=$direction, bytes=$bytes)"
}

@Serializable
data class TransferBeginResult(
    val transferId: ProtocolToken,
    val chunkBytes: Int,
) {
    init {
        require(chunkBytes == ProtocolConstants.MAX_CHUNK_BYTES) { "unexpected chunkBytes" }
    }

    override fun toString(): String =
        "TransferBeginResult(transferId=[REDACTED], chunkBytes=$chunkBytes)"
}

@Serializable
data class TransferFinishParams(
    val transferId: ProtocolToken,
) {
    override fun toString(): String = "TransferFinishParams(transferId=[REDACTED])"
}

@Serializable
data class TransferFinishResult(
    val transferId: ProtocolToken,
    val bytes: Int,
) {
    init {
        require(bytes in 0..ProtocolConstants.MAX_TRANSFER_BYTES) { "transfer bytes out of range" }
    }

    override fun toString(): String =
        "TransferFinishResult(transferId=[REDACTED], bytes=$bytes)"
}

@Serializable
data class TransferAbortParams(
    val transferId: ProtocolToken,
) {
    override fun toString(): String = "TransferAbortParams(transferId=[REDACTED])"
}

@Serializable
data class TransferAbortResult(
    val aborted: Boolean,
)
