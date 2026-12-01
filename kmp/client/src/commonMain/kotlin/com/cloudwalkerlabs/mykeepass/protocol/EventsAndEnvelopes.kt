package com.cloudwalkerlabs.mykeepass.protocol

import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement

@Serializable
data class VaultChangedPayload(
    val context: VaultContext,
)

@Serializable
enum class VaultLockReason {
    @SerialName("user")
    USER,

    @SerialName("idle")
    IDLE,

    @SerialName("shutdown")
    SHUTDOWN,
}

@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class VaultLockedPayload(
    val reason: VaultLockReason,
    @EncodeDefault(EncodeDefault.Mode.ALWAYS)
    val revokedSession: ProtocolToken?,
) {
    override fun toString(): String =
        "VaultLockedPayload(reason=$reason, hadSession=${revokedSession != null})"
}

@Serializable
data class EngineReconcilePayload(
    val reason: String,
) {
    init {
        require(reason == "overflow") { "unexpected reconcile reason" }
    }
}

@Serializable
enum class PlatformOperation {
    @SerialName("file.open")
    FILE_OPEN,

    @SerialName("file.create")
    FILE_CREATE,
}

@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class PlatformRequestPayload(
    val operationId: ProtocolToken,
    @EncodeDefault(EncodeDefault.Mode.ALWAYS)
    val session: ProtocolToken?,
    val operation: PlatformOperation,
    val purpose: FilesSelectPurpose,
    val deadlineMs: Int,
) {
    init {
        require(deadlineMs in 1..120_000) { "deadlineMs out of range" }
    }

    override fun toString(): String =
        "PlatformRequestPayload(operationId=[REDACTED], hasSession=${session != null}, operation=$operation, purpose=$purpose, deadlineMs=$deadlineMs)"
}

@Serializable
data class PlatformCancelPayload(
    val operationId: ProtocolToken,
) {
    override fun toString(): String = "PlatformCancelPayload(operationId=[REDACTED])"
}

@Serializable
data class EventParams<T>(
    val sequence: ProtocolCounter,
    val payload: T,
)

/**
 * Typed sealed event stream emitted by the embedded Rust engine.
 */
sealed interface ProtocolEvent {
    val sequence: ProtocolCounter
    val method: String

    data class VaultChanged(
        override val sequence: ProtocolCounter,
        val payload: VaultChangedPayload,
    ) : ProtocolEvent {
        override val method: String get() = "vault.changed"
    }

    data class VaultLocked(
        override val sequence: ProtocolCounter,
        val payload: VaultLockedPayload,
    ) : ProtocolEvent {
        override val method: String get() = "vault.locked"
    }

    data class EngineReconcile(
        override val sequence: ProtocolCounter,
        val payload: EngineReconcilePayload,
    ) : ProtocolEvent {
        override val method: String get() = "engine.reconcile"
    }

    data class PlatformRequest(
        override val sequence: ProtocolCounter,
        val payload: PlatformRequestPayload,
    ) : ProtocolEvent {
        override val method: String get() = "platform.request"
    }

    data class PlatformCancel(
        override val sequence: ProtocolCounter,
        val payload: PlatformCancelPayload,
    ) : ProtocolEvent {
        override val method: String get() = "platform.cancel"
    }
}

/**
 * Typed outbound JSON-RPC 2.0 request envelope.
 */
@Serializable
data class RpcRequestEnvelope<P>(
    val jsonrpc: String = ProtocolConstants.JSONRPC_VERSION,
    val id: String,
    val method: String,
    val params: P,
) {
    init {
        require(jsonrpc == ProtocolConstants.JSONRPC_VERSION) { "invalid jsonrpc version" }
        require(id.isNotEmpty() && id.length <= 128) { "invalid request id" }
        require(method in ProtocolConstants.V1_METHODS) { "unknown v1 method" }
    }

    override fun toString(): String = "RpcRequestEnvelope(id=$id, method=$method, params=[REDACTED])"
}

/**
 * Decoded inbound wire frame from the Rust engine (never leaks raw payloads in `toString()`).
 */
sealed interface InboundFrame {
    data class SuccessResponse(
        val id: String,
        val result: JsonElement,
    ) : InboundFrame {
        override fun toString(): String = "SuccessResponse(id=$id, result=[REDACTED])"
    }

    data class ErrorResponse(
        val id: String?,
        val error: RpcError,
    ) : InboundFrame {
        override fun toString(): String = "ErrorResponse(id=$id, error=$error)"
    }

    data class Event(
        val event: ProtocolEvent,
    ) : InboundFrame
}
