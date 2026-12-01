package com.cloudwalkerlabs.mykeepass.protocol

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Every v1 protocol error code paired 1-to-1 with its wire kind (`SEMANTICS.md`).
 */
@Serializable
enum class RpcErrorKind(val code: Int, val wireName: String) {
    @SerialName("parse")
    PARSE(-32700, "parse"),

    @SerialName("invalidRequest")
    INVALID_REQUEST(-32600, "invalidRequest"),

    @SerialName("unknownMethod")
    UNKNOWN_METHOD(-32601, "unknownMethod"),

    @SerialName("invalidParams")
    INVALID_PARAMS(-32602, "invalidParams"),

    @SerialName("internal")
    INTERNAL(-32603, "internal"),

    @SerialName("unsupportedVersion")
    UNSUPPORTED_VERSION(-32001, "unsupportedVersion"),

    @SerialName("notNegotiated")
    NOT_NEGOTIATED(-32002, "notNegotiated"),

    @SerialName("staleSession")
    STALE_SESSION(-32003, "staleSession"),

    @SerialName("revisionConflict")
    REVISION_CONFLICT(-32004, "revisionConflict"),

    @SerialName("busy")
    BUSY(-32005, "busy"),

    @SerialName("cancelled")
    CANCELLED(-32006, "cancelled"),

    @SerialName("saveFailed")
    SAVE_FAILED(-32007, "saveFailed"),

    @SerialName("idempotencyConflict")
    IDEMPOTENCY_CONFLICT(-32008, "idempotencyConflict"),

    @SerialName("outcomeExpired")
    OUTCOME_EXPIRED(-32009, "outcomeExpired"),

    @SerialName("capabilityMissing")
    CAPABILITY_MISSING(-32010, "capabilityMissing"),

    @SerialName("platformCancelled")
    PLATFORM_CANCELLED(-32011, "platformCancelled"),

    @SerialName("cleanupFailed")
    CLEANUP_FAILED(-32012, "cleanupFailed"),

    @SerialName("transferInvalid")
    TRANSFER_INVALID(-32013, "transferInvalid");

    companion object {
        fun fromCode(code: Int): RpcErrorKind? = entries.firstOrNull { it.code == code }
    }
}

@Serializable
data class RpcErrorData(
    val kind: RpcErrorKind,
    val retryable: Boolean,
    val receipt: Revisions? = null,
) {
    override fun toString(): String =
        "RpcErrorData(kind=$kind, retryable=$retryable, hasReceipt=${receipt != null})"
}

@Serializable
data class RpcError(
    val code: Int,
    val message: String,
    val data: RpcErrorData,
) {
    init {
        require(message.isNotEmpty() && message.length <= 128) { "invalid error message length" }
        require(data.kind.code == code) { "error code/kind mismatch" }
        if (data.kind == RpcErrorKind.SAVE_FAILED) {
            require(data.receipt != null) { "saveFailed requires receipt" }
        }
    }

    override fun toString(): String =
        "RpcError(code=$code, kind=${data.kind}, retryable=${data.retryable}, hasReceipt=${data.receipt != null})"
}

/**
 * Typed exception raised by suspending client methods for protocol errors.
 * Never exposes secret values or raw JSON bodies.
 */
class MyKeePassRpcException(
    val rpcError: RpcError,
) : Exception("RPC error ${rpcError.code} (${rpcError.data.kind.wireName})") {
    val kind: RpcErrorKind get() = rpcError.data.kind
    val retryable: Boolean get() = rpcError.data.retryable
    val receipt: Revisions? get() = rpcError.data.receipt
}

/**
 * Sanitized transport/bridge lifecycle exception (never carries raw payloads).
 */
class MyKeePassTransportException(
    val reason: Reason,
    detail: String,
) : Exception(detail) {
    enum class Reason {
        BACKPRESSURE,
        INVALID_SIZE,
        STOPPED,
        PROTOCOL_VIOLATION,
        BINARY_TRANSFER_INVALID,
        BRIDGE_UNAVAILABLE,
    }
}
