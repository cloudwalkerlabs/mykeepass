package com.cloudwalkerlabs.mykeepass.protocol

import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

/**
 * Strict JSON-RPC 2.0 protocol v1 codec.
 *
 * Enforces UTF-8 without BOM, message byte bounds, duplicate object-key rejection,
 * unknown-field rejection, null rejection on non-nullable optional fields, and
 * sanitized exception messages that never echo secret or raw wire content.
 */
object ProtocolJson {
    val json: Json = Json {
        ignoreUnknownKeys = false
        isLenient = false
        encodeDefaults = false
        explicitNulls = true
        allowSpecialFloatingPointValues = false
    }

    private val UTF8_BOM = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte())

    fun <P> encodeRequest(
        id: String,
        method: String,
        params: P,
        paramsSerializer: KSerializer<P>,
    ): ByteArray {
        val envelope = RpcRequestEnvelope(
            jsonrpc = ProtocolConstants.JSONRPC_VERSION,
            id = id,
            method = method,
            params = params,
        )
        val encoded = json.encodeToString(
            RpcRequestEnvelope.serializer(paramsSerializer),
            envelope,
        )
        val bytes = encoded.encodeToByteArray()
        if (bytes.size > ProtocolConstants.MAX_JSON_BYTES) {
            throw MyKeePassTransportException(
                MyKeePassTransportException.Reason.INVALID_SIZE,
                "encoded request exceeds v1 jsonBytes limit",
            )
        }
        return bytes
    }

    /**
     * Strictly decode and validate an inbound engine response or event.
     * Call off the UI thread.
     */
    fun decodeInbound(bytes: ByteArray): InboundFrame {
        val text = decodeUtf8Strict(bytes)
        return decodeInboundString(text)
    }

    fun decodeInboundString(text: String): InboundFrame {
        if (text.encodeToByteArray().size > ProtocolConstants.MAX_JSON_BYTES) {
            throw protocolViolation("inbound frame exceeds v1 jsonBytes limit")
        }
        rejectDuplicateKeys(text)
        val element = parseJsonObject(text)
        validateJsonRpcField(element)

        val hasId = "id" in element
        val hasMethod = "method" in element
        val hasResult = "result" in element
        val hasError = "error" in element

        return when {
            hasMethod && !hasId && !hasResult && !hasError -> decodeEvent(element)
            hasId && !hasMethod && hasResult && !hasError -> decodeSuccessResponse(element)
            hasId && !hasMethod && !hasResult && hasError -> decodeErrorResponse(element)
            else -> throw protocolViolation("invalid JSON-RPC 2.0 inbound envelope")
        }
    }

    /**
     * Decode a validated request envelope (used by cross-language fixture validation).
     */
    fun validateRequestString(text: String): String {
        if (text.encodeToByteArray().size > ProtocolConstants.MAX_JSON_BYTES) {
            throw protocolViolation("request exceeds v1 jsonBytes limit")
        }
        rejectDuplicateKeys(text)
        val element = parseJsonObject(text)
        validateJsonRpcField(element)
        if (element.keys != setOf("jsonrpc", "id", "method", "params")) {
            throw protocolViolation("request envelope keys mismatch")
        }
        val id = requireNonEmptyString(element["id"], 128, "id")
        val method = requireNonEmptyString(element["method"], 128, "method")
        if (method !in ProtocolConstants.V1_METHODS) {
            throw protocolViolation("unknown v1 method")
        }
        val paramsObj = element["params"] as? JsonObject
            ?: throw protocolViolation("request params must be object")
        validateRequestParams(method, paramsObj)
        return id
    }

    fun <R> decodeResult(resultElement: JsonElement, serializer: KSerializer<R>): R {
        val obj = resultElement as? JsonObject
            ?: throw protocolViolation("response result must be object")
        validateNoNullOptionalFields(serializer, obj)
        return try {
            json.decodeFromJsonElement(serializer, obj)
        } catch (_: SerializationException) {
            throw protocolViolation("response result failed strict schema decode")
        } catch (_: IllegalArgumentException) {
            throw protocolViolation("response result failed invariant check")
        }
    }

    fun decodeResultForMethod(method: String, resultElement: JsonElement): Any {
        val serializer: KSerializer<*> = when (method) {
            "engine.negotiate" -> EngineNegotiateResult.serializer()
            "engine.status" -> EngineStatusResult.serializer()
            "engine.cancel" -> EngineCancelResult.serializer()
            "engine.shutdown" -> EngineShutdownResult.serializer()
            "vault.create", "vault.unlock", "entry.update", "vault.save" -> Revisions.serializer()
            "vault.lock" -> VaultLockResult.serializer()
            "vault.snapshot" -> VaultSnapshotResult.serializer()
            "entries.search" -> EntriesSearchResult.serializer()
            "entry.details" -> EntryDetailsResult.serializer()
            "entry.reveal" -> EntryRevealResult.serializer()
            "mutation.status" -> MutationStatusResult.serializer()
            "files.select" -> FilesSelectResult.serializer()
            "platform.reply" -> PlatformReplyResult.serializer()
            "transfer.begin" -> TransferBeginResult.serializer()
            "transfer.finish" -> TransferFinishResult.serializer()
            "transfer.abort" -> TransferAbortResult.serializer()
            else -> throw protocolViolation("unknown method result decoder")
        }
        @Suppress("UNCHECKED_CAST")
        return decodeResult(resultElement, serializer as KSerializer<Any>)
    }

    private fun validateRequestParams(method: String, params: JsonObject) {
        val serializer: KSerializer<*> = when (method) {
            "engine.negotiate" -> EngineNegotiateParams.serializer()
            "engine.status" -> EngineStatusParams.serializer()
            "engine.cancel" -> EngineCancelParams.serializer()
            "engine.shutdown" -> EngineShutdownParams.serializer()
            "vault.create" -> VaultCreateParams.serializer()
            "vault.unlock" -> VaultUnlockParams.serializer()
            "vault.lock" -> VaultLockParams.serializer()
            "vault.snapshot" -> VaultSnapshotParams.serializer()
            "entries.search" -> EntriesSearchParams.serializer()
            "entry.details" -> EntryDetailsParams.serializer()
            "entry.reveal" -> EntryRevealParams.serializer()
            "entry.update" -> EntryUpdateParams.serializer()
            "vault.save" -> VaultSaveParams.serializer()
            "mutation.status" -> MutationStatusParams.serializer()
            "files.select" -> FilesSelectParams.serializer()
            "platform.reply" -> PlatformReplyParams.serializer()
            "transfer.begin" -> TransferBeginParams.serializer()
            "transfer.finish" -> TransferFinishParams.serializer()
            "transfer.abort" -> TransferAbortParams.serializer()
            else -> throw protocolViolation("unknown method params validator")
        }
        validateNoNullOptionalFields(serializer, params)
        try {
            json.decodeFromJsonElement(serializer, params)
        } catch (_: SerializationException) {
            throw protocolViolation("request params failed strict schema decode")
        } catch (_: IllegalArgumentException) {
            throw protocolViolation("request params failed invariant check")
        }
    }

    private fun decodeSuccessResponse(obj: JsonObject): InboundFrame.SuccessResponse {
        if (obj.keys != setOf("jsonrpc", "id", "result")) {
            throw protocolViolation("unexpected keys in success response")
        }
        val id = requireNonEmptyString(obj["id"], 128, "id")
        val result = obj["result"] as? JsonObject
            ?: throw protocolViolation("success result must be object")
        return InboundFrame.SuccessResponse(id = id, result = result)
    }

    private fun decodeErrorResponse(obj: JsonObject): InboundFrame.ErrorResponse {
        if (obj.keys != setOf("jsonrpc", "id", "error")) {
            throw protocolViolation("unexpected keys in error response")
        }
        val idElement = obj["id"]
        val id: String? = when (idElement) {
            is JsonNull -> null
            else -> requireNonEmptyString(idElement, 128, "id")
        }
        val errObj = obj["error"] as? JsonObject
            ?: throw protocolViolation("error must be object")
        val errData = errObj["data"] as? JsonObject
            ?: throw protocolViolation("error.data must be object")
        if (errData["receipt"] is JsonNull) {
            throw protocolViolation("error.data.receipt must omit rather than null")
        }
        val error = try {
            json.decodeFromJsonElement(RpcError.serializer(), errObj)
        } catch (_: SerializationException) {
            throw protocolViolation("error object failed strict schema decode")
        } catch (_: IllegalArgumentException) {
            throw protocolViolation("error object failed invariant check")
        }
        return InboundFrame.ErrorResponse(id = id, error = error)
    }

    private fun decodeEvent(obj: JsonObject): InboundFrame.Event {
        if (obj.keys != setOf("jsonrpc", "method", "params")) {
            throw protocolViolation("unexpected keys in event envelope")
        }
        val method = requireNonEmptyString(obj["method"], 128, "method")
        val params = obj["params"] as? JsonObject
            ?: throw protocolViolation("event params must be object")
        val event: ProtocolEvent = try {
            when (method) {
                "vault.changed" -> {
                    val p = json.decodeFromJsonElement(
                        EventParams.serializer(VaultChangedPayload.serializer()),
                        params,
                    )
                    ProtocolEvent.VaultChanged(p.sequence, p.payload)
                }
                "vault.locked" -> {
                    val p = json.decodeFromJsonElement(
                        EventParams.serializer(VaultLockedPayload.serializer()),
                        params,
                    )
                    ProtocolEvent.VaultLocked(p.sequence, p.payload)
                }
                "engine.reconcile" -> {
                    val p = json.decodeFromJsonElement(
                        EventParams.serializer(EngineReconcilePayload.serializer()),
                        params,
                    )
                    ProtocolEvent.EngineReconcile(p.sequence, p.payload)
                }
                "platform.request" -> {
                    val p = json.decodeFromJsonElement(
                        EventParams.serializer(PlatformRequestPayload.serializer()),
                        params,
                    )
                    ProtocolEvent.PlatformRequest(p.sequence, p.payload)
                }
                "platform.cancel" -> {
                    val p = json.decodeFromJsonElement(
                        EventParams.serializer(PlatformCancelPayload.serializer()),
                        params,
                    )
                    ProtocolEvent.PlatformCancel(p.sequence, p.payload)
                }
                else -> throw protocolViolation("unknown event method")
            }
        } catch (e: MyKeePassTransportException) {
            throw e
        } catch (_: SerializationException) {
            throw protocolViolation("event payload failed strict schema decode")
        } catch (_: IllegalArgumentException) {
            throw protocolViolation("event payload failed invariant check")
        }
        return InboundFrame.Event(event)
    }

    /**
     * Rejects explicit JSON `null` on optional non-nullable properties (e.g., `cursor`,
     * `groupId`, `keyfileTransfer`, `notes`, `value`, `fileHandle`, `receipt`, `error`,
     * `session` on transfer.begin, and `EntryPatch` fields).
     */
    private fun validateNoNullOptionalFields(serializer: KSerializer<*>, obj: JsonObject) {
        when (serializer) {
            VaultCreateParams.serializer(), VaultUnlockParams.serializer() -> {
                val creds = obj["credentials"] as? JsonObject
                if (creds != null && creds["keyfileTransfer"] is JsonNull) {
                    throw protocolViolation("credentials.keyfileTransfer must not be null")
                }
            }
            EntriesSearchParams.serializer() -> {
                if (obj["groupId"] is JsonNull || obj["cursor"] is JsonNull) {
                    throw protocolViolation("optional search parameters must not be null")
                }
            }
            EntryDetailsResult.serializer() -> {
                val entry = obj["entry"] as? JsonObject
                if (entry != null) {
                    if (entry["notes"] is JsonNull) {
                        throw protocolViolation("entry.notes must not be null")
                    }
                    val fields = entry["fields"] as? kotlinx.serialization.json.JsonArray
                    fields?.forEach { item ->
                        val f = item as? JsonObject
                        if (f != null && f["value"] is JsonNull) {
                            throw protocolViolation("entry field value must not be null")
                        }
                    }
                }
            }
            EntryUpdateParams.serializer() -> {
                val patch = obj["patch"] as? JsonObject
                if (patch != null && patch.values.any { it is JsonNull }) {
                    throw protocolViolation("entry patch properties must not be null")
                }
            }
            MutationStatusResult.serializer() -> {
                if (obj["receipt"] is JsonNull || obj["error"] is JsonNull) {
                    throw protocolViolation("mutation.status optional fields must not be null")
                }
                val err = obj["error"] as? JsonObject
                val errData = err?.get("data") as? JsonObject
                if (errData != null && errData["receipt"] is JsonNull) {
                    throw protocolViolation("error.data.receipt must not be null")
                }
            }
            PlatformReplyParams.serializer() -> {
                if (obj["fileHandle"] is JsonNull) {
                    throw protocolViolation("platform.reply.fileHandle must not be null")
                }
            }
            TransferBeginParams.serializer() -> {
                if (obj["session"] is JsonNull) {
                    throw protocolViolation("transfer.begin.session must not be null")
                }
            }
        }
    }

    private fun parseJsonObject(text: String): JsonObject {
        val parsed = try {
            json.parseToJsonElement(text)
        } catch (_: SerializationException) {
            throw protocolViolation("malformed JSON payload")
        }
        return parsed as? JsonObject
            ?: throw protocolViolation("JSON-RPC message must be a JSON object")
    }

    private fun validateJsonRpcField(obj: JsonObject) {
        val v = obj["jsonrpc"] as? JsonPrimitive
        if (v == null || !v.isString || v.contentOrNull != ProtocolConstants.JSONRPC_VERSION) {
            throw protocolViolation("invalid jsonrpc version field")
        }
    }

    private fun requireNonEmptyString(element: JsonElement?, maxLen: Int, name: String): String {
        val primitive = element as? JsonPrimitive
            ?: throw protocolViolation("field $name must be string")
        if (!primitive.isString) {
            throw protocolViolation("field $name must be string")
        }
        val value = primitive.content
        if (value.isEmpty() || value.length > maxLen) {
            throw protocolViolation("field $name length invalid")
        }
        return value
    }

    private fun decodeUtf8Strict(bytes: ByteArray): String {
        if (bytes.size > ProtocolConstants.MAX_JSON_BYTES) {
            throw protocolViolation("inbound frame exceeds v1 jsonBytes limit")
        }
        if (bytes.size >= 3 &&
            bytes[0] == UTF8_BOM[0] &&
            bytes[1] == UTF8_BOM[1] &&
            bytes[2] == UTF8_BOM[2]
        ) {
            throw protocolViolation("UTF-8 BOM rejected")
        }
        return try {
            bytes.decodeToString(throwOnInvalidSequence = true)
        } catch (_: CharacterCodingException) {
            throw protocolViolation("invalid UTF-8 sequence")
        }
    }

    /**
     * Lightweight strict scanner that rejects duplicate keys anywhere in a JSON document,
     * including escaped keys (`\uXXXX`), matching Rust `wire.rs`.
     */
    internal fun rejectDuplicateKeys(input: String) {
        var idx = 0
        val n = input.length

        fun skipWs() {
            while (idx < n && (input[idx] == ' ' || input[idx] == '\t' || input[idx] == '\r' || input[idx] == '\n')) {
                idx++
            }
        }

        fun parseString(): String {
            if (idx >= n || input[idx] != '"') throw protocolViolation("expected JSON string")
            val start = idx
            idx++
            while (idx < n) {
                val c = input[idx++]
                if (c == '\\') {
                    if (idx >= n) throw protocolViolation("unterminated JSON escape")
                    idx++
                } else if (c == '"') {
                    val raw = input.substring(start, idx)
                    return try {
                        json.decodeFromString(String.serializer(), raw)
                    } catch (_: SerializationException) {
                        throw protocolViolation("invalid JSON string escape")
                    }
                }
            }
            throw protocolViolation("unterminated JSON string")
        }

        fun skipValue() {
            skipWs()
            if (idx >= n) throw protocolViolation("unexpected end of JSON")
            when (input[idx]) {
                '{' -> {
                    idx++
                    skipWs()
                    val seen = HashSet<String>()
                    if (idx < n && input[idx] == '}') {
                        idx++
                        return
                    }
                    while (true) {
                        skipWs()
                        val key = parseString()
                        if (!seen.add(key)) {
                            throw protocolViolation("duplicate JSON object key")
                        }
                        skipWs()
                        if (idx >= n || input[idx] != ':') throw protocolViolation("expected ':'")
                        idx++
                        skipValue()
                        skipWs()
                        if (idx >= n) throw protocolViolation("unterminated JSON object")
                        when (input[idx]) {
                            ',' -> idx++
                            '}' -> {
                                idx++
                                return
                            }
                            else -> throw protocolViolation("expected ',' or '}'")
                        }
                    }
                }
                '[' -> {
                    idx++
                    skipWs()
                    if (idx < n && input[idx] == ']') {
                        idx++
                        return
                    }
                    while (true) {
                        skipValue()
                        skipWs()
                        if (idx >= n) throw protocolViolation("unterminated JSON array")
                        when (input[idx]) {
                            ',' -> idx++
                            ']' -> {
                                idx++
                                return
                            }
                            else -> throw protocolViolation("expected ',' or ']'")
                        }
                    }
                }
                '"' -> parseString()
                else -> {
                    while (idx < n && input[idx] !in charArrayOf(',', '}', ']', ' ', '\t', '\r', '\n')) {
                        idx++
                    }
                }
            }
        }

        skipValue()
        skipWs()
        if (idx != n) {
            throw protocolViolation("trailing JSON data")
        }
    }

    private fun protocolViolation(detail: String): MyKeePassTransportException =
        MyKeePassTransportException(MyKeePassTransportException.Reason.PROTOCOL_VIOLATION, detail)
}
