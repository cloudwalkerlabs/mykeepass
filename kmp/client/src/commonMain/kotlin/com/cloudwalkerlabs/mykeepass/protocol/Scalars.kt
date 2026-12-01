package com.cloudwalkerlabs.mykeepass.protocol

import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * Frozen protocol v1 constants matching `protocol/v1/schema.json` and `SEMANTICS.md`.
 */
object ProtocolConstants {
    const val JSONRPC_VERSION: String = "2.0"
    const val PROTOCOL_MAJOR_V1: Int = 1

    const val MAX_JSON_BYTES: Int = 262_144
    const val MAX_NORMAL_REQUESTS: Int = 32
    const val MAX_CONTROL_REQUESTS: Int = 8
    const val MAX_EVENTS: Int = 128
    const val MAX_CHUNK_BYTES: Int = 65_536
    const val MAX_TRANSFER_BYTES: Int = 33_554_432

    const val CAPABILITY_VAULT_BASIC: String = "vault.basic"
    const val CAPABILITY_ENTRY_REVEAL: String = "entry.reveal"
    const val CAPABILITY_PLATFORM_FILES: String = "platform.files"
    const val CAPABILITY_TRANSFER_BINARY: String = "transfer.binary"

    val V1_SUPPORTED_CAPABILITIES: List<String> = listOf(
        CAPABILITY_VAULT_BASIC,
        CAPABILITY_ENTRY_REVEAL,
        CAPABILITY_PLATFORM_FILES,
        CAPABILITY_TRANSFER_BINARY,
    )

    val V1_METHODS: Set<String> = setOf(
        "engine.negotiate",
        "engine.status",
        "engine.cancel",
        "engine.shutdown",
        "vault.create",
        "vault.unlock",
        "vault.lock",
        "vault.snapshot",
        "entries.search",
        "entry.details",
        "entry.reveal",
        "entry.update",
        "vault.save",
        "mutation.status",
        "files.select",
        "platform.reply",
        "transfer.begin",
        "transfer.finish",
        "transfer.abort",
    )

    val V1_CONTROL_METHODS: Set<String> = setOf(
        "engine.status",
        "engine.cancel",
        "engine.shutdown",
        "vault.lock",
        "platform.reply",
        "transfer.abort",
    )

    val V1_EVENTS: Set<String> = setOf(
        "vault.changed",
        "vault.locked",
        "engine.reconcile",
        "platform.request",
        "platform.cancel",
    )
}

private val TOKEN_REGEX = Regex("^[A-Za-z0-9_-]{22,128}$")
private val COUNTER_REGEX = Regex("^(0|[1-9][0-9]{0,19})$")
private val UUID_REGEX = Regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

/**
 * Opaque high-entropy protocol handle (session, file, mutation, operation, cursor, transfer).
 * Always redacted in `toString()`.
 */
@Serializable(with = ProtocolTokenSerializer::class)
data class ProtocolToken(val value: String) {
    init {
        require(TOKEN_REGEX.matches(value)) { "invalid protocol token" }
    }

    override fun toString(): String = "ProtocolToken([REDACTED])"
}

object ProtocolTokenSerializer : KSerializer<ProtocolToken> {
    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("ProtocolToken", PrimitiveKind.STRING)

    override fun serialize(encoder: Encoder, value: ProtocolToken) {
        encoder.encodeString(value.value)
    }

    override fun deserialize(decoder: Decoder): ProtocolToken =
        ProtocolToken(decoder.decodeString())
}

/**
 * Unsigned 64-bit counter encoded on the wire as a canonical decimal string, never a JSON number.
 */
@Serializable(with = ProtocolCounterSerializer::class)
data class ProtocolCounter(val value: ULong) : Comparable<ProtocolCounter> {
    val wireString: String get() = value.toString()

    override fun compareTo(other: ProtocolCounter): Int = value.compareTo(other.value)

    override fun toString(): String = wireString

    companion object {
        val ZERO: ProtocolCounter = ProtocolCounter(0UL)

        fun parse(raw: String): ProtocolCounter {
            require(COUNTER_REGEX.matches(raw)) { "invalid counter encoding" }
            val parsed = raw.toULongOrNull()
                ?: throw IllegalArgumentException("counter out of u64 range")
            return ProtocolCounter(parsed)
        }
    }
}

object ProtocolCounterSerializer : KSerializer<ProtocolCounter> {
    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("ProtocolCounter", PrimitiveKind.STRING)

    override fun serialize(encoder: Encoder, value: ProtocolCounter) {
        encoder.encodeString(value.wireString)
    }

    override fun deserialize(decoder: Decoder): ProtocolCounter =
        ProtocolCounter.parse(decoder.decodeString())
}

/**
 * Canonical lowercase UUID string.
 */
@Serializable(with = ProtocolUuidSerializer::class)
data class ProtocolUuid(val value: String) {
    init {
        require(UUID_REGEX.matches(value)) { "invalid canonical lowercase UUID" }
    }

    override fun toString(): String = value
}

object ProtocolUuidSerializer : KSerializer<ProtocolUuid> {
    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("ProtocolUuid", PrimitiveKind.STRING)

    override fun serialize(encoder: Encoder, value: ProtocolUuid) {
        encoder.encodeString(value.value)
    }

    override fun deserialize(decoder: Decoder): ProtocolUuid =
        ProtocolUuid(decoder.decodeString())
}
