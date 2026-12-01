package com.cloudwalkerlabs.mykeepass.protocol

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ProtocolCodecTest {
    @Test
    fun scalarValidationAndRedaction() {
        val token = ProtocolToken("synthetic_session_000001")
        assertFalse(token.toString().contains("synthetic_session_000001"))
        assertTrue(token.toString().contains("REDACTED"))

        assertFailsWith<IllegalArgumentException> { ProtocolToken("short") }
        assertFailsWith<IllegalArgumentException> { ProtocolToken("bad!char_0000000000000000") }

        assertEquals(ProtocolCounter(0UL), ProtocolCounter.parse("0"))
        assertEquals(ProtocolCounter(ULong.MAX_VALUE), ProtocolCounter.parse("18446744073709551615"))
        assertFailsWith<IllegalArgumentException> { ProtocolCounter.parse("01") }
        assertFailsWith<IllegalArgumentException> { ProtocolCounter.parse("-1") }
        assertFailsWith<IllegalArgumentException> { ProtocolCounter.parse("18446744073709551616") }

        val uuid = ProtocolUuid("00000000-0000-4000-8000-000000000001")
        assertEquals("00000000-0000-4000-8000-000000000001", uuid.value)
        assertFailsWith<IllegalArgumentException> { ProtocolUuid("00000000-0000-4000-8000-00000000000A") }
    }

    @Test
    fun secretDtosAndErrorsRedactSensitiveFields() {
        val secretPw = "ultra-secret-password-999"
        val secretNote = "private-note-xyz"
        val creds = Credentials(password = secretPw)
        assertFalse(creds.toString().contains(secretPw))

        val patch = EntryPatch(password = secretPw, notes = secretNote)
        assertFalse(patch.toString().contains(secretPw))
        assertFalse(patch.toString().contains(secretNote))

        val reveal = EntryRevealResult(
            context = VaultContext(
                session = ProtocolToken("synthetic_session_000001"),
                revision = ProtocolCounter(2UL),
            ),
            value = secretPw,
        )
        assertFalse(reveal.toString().contains(secretPw))
        assertFalse(reveal.toString().contains("synthetic_session_000001"))

        val err = RpcError(
            code = -32007,
            message = "saveFailed",
            data = RpcErrorData(
                kind = RpcErrorKind.SAVE_FAILED,
                retryable = false,
                receipt = Revisions(
                    session = ProtocolToken("synthetic_session_000001"),
                    committedRevision = ProtocolCounter(2UL),
                    persistedRevision = ProtocolCounter(1UL),
                    dirty = true,
                ),
            ),
        )
        val ex = MyKeePassRpcException(err)
        assertFalse(ex.toString().contains("synthetic_session_000001"))
        assertFalse(err.toString().contains("synthetic_session_000001"))
    }

    @Test
    fun rejectsDuplicateKeysBomUnknownFieldsAndNullOptionals() {
        assertFailsWith<MyKeePassTransportException> {
            ProtocolJson.decodeInboundString(
                """{"jsonrpc":"2.0","id":"1","id":"2","result":{"state":"stopped"}}""",
            )
        }
        assertFailsWith<MyKeePassTransportException> {
            ProtocolJson.decodeInboundString(
                """{"jsonrpc":"2.0","\u0069d":"1","id":"2","result":{"state":"stopped"}}""",
            )
        }
        val bomBytes = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte()) +
            """{"jsonrpc":"2.0","id":"1","result":{"state":"stopped"}}""".encodeToByteArray()
        assertFailsWith<MyKeePassTransportException> {
            ProtocolJson.decodeInbound(bomBytes)
        }
        assertFailsWith<MyKeePassTransportException> {
            ProtocolJson.validateRequestString(
                """{"jsonrpc":"2.0","id":"q","method":"entries.search","params":{"session":"synthetic_session_000001","query":"","filter":"all","cursor":null,"limit":10}}""",
            )
        }
    }

    @Test
    fun encodedRequestsIncludeJsonRpcVersionAndValidateStrictly() {
        val bytes = ProtocolJson.encodeRequest(
            id = "req_1",
            method = "engine.negotiate",
            params = EngineNegotiateParams(listOf(1), listOf("vault.basic")),
            paramsSerializer = EngineNegotiateParams.serializer(),
        )
        val text = bytes.decodeToString()
        assertTrue(text.contains("\"jsonrpc\":\"2.0\""))
        assertEquals("req_1", ProtocolJson.validateRequestString(text))
    }
}
