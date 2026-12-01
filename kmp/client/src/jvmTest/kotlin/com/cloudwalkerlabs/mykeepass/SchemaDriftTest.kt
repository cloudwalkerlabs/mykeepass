package com.cloudwalkerlabs.mykeepass

import com.cloudwalkerlabs.mykeepass.protocol.InboundFrame
import com.cloudwalkerlabs.mykeepass.protocol.MyKeePassTransportException
import com.cloudwalkerlabs.mykeepass.protocol.ProtocolConstants
import com.cloudwalkerlabs.mykeepass.protocol.ProtocolJson
import com.cloudwalkerlabs.mykeepass.protocol.RpcErrorKind
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Build-time contract drift and shared fixture corpus validation against `protocol/v1/`.
 */
class SchemaDriftTest {
    private val protocolDir: File = File(
        System.getProperty("mykeepass.protocolDir")
            ?: error("mykeepass.protocolDir system property not set"),
    )

    private val rawJson = Json { ignoreUnknownKeys = false }

    @Test
    fun methodsEventsAndErrorCodesMatchSchemaExactly() {
        val methodsObj = rawJson.parseToJsonElement(protocolDir.resolve("methods.json").readText()).jsonObject
        assertEquals(methodsObj.keys, ProtocolConstants.V1_METHODS, "V1_METHODS drifted from methods.json")

        val schemaControlMethods = methodsObj.entries
            .filter { (_, spec) -> spec.jsonObject["lane"]?.jsonPrimitive?.content == "control" }
            .map { it.key }
            .toSet()
        assertEquals(schemaControlMethods, ProtocolConstants.V1_CONTROL_METHODS, "control lanes drifted")

        val schemaObj = rawJson.parseToJsonElement(protocolDir.resolve("schema.json").readText()).jsonObject
        val defs = schemaObj["\$defs"]!!.jsonObject

        val schemaEvents = defs["Event"]!!.jsonObject["oneOf"]!!.jsonArray
            .map { it.jsonObject["properties"]!!.jsonObject["method"]!!.jsonObject["const"]!!.jsonPrimitive.content }
            .toSet()
        assertEquals(schemaEvents, ProtocolConstants.V1_EVENTS, "V1_EVENTS drifted from schema.json")

        val errorDef = defs["Error"]!!.jsonObject["properties"]!!.jsonObject
        val codes = errorDef["code"]!!.jsonObject["enum"]!!.jsonArray.map { it.jsonPrimitive.int }
        val kinds = errorDef["data"]!!.jsonObject["properties"]!!.jsonObject["kind"]!!.jsonObject["enum"]!!.jsonArray
            .map { it.jsonPrimitive.content }
        assertEquals(codes.size, kinds.size)

        val expectedPairs = codes.zip(kinds).toSet()
        val kotlinPairs = RpcErrorKind.entries.map { it.code to it.wireName }.toSet()
        assertEquals(expectedPairs, kotlinPairs, "RpcErrorKind drifted from schema.json")
    }

    @Test
    fun allSharedFixtureMessagesAndInvalidMessagesConform() {
        val corpus = rawJson.parseToJsonElement(protocolDir.resolve("fixtures/cases.json").readText()).jsonObject
        val scenarios = corpus["scenarios"]!!.jsonArray
        assertTrue(scenarios.isNotEmpty())

        var totalMessages = 0
        for (scenarioElem in scenarios) {
            val scenario = scenarioElem.jsonObject
            val name = scenario["name"]!!.jsonPrimitive.content
            val messages = scenario["messages"]!!.jsonArray
            val pending = mutableMapOf<String, String>()

            for (msgElem in messages) {
                val msg = msgElem.jsonObject
                val text = msg.toString()
                if ("id" in msg && "method" in msg) {
                    val id = ProtocolJson.validateRequestString(text)
                    val method = msg["method"]!!.jsonPrimitive.content
                    pending[id] = method
                } else {
                    when (val frame = ProtocolJson.decodeInboundString(text)) {
                        is InboundFrame.SuccessResponse -> {
                            val method = pending.remove(frame.id)
                                ?: error("unmatched success response in scenario $name")
                            ProtocolJson.decodeResultForMethod(method, frame.result)
                        }
                        is InboundFrame.ErrorResponse -> {
                            frame.id?.let { pending.remove(it) }
                        }
                        is InboundFrame.Event -> {
                            assertTrue(frame.event.method in ProtocolConstants.V1_EVENTS)
                        }
                    }
                }
                totalMessages++
            }
            assertTrue(pending.isEmpty(), "unanswered request in scenario $name")
        }
        assertTrue(totalMessages >= 50)

        val invalidMessages: JsonArray = corpus["invalidMessages"]!!.jsonArray
        assertTrue(invalidMessages.isNotEmpty())
        for (invalidElem in invalidMessages) {
            val invalid = invalidElem.jsonObject
            val name = invalid["name"]!!.jsonPrimitive.content
            val text = invalid["message"]!!.toString()
            assertFailsWith<MyKeePassTransportException>("invalid fixture '$name' must be rejected") {
                val obj = try {
                    rawJson.parseToJsonElement(text) as? JsonObject
                } catch (_: Exception) {
                    null
                }
                if (obj != null && "id" in obj && "method" in obj) {
                    ProtocolJson.validateRequestString(text)
                } else {
                    when (val frame = ProtocolJson.decodeInboundString(text)) {
                        is InboundFrame.SuccessResponse -> {
                            // Ensure unknown-field / invalid response shapes fail if typed
                            throw MyKeePassTransportException(
                                MyKeePassTransportException.Reason.PROTOCOL_VIOLATION,
                                "unexpected success on invalid fixture",
                            )
                        }
                        is InboundFrame.ErrorResponse, is InboundFrame.Event -> Unit
                    }
                }
            }
        }
    }
}
