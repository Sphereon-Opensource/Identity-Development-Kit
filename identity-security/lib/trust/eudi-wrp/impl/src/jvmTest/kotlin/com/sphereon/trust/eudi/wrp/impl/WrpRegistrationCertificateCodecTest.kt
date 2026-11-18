/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl

import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.trust.eudi.wrp.WrpJson
import com.sphereon.trust.eudi.wrp.WrpLocalizedValue
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificate
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateFormat
import com.sphereon.trust.eudi.wrp.WrpSerializedRegistrationCertificate
import com.sphereon.trust.eudi.wrp.WrpUris
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class WrpRegistrationCertificateCodecTest {
    @Test
    fun annexCExampleDecodesWithNestedServiceDescriptions() {
        val payload = WrpRegistrationCertificate.fromJsonObject(WrpJson.parseToJsonElement(ANNEX_C_PAYLOAD_JSON).jsonObject)
        assertEquals("LEIXG-529900T8BM49AURSDO55", payload.sub)
        assertEquals(2, payload.srvDescription?.size)
        assertEquals(WrpLocalizedValue("de-DE", "Super Dienst von Example Company"), payload.srvDescription?.get(1))
        assertEquals(0L, payload.status?.statusList?.idx)
        assertEquals("eu.europa.ec.eudi.pid.1", payload.credentials?.get(1)?.meta?.doctypeValue)
        assertEquals(listOf("urn:eudi:pid:de:1"), payload.credentials?.get(0)?.meta?.vctValues)
        assertEquals("Intermediary Services Ltd.", payload.intermediary?.name)
        // Written back flat, without nulls.
        val json = payload.toJsonObject()
        assertTrue(json["srv_description"] is JsonArray)
        assertTrue((json["srv_description"] as JsonArray)[0] is JsonObject)
        assertNull(json["exp"])
        assertEquals(payload, WrpRegistrationCertificate.fromJsonObject(json))
    }

    @Test
    fun lenientInputsDecode() {
        val json =
            """
            {"sub":"LEIXG-1","status":{"status_list":{"idx":"12","uri":"https://s/1"}},
             "credentials":[{"format":"dc+sd-jwt","meta":"https://catalog.example/schema/1","claims":[{"path":["a",0,null]}]}],
             "intermediary":{"sub":"LEIXG-2","sname":"Mid"},"unknown_claim":{"x":1}}
            """.trimIndent()
        val payload = WrpRegistrationCertificate.fromJsonObject(WrpJson.parseToJsonElement(json).jsonObject)
        assertEquals(12L, payload.status?.statusList?.idx)
        assertEquals("https://catalog.example/schema/1", payload.credentials?.single()?.meta?.schemaUri)
        assertEquals(3, payload.credentials?.single()?.claim?.single()?.path?.size)
        assertEquals("Mid", payload.intermediary?.name)
        assertEquals(JsonPrimitive("https://catalog.example/schema/1"), payload.toJsonObject()["credentials"]!!.let { (it as JsonArray)[0].jsonObject["meta"] })
    }

    @Test
    fun jwtRoundTripCarriesTypAlgAndFullChain() =
        runTest {
            val world = WrpTestWorld.create()
            val payload = world.payload()
            val serialized = world.sign(payload)
            assertEquals(WrpRegistrationCertificateFormat.JWT, serialized.format)
            val header = WrpJson.parseToJsonElement(serialized.compactJwt!!.substringBefore('.').decodeFromBase64Url().decodeToString()).jsonObject
            assertEquals(JsonPrimitive(WrpUris.TYP_JWT), header["typ"])
            assertEquals(JsonPrimitive("ES256"), header["alg"])
            assertEquals(2, (header["x5c"] as JsonArray).size)

            val decoded = world.codec.decode(serialized).getOrThrow()
            assertEquals(payload, decoded.payload)
            assertEquals(WrpUris.TYP_JWT, decoded.header.typ)
            assertEquals(world.providerChain.map { it.fingerPrint }, decoded.chain.map { it.fingerPrint })
        }

    @Test
    fun cwtRoundTripCarriesTypAlgAndX5chain() =
        runTest {
            val world = WrpTestWorld.create()
            val payload = world.payload()
            val serialized = world.sign(payload, WrpRegistrationCertificateFormat.CWT)
            assertEquals(WrpRegistrationCertificateFormat.CWT, serialized.format)
            val decoded = world.codec.decode(serialized).getOrThrow()
            assertEquals(WrpUris.TYP_CWT, decoded.header.typ)
            assertEquals("ES256", decoded.header.alg)
            assertEquals(2, decoded.chain.size)
            assertEquals(payload, decoded.payload)
        }

    @Test
    fun cwtWithSingleCertificateUsesByteStringX5chain() =
        runTest {
            val world = WrpTestWorld.create()
            val serialized = world.sign(world.payload(), WrpRegistrationCertificateFormat.CWT, chain = world.providerChain.take(1))
            assertEquals(1, world.codec.decode(serialized).getOrThrow().chain.size)
        }

    @Test
    fun infoDataAndMdocCarriageRoundTrip() =
        runTest {
            val world = WrpTestWorld.create()
            val jwt = world.sign(world.payload())
            val cwt = world.sign(world.payload(), WrpRegistrationCertificateFormat.CWT)
            assertEquals(jwt, world.codec.fromInfoData(world.codec.toInfoData(jwt)).getOrThrow())
            assertEquals(cwt, world.codec.fromInfoData(world.codec.toInfoData(cwt)).getOrThrow())
            // A compact JWT placed directly in data is accepted too.
            assertEquals(jwt, world.codec.fromInfoData(jwt.compactJwt!!).getOrThrow())
            assertEquals(cwt, world.codec.fromMdocRequestInfo(cwt.value).getOrThrow())
            assertEquals(jwt, world.codec.fromMdocRequestInfo(jwt.value).getOrThrow())
            assertTrue(world.codec.fromInfoData("").isErr)
            assertTrue(world.codec.fromInfoData("not base64url!").isErr)
        }

    @Test
    fun malformedTokensFailToDecode() =
        runTest {
            val codec = DefaultWrpRegistrationCertificateCodec()
            assertTrue(codec.decode(WrpSerializedRegistrationCertificate.jwt("a.b")).isErr)
            assertTrue(codec.decode(WrpSerializedRegistrationCertificate.jwt("eyJ9.eyJ9.AA")).isErr)
            assertTrue(codec.decode(WrpSerializedRegistrationCertificate.cwt(byteArrayOf(0x01))).isErr)
            assertTrue(codec.prepare(WrpRegistrationCertificate(), "ES256", emptyList(), WrpRegistrationCertificateFormat.JWT).isErr)
            val world = WrpTestWorld.create()
            assertTrue(codec.prepare(WrpRegistrationCertificate(), "HS256", world.providerChain, WrpRegistrationCertificateFormat.CWT).isErr)
            assertNotNull(codec.prepare(WrpRegistrationCertificate(), "ES256", world.providerChain, WrpRegistrationCertificateFormat.CWT).getOrNull())
        }
}
