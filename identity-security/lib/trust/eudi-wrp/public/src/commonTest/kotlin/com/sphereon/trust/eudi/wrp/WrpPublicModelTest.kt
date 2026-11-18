/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class WrpPublicModelTest {
    @Test
    fun identifierFormsParse() {
        val lei = WrpIdentifier.parse(" LEIXG-529900T8BM49AURSDO55 ")
        assertEquals("LEIXG-529900T8BM49AURSDO55", lei.raw)
        assertEquals("LEI", lei.typePrefix)
        assertEquals("XG", lei.country)
        assertEquals("529900T8BM49AURSDO55", lei.value)
        assertTrue(lei.isSemantic)
        val national = WrpIdentifier.parse("NL:12345")
        assertNull(national.typePrefix)
        assertEquals("NL", national.country)
        assertFalse(national.isSemantic)
        assertEquals("plain", WrpIdentifier.parse("plain").value)
    }

    @Test
    fun formatAliasesAreCanonicalised() {
        assertEquals(WrpCredentialFormats.SD_JWT_VC, WrpCredentialFormats.canonical("vc+sd-jwt"))
        assertEquals(WrpCredentialFormats.SD_JWT_VC, WrpCredentialFormats.canonical("dc+sd-jwt"))
        assertEquals(WrpCredentialFormats.MSO_MDOC, WrpCredentialFormats.canonical(" mso_mdoc "))
    }

    @Test
    fun constantsMatchTheSpecifications() {
        assertEquals(listOf("0.4.0.194118.1.1", "0.4.0.194118.1.2", "0.4.0.194118.1.3", "0.4.0.194118.1.4"), WrpOids.ACCESS_CERTIFICATE_POLICIES)
        assertEquals("0.4.0.19475.3.1", WrpOids.REGISTRATION_CERTIFICATE_POLICY)
        assertEquals("rc-wrp+jwt", WrpUris.TYP_JWT)
        assertEquals("rc-wrp+cwt", WrpUris.TYP_CWT)
        assertEquals("registration_cert", WrpUris.INFO_FORMAT_REGISTRATION_CERT)
        assertEquals("euWrprc", WrpUris.MDOC_REQUEST_INFO_EU_WRPRC)
        assertEquals(10, WrpEntitlements.ENTITLEMENTS.size)
        assertTrue(WrpEntitlements.ENTITLEMENTS.all { it.startsWith(WrpUris.ENTITLEMENT_PREFIX) })
        assertTrue(WrpEntitlements.PSP_SUB_ENTITLEMENTS.all { it.startsWith(WrpUris.PSP_SUB_ENTITLEMENT_PREFIX) })
    }

    @Test
    fun payloadSerializationIsLenientOnInputAndCompactOnOutput() {
        val json =
            WrpJson.parseToJsonElement(
                """
                {"name":"N","sub":"LEIXG-1","iat":1,"srv_description":[[{"lang":"en","value":"a"}],{"lang":"nl","value":"b"}],
                 "status":{"status_list":{"idx":"7","uri":"https://s"}},"policy_id":["0.4.0.19475.3.1"],
                 "credentials":[{"format":"mso_mdoc","meta":{"doctype_value":"d","extra":1},"claim":[{"path":["d","e"]},{"path":["x",null,0]}]}],
                 "service_id":"svc","service_name":"Service","public_body":false,"foo":"bar"}
                """.trimIndent(),
            ).jsonObject
        val payload = WrpRegistrationCertificate.fromJsonObject(json)
        assertEquals(listOf(WrpLocalizedValue("en", "a"), WrpLocalizedValue("nl", "b")), payload.srvDescription)
        assertEquals(7L, payload.status?.statusList?.idx)
        assertEquals("d", payload.credentials?.single()?.meta?.doctypeValue)
        assertEquals(JsonPrimitive(1), payload.credentials?.single()?.meta?.other?.get("extra"))
        assertEquals(listOf(JsonPrimitive("x"), JsonNull, JsonPrimitive(0)), payload.credentials?.single()?.claim?.get(1)?.path)
        assertEquals("svc", payload.serviceId)
        assertEquals(false, payload.publicBody)

        val out = payload.toJsonObject()
        assertNull(out["foo"])
        assertNull(out["exp"])
        assertTrue((out["srv_description"] as JsonArray).all { it is JsonObject })
        assertEquals(JsonPrimitive(7), (out["status"] as JsonObject)["status_list"]!!.jsonObject["idx"])
        assertEquals(payload, WrpRegistrationCertificate.fromJsonObject(out))
    }

    @Test
    fun registeredCredentialsComeFromTheCertificate() {
        val credential = WrpCredential("dc+sd-jwt", WrpCredentialMeta(vctValues = listOf("urn:x")), listOf(WrpClaim(WrpClaimPaths.of("a", 1, null))))
        val registered = WrpRegisteredCredential.from(credential)
        assertEquals(listOf("urn:x"), registered.vctValues)
        assertEquals(listOf(listOf(JsonPrimitive("a"), JsonPrimitive(1), JsonNull)), registered.claimPaths)
        assertEquals(emptyList(), WrpRegisteredCredential.fromAll(null))
        assertEquals("a", WrpClaimPaths.elementText(JsonPrimitive("a")))
        assertNull(WrpClaimPaths.elementText(JsonNull))
        assertEquals(WrpClaimPaths.of("a", 2), WrpClaimPaths.parse("""["a",2]"""))
    }

    @Test
    fun serializedCertificateEqualityIsByContent() {
        val a = WrpSerializedRegistrationCertificate.jwt("a.b.c")
        assertEquals(a, WrpSerializedRegistrationCertificate.jwt(" a.b.c "))
        assertEquals("a.b.c", a.compactJwt)
        assertNull(WrpSerializedRegistrationCertificate.cwt(byteArrayOf(1)).compactJwt)
    }
}
