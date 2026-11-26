/*
 * (c) 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.openid.oid4vci.integration

import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.ManagedKeyInfoType
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.jose.JwkUse
import com.sphereon.crypto.core.kms.KeyManagerService
import com.sphereon.crypto.core.kms.asKeyManagerServiceGraph
import com.sphereon.openid.oid4vc.common.CredentialFormat
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialDefinition
import com.sphereon.openid.oid4vci.common.model.CredentialRequest
import com.sphereon.openid.oid4vci.issuer.format.CredentialFormatHandler
import com.sphereon.openid.oid4vci.issuer.format.IssuanceContext
import com.sphereon.openid.oid4vci.issuer.format.SigningKeyMode
import com.sphereon.sdjwt.DisclosureDigest
import com.sphereon.sdjwt.SdJwtCodec
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Real `vc+sd-jwt` issuance: the contributed handler signs through the production SD-JWT service and software KMS, and the
 * result is read back with the SD-JWT codec and its issuer signature checked independently with the public key.
 */
class VcSdJwtRealSignatureE2ETest {
    private val ctx = Oid4vciTestContext(this, protocolBasePath = "/oid4vci")

    @Test
    fun vcSdJwtIsARealSdJwtOverTheVcdm2DocumentWithVerifiableSignatureAndDisclosures() =
        runTest {
            val alias = "vc-sd-jwt-real-signing"
            val kms =
                ctx.session.graph
                    .asKeyManagerServiceGraph()
                    .keyManagerService
            val generated = kms.generateKeyResult(alias = alias, use = JwkUse.sig, alg = SignatureAlgorithm.ECDSA_SHA256)
            assertTrue(generated.isOk, "real software KMS key generation must succeed")
            val publicKey =
                generated.value.keyPair!!
                    .joseToManagedKeyInfo(KeyVisibility.PRIVATE)!!
                    .toManagedPublicKeyInfo()
            val holderJwk =
                buildJsonObject {
                    put("kty", "EC")
                    put("crv", "P-256")
                    put("x", "x89Yr0mXBY2vYtDjeUuvK1QtawhSSFN3u3TURnEojEg")
                    put("y", "wB9mebM-vuLK7lkrw0UU4APHi5YQJu1Hh7wpqTlw-w8")
                }
            val config =
                CredentialConfigurationSupported(
                    format = CredentialFormat.W3C_VC_SD_JWT.value,
                    credentialDefinition = CredentialDefinition(type = listOf("VerifiableCredential", "SdDiplomaCredential")),
                )
            val context =
                IssuanceContext(
                    subject = "did:example:holder",
                    clientId = "vc-sd-jwt-client",
                    issuerIdentifier = "https://issuer.example.com/sd",
                    credentialConfigurationId = "sd-diploma",
                    credentialConfiguration = config,
                    holderBindingKey = holderJwk,
                    attributes = mapOf("name" to JsonPrimitive("Alice"), "degree" to JsonPrimitive("BSc")),
                    signingKeyAlias = alias,
                    signingKeyMode = SigningKeyMode.JwkThumbprint,
                    issuanceClockSkewInSeconds = 0,
                    expirationInDays = 30,
                )
            // The handler as the session graph contributes it (set accessor of SdJwtVcFormatHandlerTestGraph).
            val handler: CredentialFormatHandler =
                (ctx.session.graph as SdJwtVcFormatHandlerTestGraph)
                    .credentialFormatHandlers
                    .single { it.supportedFormat == CredentialFormat.W3C_VC_SD_JWT.value }
            val result = handler.issueCredential(CredentialRequest(format = config.format), context)
            assertTrue(result.isOk, "vc+sd-jwt issuance must succeed: ${if (result.isErr) result.error else ""}")
            assertEquals("vc+sd-jwt", result.value.format)
            val compact = result.value.credential.jsonPrimitive.content
            assertTrue(compact.endsWith("~"), "no key binding JWT")

            val parsed = SdJwtCodec.parse(compact).getOrNull()
            assertNotNull(parsed)
            assertEquals("vc+sd-jwt", parsed.header["typ"]?.jsonPrimitive?.content)
            assertEquals("vc", parsed.header["cty"]?.jsonPrimitive?.content)
            assertEquals("ES256", parsed.header["alg"]?.jsonPrimitive?.content)
            val signed = parsed.payload.undisclosedPayload
            assertNull(signed["vct"], "not IETF SD-JWT VC")
            assertEquals(
                "https://www.w3.org/ns/credentials/v2",
                signed["@context"]!!
                    .jsonArray
                    .first()
                    .jsonPrimitive.content
            )
            assertEquals("https://issuer.example.com/sd", signed["issuer"]!!.jsonPrimitive.content)
            assertNotNull(signed["validFrom"])
            assertNotNull(signed["validUntil"])
            assertNotNull(signed["cnf"]!!.jsonObject["jwk"])
            val subject = signed["credentialSubject"]!!.jsonObject
            assertFalse(subject.containsKey("name") || subject.containsKey("degree"), "subject claims are behind digests")
            assertEquals(setOf("name", "degree"), parsed.disclosures.map { it.key }.toSet())
            val digests = subject["_sd"]!!.jsonArray.map { it.jsonPrimitive.content }
            assertEquals(parsed.disclosures.map { DisclosureDigest.calculateDigest(it.encoded) }.toSet(), digests.toSet())
            assertEquals(
                "Alice",
                parsed.payload.fullPayload["credentialSubject"]!!
                    .jsonObject["name"]!!
                    .jsonPrimitive.content
            )

            val jwtParts = compact.substringBefore('~').split('.')
            assertTrue(verify(kms, jwtParts, publicKey), "the issuer signature verifies with the public key")
            val tamperedPayload =
                JsonObject(signed + ("issuer" to JsonPrimitive("https://attacker.example")))
                    .toString()
                    .encodeToByteArray()
                    .encodeToBase64Url()
            assertFalse(verify(kms, listOf(jwtParts[0], tamperedPayload, jwtParts[2]), publicKey), "payload tampering fails verification")
        }

    private suspend fun verify(
        kms: KeyManagerService,
        parts: List<String>,
        publicKey: ManagedKeyInfoType<*>,
    ): Boolean = kms.isValidRawSignature(publicKey, "${parts[0]}.${parts[1]}".encodeToByteArray(), parts[2].decodeFromBase64Url())
}
