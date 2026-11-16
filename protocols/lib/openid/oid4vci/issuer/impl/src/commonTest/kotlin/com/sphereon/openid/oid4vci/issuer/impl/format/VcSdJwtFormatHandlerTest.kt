/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.sphereon.openid.oid4vci.issuer.impl.format

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.dataintegrity.command.AddProofInput
import com.sphereon.crypto.dataintegrity.command.AddProofOutput
import com.sphereon.jsonld.LinkedDataDocument
import com.sphereon.jsonld.command.JsonLdContextValidator
import com.sphereon.jsonld.command.JsonLdSchemaValidator
import com.sphereon.jsonld.command.MapBackedJsonLdSchemaRegistry
import com.sphereon.jsonld.loader.LinkedDataDocumentLoader
import com.sphereon.openid.oid4vc.common.CredentialFormat
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialDefinition
import com.sphereon.openid.oid4vci.common.model.CredentialRequest
import com.sphereon.openid.oid4vci.issuer.format.IssuanceContext
import com.sphereon.openid.oid4vci.issuer.format.SdPolicy
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerCoseSigningRequest
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerCredentialSigner
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerDataIntegrityProofSigningRequest
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerJwtSigningRequest
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerMdocSigningRequest
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerSdJwtSigningRequest
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerSigningKey
import com.sphereon.sdjwt.DeterministicSaltProvider
import com.sphereon.sdjwt.Disclosure
import com.sphereon.sdjwt.DisclosureDigest
import com.sphereon.sdjwt.IssueSdJwtResult
import com.sphereon.sdjwt.SdJwtCodec
import com.sphereon.statuslist.StatusListBinding
import com.sphereon.statuslist.StatusListSpec
import com.sphereon.statuslist.spi.CredentialStatusEnricher
import com.sphereon.statuslist.spi.ReservedStatus
import com.sphereon.statuslist.spi.StatusClaimMergeTarget
import com.sphereon.statuslist.spi.StatusEnrichmentContext
import com.sphereon.statuslist.spi.StatusReservationHandle
import dev.zacsweers.metro.Provider
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Instant

class VcSdJwtFormatHandlerTest {
    private val loader =
        LinkedDataDocumentLoader { iri ->
            when (iri) {
                "https://www.w3.org/ns/credentials/v2",
                "https://vocabulary.uncefact.org/untp/",
                -> Ok(LinkedDataDocument(documentUrl = iri, content = buildJsonObject { put("@context", buildJsonObject { }) }, contentType = "application/ld+json"))
                else -> Err(com.sphereon.jsonld.JsonLdError.LoadingDocumentFailed(iri = iri, reason = "no fixture for $iri"))
            }
        }

    private val now = Instant.parse("2030-05-06T07:08:09Z")
    private val types = listOf("VerifiableCredential", "DigitalProductPassport")
    private val request = CredentialRequest(format = CredentialFormat.W3C_VC_SD_JWT.value)
    private val holderJwk = buildJsonObject { put("kty", "EC"); put("crv", "P-256"); put("x", "x"); put("y", "y") }

    private fun newHandler(
        signer: IssuerCredentialSigner = CapturingSdJwtSigner(),
        statusEnricher: CredentialStatusEnricher? = null,
    ) = VcSdJwtFormatHandler(
        signer = signer,
        contextValidator = JsonLdContextValidator(loader),
        schemaValidator = JsonLdSchemaValidator(MapBackedJsonLdSchemaRegistry(emptyMap())),
        statusEnricherProvider = statusEnricher?.let { Provider { it } },
    )

    private fun makeContext(
        attributes: Map<String, JsonElement> = mapOf("name" to JsonPrimitive("Alice"), "level" to JsonPrimitive("advanced")),
        contexts: List<String>? = listOf("https://vocabulary.uncefact.org/untp/"),
    ) = IssuanceContext(
        subject = "did:example:holder123",
        clientId = "client-1",
        issuerIdentifier = "https://issuer.example.com",
        credentialConfigurationId = "diploma",
        credentialConfiguration =
            CredentialConfigurationSupported(
                format = CredentialFormat.W3C_VC_SD_JWT.value,
                credentialDefinition = CredentialDefinition(type = types, context = contexts),
            ),
        holderBindingKey = null,
        attributes = attributes,
        signingKeyAlias = "issuer-signing",
    )

    @Test
    fun theHandlerServesOnlyVcPlusSdJwtAndNeverDcPlusSdJwt() =
        runTest {
            val handler = newHandler()
            assertEquals("vc+sd-jwt", handler.supportedFormat)
            assertTrue(handler.canHandle(request, CredentialConfigurationSupported(format = "vc+sd-jwt")))
            for (other in listOf("dc+sd-jwt", "vc+jwt", "vc", "vc+cose", "jwt_vc_json-ld", "jwt_vc_json", "ldp_vc", "mso_mdoc")) {
                assertFalse(handler.canHandle(CredentialRequest(format = other), CredentialConfigurationSupported(format = other)), "must not serve $other")
            }
        }

    @Test
    fun issuesAVcdm2DocumentAsAnSdJwtWithTheVcSdJwtHeadersAndNoVct() =
        runTest {
            val signer = CapturingSdJwtSigner()
            val result = newHandler(signer).issueCredentialAt(now, request, makeContext())
            assertTrue(result.isOk, "issuance succeeds: ${if (result.isErr) result.error else ""}")
            assertEquals("vc+sd-jwt", result.value.format)
            val signed = assertNotNull(signer.request)

            assertEquals("vc+sd-jwt", signed.baseProtectedHeader["typ"]!!.jsonPrimitive.content)
            assertEquals("vc", signed.baseProtectedHeader["cty"]!!.jsonPrimitive.content)
            val claims = signed.payload.claims
            assertNull(claims["vct"], "this is not IETF SD-JWT VC")
            assertEquals("https://issuer.example.com", claims["iss"]!!.jsonPrimitive.content)
            assertEquals("https://issuer.example.com", claims["issuer"]!!.jsonPrimitive.content)
            assertEquals("https://www.w3.org/ns/credentials/v2", claims["@context"]!!.jsonArray.first().jsonPrimitive.content)
            assertEquals(types, claims["type"]!!.jsonArray.map { it.jsonPrimitive.content })
            assertEquals(now.toString(), claims["validFrom"]!!.jsonPrimitive.content)
        }

    @Test
    fun theSdJwtRoundTripsToTheOriginalDocumentWithDigestsAndDisclosuresForTheSubjectClaims() =
        runTest {
            val signer = CapturingSdJwtSigner()
            val result = newHandler(signer).issueCredentialAt(now, request, makeContext())
            val compact = result.value.credential.jsonPrimitive.content
            assertTrue(compact.endsWith("~"), "no key binding JWT: $compact")

            val parsed = SdJwtCodec.parse(compact).getOrNull()
            assertNotNull(parsed)
            assertEquals("vc+sd-jwt", parsed.header["typ"]!!.jsonPrimitive.content)
            assertEquals("vc", parsed.header["cty"]!!.jsonPrimitive.content)
            // The signed payload hides the two subject claims behind digests.
            val signedSubject = parsed.payload.undisclosedPayload["credentialSubject"]!!.jsonObject
            assertFalse(signedSubject.containsKey("name"))
            assertFalse(signedSubject.containsKey("level"))
            assertEquals(2, signedSubject["_sd"]!!.jsonArray.size)
            assertEquals(setOf("name", "level"), parsed.disclosures.map { it.key }.toSet())
            for (disclosure in parsed.disclosures) {
                val digest = DisclosureDigest.calculate(DigestAlg.SHA256, disclosure).value
                assertTrue(signedSubject["_sd"]!!.jsonArray.any { it.jsonPrimitive.content == digest }, "digest of ${disclosure.key} is in _sd")
            }
            assertEquals("sha-256", parsed.payload.undisclosedPayload["_sd_alg"]!!.jsonPrimitive.content)
            // With all disclosures presented the document is back to the issued claims.
            val reconstructed = JsonObject(parsed.payload.fullPayload - "_sd_alg")
            assertEquals(signer.request!!.payload.claims, reconstructed)
        }

    @Test
    fun noDocumentLevelClaimIsEverSelectivelyDisclosable() =
        runTest {
            val signer = CapturingSdJwtSigner()
            val enricher = RecordingStatusEnricher()
            val context =
                makeContext().copy(
                    credentialId = "https://example.com/credentials/7",
                    expirationInDays = 3,
                    holderBindingKey = holderJwk,
                    statusListBinding = StatusListBinding("credential-status", StatusListSpec.BITSTRING_STATUS_LIST),
                    // Even an explicit policy on a document-level name must not reach the document.
                    sdPolicies = mapOf("issuer" to SdPolicy.SELECTIVELY_DISCLOSABLE, "validFrom" to SdPolicy.SELECTIVELY_DISCLOSABLE, "type" to SdPolicy.SELECTIVELY_DISCLOSABLE),
                )
            val result = newHandler(signer, enricher).issueCredentialAt(now, request, context)
            assertTrue(result.isOk, "${if (result.isErr) result.error else ""}")
            val sd = assertNotNull(signer.request).payload.sdClaims
            assertTrue(sd.isNotEmpty())
            assertTrue(sd.all { it.startsWith("credentialSubject.") }, "only subject claims are disclosable: $sd")
            val parsed = SdJwtCodec.parse(result.value.credential.jsonPrimitive.content).getOrNull()!!
            val signed = parsed.payload.undisclosedPayload
            for (name in listOf("@context", "type", "issuer", "id", "validFrom", "validUntil", "credentialStatus", "iss", "jti", "iat", "exp", "cnf")) {
                assertNotNull(signed[name], "$name stays in the signed payload")
            }
            assertNull(signed["_sd"], "no top-level digests")
            assertEquals("https://example.com/credentials/7", signed["id"]!!.jsonPrimitive.content)
        }

    @Test
    fun sdPoliciesAreSubjectRelativeDottedPathsAndNestedClaimsNeedAClearParent() =
        runTest {
            val signer = CapturingSdJwtSigner()
            val attributes =
                mapOf(
                    "id" to JsonPrimitive("did:example:holder123"),
                    "name" to JsonPrimitive("Alice"),
                    "ssn" to JsonPrimitive("123"),
                    "nickname" to JsonPrimitive("Al"),
                    "address" to buildJsonObject { put("street", "Main 1"); put("city", "Town") },
                    "contact" to buildJsonObject { put("email", "a@example.com") },
                )
            val policies =
                mapOf(
                    "name" to SdPolicy.ALWAYS_DISCLOSED,
                    "ssn" to SdPolicy.NEVER_DISCLOSED,
                    "address" to SdPolicy.ALWAYS_DISCLOSED,
                    "address.street" to SdPolicy.SELECTIVELY_DISCLOSABLE,
                )
            val result = newHandler(signer).issueCredentialAt(now, request, makeContext(attributes).copy(sdPolicies = policies))
            assertTrue(result.isOk, "${if (result.isErr) result.error else ""}")
            val signed = assertNotNull(signer.request)
            assertEquals(
                setOf("credentialSubject.nickname", "credentialSubject.contact", "credentialSubject.address.street"),
                signed.payload.sdClaims,
            )
            val subject = signed.payload.claims["credentialSubject"]!!.jsonObject
            assertFalse(subject.containsKey("ssn"), "NEVER_DISCLOSED omits the claim, as in dc+sd-jwt")
            assertEquals("did:example:holder123", subject["id"]!!.jsonPrimitive.content)
            val parsed = SdJwtCodec.parse(result.value.credential.jsonPrimitive.content).getOrNull()!!
            val signedSubject = parsed.payload.undisclosedPayload["credentialSubject"]!!.jsonObject
            assertEquals("Alice", signedSubject["name"]!!.jsonPrimitive.content)
            assertEquals("Town", signedSubject["address"]!!.jsonObject["city"]!!.jsonPrimitive.content)
            assertFalse(signedSubject["address"]!!.jsonObject.containsKey("street"))
        }

    @Test
    fun aSubjectClaimNameWithADotIsRefusedBecausePathsWouldBeAmbiguous() =
        runTest {
            val signer = CapturingSdJwtSigner()
            val result = newHandler(signer).issueCredentialAt(now, request, makeContext(mapOf("a.b" to JsonPrimitive("x"))))
            assertTrue(result.isErr)
            assertNull(signer.request, "nothing is signed")
        }

    @Test
    fun holderBindingIsACnfJwkOrKidAndIsNeverDisclosable() =
        runTest {
            val jwkSigner = CapturingSdJwtSigner()
            assertTrue(newHandler(jwkSigner).issueCredentialAt(now, request, makeContext().copy(holderBindingKey = holderJwk)).isOk)
            val cnf = jwkSigner.request!!.payload.claims["cnf"]!!.jsonObject
            assertEquals(holderJwk, cnf["jwk"])
            assertNull(cnf["kid"])
            assertFalse(jwkSigner.request!!.payload.sdClaims.any { it.startsWith("cnf") })

            val kidSigner = CapturingSdJwtSigner()
            assertTrue(
                newHandler(kidSigner).issueCredentialAt(
                    now, request, makeContext().copy(holderBindingKey = holderJwk, holderKeyId = "did:example:holder#key-1"),
                ).isOk,
            )
            val kidCnf = kidSigner.request!!.payload.claims["cnf"]!!.jsonObject
            assertEquals("did:example:holder#key-1", kidCnf["kid"]!!.jsonPrimitive.content)
            assertNull(kidCnf["jwk"])
        }

    @Test
    fun aVcdm11BaseContextIsRefusedBeforeSigning() =
        runTest {
            val signer = CapturingSdJwtSigner()
            val result =
                newHandler(signer).issueCredentialAt(
                    now, request,
                    makeContext(contexts = listOf("https://www.w3.org/2018/credentials/v1", "https://vocabulary.uncefact.org/untp/")),
                )
            assertTrue(result.isErr)
            assertEquals("invalid_vcdm_credential", result.error.code)
            assertNull(signer.request)
        }

    @Test
    fun statusIsTheDocumentsBitstringCredentialStatusAndIsBoundAfterIssuance() =
        runTest {
            val signer = CapturingSdJwtSigner()
            val enricher = RecordingStatusEnricher()
            val result =
                newHandler(signer, enricher).issueCredentialAt(
                    now, request,
                    makeContext().copy(statusListBinding = StatusListBinding("credential-status", StatusListSpec.BITSTRING_STATUS_LIST)),
                )
            assertTrue(result.isOk, "${if (result.isErr) result.error else ""}")
            val claims = assertNotNull(signer.request).payload.claims
            assertEquals("BitstringStatusListEntry", claims["credentialStatus"]!!.jsonObject["type"]!!.jsonPrimitive.content)
            assertEquals(claims["id"], claims["jti"])
            assertNull(claims["status"], "no token status list claim")
            assertEquals(1, enricher.reserveCalls)
            assertEquals(claims["id"]!!.jsonPrimitive.content, enricher.boundCredentialId)

            val token = newHandler(CapturingSdJwtSigner(), RecordingStatusEnricher())
                .issueCredentialAt(now, request, makeContext().copy(statusListBinding = StatusListBinding("credential-status", StatusListSpec.TOKEN_STATUS_LIST)))
            assertTrue(token.isErr, "a token status list is not a VCDM credentialStatus")
        }

    @Test
    fun aGovernedTransformIsAppliedBeforeSecuringAndCannotTouchProtectedFields() =
        runTest {
            val signer = CapturingSdJwtSigner()
            val seen = mutableListOf<Pair<JsonObject, com.sphereon.openid.oid4vci.issuer.format.GovernedCredentialTransformContext>>()
            fun withLevel(unsigned: JsonObject): JsonObject =
                JsonObject(unsigned + ("credentialSubject" to JsonObject(unsigned["credentialSubject"]!!.jsonObject + ("programme" to JsonPrimitive("BSc")))))
            val ok =
                newHandler(signer).issueCredentialAt(
                    now, request,
                    makeContext().copy(governedCredentialTransformer = recordingGovernedTransformer(seen) { Ok(withLevel(it)) }),
                )
            assertTrue(ok.isOk, "${if (ok.isErr) ok.error else ""}")
            val claims = signer.request!!.payload.claims
            assertEquals("BSc", claims["credentialSubject"]!!.jsonObject["programme"]!!.jsonPrimitive.content)
            assertTrue("credentialSubject.programme" in signer.request!!.payload.sdClaims, "the transformed claim follows the disclosure rules")
            assertFalse(seen.single().first.containsKey("iss"), "the transformer sees the VCDM document, not the JWT claims")
            assertEquals("https://issuer.example.com", seen.single().second.issuer)

            val tampers: Map<String, (JsonObject) -> JsonObject> =
                mapOf(
                    "issuer" to { JsonObject(it + ("issuer" to JsonPrimitive("did:example:attacker"))) },
                    "validFrom" to { JsonObject(it + ("validFrom" to JsonPrimitive("2000-01-01T00:00:00Z"))) },
                    "credentialStatus" to { JsonObject(it + ("credentialStatus" to buildJsonObject { put("id", "https://example.com/s#1") })) },
                    "iss" to { JsonObject(it + ("iss" to JsonPrimitive("did:example:attacker"))) },
                    "cnf" to { JsonObject(it + ("cnf" to buildJsonObject { put("kid", "did:example:attacker#1") })) },
                    "removed subject" to { JsonObject(it - "credentialSubject") },
                )
            for ((name, tamper) in tampers) {
                val refusedSigner = CapturingSdJwtSigner()
                val refused =
                    newHandler(refusedSigner).issueCredentialAt(
                        now, request,
                        makeContext().copy(governedCredentialTransformer = recordingGovernedTransformer { Ok(tamper(it)) }),
                    )
                assertTrue(refused.isErr, "changing $name is refused")
                assertNull(refusedSigner.request, "changing $name never reaches the signer")
            }
        }

    @Test
    fun iatIsRoundedAndExpFollowsTheConfiguredValidity() =
        runTest {
            val signer = CapturingSdJwtSigner()
            assertTrue(newHandler(signer).issueCredentialAt(now, request, makeContext().copy(expirationInDays = 2)).isOk)
            val claims = signer.request!!.payload.claims
            val iat = claims["iat"]!!.jsonPrimitive.long
            assertEquals(0L, iat % 3600L, "iat is rounded to the hour")
            assertEquals(now.epochSeconds + 2 * 24L * 3600L, claims["exp"]!!.jsonPrimitive.long)
            assertEquals(now.plus(kotlin.time.Duration.parse("48h")).toString(), claims["validUntil"]!!.jsonPrimitive.content)
        }

    @Test
    fun thePolicyRulesAreAPureFunctionOverTheClaims() {
        val claims = buildJsonObject { put("issuer", "x"); putJsonObject("credentialSubject") { put("id", "did:x"); put("a", 1) } }
        val selection = vcdmSelectiveDisclosure(claims, emptyMap()).getOrNull()!!
        assertEquals(setOf("credentialSubject.a"), selection.sdClaims)
        val array = buildJsonObject { put("credentialSubject", JsonArray(listOf(buildJsonObject { put("a", 1) }, buildJsonObject { put("a", 2) }))) }
        assertEquals(setOf("credentialSubject.0.a", "credentialSubject.1.a"), vcdmSelectiveDisclosure(array, emptyMap()).getOrNull()!!.sdClaims)
        assertTrue(vcdmSelectiveDisclosure(buildJsonObject { put("x", 1) }, emptyMap()).isErr)
    }

    /**
     * A signer that records what it was asked to issue and produces the compact SD-JWT the way the SD-JWT library lays it out
     * (digests in `_sd`, `_sd_alg`, disclosures appended, trailing `~`); the signature is a placeholder.
     */
    private class CapturingSdJwtSigner : IssuerCredentialSigner {
        var request: IssuerSdJwtSigningRequest? = null
        private val salts = DeterministicSaltProvider("vc")

        override suspend fun issueSdJwtCredential(request: IssuerSdJwtSigningRequest): IdkResult<IssueSdJwtResult, IdkError> {
            this.request = request
            val disclosures = mutableListOf<Disclosure>()
            val sd = request.payload.sdClaims
            fun disclose(name: String, value: JsonElement): String {
                val disclosure = Disclosure.objectProperty(salts, name, value)
                disclosures += disclosure
                return DisclosureDigest.calculate(DigestAlg.SHA256, disclosure).value
            }
            fun process(path: String, value: JsonElement): JsonElement =
                when (value) {
                    is JsonObject -> {
                        val digests = mutableListOf<String>()
                        val plain = linkedMapOf<String, JsonElement>()
                        for ((k, v) in value) {
                            if ("$path.$k" in sd) digests += disclose(k, v) else plain[k] = process("$path.$k", v)
                        }
                        JsonObject(if (digests.isEmpty()) plain else plain + ("_sd" to JsonArray(digests.sorted().map(::JsonPrimitive))))
                    }
                    is JsonArray -> JsonArray(value.mapIndexed { i, e -> process("$path.$i", e) })
                    else -> value
                }
            val payload = linkedMapOf<String, JsonElement>()
            for ((k, v) in request.payload.claims) {
                require(k !in sd) { "top-level claim $k must not be selectively disclosable" }
                payload[k] = process(k, v)
            }
            if (disclosures.isNotEmpty()) payload["_sd_alg"] = JsonPrimitive("sha-256")
            val header = JsonObject(request.baseProtectedHeader + ("alg" to JsonPrimitive("ES256")))
            val jwt = listOf(header, JsonObject(payload)).joinToString(".") { Json.encodeToString(JsonObject.serializer(), it).encodeToByteArray().encodeToBase64Url() } + ".c2ln"
            val compact = jwt + disclosures.joinToString("") { "~${it.encoded}" } + "~"
            return Ok(IssueSdJwtResult(sdJwt = compact, jwt = jwt, disclosures = disclosures))
        }

        private fun unexpected(): Nothing = error("vc+sd-jwt only issues an SD-JWT")
        override suspend fun addDataIntegrityProof(request: IssuerDataIntegrityProofSigningRequest): IdkResult<AddProofOutput, IdkError> = unexpected()
        override suspend fun addDataIntegrityProof(key: IssuerSigningKey, input: AddProofInput): IdkResult<AddProofOutput, IdkError> = unexpected()
        override suspend fun signJwtCredential(request: IssuerJwtSigningRequest): IdkResult<String, IdkError> = unexpected()
        override suspend fun signMdoc(request: IssuerMdocSigningRequest): IdkResult<ByteArray, IdkError> = unexpected()
        override suspend fun signCoseCredential(request: IssuerCoseSigningRequest): IdkResult<ByteArray, IdkError> = unexpected()
    }

    private class RecordingStatusEnricher : CredentialStatusEnricher {
        var reserveCalls = 0
        var boundCredentialId: String? = null

        override suspend fun reserve(context: StatusEnrichmentContext): IdkResult<ReservedStatus, IdkError> {
            reserveCalls++
            return Ok(
                ReservedStatus(
                    handle = StatusReservationHandle("status-list", 9),
                    claim = buildJsonObject {
                        put("id", "https://issuer.example/status#9")
                        put("type", "BitstringStatusListEntry")
                        put("statusPurpose", "revocation")
                        put("statusListIndex", "9")
                        put("statusListCredential", "https://issuer.example/status")
                    },
                    mergeTarget = StatusClaimMergeTarget.VC_CREDENTIAL_STATUS,
                ),
            )
        }

        override suspend fun bind(handle: StatusReservationHandle, credentialId: String?, credentialHash: String?): IdkResult<Unit, IdkError> {
            boundCredentialId = credentialId
            return Ok(Unit)
        }

        override suspend fun cancel(handle: StatusReservationHandle): IdkResult<Unit, IdkError> = Ok(Unit)
    }
}
