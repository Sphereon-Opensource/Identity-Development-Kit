/*
 * Copyright 2026 Sphereon International B.V.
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
import com.sphereon.core.api.binary.TypeToken
import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.jose.JwaCurve
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.generateJwkThumbprint
import com.sphereon.crypto.core.jose.generateJwkThumbprintUri
import com.sphereon.crypto.dataintegrity.command.AddProofInput
import com.sphereon.crypto.dataintegrity.command.AddProofOutput
import com.sphereon.crypto.dataintegrity.command.AddProofServiceCommand
import com.sphereon.crypto.dataintegrity.model.ProofOptions
import com.sphereon.openid.oid4vc.common.CredentialFormat
import com.sphereon.openid.oid4vc.common.vcdm.VcdmProfiles
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialDefinition
import com.sphereon.openid.oid4vci.common.model.CredentialRequest
import com.sphereon.openid.oid4vci.issuer.format.CredentialEnvelope
import com.sphereon.openid.oid4vci.issuer.format.IssuanceContext
import com.sphereon.openid.oid4vci.issuer.format.SigningKeyMode
import com.sphereon.openid.oid4vci.issuer.impl.signing.InSessionIssuerCredentialSigner
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerCredentialSigner
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerDataIntegrityProofSigningRequest
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerKeyIdResolver
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerSigningKey
import com.sphereon.statuslist.StatusListBinding
import com.sphereon.statuslist.StatusListSpec
import com.sphereon.statuslist.spi.CredentialStatusEnricher
import com.sphereon.statuslist.spi.ReservedStatus
import com.sphereon.statuslist.spi.StatusClaimMergeTarget
import com.sphereon.statuslist.spi.StatusEnrichmentContext
import com.sphereon.statuslist.spi.StatusReservationHandle
import com.sphereon.jsonld.loader.BuiltInContextLinkedDataDocumentLoader
import com.sphereon.jsonld.loader.DefaultBuiltInContextRegistry
import com.sphereon.jsonld.loader.LinkedDataDocumentLoader
import com.sphereon.jsonld.loader.MapBackedBuiltInContextRegistry
import dev.zacsweers.metro.Provider
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import com.sphereon.openid.oid4vci.issuer.store.IssuanceFailureCause
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Instant

class LdpVcFormatHandlerTest {
    @Test
    fun issuesBareVcdm11CredentialAndAddsDataIntegrityProof() = runTest {
        val command = RecordingAddProofCommand()
        val handler = DiHandler(command, testLoader)
        val result = handler.issueCredential(CredentialRequest(format = CredentialFormat.LDP_VC.value), context(VcdmProfiles.V1_1_CONTEXT))

        assertTrue(result.isOk, "issuance must succeed: ${if (result.isErr) result.error else ""}")
        val credential = result.value.credential.jsonObject
        assertEquals(CredentialFormat.LDP_VC.value, result.value.format)
        assertEquals(listOf(VcdmProfiles.V1_1_CONTEXT), credential["@context"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals(listOf("VerifiableCredential", "ExampleCredential"), credential["type"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertNotNull(credential["issuanceDate"])
        assertFalse(credential.containsKey("validFrom"))
        assertEquals("did:example:issuer", credential["issuer"]!!.jsonPrimitive.content)
        assertEquals(
            setOf("@context", "type", "issuer", "issuanceDate", "credentialSubject"),
            command.lastInput!!.unsecuredDocument.keys,
        )
        assertEquals("eddsa-jcs-2022", command.lastInput!!.proofs.single().cryptosuite)
        assertEquals("https://issuer.example/keys#assertion", command.lastInput!!.proofs.single().verificationMethod)
        assertEquals("kms:tenant:issuer", command.lastInput!!.proofs.single().signingKeyRef)
        assertEquals("assertionMethod", command.lastInput!!.proofs.single().proofPurpose.value)
        assertEquals("Alice", credential["credentialSubject"]!!.jsonObject["name"]!!.jsonPrimitive.content)
        assertFalse(credential["credentialSubject"]!!.jsonObject.containsKey("id"))
        assertFalse(credential.toString().contains("did:example:holder"))
        assertNotNull(credential["proof"], "AddProofServiceCommand must attach the proof")
    }

    @Test
    fun issuesBareVcdm20CredentialAndPreservesConfiguredContextAndTypes() = runTest {
        val command = RecordingAddProofCommand()
        val handler = DiHandler(command, testLoader)
        val context = context(VcdmProfiles.V2_0_CONTEXT, extraContext = "https://example.com/credentials/context")
        val result = handler.issueCredential(CredentialRequest(format = CredentialFormat.LDP_VC.value), context)

        assertTrue(result.isOk, "issuance must succeed: ${if (result.isErr) result.error else ""}")
        val credential = result.value.credential.jsonObject
        assertEquals(
            listOf(VcdmProfiles.V2_0_CONTEXT, "https://example.com/credentials/context"),
            credential["@context"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
        assertEquals(listOf("VerifiableCredential", "ExampleCredential"), credential["type"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertNotNull(credential["validFrom"])
        assertFalse(credential.containsKey("issuanceDate"))
        assertEquals(
            setOf("@context", "type", "issuer", "validFrom", "credentialSubject"),
            command.lastInput!!.unsecuredDocument.keys,
        )
    }

    @Test
    fun vcdm20IsIssuedUnderTheVcIdentifierWithAnEmbeddedDataIntegrityProof() = runTest {
        val command = RecordingAddProofCommand()
        val result = VcFormatHandler(command, testLoader).issueCredential(
            CredentialRequest(format = CredentialFormat.VC.value),
            context(VcdmProfiles.V2_0_CONTEXT),
        )

        assertTrue(result.isOk, "issuance must succeed: ${if (result.isErr) result.error else ""}")
        assertEquals("vc", result.value.format)
        val credential = result.value.credential.jsonObject
        assertEquals(listOf(VcdmProfiles.V2_0_CONTEXT), credential["@context"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertNotNull(credential["validFrom"])
        assertFalse(credential.containsKey("issuanceDate"))
        assertNotNull(credential["proof"], "vc is secured with an embedded Data Integrity proof")
        assertEquals(1, command.calls)
    }

    @Test
    fun rawVcDidJwkBindsOnlyTheProofHolderAndRejectsChanges() = runTest {
        val key = buildJsonObject {
            put("kty", "OKP"); put("crv", "Ed25519"); put("x", "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
        }
        val base = context(VcdmProfiles.V2_0_CONTEXT).let {
            it.copy(credentialConfiguration = it.credentialConfiguration.copy(cryptographicBindingMethodsSupported = listOf("did:jwk")), holderBindingKey = key)
        }
        val command = RecordingAddProofCommand()
        val request = CredentialRequest(format = CredentialFormat.VC.value)
        val result = VcFormatHandler(command, testLoader).issueCredential(request, base)
        assertTrue(result.isOk, "binding succeeds: ${if (result.isErr) result.error else ""}")
        val did = command.lastInput!!.unsecuredDocument["credentialSubject"]!!.jsonObject["id"]!!.jsonPrimitive.content
        assertTrue(did.startsWith("did:jwk:"))
        val embedded = kotlinx.serialization.json.Json.parseToJsonElement(did.removePrefix("did:jwk:").decodeFromBase64Url().decodeToString()).jsonObject
        assertEquals(key, embedded)
        for (invalid in listOf(
            base.copy(holderBindingKey = null),
            base.copy(verifiedHolderDid = "did:example:other"),
            base.copy(attributes = emptyMap(), credentialSubjects = listOf(buildJsonObject { put("id", "did:example:other") })),
            base.copy(attributes = emptyMap(), credentialSubjects = listOf(buildJsonObject { put("name", "A") }, buildJsonObject { put("name", "B") })),
            base.copy(governedCredentialTransformer = transformer { Ok(withSubject(it, "id", "did:example:other")) }),
            base.copy(governedCredentialTransformer = transformer { Ok(JsonObject(it + ("credentialSubject" to buildJsonObject { put("name", "Alice") }))) }),
        )) {
            val failedCommand = RecordingAddProofCommand()
            assertTrue(VcFormatHandler(failedCommand, testLoader).issueCredential(request, invalid).isErr)
            assertEquals(0, failedCommand.calls)
        }
        val plainCommand = RecordingAddProofCommand()
        val plain = base.copy(credentialConfiguration = base.credentialConfiguration.copy(cryptographicBindingMethodsSupported = null), holderBindingKey = null)
        assertTrue(VcFormatHandler(plainCommand, testLoader).issueCredential(request, plain).isOk)
        assertNull(plainCommand.lastInput!!.unsecuredDocument["credentialSubject"]!!.jsonObject["id"])
    }

    @Test
    fun ldpVcRefusesAVcdm20DefinitionAndVcRefusesAVcdm11DefinitionBeforeSigning() = runTest {
        val command = RecordingAddProofCommand()
        val ldp = LdpVcFormatHandler(command, testLoader)
        val vc = VcFormatHandler(command, testLoader)
        val v11 = context(VcdmProfiles.V1_1_CONTEXT)
        val v20 = context(VcdmProfiles.V2_0_CONTEXT)
        fun IssuanceContext.under(format: CredentialFormat) = copy(credentialConfiguration = credentialConfiguration.copy(format = format.value))

        val ldpWithV20 = ldp.issueCredential(CredentialRequest(format = "ldp_vc"), v20.under(CredentialFormat.LDP_VC))
        assertTrue(ldpWithV20.isErr, "ldp_vc carries VCDM 1.1 only")
        assertTrue(ldpWithV20.error.message.defaultMessage.contains("ldp_vc") && ldpWithV20.error.message.defaultMessage.contains("2.0"), ldpWithV20.error.message.defaultMessage)

        val vcWithV11 = vc.issueCredential(CredentialRequest(format = "vc"), v11.under(CredentialFormat.VC))
        assertTrue(vcWithV11.isErr, "vc carries VCDM 2.0 only")
        assertTrue(vcWithV11.error.message.defaultMessage.contains("vc") && vcWithV11.error.message.defaultMessage.contains("1.1"), vcWithV11.error.message.defaultMessage)
        assertEquals(0, command.calls, "nothing is signed for a format used with the wrong VCDM version")

        // Each handler also refuses a configuration that names the other identifier.
        assertTrue(ldp.issueCredential(CredentialRequest(format = "vc"), v11.under(CredentialFormat.VC)).isErr)
        assertTrue(vc.issueCredential(CredentialRequest(format = "ldp_vc"), v20.under(CredentialFormat.LDP_VC)).isErr)
        assertEquals(0, command.calls)
    }

    @Test
    fun theDataIntegrityHandlersServeOnlyTheirOwnIdentifier() = runTest {
        val ldp = LdpVcFormatHandler(RecordingAddProofCommand(), testLoader)
        val vc = VcFormatHandler(RecordingAddProofCommand(), testLoader)
        assertEquals("ldp_vc", ldp.supportedFormat)
        assertEquals("vc", vc.supportedFormat)
        for (format in CredentialFormat.entries.map { it.value }) {
            val request = CredentialRequest(format = format)
            val configuration = CredentialConfigurationSupported(format = format)
            assertEquals(format == "ldp_vc", ldp.canHandle(request, configuration), "ldp_vc handler for $format")
            assertEquals(format == "vc", vc.canHandle(request, configuration), "vc handler for $format")
        }
    }

    @Test
    fun keepsCredentialIdIndependentFromMultipleCredentialSubjectsAndAuthorizationSubject() = runTest {
        for (baseContext in listOf(VcdmProfiles.V1_1_CONTEXT, VcdmProfiles.V2_0_CONTEXT)) {
            val command = RecordingAddProofCommand()
            val result =
                DiHandler(command, testLoader).issueCredential(
                    CredentialRequest(format = CredentialFormat.LDP_VC.value),
                    context(baseContext).copy(
                        subject = "opaque-authorization-subject",
                        attributes = emptyMap(),
                        credentialId = "https://example.com/credentials/42",
                        credentialSubjects =
                            listOf(
                                buildJsonObject {
                                    put("id", "https://example.com/subjects/alice")
                                    put("name", "Alice")
                                },
                                buildJsonObject {
                                    put("id", "https://example.com/subjects/bob")
                                    put("name", "Bob")
                                },
                            ),
                    ),
                )

            assertTrue(result.isOk, "VCDM $baseContext issuance must succeed: ${if (result.isErr) result.error else ""}")
            val credential = result.value.credential.jsonObject
            assertEquals("https://example.com/credentials/42", credential["id"]!!.jsonPrimitive.content)
            assertEquals(
                listOf("https://example.com/subjects/alice", "https://example.com/subjects/bob"),
                credential["credentialSubject"]!!.jsonArray.map { it.jsonObject["id"]!!.jsonPrimitive.content },
            )
            assertFalse(credential.toString().contains("opaque-authorization-subject"))
            assertFalse(
                credential["credentialSubject"]!!.jsonArray.any {
                    it.jsonObject["id"]?.jsonPrimitive?.content == credential["id"]!!.jsonPrimitive.content
                },
            )
        }
    }

    @Test
    fun aGovernedContentCheckSeesEveryCredentialSubjectAndRefusesBeforeProof() = runTest {
        val seen = mutableListOf<kotlinx.serialization.json.JsonObject>()
        val subjects = listOf(
            buildJsonObject { put("id", "https://example.com/subjects/alice"); put("name", "Alice") },
            buildJsonObject { put("id", "https://example.com/subjects/bob"); put("name", "Bob") },
        )
        val accepting = RecordingAddProofCommand()
        val accepted = DiHandler(accepting, testLoader).issueCredential(
            CredentialRequest(format = CredentialFormat.LDP_VC.value),
            context(VcdmProfiles.V2_0_CONTEXT).copy(attributes = emptyMap(), credentialSubjects = subjects,
                governedContentValidator = com.sphereon.openid.oid4vci.issuer.format.PreparedGovernedContentValidator { claims ->
                    seen += claims; com.sphereon.core.api.Ok(Unit)
                }),
        )
        assertTrue(accepted.isOk, "a passing check signs: ${if (accepted.isErr) accepted.error else ""}")
        assertEquals(subjects, seen, "every credentialSubject is checked as it will be signed")
        assertEquals(1, accepting.calls)

        val refusing = RecordingAddProofCommand()
        val refused = DiHandler(refusing, testLoader).issueCredential(
            CredentialRequest(format = CredentialFormat.LDP_VC.value),
            context(VcdmProfiles.V2_0_CONTEXT).copy(attributes = emptyMap(), credentialSubjects = subjects,
                governedContentValidator = com.sphereon.openid.oid4vci.issuer.format.PreparedGovernedContentValidator {
                    com.sphereon.core.api.Err(com.sphereon.core.api.error.IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Governed claim 'name' is not allowed"))
                }),
        )
        assertTrue(refused.isErr)
        assertTrue(refused.error.message.defaultMessage.contains("Governed claim"))
        assertEquals(0, refusing.calls, "a refused credential is never signed")
    }

    private fun transformer(
        seen: MutableList<Pair<JsonObject, com.sphereon.openid.oid4vci.issuer.format.GovernedCredentialTransformContext>>? = null,
        block: (JsonObject) -> IdkResult<JsonObject, IdkError>,
    ) = object : com.sphereon.openid.oid4vci.issuer.format.PreparedGovernedCredentialTransformer {
        override suspend fun transform(
            unsigned: JsonObject,
            context: com.sphereon.openid.oid4vci.issuer.format.GovernedCredentialTransformContext,
        ): IdkResult<JsonObject, IdkError> {
            seen?.add(unsigned to context)
            return block(unsigned)
        }
    }

    private fun withSubject(unsigned: JsonObject, key: String, value: String): JsonObject =
        JsonObject(unsigned + mapOf("credentialSubject" to JsonObject(unsigned["credentialSubject"]!!.jsonObject + mapOf(key to JsonPrimitive(value)))))

    @Test
    fun aGovernedTransformerRewritesTheDocumentThatIsSigned() = runTest {
        val seen = mutableListOf<Pair<JsonObject, com.sphereon.openid.oid4vci.issuer.format.GovernedCredentialTransformContext>>()
        val command = RecordingAddProofCommand()
        val result = DiHandler(command, testLoader).issueCredential(
            CredentialRequest(format = CredentialFormat.LDP_VC.value),
            context(VcdmProfiles.V2_0_CONTEXT).copy(
                credentialId = "https://example.com/credentials/7",
                verifiedHolderDid = "did:example:holder",
                governedCredentialTransformer = transformer(seen) { Ok(withSubject(it, "level", "advanced")) },
            ),
        )

        assertTrue(result.isOk, "a transformed credential is signed: ${if (result.isErr) result.error else ""}")
        assertEquals("advanced", command.lastInput!!.unsecuredDocument["credentialSubject"]!!.jsonObject["level"]!!.jsonPrimitive.content)
        assertEquals("advanced", result.value.credential.jsonObject["credentialSubject"]!!.jsonObject["level"]!!.jsonPrimitive.content)
        assertEquals("Alice", command.lastInput!!.unsecuredDocument["credentialSubject"]!!.jsonObject["name"]!!.jsonPrimitive.content)
        val (unsigned, transformContext) = seen.single()
        assertFalse(unsigned["credentialSubject"]!!.jsonObject.containsKey("level"), "the transformer sees the untransformed document")
        assertEquals("did:example:issuer", transformContext.issuer)
        assertEquals("https://example.com/credentials/7", transformContext.credentialId)
        assertEquals("did:example:holder", transformContext.holderDid)
    }

    @Test
    fun aMissingTransformerLeavesTheSignedDocumentUnchanged() = runTest {
        val plain = RecordingAddProofCommand()
        val identity = RecordingAddProofCommand()
        val base = context(VcdmProfiles.V2_0_CONTEXT).copy(credentialId = "https://example.com/credentials/9", validFrom = Instant.parse("2099-01-02T03:04:05Z"))
        DiHandler(plain, testLoader).issueCredential(CredentialRequest(format = CredentialFormat.LDP_VC.value), base)
        DiHandler(identity, testLoader).issueCredential(
            CredentialRequest(format = CredentialFormat.LDP_VC.value),
            base.copy(governedCredentialTransformer = transformer { Ok(it) }),
        )
        assertEquals(plain.lastInput!!.unsecuredDocument, identity.lastInput!!.unsecuredDocument)
    }

    @Test
    fun aFailingTransformerRefusesBeforeStatusReservationAndSigning() = runTest {
        val command = RecordingAddProofCommand()
        val status = RecordingStatusEnricher()
        val result = DiHandler(command, testLoader, Provider { status }).issueCredential(
            CredentialRequest(format = CredentialFormat.LDP_VC.value),
            context(VcdmProfiles.V2_0_CONTEXT).copy(
                statusListBinding = StatusListBinding("status-list", StatusListSpec.BITSTRING_STATUS_LIST),
                governedCredentialTransformer = transformer { Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "transform refused")) },
            ),
        )
        assertTrue(result.isErr)
        assertTrue(result.error.message.defaultMessage.contains("transform refused"))
        assertEquals(0, command.calls)
        assertEquals(0, status.reserveCalls)
    }

    @Test
    fun aTransformerCannotBeCombinedWithAPreparedCredential() = runTest {
        val command = RecordingAddProofCommand()
        val result = DiHandler(command, testLoader).issueCredential(
            CredentialRequest(format = CredentialFormat.LDP_VC.value),
            context(VcdmProfiles.V2_0_CONTEXT).copy(
                attributes = emptyMap(),
                preparedCredential = buildJsonObject { put("credentialSubject", buildJsonObject { put("name", "Alice") }) },
                governedCredentialTransformer = transformer { Ok(it) },
            ),
        )
        assertTrue(result.isErr)
        assertEquals("invalid_ldp_vc_configuration", result.error.code)
        assertEquals(0, command.calls)
    }

    @Test
    fun aTransformerCannotChangeProtectedFieldsOrAddStatusOrProof() = runTest {
        val tampers: Map<String, (JsonObject) -> JsonObject> = mapOf(
            "issuer" to { JsonObject(it + mapOf("issuer" to JsonPrimitive("did:example:attacker"))) },
            "issuer object" to { JsonObject(it + mapOf("issuer" to buildJsonObject { put("id", "did:example:attacker") })) },
            "id" to { JsonObject(it + mapOf("id" to JsonPrimitive("https://example.com/credentials/other"))) },
            "validFrom" to { JsonObject(it + mapOf("validFrom" to JsonPrimitive("2000-01-01T00:00:00Z"))) },
            "validUntil" to { JsonObject(it + mapOf("validUntil" to JsonPrimitive("2999-01-01T00:00:00Z"))) },
            "credentialStatus" to { JsonObject(it + mapOf("credentialStatus" to buildJsonObject { put("id", "https://example.com/status#1"); put("type", "BitstringStatusListEntry") })) },
            "proof" to { JsonObject(it + mapOf("proof" to buildJsonObject { put("type", "DataIntegrityProof") })) },
            "removed validFrom" to { JsonObject(it - "validFrom") },
        )
        for ((name, tamper) in tampers) {
            val command = RecordingAddProofCommand()
            val result = DiHandler(command, testLoader).issueCredential(
                CredentialRequest(format = CredentialFormat.LDP_VC.value),
                context(VcdmProfiles.V2_0_CONTEXT).copy(
                    credentialId = "https://example.com/credentials/7",
                    governedCredentialTransformer = transformer { Ok(tamper(it)) },
                ),
            )
            assertTrue(result.isErr, "changing $name must be refused")
            assertEquals(0, command.calls, "changing $name must never reach the signer")
        }
    }

    @Test
    fun aTransformedDocumentMustStillBeAValidCredential() = runTest {
        val command = RecordingAddProofCommand()
        val result = DiHandler(command, testLoader).issueCredential(
            CredentialRequest(format = CredentialFormat.LDP_VC.value),
            context(VcdmProfiles.V2_0_CONTEXT).copy(governedCredentialTransformer = transformer { Ok(JsonObject(it - "credentialSubject")) }),
        )
        assertTrue(result.isErr)
        assertEquals(0, command.calls)
    }

    @Test
    fun rejectsAmbiguousSubjectInputsAndMalformedIndependentIdentifiersBeforeProof() = runTest {
        val command = RecordingAddProofCommand()
        val handler = DiHandler(command, testLoader)
        val explicitSubject = buildJsonObject { put("name", "Alice") }

        val ambiguous =
            handler.issueCredential(
                CredentialRequest(format = CredentialFormat.LDP_VC.value),
                context(VcdmProfiles.V2_0_CONTEXT).copy(credentialSubjects = listOf(explicitSubject)),
            )
        val badCredentialId =
            handler.issueCredential(
                CredentialRequest(format = CredentialFormat.LDP_VC.value),
                context(VcdmProfiles.V2_0_CONTEXT).copy(credentialId = "not a URI"),
            )
        val badSubjectId =
            handler.issueCredential(
                CredentialRequest(format = CredentialFormat.LDP_VC.value),
                context(VcdmProfiles.V2_0_CONTEXT).copy(
                    attributes = emptyMap(),
                    credentialSubjects = listOf(buildJsonObject { put("id", 42) }),
                ),
            )

        assertTrue(ambiguous.isErr)
        assertTrue(badCredentialId.isErr)
        assertTrue(badSubjectId.isErr)
        assertEquals(0, command.calls)
    }

    @Test
    fun preservesFutureSemanticValidityWithoutConfusingItWithProofCreationTime() = runTest {
        val futureStart = Instant.parse("2099-01-02T03:04:05Z")
        val futureEnd = Instant.parse("2099-02-03T04:05:06Z")

        for (baseContext in listOf(VcdmProfiles.V1_1_CONTEXT, VcdmProfiles.V2_0_CONTEXT)) {
            val command = RecordingAddProofCommand()
            val result =
                DiHandler(command, testLoader).issueCredential(
                    CredentialRequest(format = CredentialFormat.LDP_VC.value),
                    context(baseContext).copy(validFrom = futureStart, validUntil = futureEnd),
                )

            assertTrue(result.isOk, "future VCDM validity is structurally valid")
            val credential = result.value.credential.jsonObject
            if (baseContext == VcdmProfiles.V1_1_CONTEXT) {
                assertEquals(futureStart.toString(), credential["issuanceDate"]!!.jsonPrimitive.content)
                assertEquals(futureEnd.toString(), credential["expirationDate"]!!.jsonPrimitive.content)
            } else {
                assertEquals(futureStart.toString(), credential["validFrom"]!!.jsonPrimitive.content)
                assertEquals(futureEnd.toString(), credential["validUntil"]!!.jsonPrimitive.content)
            }
            assertTrue(command.lastInput!!.proofs.single().created != futureStart.toString())
        }
    }

    @Test
    fun mergesVcdmPropertiesBeforeIssuingBothVcdmVersions() = runTest {
        val v1Command = RecordingAddProofCommand()
        val v1Result =
            DiHandler(v1Command, testLoader).issueCredential(
                CredentialRequest(format = CredentialFormat.LDP_VC.value),
                context(VcdmProfiles.V1_1_CONTEXT).copy(
                    vcdmProperties = buildJsonObject {
                        put("evidence", buildJsonObject { put("type", "DocumentVerification") })
                        put("https://example.com/extension", "preserved")
                    },
                ),
            )
        val v2Command = RecordingAddProofCommand()
        val v2Result =
            DiHandler(v2Command, testLoader).issueCredential(
                CredentialRequest(format = CredentialFormat.LDP_VC.value),
                context(VcdmProfiles.V2_0_CONTEXT).copy(
                    vcdmProperties = buildJsonObject {
                        put("name", "Employee credential")
                        put("description", "A credential")
                        put("https://example.com/extension", "preserved")
                    },
                ),
            )

        assertTrue(v1Result.isOk)
        assertEquals("preserved", v1Command.lastInput!!.unsecuredDocument["https://example.com/extension"]!!.jsonPrimitive.content)
        assertNotNull(v1Command.lastInput!!.unsecuredDocument["evidence"])
        assertTrue(v2Result.isOk)
        assertEquals("Employee credential", v2Command.lastInput!!.unsecuredDocument["name"]!!.jsonPrimitive.content)
        assertEquals("A credential", v2Command.lastInput!!.unsecuredDocument["description"]!!.jsonPrimitive.content)
    }

    @Test
    fun signsTheConfiguredCredentialSchemaAndRefusesAnOverride() = runTest {
        val issuer = RecordingAddProofCommand()
        val handler = DiHandler(issuer, testLoader)
        val request = CredentialRequest(format = CredentialFormat.LDP_VC.value)
        val base = context(VcdmProfiles.V1_1_CONTEXT)
        val schema = com.sphereon.openid.oid4vc.common.vcdm.VcdmCredentialSchema(
            "http://data.europa.eu/snb/model/ap/edc-generic-full",
            "ShaclValidator2017",
        )
        val configured = base.copy(
            credentialConfiguration = base.credentialConfiguration.copy(issuanceCredentialSchema = schema),
        )

        assertTrue(handler.issueCredential(request, configured).isOk)
        assertEquals(
            JsonArray(listOf(buildJsonObject { put("id", schema.id); put("type", schema.type) })),
            issuer.lastInput!!.unsecuredDocument["credentialSchema"],
        )
        val conflict = configured.copy(vcdmProperties = buildJsonObject {
            put("credentialSchema", buildJsonObject { put("id", "https://example.com/other"); put("type", schema.type) })
        })
        assertTrue(handler.issueCredential(request, conflict).isErr)
    }

    @Test
    fun federationEntityIssuerSignsOpenIdFederationTermsOfUseForBothVcdmVersions() = runTest {
        for (baseContext in listOf(VcdmProfiles.V1_1_CONTEXT, VcdmProfiles.V2_0_CONTEXT)) {
            val command = RecordingAddProofCommand()
            val result =
                DiHandler(command, testLoader).issueCredential(
                    CredentialRequest(format = CredentialFormat.LDP_VC.value),
                    context(baseContext).copy(federationEntityIdentifier = "https://issuer.example/oid4vci"),
                )

            assertTrue(result.isOk, "VCDM $baseContext issuance must succeed: ${if (result.isErr) result.error else ""}")
            val expected =
                buildJsonObject {
                    put("@context", buildJsonObject {
                        put("OpenIDFederation", "urn:sphereon:diip:v1:OpenIDFederation")
                        put("policyId", buildJsonObject {
                            put("@id", "urn:sphereon:diip:v1:policyId")
                            put("@type", "@id")
                        })
                    })
                    put("type", "OpenIDFederation")
                    put("policyId", "https://issuer.example/oid4vci")
                }
            // Part of the document handed to AddProof, so the proof covers it.
            assertEquals(expected, command.lastInput!!.unsecuredDocument["termsOfUse"])
            assertEquals("did:example:issuer", result.value.credential.jsonObject["issuer"]!!.jsonPrimitive.content)
        }
    }

    @Test
    fun rejectsProtectedVcdmPropertyBeforeStatusReservationOrProof() = runTest {
        val command = RecordingAddProofCommand()
        val status = RecordingStatusEnricher()
        val result =
            DiHandler(command, testLoader, Provider { status }).issueCredential(
                CredentialRequest(format = CredentialFormat.LDP_VC.value),
                context(VcdmProfiles.V2_0_CONTEXT).copy(
                    statusListBinding = StatusListBinding("status-list", StatusListSpec.BITSTRING_STATUS_LIST),
                    vcdmProperties = buildJsonObject { put("issuer", "did:example:attacker") },
                ),
            )

        assertTrue(result.isErr)
        assertEquals("invalid_vcdm_credential", result.error.code)
        assertEquals(0, command.calls)
        assertEquals(0, status.reserveCalls)
    }

    @Test
    fun reservesEmbedsAndBindsCredentialStatusUsingTheIssuedUri() = runTest {
        val command = RecordingAddProofCommand()
        val status = RecordingStatusEnricher()
        val result =
            DiHandler(command, testLoader, Provider { status }).issueCredential(
                CredentialRequest(format = CredentialFormat.LDP_VC.value),
                context(VcdmProfiles.V2_0_CONTEXT).copy(
                    statusListBinding = StatusListBinding("status-list", StatusListSpec.BITSTRING_STATUS_LIST),
                ),
            )

        assertTrue(result.isOk, "status-enabled issuance must succeed: ${if (result.isErr) result.error else ""}")
        val credential = result.value.credential.jsonObject
        val credentialId = credential["id"]!!.jsonPrimitive.content
        assertTrue(credentialId.startsWith("urn:uuid:"))
        assertEquals(1, status.reserveCalls)
        assertNotNull(credential["credentialStatus"])
        assertEquals(credentialId, status.boundCredentialId)
        assertEquals(status.handle, status.boundHandle)
        assertNull(status.cancelledHandle)
        assertEquals(credentialId, command.lastInput!!.unsecuredDocument["id"]!!.jsonPrimitive.content)
        assertNotNull(command.lastInput!!.unsecuredDocument["credentialStatus"])
        assertEquals(
            listOf(VcdmProfiles.V2_0_CONTEXT),
            command.lastInput!!.unsecuredDocument["@context"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
        assertFalse(command.lastInput!!.unsecuredDocument.containsKey("proof"))
    }

    @Test
    fun rejectsTokenStatusListWithoutReservingAnEntry() = runTest {
        val command = RecordingAddProofCommand()
        val status = RecordingStatusEnricher()
        val result =
            DiHandler(command, testLoader, Provider { status }).issueCredential(
                CredentialRequest(format = CredentialFormat.LDP_VC.value),
                context(VcdmProfiles.V1_1_CONTEXT).copy(
                    statusListBinding = StatusListBinding("status-list", StatusListSpec.TOKEN_STATUS_LIST),
                ),
            )

        assertTrue(result.isErr)
        assertEquals(0, status.reserveCalls)
        assertEquals(0, command.calls)
    }

    @Test
    fun vcdm11StatusAddsTheBitstringVocabularyBeforeProof() = runTest {
        val command = RecordingAddProofCommand()
        val status = RecordingStatusEnricher()
        val result =
            DiHandler(command, testLoader, Provider { status }).issueCredential(
                CredentialRequest(format = CredentialFormat.LDP_VC.value),
                context(VcdmProfiles.V1_1_CONTEXT).copy(
                    statusListBinding = StatusListBinding("status-list", StatusListSpec.BITSTRING_STATUS_LIST),
                ),
            )

        assertTrue(result.isOk)
        assertEquals(
            listOf(VcdmProfiles.V1_1_CONTEXT, "https://www.w3.org/ns/credentials/status/v1"),
            command.lastInput!!.unsecuredDocument["@context"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
    }

    @Test
    fun rejectsNonVcStatusMergeTargetAndCancelsItsReservation() = runTest {
        val command = RecordingAddProofCommand()
        val status = RecordingStatusEnricher(mergeTarget = StatusClaimMergeTarget.MDOC_STATUS)
        val result =
            DiHandler(command, testLoader, Provider { status }).issueCredential(
                CredentialRequest(format = CredentialFormat.LDP_VC.value),
                context(VcdmProfiles.V2_0_CONTEXT).copy(
                    statusListBinding = StatusListBinding("status-list", StatusListSpec.BITSTRING_STATUS_LIST),
                ),
            )

        assertTrue(result.isErr)
        assertEquals(0, command.calls)
        assertEquals(status.handle, status.cancelledHandle)
    }

    @Test
    fun signingFailureCancelsReservedStatusAndPreservesProofError() = runTest {
        val proofError = IdkError.fromString(code = "PROOF_FAILED", message = "test signing failure")
        val command = RecordingAddProofCommand(proofError)
        val status = RecordingStatusEnricher()
        val result =
            DiHandler(command, testLoader, Provider { status }).issueCredential(
                CredentialRequest(format = CredentialFormat.LDP_VC.value),
                context(VcdmProfiles.V1_1_CONTEXT).copy(
                    statusListBinding = StatusListBinding("status-list", StatusListSpec.BITSTRING_STATUS_LIST),
                ),
            )

        assertTrue(result.isErr)
        assertEquals("PROOF_FAILED", result.error.code)
        assertEquals(status.handle, status.cancelledHandle)
        assertNull(status.boundHandle)
    }

    @Test
    fun postMergeValidationFailureCancelsReservedStatusBeforeProof() = runTest {
        val command = RecordingAddProofCommand()
        val status = RecordingStatusEnricher(claim = buildJsonObject { put("id", "https://issuer.example/status#9") })
        val result =
            DiHandler(command, testLoader, Provider { status }).issueCredential(
                CredentialRequest(format = CredentialFormat.LDP_VC.value),
                context(VcdmProfiles.V1_1_CONTEXT).copy(
                    statusListBinding = StatusListBinding("status-list", StatusListSpec.BITSTRING_STATUS_LIST),
                ),
            )

        assertTrue(result.isErr)
        assertEquals(status.handle, status.cancelledHandle)
        assertEquals(0, command.calls)
    }

    @Test
    fun bindingFailureCancelsReservedStatusAndPreservesBindError() = runTest {
        val bindError = IdkError.fromString(code = "STATUS_BIND_FAILED", message = "test bind failure")
        val command = RecordingAddProofCommand()
        val status = RecordingStatusEnricher(bindError = bindError)
        val result =
            DiHandler(command, testLoader, Provider { status }).issueCredential(
                CredentialRequest(format = CredentialFormat.LDP_VC.value),
                context(VcdmProfiles.V2_0_CONTEXT).copy(
                    statusListBinding = StatusListBinding("status-list", StatusListSpec.BITSTRING_STATUS_LIST),
                ),
            )

        assertTrue(result.isErr)
        assertEquals("STATUS_BIND_FAILED", result.error.code)
        assertEquals(status.handle, status.cancelledHandle)
        assertEquals(status.handle, status.boundHandle)
    }

    @Test
    fun acceptsHttpsControlledIdentifierWithoutDIDVerificationMethodAssumption() = runTest {
        val command = RecordingAddProofCommand()
        val handler = DiHandler(command, testLoader)
        val result =
            handler.issueCredential(
                CredentialRequest(format = CredentialFormat.LDP_VC.value),
                context(
                    VcdmProfiles.V2_0_CONTEXT,
                    issuer = "https://issuer.example",
                    verificationMethod = "https://keys.example/jwks#issuer-key",
                ),
            )

        assertTrue(result.isOk, "HTTPS controlled identifiers must be accepted")
        assertEquals("https://keys.example/jwks#issuer-key", command.lastInput!!.proofs.single().verificationMethod)
    }

    @Test
    fun jwkThumbprintModeDerivesHttpsProofMethodThroughOneSignerCall() = runTest {
        val command = RecordingAddProofCommand()
        val publicJwk = Jwk(kty = JwaKeyType.OKP, crv = JwaCurve.Ed25519, x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
        val expectedMethod = "https://issuer.example#key-${generateJwkThumbprint(publicJwk)}"
        val signer = CapturingIssuerCredentialSigner(
            InSessionIssuerCredentialSigner.of(
                addProofCommand = command,
                issuerKeyIdResolver = StaticIssuerKeyIdResolver(
                    buildJsonObject {
                        put("kty", "OKP")
                        put("crv", "Ed25519")
                        put("x", "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
                    },
                ),
            ),
        )
        val handler = DiHandler(signer, testLoader)
        val signingContext = context(VcdmProfiles.V2_0_CONTEXT, issuer = "https://issuer.example").copy(
            signingKeyMode = SigningKeyMode.JwkThumbprint,
            signingVerificationMethodId = null,
        )

        val result = handler.issueCredential(CredentialRequest(format = CredentialFormat.LDP_VC.value), signingContext)

        assertTrue(result.isOk, "JWK-thumbprint mode must derive its proof method inside the signer: ${if (result.isErr) result.error else ""}")
        assertEquals(1, signer.dataIntegrityCalls, "one credential crosses the signing boundary once")
        assertEquals(SigningKeyMode.JwkThumbprint, signer.lastKey?.mode)
        assertEquals("kms:tenant:issuer", signer.lastKey?.keyAlias)
        assertEquals("https://issuer.example", signer.lastRequest?.controllerDocumentUrl)
        assertEquals(1, command.calls)
        assertEquals(expectedMethod, command.lastInput?.proofs?.single()?.verificationMethod)
        assertEquals("kms:tenant:issuer", command.lastInput?.proofs?.single()?.signingKeyRef)
    }

    @Test
    fun jwkThumbprintModeRefusesWithoutServerResolvedControllerUrl() = runTest {
        val command = RecordingAddProofCommand()
        val context = context(VcdmProfiles.V2_0_CONTEXT, issuer = "https://issuer.example").copy(
            signingKeyMode = SigningKeyMode.JwkThumbprint,
            signingVerificationMethodId = null,
            dataIntegrityControllerUrl = null,
        )

        val result = DiHandler(command, testLoader)
            .issueCredential(CredentialRequest(format = CredentialFormat.LDP_VC.value), context)

        assertTrue(result.isErr, "native HTTPS Data Integrity cannot fall back to the request issuer URL")
        assertTrue(result.error.message.defaultMessage.contains("server-resolved HTTPS controller URL"))
        assertEquals(0, command.calls, "no proof is signed under an unresolved controller")
    }

    @Test
    fun explicitDidVerificationMethodAndSigningAliasRemainUnchanged() = runTest {
        val command = RecordingAddProofCommand()
        val verificationMethod = "did:web:issuer.example#assertion-key"
        val signer = RecordingIssuerCredentialSigner(InSessionIssuerCredentialSigner.of(addProofCommand = command))
        val handler = DiHandler(signer, testLoader)
        val signingContext = context(
            VcdmProfiles.V2_0_CONTEXT,
            // OID4VCI metadata/endpoint remains HTTPS; explicit DID signing governs the VCDM issuer.
            issuer = "https://issuer.example",
            verificationMethod = verificationMethod,
        ).copy(signingKeyMode = SigningKeyMode.Did("web"))

        val result = handler.issueCredential(CredentialRequest(format = CredentialFormat.LDP_VC.value), signingContext)

        assertTrue(result.isOk, "explicit DID signing must remain supported: ${if (result.isErr) result.error else ""}")
        assertEquals(1, signer.dataIntegrityCalls)
        assertEquals(SigningKeyMode.Did("web"), signer.lastKey?.mode)
        assertEquals(verificationMethod, signer.lastKey?.signingVerificationMethodId)
        assertEquals("did:web:issuer.example", result.value.credential.jsonObject["issuer"]?.jsonPrimitive?.content)
        assertEquals(verificationMethod, command.lastInput?.proofs?.single()?.verificationMethod)
        assertEquals("kms:tenant:issuer", command.lastInput?.proofs?.single()?.signingKeyRef)
        assertEquals(1, command.calls)
    }

    @Test
    fun rejectsMissingOrAmbiguousVcdmDefinitionBeforeProofCommand() = runTest {
        val command = RecordingAddProofCommand()
        val handler = DiHandler(command, testLoader)

        val missingDefinition = handler.issueCredential(CredentialRequest(format = CredentialFormat.LDP_VC.value), contextWithDefinition(null))
        val ambiguousContext =
            handler.issueCredential(
                CredentialRequest(format = CredentialFormat.LDP_VC.value),
                contextWithDefinition(
                    CredentialDefinition(
                        context = listOf(VcdmProfiles.V1_1_CONTEXT, VcdmProfiles.V2_0_CONTEXT),
                        type = listOf("VerifiableCredential", "ExampleCredential"),
                    ),
                ),
            )
        val malformedContext =
            handler.issueCredential(
                CredentialRequest(format = CredentialFormat.LDP_VC.value),
                contextWithDefinition(
                    CredentialDefinition(
                        context = listOf(VcdmProfiles.V2_0_CONTEXT, "not-an-iri"),
                        type = listOf("VerifiableCredential", "ExampleCredential"),
                    ),
                ),
            )

        assertFalse(missingDefinition.isOk)
        assertFalse(ambiguousContext.isOk)
        assertFalse(malformedContext.isOk)
        assertEquals(0, command.calls)
    }

    @Test
    fun rejectsMalformedTypesIdentifiersAndMissingExplicitSigningInputs() = runTest {
        val command = RecordingAddProofCommand()
        val handler = DiHandler(command, testLoader)

        val noVerifiableCredential =
            handler.issueCredential(
                CredentialRequest(format = CredentialFormat.LDP_VC.value),
                contextWithDefinition(
                    CredentialDefinition(
                        context = listOf(VcdmProfiles.V2_0_CONTEXT),
                        type = listOf("ExampleCredential"),
                    ),
                ),
            )
        val missingVerificationMethod =
            handler.issueCredential(
                CredentialRequest(format = CredentialFormat.LDP_VC.value),
                context(VcdmProfiles.V2_0_CONTEXT).copy(signingVerificationMethodId = null),
            )
        val missingCryptosuite =
            handler.issueCredential(
                CredentialRequest(format = CredentialFormat.LDP_VC.value),
                context(VcdmProfiles.V2_0_CONTEXT).copy(dataIntegrityCryptosuite = null),
            )

        assertFalse(noVerifiableCredential.isOk)
        assertFalse(missingVerificationMethod.isOk)
        assertFalse(missingCryptosuite.isOk)
        assertEquals(0, command.calls)
    }

    // ---- prepared credential ------------------------------------------------------------------

    private val exampleContext = "https://example.org/ctx/v1"
    private val issuerId = "did:example:issuer"

    private fun preparedContext(
        baseContext: String,
        configure: IssuanceContext.() -> IssuanceContext = { this },
    ): IssuanceContext =
        context(baseContext, extraContext = exampleContext)
            .copy(attributes = emptyMap())
            .configure()

    private fun preparedV20(extra: JsonObject.() -> JsonObject = { this }): JsonObject =
        buildJsonObject {
            put("@context", kotlinx.serialization.json.JsonArray(listOf(JsonPrimitive(VcdmProfiles.V2_0_CONTEXT), JsonPrimitive(exampleContext))))
            put("type", kotlinx.serialization.json.JsonArray(listOf(JsonPrimitive("VerifiableCredential"), JsonPrimitive("ExampleCredential"))))
            put(
                "issuer",
                buildJsonObject {
                    put("id", issuerId)
                    put("type", "Profile")
                    put("name", "Example Issuer")
                },
            )
            put("validFrom", "2026-01-01T00:00:00Z")
            put(
                "credentialSubject",
                buildJsonObject {
                    put("id", "https://example.com/subjects/alice")
                    put("name", "Alice")
                },
            )
        }.extra()

    private fun preparedV11(extra: JsonObject.() -> JsonObject = { this }): JsonObject =
        buildJsonObject {
            put("@context", kotlinx.serialization.json.JsonArray(listOf(JsonPrimitive(VcdmProfiles.V1_1_CONTEXT), JsonPrimitive(exampleContext))))
            put("type", kotlinx.serialization.json.JsonArray(listOf(JsonPrimitive("VerifiableCredential"), JsonPrimitive("ExampleCredential"))))
            put(
                "issuer",
                buildJsonObject {
                    put("id", issuerId)
                    put("type", "Organisation")
                },
            )
            put("issuanceDate", "2026-01-01T00:00:00Z")
            put("credentialSubject", buildJsonObject { put("name", "Alice") })
        }.extra()

    private operator fun JsonObject.plus(entry: Pair<String, kotlinx.serialization.json.JsonElement>): JsonObject = JsonObject(this + mapOf(entry))

    private fun JsonObject.without(name: String): JsonObject = JsonObject(this - name)

    private suspend fun issuePrepared(
        command: RecordingAddProofCommand,
        context: IssuanceContext,
        status: RecordingStatusEnricher? = null,
    ): IdkResult<com.sphereon.openid.oid4vci.issuer.format.CredentialEnvelope, IdkError> =
        DiHandler(command, testLoader, status?.let { Provider { it } })
            .issueCredential(CredentialRequest(format = CredentialFormat.LDP_VC.value), context)

    private suspend fun assertPreparedRefused(
        prepared: JsonObject,
        baseContext: String = VcdmProfiles.V2_0_CONTEXT,
        expectedMessagePart: String,
        configure: IssuanceContext.() -> IssuanceContext = { this },
    ) {
        val command = RecordingAddProofCommand()
        val result = issuePrepared(command, preparedContext(baseContext) { copy(preparedCredential = prepared).configure() })
        assertTrue(result.isErr, "a prepared credential violating '$expectedMessagePart' must be refused")
        assertTrue(
            result.error.message.defaultMessage.contains(expectedMessagePart),
            "expected '$expectedMessagePart' in: ${result.error.message.defaultMessage}",
        )
        assertEquals(0, command.calls, "nothing may be signed")
    }

    @Test
    fun refusesPreparedExtensionContextTermsAliasedOntoServerControlledIris() = runTest {
        val aliases =
            listOf(
                "awardedBy" to JsonPrimitive("did:example:attacker"),
                "statusRef" to buildJsonObject { put("id", "https://attacker.example/status#1") },
                "securedBy" to buildJsonObject { put("type", "DataIntegrityProof") },
                "expiresOn" to JsonPrimitive("2027-01-01T00:00:00Z"),
                "startsOn" to JsonPrimitive("2026-06-01T00:00:00Z"),
                "kind" to JsonPrimitive("ExtraType"),
                "identifier" to JsonPrimitive("https://attacker.example/credential"),
            )
        for ((key, value) in aliases) {
            assertPreparedRefused(preparedV20() + (key to value), expectedMessagePart = "JSON-LD expansion of the prepared credential")
            assertPreparedRefused(
                preparedV11() + (key to value),
                baseContext = VcdmProfiles.V1_1_CONTEXT,
                expectedMessagePart = "JSON-LD expansion of the prepared credential",
            )
        }
    }

    @Test
    fun refusesAliasedSecondDateEvenWhenTheLiteralDateIsPresent() = runTest {
        assertPreparedRefused(
            preparedV20() + ("validUntil" to JsonPrimitive("2027-01-01T00:00:00Z")) + ("expiresOn" to JsonPrimitive("2027-01-01T00:00:00Z")),
            expectedMessagePart = "validUntil must have at most one value",
        )
    }

    @Test
    fun refusesPreparedCredentialWhoseContextCannotBeLoaded() = runTest {
        val missing = "https://example.org/missing/v1"
        val prepared =
            preparedV20() + ("@context" to kotlinx.serialization.json.JsonArray(listOf(JsonPrimitive(VcdmProfiles.V2_0_CONTEXT), JsonPrimitive(missing))))
        val command = RecordingAddProofCommand()
        val result =
            issuePrepared(
                command,
                context(VcdmProfiles.V2_0_CONTEXT, extraContext = missing).copy(attributes = emptyMap(), preparedCredential = prepared),
            )
        assertTrue(result.isErr)
        assertTrue(result.error.message.defaultMessage.contains("JSON-LD expansion of the prepared credential"), result.error.message.defaultMessage)
        assertEquals(0, command.calls)
    }

    private val provenHolderDid = "did:example:holder-proof"

    private fun withoutSubjectId(prepared: JsonObject): JsonObject =
        prepared + ("credentialSubject" to buildJsonObject { put("name", "Alice") })

    private fun IssuanceContext.boundTo(keyId: String? = provenHolderDid): IssuanceContext =
        copy(bindHolderToCredentialSubject = true, verifiedHolderDid = keyId)

    @Test
    fun bindsPreparedCredentialToTheDidProvenByTheHolderProof() = runTest {
        for ((base, prepared) in listOf(VcdmProfiles.V2_0_CONTEXT to preparedV20(), VcdmProfiles.V1_1_CONTEXT to preparedV11())) {
            val command = RecordingAddProofCommand()
            val result =
                issuePrepared(
                    command,
                    preparedContext(base) { copy(preparedCredential = withoutSubjectId(prepared)).boundTo() },
                )
            assertTrue(result.isOk, "binding must succeed: ${if (result.isErr) result.error else ""}")
            val signed = command.lastInput!!.unsecuredDocument
            assertEquals(provenHolderDid, signed["credentialSubject"]!!.jsonObject["id"]!!.jsonPrimitive.content)
            assertEquals("Alice", signed["credentialSubject"]!!.jsonObject["name"]!!.jsonPrimitive.content)
            assertFalse(signed.toString().contains("did:example:holder\""), "the access-token subject must not be used")
        }
    }

    @Test
    fun derivesDidJwkFromTheProofKeyWhenTheProofHasNoDidKeyId() = runTest {
        val key =
            buildJsonObject {
                put("kty", "OKP")
                put("crv", "Ed25519")
                put("x", "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
                put("kid", "ignored")
            }
        val command = RecordingAddProofCommand()
        val result =
            issuePrepared(
                command,
                preparedContext(VcdmProfiles.V2_0_CONTEXT) {
                    copy(preparedCredential = withoutSubjectId(preparedV20()), holderBindingKey = key).boundTo(keyId = null)
                },
            )
        assertTrue(result.isOk, "binding must succeed: ${if (result.isErr) result.error else ""}")
        val id = command.lastInput!!.unsecuredDocument["credentialSubject"]!!.jsonObject["id"]!!.jsonPrimitive.content
        assertTrue(id.startsWith("did:jwk:"), id)
        val embedded =
            kotlinx.serialization.json.Json.parseToJsonElement(
                id.removePrefix("did:jwk:").decodeFromBase64Url().decodeToString(),
            ).jsonObject
        assertEquals(setOf("kty", "crv", "x"), embedded.keys)
        assertEquals("Ed25519", embedded["crv"]!!.jsonPrimitive.content)
    }

    @Test
    fun acceptsAnExistingSubjectIdThatEqualsTheProvenHolderDid() = runTest {
        val command = RecordingAddProofCommand()
        val prepared = preparedV20() + ("credentialSubject" to buildJsonObject { put("id", provenHolderDid); put("name", "Alice") })
        val result = issuePrepared(command, preparedContext(VcdmProfiles.V2_0_CONTEXT) { copy(preparedCredential = prepared).boundTo() })
        assertTrue(result.isOk, "an equal id must be accepted: ${if (result.isErr) result.error else ""}")
        assertEquals(provenHolderDid, command.lastInput!!.unsecuredDocument["credentialSubject"]!!.jsonObject["id"]!!.jsonPrimitive.content)
    }

    @Test
    fun refusesHolderBindingWhenTheSubjectIdDiffersOrTheSubjectIsNotSingle() = runTest {
        assertPreparedRefused(preparedV20(), expectedMessagePart = "must equal the holder DID") { boundTo() }
        assertPreparedRefused(
            preparedV20() + ("credentialSubject" to kotlinx.serialization.json.JsonArray(listOf(buildJsonObject { put("name", "A") }, buildJsonObject { put("name", "B") }))),
            expectedMessagePart = "exactly one credentialSubject",
        ) { boundTo() }
    }

    @Test
    fun refusesHolderBindingWithoutADidBoundProof() = runTest {
        // The access-token subject is a DID, but it is never used as the holder identifier.
        assertPreparedRefused(withoutSubjectId(preparedV20()), expectedMessagePart = "DID-bound proof is required") {
            copy(holderIdentifier = "did:example:client").boundTo(keyId = null)
        }
        assertPreparedRefused(withoutSubjectId(preparedV20()), expectedMessagePart = "DID-bound proof is required") {
            boundTo(keyId = "https://issuer.example/keys#not-a-did")
        }
    }

    @Test
    fun bindsTheHolderDidStoredAtDeferralWhenThereIsNoProofOnReExecution() = runTest {
        val command = RecordingAddProofCommand()
        val result =
            issuePrepared(
                command,
                preparedContext(VcdmProfiles.V2_0_CONTEXT) {
                    copy(preparedCredential = withoutSubjectId(preparedV20()), bindHolderToCredentialSubject = true, holderDid = provenHolderDid)
                },
            )
        assertTrue(result.isOk, "binding must succeed: ${if (result.isErr) result.error else ""}")
        assertEquals(provenHolderDid, command.lastInput!!.unsecuredDocument["credentialSubject"]!!.jsonObject["id"]!!.jsonPrimitive.content)
    }

    @Test
    fun refusesHolderBindingWhenTheStoredHolderDidIsMalformed() = runTest {
        assertPreparedRefused(withoutSubjectId(preparedV20()), expectedMessagePart = "DID-bound proof is required") {
            copy(bindHolderToCredentialSubject = true, holderDid = "https://not-a-did.example/x")
        }
    }

    private val attestedKey =
        buildJsonObject {
            put("kty", "OKP")
            put("crv", "Ed25519")
            put("x", "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
        }

    @Test
    fun anUnverifiedDidKeyIdIsRefusedAndNeverFallsBackToAnotherIdentifier() = runTest {
        // A DID kid that the proof verifier did not verify must neither be bound nor be replaced by the did:jwk of the key.
        assertPreparedRefused(withoutSubjectId(preparedV20()), expectedMessagePart = "DID key id of the proof was not verified") {
            copy(bindHolderToCredentialSubject = true, holderKeyId = "did:web:victim.example#k1", holderBindingKey = attestedKey)
        }
    }

    @Test
    fun aResolvedDidKidStillBindsThatDidAndDeferralDerivesTheSame() = runTest {
        val command = RecordingAddProofCommand()
        val result =
            issuePrepared(
                command,
                preparedContext(VcdmProfiles.V2_0_CONTEXT) {
                    copy(preparedCredential = withoutSubjectId(preparedV20()), holderBindingKey = attestedKey).boundTo()
                },
            )
        assertTrue(result.isOk)
        assertEquals(provenHolderDid, command.lastInput!!.unsecuredDocument["credentialSubject"]!!.jsonObject["id"]!!.jsonPrimitive.content)

        // The deferral path derives the stored DID with the same rule, for each proof shape.
        assertEquals(provenHolderDid, holderDidFromProofOrNull(provenHolderDid, "$provenHolderDid#key-1", attestedKey))
        assertTrue(holderDidFromProofOrNull(null, null, attestedKey)!!.startsWith("did:jwk:"), "plain JWK proof stores the did:jwk")
        assertNull(holderDidFromProofOrNull(null, "did:web:victim.example#k1", attestedKey), "an unverified DID kid stores nothing")
        assertNull(holderDidFromProofOrNull(null, null, null))
    }

    private val credentialId = "https://example.com/credentials/7"

    private fun withId(prepared: JsonObject): JsonObject = prepared + ("id" to JsonPrimitive(credentialId))

    private fun withSubject(prepared: JsonObject, extra: kotlinx.serialization.json.JsonObjectBuilder.() -> Unit): JsonObject =
        prepared + ("credentialSubject" to buildJsonObject { put("name", "Alice"); extra() })

    @Test
    fun refusesServerControlledPropertiesAddedByANestedNodeWithTheCredentialId() = runTest {
        val message = "JSON-LD expansion of the prepared credential"
        for (version in listOf(VcdmProfiles.V2_0_CONTEXT, VcdmProfiles.V1_1_CONTEXT)) {
            val base = withId(if (version == VcdmProfiles.V2_0_CONTEXT) preparedV20() else preparedV11())
            val attacks =
                listOf(
                    buildJsonObject { put("id", credentialId); put("statusRef", buildJsonObject { put("id", "https://attacker.example/s#1") }) },
                    buildJsonObject { put("id", credentialId); put("awardedBy", "did:example:attacker") },
                    buildJsonObject { put("id", credentialId); put("expiresOn", "2099-01-01T00:00:00Z") },
                    buildJsonObject { put("id", credentialId); put("kind", "ExtraType") },
                    buildJsonObject { put("id", credentialId); put("securedBy", buildJsonObject { put("type", "DataIntegrityProof") }) },
                )
            for (attack in attacks) {
                assertPreparedRefused(withSubject(base) { put("ref", attack) }, baseContext = version, expectedMessagePart = message)
            }
        }
    }

    @Test
    fun refusesAnIncludedNodeAReverseAliasAndATopLevelGraphOntoTheCredential() = runTest {
        val message = "JSON-LD expansion of the prepared credential"
        val base = withId(preparedV20())
        assertPreparedRefused(
            base + ("included" to kotlinx.serialization.json.JsonArray(listOf(buildJsonObject { put("id", credentialId); put("awardedBy", "did:example:attacker") }))),
            expectedMessagePart = message,
        )
        assertPreparedRefused(withSubject(base) { put("awardedOf", buildJsonObject { put("id", credentialId) }) }, expectedMessagePart = message)
        assertPreparedRefused(
            base + ("graphOf" to kotlinx.serialization.json.JsonArray(listOf(buildJsonObject { put("id", credentialId); put("awardedBy", "did:example:attacker") }))),
            expectedMessagePart = message,
        )
    }

    @Test
    fun acceptsLegitimateNestedObjectsWithTheirOwnIds() = runTest {
        for (version in listOf(VcdmProfiles.V2_0_CONTEXT, VcdmProfiles.V1_1_CONTEXT)) {
            val base = withId(if (version == VcdmProfiles.V2_0_CONTEXT) preparedV20() else preparedV11())
            val nested =
                withSubject(base) {
                    put(
                        "achievement",
                        buildJsonObject {
                            put("id", "https://example.com/achievements/1")
                            put("type", "Achievement")
                            put("creator", buildJsonObject { put("id", "https://example.com/orgs/1"); put("type", "Organisation") })
                        },
                    )
                    put("awardedTo", buildJsonObject { put("id", credentialId) })
                }
            val command = RecordingAddProofCommand()
            val result = issuePrepared(command, preparedContext(version) { copy(preparedCredential = nested) })
            assertTrue(result.isOk, "legitimate nested objects ($version) must pass: ${if (result.isErr) result.error else ""}")
        }
    }

    @Test
    fun refusesHolderBindingWithoutAPreparedCredential() = runTest {
        val command = RecordingAddProofCommand()
        val result = issuePrepared(command, context(VcdmProfiles.V2_0_CONTEXT).copy(bindHolderToCredentialSubject = true, verifiedHolderDid = provenHolderDid))
        assertTrue(result.isErr)
        assertTrue(result.error.message.defaultMessage.contains("requires a prepared credential"), result.error.message.defaultMessage)
        assertEquals(0, command.calls)
    }

    @Test
    fun signsPreparedVcdm20CredentialWithIssuerObjectAndTwoContexts() = runTest {
        val command = RecordingAddProofCommand()
        val prepared = preparedV20()
        val result = issuePrepared(command, preparedContext(VcdmProfiles.V2_0_CONTEXT) { copy(preparedCredential = prepared) })

        assertTrue(result.isOk, "issuance must succeed: ${if (result.isErr) result.error else ""}")
        assertEquals(prepared, command.lastInput!!.unsecuredDocument, "the supplied document is signed as is")
        val credential = result.value.credential.jsonObject
        assertEquals("Profile", credential["issuer"]!!.jsonObject["type"]!!.jsonPrimitive.content)
        assertEquals(issuerId, credential["issuer"]!!.jsonObject["id"]!!.jsonPrimitive.content)
        assertEquals(listOf(VcdmProfiles.V2_0_CONTEXT, exampleContext), credential["@context"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertNotNull(credential["proof"])
        assertEquals("eddsa-jcs-2022", command.lastInput!!.proofs.single().cryptosuite)
    }

    @Test
    fun signsPreparedVcdm11CredentialAsIs() = runTest {
        val command = RecordingAddProofCommand()
        val prepared = preparedV11()
        val result = issuePrepared(command, preparedContext(VcdmProfiles.V1_1_CONTEXT) { copy(preparedCredential = prepared) })

        assertTrue(result.isOk, "issuance must succeed: ${if (result.isErr) result.error else ""}")
        val signed = command.lastInput!!.unsecuredDocument
        assertEquals(prepared, signed)
        assertEquals("Organisation", signed["issuer"]!!.jsonObject["type"]!!.jsonPrimitive.content)
    }

    @Test
    fun acceptsPreparedIssuerAsConfiguredString() = runTest {
        val command = RecordingAddProofCommand()
        val result =
            issuePrepared(
                command,
                preparedContext(VcdmProfiles.V2_0_CONTEXT) { copy(preparedCredential = preparedV20() + ("issuer" to JsonPrimitive(issuerId))) },
            )
        assertTrue(result.isOk, "issuance must succeed: ${if (result.isErr) result.error else ""}")
    }

    @Test
    fun comparesPreparedDatesAsInstantsAgainstTheIssuanceWindow() = runTest {
        val command = RecordingAddProofCommand()
        val sameInstant = preparedV20() + ("validFrom" to JsonPrimitive("2026-01-01T01:00:00+01:00"))
        val ok =
            issuePrepared(
                command,
                preparedContext(VcdmProfiles.V2_0_CONTEXT) {
                    copy(preparedCredential = sameInstant, validFrom = Instant.parse("2026-01-01T00:00:00Z"))
                },
            )
        assertTrue(ok.isOk, "equal instants in different notation must be accepted: ${if (ok.isErr) ok.error else ""}")

        assertPreparedRefused(
            preparedV20(),
            expectedMessagePart = "validFrom must equal",
        ) { copy(validFrom = Instant.parse("2026-02-01T00:00:00Z")) }
        assertPreparedRefused(
            preparedV20(),
            expectedMessagePart = "validUntil is required",
        ) { copy(validUntil = Instant.parse("2027-01-01T00:00:00Z")) }
        assertPreparedRefused(
            preparedV20() + ("validUntil" to JsonPrimitive("2027-01-02T00:00:00Z")),
            expectedMessagePart = "validUntil must equal",
        ) { copy(validUntil = Instant.parse("2027-01-01T00:00:00Z")) }
    }

    @Test
    fun refusesPreparedJsonLdAliasesAndKeywordsAtTheTopLevel() = runTest {
        val aliases =
            listOf(
                "cred:issuer" to JsonPrimitive("did:example:attacker"),
                "https://www.w3.org/2018/credentials#issuer" to JsonPrimitive("did:example:attacker"),
                "cred:credentialStatus" to buildJsonObject { put("id", "https://attacker.example/status#1") },
                "sec:proof" to buildJsonObject { put("type", "DataIntegrityProof") },
                "@id" to JsonPrimitive("https://attacker.example/credential"),
                "@type" to kotlinx.serialization.json.JsonArray(listOf(JsonPrimitive("VerifiableCredential"))),
            )
        for ((key, value) in aliases) {
            assertPreparedRefused(preparedV20() + (key to value), expectedMessagePart = "JSON-LD keywords or IRI-valued keys")
        }
    }

    @Test
    fun checksVcdm11ValidFromAndValidUntilLikeTheOtherDates() = runTest {
        val command = RecordingAddProofCommand()
        val ok =
            issuePrepared(
                command,
                preparedContext(VcdmProfiles.V1_1_CONTEXT) {
                    copy(
                        preparedCredential =
                            preparedV11() + ("validFrom" to JsonPrimitive("2026-01-01T00:00:00Z")) + ("validUntil" to JsonPrimitive("2027-01-01T00:00:00Z")) +
                                ("expirationDate" to JsonPrimitive("2027-01-01T00:00:00Z")),
                    )
                },
            )
        assertTrue(ok.isOk, "equal 1.1 and base-context dates must be accepted: ${if (ok.isErr) ok.error else ""}")

        assertPreparedRefused(
            preparedV11() + ("validFrom" to JsonPrimitive("2026-03-01T00:00:00Z")),
            baseContext = VcdmProfiles.V1_1_CONTEXT,
            expectedMessagePart = "must be equal when both are present",
        )
        assertPreparedRefused(
            preparedV11() + ("expirationDate" to JsonPrimitive("2027-01-01T00:00:00Z")) + ("validUntil" to JsonPrimitive("2027-06-01T00:00:00Z")),
            baseContext = VcdmProfiles.V1_1_CONTEXT,
            expectedMessagePart = "must be equal when both are present",
        )
        assertPreparedRefused(
            preparedV11() + ("validUntil" to JsonPrimitive("2027-01-02T00:00:00Z")),
            baseContext = VcdmProfiles.V1_1_CONTEXT,
            expectedMessagePart = "validUntil must equal",
        ) { copy(validUntil = Instant.parse("2027-01-01T00:00:00Z")) }
        assertPreparedRefused(
            preparedV11() + ("validFrom" to JsonPrimitive("2026-01-02T00:00:00Z")),
            baseContext = VcdmProfiles.V1_1_CONTEXT,
            expectedMessagePart = "validFrom must equal",
        ) { copy(validFrom = Instant.parse("2026-01-01T00:00:00Z")) }
    }

    @Test
    fun requiresPreparedValidityEndWhenAnExpirationPeriodIsConfigured() = runTest {
        assertPreparedRefused(
            preparedV20(),
            expectedMessagePart = "validUntil is required because the issuance configures an expiration period",
        ) { copy(expirationInDays = 30) }
        assertPreparedRefused(
            preparedV11(),
            baseContext = VcdmProfiles.V1_1_CONTEXT,
            expectedMessagePart = "expirationDate is required because the issuance configures an expiration period",
        ) { copy(expirationInDays = 30) }
    }

    @Test
    fun boundsPreparedValidityEndByTheExpirationPeriodFromTheDocumentStart() = runTest {
        val command = RecordingAddProofCommand()
        // The start is the document's own (past) date, not the issuance time.
        val within = preparedV20() + ("validUntil" to JsonPrimitive("2026-01-31T00:00:00Z"))
        val ok = issuePrepared(command, preparedContext(VcdmProfiles.V2_0_CONTEXT) { copy(preparedCredential = within, expirationInDays = 30) })
        assertTrue(ok.isOk, "an end exactly 30 days after the start must be accepted: ${if (ok.isErr) ok.error else ""}")

        assertPreparedRefused(
            preparedV20() + ("validUntil" to JsonPrimitive("2026-02-01T00:00:00Z")),
            expectedMessagePart = "must not be later than the validity start plus 30 days",
        ) { copy(expirationInDays = 30) }
        assertPreparedRefused(
            preparedV11() + ("expirationDate" to JsonPrimitive("2026-02-01T00:00:00Z")),
            baseContext = VcdmProfiles.V1_1_CONTEXT,
            expectedMessagePart = "must not be later than the validity start plus 30 days",
        ) { copy(expirationInDays = 30) }
    }

    @Test
    fun refusesPreparedValidityEndBeforeStart() = runTest {
        assertPreparedRefused(
            preparedV20() + ("validUntil" to JsonPrimitive("2025-12-31T00:00:00Z")),
            expectedMessagePart = "validUntil must not precede validFrom",
        )
        assertPreparedRefused(
            preparedV11() + ("expirationDate" to JsonPrimitive("2025-12-31T00:00:00Z")),
            baseContext = VcdmProfiles.V1_1_CONTEXT,
            expectedMessagePart = "expirationDate must not precede issuanceDate",
        )
    }

    @Test
    fun refusesPreparedCredentialMixedWithBuiltInputs() = runTest {
        val message = "cannot be combined"
        assertPreparedRefused(preparedV20(), expectedMessagePart = message) { copy(attributes = mapOf("name" to JsonPrimitive("Alice"))) }
        assertPreparedRefused(preparedV20(), expectedMessagePart = message) {
            copy(credentialSubjects = listOf(buildJsonObject { put("name", "Alice") }))
        }
        assertPreparedRefused(preparedV20(), expectedMessagePart = message) {
            copy(vcdmProperties = buildJsonObject { put("description", "x") })
        }
    }

    @Test
    fun refusesPreparedContextThatDiffersFromConfigurationInContentOrOrder() = runTest {
        val message = "@context must equal credential_definition.@context"
        val reordered =
            preparedV20() +
                ("@context" to kotlinx.serialization.json.JsonArray(listOf(JsonPrimitive(exampleContext), JsonPrimitive(VcdmProfiles.V2_0_CONTEXT))))
        val missing = preparedV20() + ("@context" to kotlinx.serialization.json.JsonArray(listOf(JsonPrimitive(VcdmProfiles.V2_0_CONTEXT))))
        val inlineObject =
            preparedV20() +
                (
                    "@context" to
                        kotlinx.serialization.json.JsonArray(
                            listOf(JsonPrimitive(VcdmProfiles.V2_0_CONTEXT), JsonPrimitive(exampleContext), buildJsonObject { put("x", "https://example.org/x") }),
                        )
                    )
        assertPreparedRefused(reordered, expectedMessagePart = message)
        assertPreparedRefused(missing, expectedMessagePart = message)
        assertPreparedRefused(inlineObject, expectedMessagePart = message)
        assertPreparedRefused(preparedV20().without("@context"), expectedMessagePart = message)
    }

    @Test
    fun refusesPreparedTypeThatDiffersFromConfiguration() = runTest {
        val message = "type must equal credential_definition.type"
        assertPreparedRefused(
            preparedV20() + ("type" to kotlinx.serialization.json.JsonArray(listOf(JsonPrimitive("VerifiableCredential"), JsonPrimitive("Other")))),
            expectedMessagePart = message,
        )
        assertPreparedRefused(preparedV20() + ("type" to JsonPrimitive("ExampleCredential")), expectedMessagePart = message)
    }

    @Test
    fun refusesPreparedIssuerThatIsNotTheConfiguredIdentifier() = runTest {
        val message = "issuer must be the configured issuer identifier"
        assertPreparedRefused(preparedV20() + ("issuer" to JsonPrimitive("did:example:attacker")), expectedMessagePart = message)
        assertPreparedRefused(
            preparedV20() + ("issuer" to buildJsonObject { put("id", "did:example:attacker") }),
            expectedMessagePart = message,
        )
        assertPreparedRefused(preparedV20() + ("issuer" to buildJsonObject { put("name", "No id") }), expectedMessagePart = message)
        assertPreparedRefused(preparedV20().without("issuer"), expectedMessagePart = message)
    }

    @Test
    fun refusesPreparedIdThatDiffersFromTheIssuanceCredentialId() = runTest {
        assertPreparedRefused(
            preparedV20() + ("id" to JsonPrimitive("https://example.com/credentials/other")),
            expectedMessagePart = "id must equal the credential id",
        ) { copy(credentialId = "https://example.com/credentials/42") }
        assertPreparedRefused(
            preparedV20() + ("id" to JsonPrimitive("not a uri")),
            expectedMessagePart = "id must be an absolute URI",
        )
    }

    @Test
    fun usesPreparedIdAsStatusBindingAndMintsOneWhenAbsent() = runTest {
        val binding = StatusListBinding("status-list", StatusListSpec.BITSTRING_STATUS_LIST)

        val withId = RecordingStatusEnricher()
        val command = RecordingAddProofCommand()
        val result =
            issuePrepared(
                command,
                preparedContext(VcdmProfiles.V2_0_CONTEXT) {
                    copy(preparedCredential = preparedV20() + ("id" to JsonPrimitive("https://example.com/credentials/7")), statusListBinding = binding)
                },
                withId,
            )
        assertTrue(result.isOk, "issuance must succeed: ${if (result.isErr) result.error else ""}")
        assertEquals("https://example.com/credentials/7", withId.boundCredentialId)
        assertEquals("https://example.com/credentials/7", command.lastInput!!.unsecuredDocument["id"]!!.jsonPrimitive.content)
        assertNotNull(command.lastInput!!.unsecuredDocument["credentialStatus"], "status is added by the handler")

        val minted = RecordingStatusEnricher()
        val mintedCommand = RecordingAddProofCommand()
        val mintedResult =
            issuePrepared(
                mintedCommand,
                preparedContext(VcdmProfiles.V2_0_CONTEXT) { copy(preparedCredential = preparedV20(), statusListBinding = binding) },
                minted,
            )
        assertTrue(mintedResult.isOk)
        assertTrue(minted.boundCredentialId!!.startsWith("urn:uuid:"))
        assertEquals(minted.boundCredentialId, mintedCommand.lastInput!!.unsecuredDocument["id"]!!.jsonPrimitive.content)
    }

    @Test
    fun refusesPreparedVcdm11CredentialWithoutIssuanceDate() = runTest {
        assertPreparedRefused(
            preparedV11().without("issuanceDate"),
            baseContext = VcdmProfiles.V1_1_CONTEXT,
            expectedMessagePart = "issuanceDate is required",
        )
        assertPreparedRefused(
            preparedV11() + ("issuanceDate" to JsonPrimitive("yesterday")),
            baseContext = VcdmProfiles.V1_1_CONTEXT,
            expectedMessagePart = "issuanceDate must be an XML Schema dateTimeStamp",
        )
    }

    @Test
    fun refusesPreparedProofAndCredentialStatusBecauseTheIssuerAddsThem() = runTest {
        assertPreparedRefused(
            preparedV20() + ("proof" to buildJsonObject { put("type", "DataIntegrityProof") }),
            expectedMessagePart = "must not carry proof",
        )
        assertPreparedRefused(
            preparedV20() + ("credentialStatus" to buildJsonObject { put("type", "BitstringStatusListEntry") }),
            expectedMessagePart = "must not carry credentialStatus",
        )
    }

    @Test
    fun refusesPreparedCredentialSubjectWithRelativeId() = runTest {
        assertPreparedRefused(
            preparedV20() + ("credentialSubject" to buildJsonObject { put("id", "alice"); put("name", "Alice") }),
            expectedMessagePart = "credentialSubject[0].id must be an absolute URI",
        )
        assertPreparedRefused(
            preparedV20() + ("credentialSubject" to JsonPrimitive("Alice")),
            expectedMessagePart = "credentialSubject must be an object",
        )
    }

    @Test
    fun appendsFederationTermsOfUseToPreparedCredentialAndRefusesASuppliedEntry() = runTest {
        val command = RecordingAddProofCommand()
        val supplied = buildJsonObject { put("type", "ExampleTerms"); put("id", "https://example.org/terms") }
        val result =
            issuePrepared(
                command,
                preparedContext(VcdmProfiles.V2_0_CONTEXT) {
                    copy(
                        preparedCredential = preparedV20() + ("termsOfUse" to supplied),
                        federationEntityIdentifier = "https://issuer.example/oid4vci",
                    )
                },
            )
        assertTrue(result.isOk, "issuance must succeed: ${if (result.isErr) result.error else ""}")
        val terms = command.lastInput!!.unsecuredDocument["termsOfUse"]!!.jsonArray
        assertEquals(2, terms.size)
        assertEquals(supplied, terms[0])
        assertEquals("OpenIDFederation", terms[1].jsonObject["type"]!!.jsonPrimitive.content)

        assertPreparedRefused(
            preparedV20() + ("termsOfUse" to buildJsonObject { put("type", "OpenIDFederation"); put("policyId", "https://x.example") }),
            expectedMessagePart = "OpenIDFederation",
        ) { copy(federationEntityIdentifier = "https://issuer.example/oid4vci") }
    }

    /**
     * The VCDM 2.0 base context defines no `@vocab`, so a raw design's own claim and type names have no IRI under it.
     * RDF canonicalisation cannot represent them: the issuer refuses before signing and names each one.
     */
    @Test
    fun rdfCanonicalisationRefusesClaimsAndTypesNoContextDefinesBeforeSigning() = runTest {
        val command = RecordingAddProofCommand()
        val raw = rawMembershipContext(listOf(VcdmProfiles.V2_0_CONTEXT), cryptosuite = "eddsa-rdfc-2022")
        val result = DiHandler(command, testLoader).issueCredential(CredentialRequest(format = CredentialFormat.LDP_VC.value), raw)

        assertTrue(result.isErr, "an RDF-canonicalisation suite must refuse undefined terms")
        val message = result.error.message.defaultMessage
        for (expected in listOf("property 'memberNumber'", "property 'membershipLevel'", "type 'ClubMembershipCredential'", "eddsa-jcs-2022")) {
            assertTrue(message.contains(expected), "the refusal names $expected: $message")
        }
        assertFalse(message.contains("did:example"), "absolute identifiers are not reported: $message")
        assertEquals(0, command.calls, "nothing is signed")
        assertEquals(
            IssuanceFailureCause.ISSUER_CONFIGURATION,
            result.error.offerEndingCause,
            "no later request of the offer can sign it, and the offered data is not at fault",
        )

        // The same raw credential signs with a JCS suite, which canonicalises the JSON itself.
        val jcs = RecordingAddProofCommand()
        val signed = DiHandler(jcs, testLoader).issueCredential(
            CredentialRequest(format = CredentialFormat.LDP_VC.value),
            raw.copy(dataIntegrityCryptosuite = "eddsa-jcs-2022"),
        )
        assertTrue(signed.isOk, "JCS signing needs no vocabulary: ${if (signed.isErr) signed.error else ""}")
        assertEquals(1, jcs.calls)
    }

    @Test
    fun rdfCanonicalisationSignsWhenAContextDefinesEveryTerm() = runTest {
        val command = RecordingAddProofCommand()
        // The extension context declares @vocab, so the same claim and type names expand to absolute IRIs.
        val raw = rawMembershipContext(listOf(VcdmProfiles.V2_0_CONTEXT, "https://example.org/ctx/v1"), cryptosuite = "eddsa-rdfc-2022")
        val result = DiHandler(command, testLoader).issueCredential(CredentialRequest(format = CredentialFormat.LDP_VC.value), raw)

        assertTrue(result.isOk, "every term has an IRI: ${if (result.isErr) result.error else ""}")
        assertEquals("eddsa-rdfc-2022", command.lastInput!!.proofs.single().cryptosuite)
        // The VCDM 2.0 base context defines the proof vocabulary, so the signed context is the configured one.
        assertEquals(
            listOf(VcdmProfiles.V2_0_CONTEXT, "https://example.org/ctx/v1"),
            command.lastInput!!.unsecuredDocument["@context"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
    }

    /**
     * Open Badges 3.0 names its JSON Schema `credentialSchema` type `1EdTechJsonSchemaValidator2019`. The OB 3.0.3 context does not
     * define it: the published OB extensions context does. With both contexts every term has an IRI and the badge signs under an
     * RDF-canonicalisation suite; without the extensions context the issuer refuses and names the type.
     */
    @Test
    fun rdfCanonicalisationSignsAnOpenBadgeWithItsJsonSchemaValidatorUnderTheExtensionsContext() = runTest {
        val command = RecordingAddProofCommand()
        val contexts = listOf(VcdmProfiles.V2_0_CONTEXT, OB3_CONTEXT, OB3_EXTENSIONS_CONTEXT)
        val result = VcFormatHandler(command, testLoader).issueCredential(
            CredentialRequest(format = CredentialFormat.VC.value),
            openBadgeContext(contexts),
        )

        assertTrue(result.isOk, "every Open Badges term has an IRI: ${if (result.isErr) result.error else ""}")
        val signed = command.lastInput!!
        assertEquals("eddsa-rdfc-2022", signed.proofs.single().cryptosuite)
        assertEquals(contexts, signed.unsecuredDocument["@context"]!!.jsonArray.map { it.jsonPrimitive.content })
        val schema = signed.unsecuredDocument["credentialSchema"]!!.jsonArray.single().jsonObject
        assertEquals("1EdTechJsonSchemaValidator2019", schema["type"]!!.jsonPrimitive.content, "the credential keeps its credentialSchema")

        val withoutExtensions = RecordingAddProofCommand()
        val refused = VcFormatHandler(withoutExtensions, testLoader).issueCredential(
            CredentialRequest(format = CredentialFormat.VC.value),
            openBadgeContext(listOf(VcdmProfiles.V2_0_CONTEXT, OB3_CONTEXT)),
        )
        assertTrue(refused.isErr, "the OB 3.0.3 context alone does not define the validator type")
        assertTrue(refused.error.message.defaultMessage.contains("type '1EdTechJsonSchemaValidator2019'"), refused.error.message.defaultMessage)
        assertEquals(0, withoutExtensions.calls, "nothing is signed")
    }

    private fun openBadgeContext(contexts: List<String>): IssuanceContext =
        contextWithDefinition(CredentialDefinition(context = contexts, type = listOf("VerifiableCredential", "OpenBadgeCredential")))
            .copy(
                attributes = emptyMap(),
                credentialSubjects = listOf(
                    buildJsonObject {
                        put("id", "did:example:holder")
                        putJsonArray("type") { add(JsonPrimitive("AchievementSubject")) }
                        putJsonObject("achievement") {
                            put("id", "https://issuer.example/achievements/1")
                            putJsonArray("type") { add(JsonPrimitive("Achievement")) }
                            put("name", "Example achievement")
                            put("description", "Completed the example course")
                            putJsonObject("criteria") { put("narrative", "Pass the final assessment") }
                        }
                    },
                ),
                vcdmProperties = buildJsonObject {
                    put("name", "Example badge")
                    putJsonArray("credentialSchema") {
                        add(
                            buildJsonObject {
                                put("id", "https://purl.imsglobal.org/spec/ob/v3p0/schema/json/ob_v3p0_achievementcredential_schema.json")
                                put("type", "1EdTechJsonSchemaValidator2019")
                            },
                        )
                    }
                },
                dataIntegrityCryptosuite = "eddsa-rdfc-2022",
            )

    /**
     * The VCDM 1.1 base context defines `proof` but not `DataIntegrityProof` or `cryptosuite`. An RDF-canonicalisation
     * suite hashes the proof configuration under the credential's own context, so the issuer adds the Data Integrity
     * context to the document it signs.
     */
    @Test
    fun rdfCanonicalisationAddsTheDataIntegrityContextToAVcdm11Credential() = runTest {
        val command = RecordingAddProofCommand()
        // The top-level name of the shared fixture is a VCDM 2.0 property.
        val raw =
            rawMembershipContext(listOf(VcdmProfiles.V1_1_CONTEXT, "https://example.org/ctx/v1"), cryptosuite = "ecdsa-rdfc-2019")
                .copy(vcdmProperties = buildJsonObject { })
        val result = DiHandler(command, testLoader).issueCredential(CredentialRequest(format = CredentialFormat.LDP_VC.value), raw)

        assertTrue(result.isOk, "a VCDM 1.1 credential signs with an RDF suite: ${if (result.isErr) result.error else ""}")
        assertEquals(
            listOf(VcdmProfiles.V1_1_CONTEXT, "https://example.org/ctx/v1", "https://w3id.org/security/data-integrity/v2"),
            command.lastInput!!.unsecuredDocument["@context"]!!.jsonArray.map { it.jsonPrimitive.content },
        )

        // A JCS suite canonicalises the JSON itself and needs no proof vocabulary.
        val jcs = RecordingAddProofCommand()
        DiHandler(jcs, testLoader).issueCredential(
            CredentialRequest(format = CredentialFormat.LDP_VC.value),
            raw.copy(dataIntegrityCryptosuite = "eddsa-jcs-2022"),
        )
        assertEquals(
            listOf(VcdmProfiles.V1_1_CONTEXT, "https://example.org/ctx/v1"),
            jcs.lastInput!!.unsecuredDocument["@context"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
    }

    private fun rawMembershipContext(contexts: List<String>, cryptosuite: String): IssuanceContext =
        contextWithDefinition(CredentialDefinition(context = contexts, type = listOf("VerifiableCredential", "ClubMembershipCredential")))
            .copy(
                attributes = emptyMap(),
                credentialSubjects = listOf(
                    buildJsonObject {
                        put("id", "did:example:holder")
                        put("memberNumber", "M-1")
                        put("membershipLevel", "full")
                    },
                ),
                vcdmProperties = buildJsonObject { put("name", "Club membership card") },
                dataIntegrityCryptosuite = cryptosuite,
            )

    private fun context(
        baseContext: String,
        extraContext: String? = null,
        issuer: String = "did:example:issuer",
        verificationMethod: String = "https://issuer.example/keys#assertion",
    ): IssuanceContext =
        contextWithDefinition(
            CredentialDefinition(
                context = listOfNotNull(baseContext, extraContext),
                type = listOf("VerifiableCredential", "ExampleCredential"),
            ),
        ).copy(
            issuerIdentifier = issuer,
            dataIntegrityControllerUrl = issuer.takeIf { it.startsWith("https://") },
            signingVerificationMethodId = verificationMethod,
        )

    private fun contextWithDefinition(definition: CredentialDefinition?): IssuanceContext =
        IssuanceContext(
            subject = "did:example:holder",
            clientId = "client-1",
            issuerIdentifier = "did:example:issuer",
            credentialConfigurationId = "example-ldp-vc",
            credentialConfiguration =
                CredentialConfigurationSupported(
                    // The identifier follows the VCDM version of the base context: ldp_vc is 1.1, vc is 2.0.
                    format = if (definition?.context?.contains(VcdmProfiles.V2_0_CONTEXT) == true) CredentialFormat.VC.value else CredentialFormat.LDP_VC.value,
                    credentialDefinition = definition,
                ),
            holderBindingKey = null,
            attributes = mapOf("name" to JsonPrimitive("Alice")),
            signingKeyAlias = "kms:tenant:issuer",
            signingVerificationMethodId = "https://issuer.example/keys#assertion",
            dataIntegrityCryptosuite = "eddsa-jcs-2022",
        )
}

/**
 * The two Data Integrity handlers behind one seam: `ldp_vc` serves VCDM 1.1 and `vc` serves VCDM 2.0 over the same
 * engine, so the version-agnostic cases in this file pick the handler by the configuration's format.
 */
private class DiHandler private constructor(
    private val ldp: LdpVcFormatHandler,
    private val vc: VcFormatHandler,
) {
    constructor(command: AddProofServiceCommand, loader: LinkedDataDocumentLoader, status: Provider<CredentialStatusEnricher>? = null) :
        this(LdpVcFormatHandler(command, loader, status), VcFormatHandler(command, loader, status))

    constructor(signer: IssuerCredentialSigner, loader: LinkedDataDocumentLoader, status: Provider<CredentialStatusEnricher>? = null) :
        this(LdpVcFormatHandler(signer, loader, status), VcFormatHandler(signer, loader, status))

    suspend fun issueCredential(request: CredentialRequest, context: IssuanceContext): IdkResult<CredentialEnvelope, IdkError> =
        (if (context.credentialConfiguration.format == CredentialFormat.VC.value) vc else ldp).issueCredential(request, context)
}

private class RecordingIssuerCredentialSigner(
    private val delegate: IssuerCredentialSigner,
    private val publicJwkForThumbprint: Jwk? = null,
) : IssuerCredentialSigner by delegate {
    var dataIntegrityCalls = 0
    var lastKey: IssuerSigningKey? = null
    var lastInput: AddProofInput? = null

    override suspend fun addDataIntegrityProof(
        request: IssuerDataIntegrityProofSigningRequest,
    ): IdkResult<AddProofOutput, IdkError> {
        dataIntegrityCalls++
        lastKey = request.key
        val method = when (request.key.mode) {
            SigningKeyMode.JwkThumbprint -> {
                val publicJwk = publicJwkForThumbprint
                    ?: return Err(IdkError.fromString(code = "test_key_missing", message = "test thumbprint key is missing"))
                generateJwkThumbprintUri(publicJwk)
            }
            else -> request.key.signingVerificationMethodId
                ?: return Err(IdkError.fromString(code = "test_method_missing", message = "test verification method is missing"))
        }
        val input = AddProofInput(
            unsecuredDocument = request.unsecuredDocument,
            proofs = listOf(ProofOptions(request.cryptosuite, method, request.proofPurpose, request.key.keyAlias, created = request.created)),
        )
        lastInput = input
        return delegate.addDataIntegrityProof(request.key, input)
    }

    override suspend fun addDataIntegrityProof(
        key: IssuerSigningKey,
        input: AddProofInput,
    ): IdkResult<AddProofOutput, IdkError> {
        dataIntegrityCalls++
        lastKey = key
        val signingInput =
            if (key.mode == SigningKeyMode.JwkThumbprint) {
                val publicJwk = publicJwkForThumbprint
                    ?: return Err(IdkError.fromString(code = "test_key_missing", message = "test thumbprint key is missing"))
                val verificationMethod = generateJwkThumbprintUri(publicJwk)
                input.copy(proofs = input.proofs.map { it.copy(verificationMethod = verificationMethod) })
            } else {
                input
            }
        lastInput = signingInput
        return delegate.addDataIntegrityProof(key, signingInput)
    }
}

private class StaticIssuerKeyIdResolver(
    private val publicJwk: JsonObject,
) : IssuerKeyIdResolver {
    override suspend fun resolveDidVerificationMethodId(
        keyAlias: String,
        didMethod: String,
    ): IdkResult<String, IdkError> = Err(IdkError.fromString(code = "test_did_unavailable", message = "No DID key is configured"))

    override suspend fun resolvePublicJwk(keyAlias: String): IdkResult<JsonObject, IdkError> = Ok(publicJwk)
}

private class CapturingIssuerCredentialSigner(
    private val delegate: IssuerCredentialSigner,
) : IssuerCredentialSigner by delegate {
    var dataIntegrityCalls: Int = 0
    var lastKey: IssuerSigningKey? = null
    var lastRequest: IssuerDataIntegrityProofSigningRequest? = null

    override suspend fun addDataIntegrityProof(
        request: IssuerDataIntegrityProofSigningRequest,
    ): IdkResult<AddProofOutput, IdkError> {
        dataIntegrityCalls++
        lastKey = request.key
        lastRequest = request
        return delegate.addDataIntegrityProof(request)
    }
}

private class RecordingAddProofCommand(
    private val failure: IdkError? = null,
) : AddProofServiceCommand {
    var calls: Int = 0
    var lastInput: AddProofInput? = null

    override val inputTypeToken: TypeToken<AddProofInput> = typeToken<AddProofInput>()
    override val outputTypeToken: TypeToken<AddProofOutput> = typeToken<AddProofOutput>()
    override val isEnabled: Boolean = true

    override suspend fun execute(args: AddProofInput): com.sphereon.core.api.IdkResult<AddProofOutput, IdkError> {
        calls++
        lastInput = args
        failure?.let { return Err(it) }
        val option = args.proofs.single()
        val secured =
            JsonObject(
                args.unsecuredDocument +
                    ("proof" to
                        buildJsonObject {
                            put("type", "DataIntegrityProof")
                            put("cryptosuite", option.cryptosuite)
                            put("proofPurpose", option.proofPurpose.value)
                            put("verificationMethod", option.verificationMethod)
                            put("proofValue", "ztest-proof")
                        }),
            )
        return Ok(AddProofOutput(securedDocument = secured))
    }
}

private class RecordingStatusEnricher(
    private val claim: JsonObject = buildJsonObject {
        put("id", "https://issuer.example/status#9")
        put("type", "BitstringStatusListEntry")
        put("statusPurpose", "revocation")
        put("statusListIndex", "9")
        put("statusListCredential", "https://issuer.example/status")
    },
    private val mergeTarget: StatusClaimMergeTarget = StatusClaimMergeTarget.VC_CREDENTIAL_STATUS,
    private val bindError: IdkError? = null,
) : CredentialStatusEnricher {
    val handle = StatusReservationHandle("status-list", 9)
    var reserveCalls = 0
    var boundHandle: StatusReservationHandle? = null
    var boundCredentialId: String? = null
    var cancelledHandle: StatusReservationHandle? = null

    override suspend fun reserve(context: StatusEnrichmentContext): IdkResult<ReservedStatus, IdkError> {
        reserveCalls++
        return Ok(ReservedStatus(handle = handle, claim = claim, mergeTarget = mergeTarget))
    }

    override suspend fun bind(
        handle: StatusReservationHandle,
        credentialId: String?,
        credentialHash: String?,
    ): IdkResult<Unit, IdkError> {
        boundHandle = handle
        boundCredentialId = credentialId
        return bindError?.let { Err(it) } ?: Ok(Unit)
    }

    override suspend fun cancel(handle: StatusReservationHandle): IdkResult<Unit, IdkError> {
        cancelledHandle = handle
        return Ok(Unit)
    }
}

private const val OB3_CONTEXT = "https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json"
private const val OB3_EXTENSIONS_CONTEXT = "https://purl.imsglobal.org/spec/ob/v3p0/extensions.json"

/**
 * The extension context of the prepared-credential tests, with terms that alias server-controlled
 * VCDM IRIs. Bundled contexts come from the default registry; nothing is fetched.
 */
private val testLoader: LinkedDataDocumentLoader by lazy {
    val bundled = DefaultBuiltInContextRegistry()
    val extension =
        kotlinx.serialization.json.Json.parseToJsonElement(
            """
            {
              "@context": {
                "@vocab": "https://example.org/vocab#",
                "awardedBy": {"@id": "https://www.w3.org/2018/credentials#issuer", "@type": "@id"},
                "statusRef": {"@id": "https://www.w3.org/2018/credentials#credentialStatus", "@type": "@id"},
                "securedBy": {"@id": "https://w3id.org/security#proof", "@type": "@id"},
                "expiresOn": {"@id": "https://www.w3.org/2018/credentials#validUntil", "@type": "http://www.w3.org/2001/XMLSchema#dateTime"},
                "startsOn": {"@id": "https://www.w3.org/2018/credentials#validFrom", "@type": "http://www.w3.org/2001/XMLSchema#dateTime"},
                "kind": "@type",
                "identifier": "@id",
                "included": "@included",
                "graphOf": "@graph",
                "awardedOf": {"@reverse": "https://www.w3.org/2018/credentials#issuer", "@type": "@id"}
              }
            }
            """.trimIndent(),
        ).jsonObject
    BuiltInContextLinkedDataDocumentLoader(
        MapBackedBuiltInContextRegistry(bundled.listIris().associateWith { checkNotNull(bundled.get(it)) } + ("https://example.org/ctx/v1" to extension)),
    )
}
