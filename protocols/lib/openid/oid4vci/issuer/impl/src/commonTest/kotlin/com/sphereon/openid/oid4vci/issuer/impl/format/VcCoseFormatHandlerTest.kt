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
import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.dataintegrity.command.AddProofInput
import com.sphereon.crypto.dataintegrity.command.AddProofOutput
import com.sphereon.jsonld.LinkedDataDocument
import com.sphereon.jsonld.command.JsonLdContextValidator
import com.sphereon.jsonld.command.JsonLdSchemaValidator
import com.sphereon.jsonld.command.MapBackedJsonLdSchemaRegistry
import com.sphereon.jsonld.loader.LinkedDataDocumentLoader
import com.sphereon.openid.oid4vc.common.CredentialFormat
import com.sphereon.openid.oid4vc.common.vcdm.VcCose
import com.sphereon.openid.oid4vc.common.vcdm.VcdmProfiles
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialDefinition
import com.sphereon.openid.oid4vci.common.model.CredentialRequest
import com.sphereon.openid.oid4vci.issuer.format.IssuanceContext
import com.sphereon.openid.oid4vci.issuer.format.SigningKeyMode
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerCoseSigningRequest
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerCredentialSigner
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerDataIntegrityProofSigningRequest
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerJwtSigningRequest
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerMdocSigningRequest
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerSdJwtSigningRequest
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerSigningKey
import com.sphereon.sdjwt.IssueSdJwtResult
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonElement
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
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Instant

class VcCoseFormatHandlerTest {
    private val loader =
        LinkedDataDocumentLoader { iri ->
            when (iri) {
                VcdmProfiles.V2_0_CONTEXT ->
                    Ok(
                        LinkedDataDocument(
                            documentUrl = iri,
                            content = buildJsonObject { put("@context", buildJsonObject { put("name", "https://schema.org/name") }) },
                            contentType = "application/ld+json",
                        ),
                    )
                else -> Err(com.sphereon.jsonld.JsonLdError.LoadingDocumentFailed(iri = iri, reason = "no fixture for $iri"))
            }
        }

    private class CapturingCoseSigner : IssuerCredentialSigner {
        var request: IssuerCoseSigningRequest? = null

        override suspend fun signCoseCredential(request: IssuerCoseSigningRequest): IdkResult<ByteArray, IdkError> {
            this.request = request
            return Ok(byteArrayOf(0x84.toByte(), 0x40, 0xA0.toByte(), 0x40, 0x40))
        }

        private fun unexpected(): Nothing = error("vc+cose only signs a COSE_Sign1")
        override suspend fun addDataIntegrityProof(request: IssuerDataIntegrityProofSigningRequest): IdkResult<AddProofOutput, IdkError> = unexpected()
        override suspend fun addDataIntegrityProof(key: IssuerSigningKey, input: AddProofInput): IdkResult<AddProofOutput, IdkError> = unexpected()
        override suspend fun signJwtCredential(request: IssuerJwtSigningRequest): IdkResult<String, IdkError> = unexpected()
        override suspend fun issueSdJwtCredential(request: IssuerSdJwtSigningRequest): IdkResult<IssueSdJwtResult, IdkError> = unexpected()
        override suspend fun signMdoc(request: IssuerMdocSigningRequest): IdkResult<ByteArray, IdkError> = unexpected()
    }

    private fun handler(signer: IssuerCredentialSigner) =
        VcCoseFormatHandler(
            signer = signer,
            contextValidator = JsonLdContextValidator(loader),
            schemaValidator = JsonLdSchemaValidator(MapBackedJsonLdSchemaRegistry(emptyMap())),
        )

    private fun context(
        holderKeyId: String? = "did:jwk:holder#0",
        verifiedHolderDid: String? = holderKeyId?.substringBefore('#'),
        attributes: Map<String, JsonElement> = mapOf("name" to JsonPrimitive("Alice")),
        contexts: List<String>? = null,
        signingKeyMode: SigningKeyMode = SigningKeyMode.JwkThumbprint,
    ) = IssuanceContext(
        subject = "subject-1",
        clientId = "client-1",
        issuerIdentifier = "https://issuer.example.com",
        credentialConfigurationId = "diploma-cose",
        credentialConfiguration =
            CredentialConfigurationSupported(
                format = CredentialFormat.VC_COSE.value,
                credentialDefinition = CredentialDefinition(type = listOf("VerifiableCredential", "ExampleDiploma"), context = contexts),
            ),
        holderBindingKey = null,
        holderKeyId = holderKeyId,
        verifiedHolderDid = verifiedHolderDid,
        attributes = attributes,
        signingKeyAlias = "issuer-signing-cose",
        signingKeyMode = signingKeyMode,
    )

    @Test
    fun theCoseHandlerServesOnlyVcCose() =
        runTest {
            val handler = handler(NeverSigningIssuerCredentialSigner())
            assertEquals("vc+cose", handler.supportedFormat)
            assertTrue(handler.canHandle(CredentialRequest(format = "vc+cose"), CredentialConfigurationSupported(format = "vc+cose")))
            for (other in listOf("vc+jwt", "vc", "vc+sd-jwt", "jwt_vc_json", "ldp_vc", "dc+sd-jwt", "mso_mdoc")) {
                assertFalse(handler.canHandle(CredentialRequest(format = other), CredentialConfigurationSupported(format = other)), other)
            }
        }

    @Test
    fun signsTheVcdm2DocumentAsTheCosePayloadWithVcCoseTypes() =
        runTest {
            val signer = CapturingCoseSigner()
            val now = Instant.parse("2026-11-01T10:00:00Z")
            val envelope = handler(signer).issueCredentialAt(now, context()).getOrElse { error("issuance failed: $it") }

            val request = assertIs<IssuerCoseSigningRequest>(signer.request)
            assertEquals("application/vc+cose", request.typ)
            assertEquals("application/vc", request.contentType)
            assertEquals("issuer-signing-cose", request.key.keyAlias)
            val payload = request.payload
            assertEquals(VcdmProfiles.V2_0_CONTEXT, payload["@context"]!!.jsonArray.first().jsonPrimitive.content)
            assertEquals(listOf("VerifiableCredential", "ExampleDiploma"), payload["type"]!!.jsonArray.map { it.jsonPrimitive.content })
            assertEquals("https://issuer.example.com", payload["issuer"]!!.jsonPrimitive.content)
            assertEquals("2026-11-01T10:00:00Z", payload["validFrom"]!!.jsonPrimitive.content)
            // The COSE payload is the credential itself: no JWT registered claims and no wrapper.
            for (claim in listOf("iss", "iat", "exp", "jti", "cnf", "vc")) assertNull(payload[claim], claim)
            // Holder binding is the subject id naming the holder DID.
            val subject = payload["credentialSubject"]!!.jsonObject
            assertEquals("did:jwk:holder", subject["id"]!!.jsonPrimitive.content)
            assertEquals("Alice", subject["name"]!!.jsonPrimitive.content)

            // The response value is the base64url of the COSE_Sign1 bytes.
            assertEquals("vc+cose", envelope.format)
            val wire = envelope.credential.jsonPrimitive.content
            assertEquals(VcCose.wireValue(byteArrayOf(0x84.toByte(), 0x40, 0xA0.toByte(), 0x40, 0x40)), wire)
            assertEquals(5, wire.decodeFromBase64Url().size)
        }

    @Test
    fun anUnverifiedDidKeyIdIsRefusedInsteadOfBound() =
        runTest {
            val signer = NeverSigningIssuerCredentialSigner()
            val result = handler(signer).issueCredentialAt(Instant.parse("2026-11-01T10:00:00Z"), context(verifiedHolderDid = null))
            assertTrue(result.isErr)
            assertEquals(0, signer.attempts)
        }

    @Test
    fun aRequestWithoutAHolderProofIsNotBoundThroughTheSubject() =
        runTest {
            val signer = CapturingCoseSigner()
            handler(signer).issueCredentialAt(Instant.parse("2026-11-01T10:00:00Z"), context(holderKeyId = null)).getOrElse { error("$it") }
            assertNull(signer.request!!.payload["credentialSubject"]!!.jsonObject["id"])
        }

    @Test
    fun aSubjectThatNamesAnotherIdIsRefusedInsteadOfIssuedUnbound() =
        runTest {
            val signer = NeverSigningIssuerCredentialSigner()
            val result =
                handler(signer).issueCredentialAt(
                    Instant.parse("2026-11-01T10:00:00Z"),
                    context(attributes = mapOf("id" to JsonPrimitive("urn:example:student:1"), "name" to JsonPrimitive("Alice"))),
                )
            assertTrue(result.isErr)
            assertEquals("invalid_vcdm_credential", result.error.code)
            assertEquals(0, signer.attempts)
        }

    @Test
    fun aSubjectThatAlreadyNamesTheHolderIsKept() =
        runTest {
            val signer = CapturingCoseSigner()
            handler(signer).issueCredentialAt(
                Instant.parse("2026-11-01T10:00:00Z"),
                context(attributes = mapOf("id" to JsonPrimitive("did:jwk:holder"), "name" to JsonPrimitive("Alice"))),
            ).getOrElse { error("$it") }
            assertEquals("did:jwk:holder", signer.request!!.payload["credentialSubject"]!!.jsonObject["id"]!!.jsonPrimitive.content)
        }

    @Test
    fun theVcdm11BaseContextIsRefusedBeforeSigning() =
        runTest {
            val signer = NeverSigningIssuerCredentialSigner()
            val result =
                handler(signer).issueCredentialAt(
                    Instant.parse("2026-11-01T10:00:00Z"),
                    context(contexts = listOf(VcdmProfiles.V1_1_CONTEXT)),
                )
            assertTrue(result.isErr)
            assertEquals(0, signer.attempts)
        }

    @Test
    fun aDidSignedCredentialNamesTheSigningDidAsIssuer() =
        runTest {
            val signer = CapturingCoseSigner()
            val didContext =
                context(signingKeyMode = SigningKeyMode.Did("web"))
                    .copy(signingVerificationMethodId = "did:web:issuer.example.com#key-1")
            handler(signer).issueCredentialAt(Instant.parse("2026-11-01T10:00:00Z"), didContext).getOrElse { error("$it") }
            assertEquals("did:web:issuer.example.com", signer.request!!.payload["issuer"]!!.jsonPrimitive.content)
            assertEquals("did:web:issuer.example.com#key-1", signer.request!!.key.signingVerificationMethodId)
        }

    @Test
    fun theStoredPayloadSurvivesTheOid4vciWireEncoding() {
        val bytes = byteArrayOf(1, 2, 3, -1, -2)
        val wire = VcCose.wireValue(bytes)
        assertFalse(wire.contains('=') || wire.contains('+') || wire.contains('/'))
        assertTrue(VcCose.bytesFromWireValue(wire)!!.contentEquals(bytes))
        assertNull(VcCose.bytesFromWireValue("not base64url!"))
        val id = VcCose.envelopedCredentialId(bytes)
        assertTrue(id.startsWith("data:application/vc+cose;base64,"))
        assertTrue(VcCose.bytesFromEnvelopedCredentialId(id)!!.contentEquals(bytes))
        assertNull(VcCose.bytesFromEnvelopedCredentialId("data:application/vc+jwt,eyJ"))
    }
}
