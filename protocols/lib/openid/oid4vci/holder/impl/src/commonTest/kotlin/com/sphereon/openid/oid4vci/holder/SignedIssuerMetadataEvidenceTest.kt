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

package com.sphereon.openid.oid4vci.holder

import com.sphereon.core.api.Encoding
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.decodeFrom
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.core.api.session.asCoreApiServiceGraph
import com.sphereon.core.defaults.app.staticMinimalTestAppGraph
import com.sphereon.crypto.jose.jws.JwsCompact
import com.sphereon.crypto.jose.jws.JwsJsonGeneralWithIdentifiers
import com.sphereon.crypto.jose.jws.JwsValidationResult
import com.sphereon.crypto.jose.jws.command.VerifyJwsArgs
import com.sphereon.crypto.jose.jws.command.VerifyJwsCommand
import com.sphereon.openid.oid4vci.common.Oid4vciJson
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialIssuerMetadata
import com.sphereon.openid.oid4vci.common.registrationCertificateIssuerInfo
import com.sphereon.openid.oid4vci.common.withIssuerInfo
import com.sphereon.openid.oid4vci.holder.impl.NotEvaluatedSignedIssuerMetadataTrustEvaluator
import com.sphereon.openid.oid4vci.holder.impl.SignedMetadataVerifier
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Signed issuer metadata with an access certificate in `x5c` and a registration certificate in `issuer_info`
 * (ETSI TS 119 472-3): the holder exposes the signer chain to the trust evaluator and checks the registration.
 */
class SignedIssuerMetadataEvidenceTest {
    private val execution: SessionExecution =
        staticMinimalTestAppGraph(TestScope(), "signed-metadata-evidence", "test", "1.0.0")
            .userContextManager
            .getAnonymous()
            .sessionContextManager
            .getAnonymous()
            .asCoreApiServiceGraph()
            .serviceExecution

    private val configurations =
        mapOf(
            "pid" to CredentialConfigurationSupported(format = "dc+sd-jwt", vct = PID_VCT),
            "membership" to CredentialConfigurationSupported(format = "dc+sd-jwt", vct = "urn:example:membership"),
        )
    private val registration =
        WrpTestFixtures.configured(WrpTestFixtures.payload(providesAttestations = listOf(WrpTestFixtures.sdJwtCredential(PID_VCT))))
    private val metadata =
        CredentialIssuerMetadata(
            credentialIssuer = ISSUER,
            credentialEndpoint = "$ISSUER/credential",
            credentialConfigurationsSupported = configurations,
        ).withIssuerInfo(listOf(registrationCertificateIssuerInfo(registration)))

    @Test
    fun trustedSignerChainIsCheckedWithTheLeafKeyOnly() =
        runTest {
            val verify = RecordingVerifyJwsCommand(execution)
            val evaluator = RecordingEvaluator(SignedIssuerMetadataTrustStatus.TRUSTED)
            val evidence = SignedMetadataVerifier(verify, evaluator).verify(signedMetadata(x5c = listOf(WrpTestFixtures.WRPAC)), ISSUER).getOrThrow()

            // One verification, pinned to the x5c leaf key: the trust decision belongs to the evaluator.
            assertEquals(1, verify.calls.size)
            val jwks = assertNotNull(verify.calls.single().trustedJwks)
            assertEquals("EC", ((jwks["keys"] as JsonArray)[0] as JsonObject)["kty"].let { (it as JsonPrimitive).content })

            assertEquals(listOf(WrpTestFixtures.WRPAC), evidence.signerChain)
            assertEquals(evidence, evaluator.seen.single())
            assertEquals(WrpTestFixtures.ACCESS_CERTIFICATE_IDENTIFIER, evidence.accessCertificate?.identifier?.raw)
            val certificate = evidence.registrationCertificates.single()
            assertEquals(registration, certificate.data)
            assertEquals(listOf(WrpTestFixtures.PROVIDER), certificate.signerChain)
            assertNull(certificate.decodeError)

            // Issuance check: sub names the access certificate subject; only the PID configuration is registered.
            val check = evidence.checkRegistration(configurations).getValue(registration)
            assertEquals(true, check.subjectMatches)
            assertEquals(listOf("membership"), check.uncoveredConfigurationIds)
            assertTrue(evidence.checkRegistration(mapOf("pid" to configurations.getValue("pid"))).getValue(registration).passed)
        }

    @Test
    fun untrustedSignerChainIsRefused() =
        runTest {
            val result =
                SignedMetadataVerifier(RecordingVerifyJwsCommand(execution), RecordingEvaluator(SignedIssuerMetadataTrustStatus.UNTRUSTED))
                    .verify(signedMetadata(x5c = listOf(WrpTestFixtures.WRPAC)), ISSUER)
            assertTrue(result.isErr)
            assertEquals("SIGNED_METADATA_UNTRUSTED", result.error.code)
        }

    @Test
    fun withoutEvaluationTheChainMustAnchorInTheConfiguredX509Trust() =
        runTest {
            val verify = RecordingVerifyJwsCommand(execution)
            SignedMetadataVerifier(verify, NotEvaluatedSignedIssuerMetadataTrustEvaluator()).verify(signedMetadata(x5c = listOf(WrpTestFixtures.WRPAC)), ISSUER).getOrThrow()

            assertEquals(2, verify.calls.size)
            assertNotNull(verify.calls[0].trustedJwks)
            // Second pass: header-resolved, i.e. through the X.509 trust anchors of the identifier resolution.
            assertNull(verify.calls[1].trustedJwks)
        }

    @Test
    fun metadataWithoutX5cKeepsTheExistingVerification() =
        runTest {
            val verify = RecordingVerifyJwsCommand(execution)
            val evidence = SignedMetadataVerifier(verify, RecordingEvaluator(SignedIssuerMetadataTrustStatus.NOT_EVALUATED)).verify(signedMetadata(x5c = null), ISSUER).getOrThrow()
            assertEquals(1, verify.calls.size)
            assertNull(verify.calls.single().trustedJwks)
            assertTrue(evidence.signerChain.isEmpty())
            assertNull(evidence.accessCertificate)
            assertEquals(1, evidence.registrationCertificates.size)
        }

    @Test
    fun issuerMismatchIsRefusedBeforeTrustEvaluation() =
        runTest {
            val evaluator = RecordingEvaluator(SignedIssuerMetadataTrustStatus.TRUSTED)
            val result = SignedMetadataVerifier(RecordingVerifyJwsCommand(execution), evaluator).verify(signedMetadata(x5c = listOf(WrpTestFixtures.WRPAC)), "https://other.example.com")
            assertEquals("SIGNED_METADATA_ISSUER_MISMATCH", result.error.code)
            assertTrue(evaluator.seen.isEmpty())
        }

    private fun signedMetadata(x5c: List<String>?): String {
        val header =
            buildJsonObject {
                put("alg", "ES256")
                put("typ", "openidvci-issuer-metadata+jwt")
                if (x5c != null) put("x5c", JsonArray(x5c.map(::JsonPrimitive)))
            }
        val payload =
            JsonObject(
                Oid4vciJson.lenientNoDefaults.encodeToJsonElement(CredentialIssuerMetadata.serializer(), metadata).jsonObject +
                    mapOf("sub" to JsonPrimitive(ISSUER), "iat" to JsonPrimitive(1_790_000_000)),
            )
        return listOf(header.toString(), payload.toString()).joinToString(".") { it.encodeToByteArray().encodeToBase64Url() } +
            "." + ByteArray(64) { 3 }.encodeToBase64Url()
    }

    /** Stands in for the JWS signature primitive; the signer chain logic around it is what is tested. */
    private class RecordingVerifyJwsCommand(
        execution: SessionExecution,
    ) : TypedServiceCommandAdapter<VerifyJwsArgs, JwsValidationResult, IdkError>(
            commandId = VerifyJwsCommand.COMMAND_ID,
            execution = execution,
            inputTypeToken = typeToken<VerifyJwsArgs>(),
            outputTypeToken = typeToken<JwsValidationResult>(),
        ),
        VerifyJwsCommand {
        val calls = mutableListOf<VerifyJwsArgs>()

        override val commandId: String get() = VerifyJwsCommand.COMMAND_ID

        override suspend fun supports(args: Any): Boolean = args is VerifyJwsArgs

        override suspend fun doExecute(
            args: VerifyJwsArgs,
            applyDuring: (VerifyJwsArgs) -> VerifyJwsArgs,
        ): IdkResult<JwsValidationResult, IdkError> {
            calls += args
            val compact = (args.jws as JwsCompact).value
            val payload = Json.parseToJsonElement(compact.split('.')[1].decodeFrom(Encoding.BASE64URL).decodeToString()).jsonObject
            return Ok(JwsValidationResult(jws = JwsJsonGeneralWithIdentifiers(payload = compact.split('.')[1], signatures = emptyList()), isValid = true, parsedPayload = payload))
        }
    }

    private class RecordingEvaluator(
        private val status: SignedIssuerMetadataTrustStatus,
    ) : SignedIssuerMetadataTrustEvaluator {
        val seen = mutableListOf<SignedIssuerMetadataEvidence>()

        override suspend fun evaluate(evidence: SignedIssuerMetadataEvidence): SignedIssuerMetadataTrustResult {
            seen += evidence
            return SignedIssuerMetadataTrustResult(status)
        }
    }

    private companion object {
        const val ISSUER = "https://issuer.example.com"
        const val PID_VCT = "urn:eudi:pid:1"
    }
}
