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

package com.sphereon.openid.oid4vp.holder.impl

import com.sphereon.core.api.Encoding
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.decodeFrom
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.ktor.http.client.provider.HttpClientEngineType
import com.sphereon.ktor.http.client.provider.HttpClientFactory
import com.sphereon.ktor.http.client.provider.HttpClientOptions
import com.sphereon.oauth2.common.model.AuthorizationRequest
import com.sphereon.openid.oid4vp.common.ValidateClientIdArgs
import com.sphereon.openid.oid4vp.common.ValidateClientIdCommand
import com.sphereon.openid.oid4vp.common.ValidateClientIdResult
import com.sphereon.openid.oid4vp.common.impl.ParseClientIdCommandImpl
import com.sphereon.openid.oid4vp.common.impl.ParseTransactionDataCommandImpl
import com.sphereon.openid.oid4vp.holder.ResolvedOid4vpRequest
import com.sphereon.openid.oid4vp.holder.impl.command.ResolveClientMetadataCommandImpl
import com.sphereon.openid.oid4vp.holder.requestedCredentials
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateFormat
import com.sphereon.trust.eudi.wrp.WrpSubjectKind
import com.sphereon.trust.eudi.wrp.impl.DefaultWrpOverAskingEvaluator
import io.ktor.client.HttpClient
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The holder decodes `verifier_info` registration certificates and exposes the access certificate of an x509 client,
 * without deciding trust (TS 119 472-2 RO-13..16, RO-23 as amended by CIR (EU) 2026/1731).
 */
class HolderRegistrationCertificateTest {
    private val execution = TestExecutionContext.createExecution()
    private val command =
        ResolveAuthorizationRequestCommandImpl(
            parseClientIdCommand = ParseClientIdCommandImpl(execution),
            validateClientIdCommand = AcceptingValidateClientIdCommand(execution),
            resolveClientMetadataCommand = ResolveClientMetadataCommandImpl(NoNetworkHttpClientFactory, execution),
            parseTransactionDataCommand = ParseTransactionDataCommandImpl(execution),
            execution = execution,
        )

    private val jwt =
        WrpTestFixtures.registrationCertificate(
            WrpTestFixtures.payload("kyc", listOf(WrpTestFixtures.sdJwtCredential(PID_VCT, "given_name", "family_name"))),
        )
    private val cwt =
        WrpTestFixtures.registrationCertificate(
            WrpTestFixtures.payload("age", listOf(WrpTestFixtures.sdJwtCredential(PID_VCT, "age_over_18"))),
            WrpRegistrationCertificateFormat.CWT,
        )

    @Test
    fun decodesRegistrationCertificatesAndKeepsOtherVerifierInfo() =
        runTest {
            val resolved =
                resolve(
                    verifierInfo =
                        JsonArray(
                            listOf(
                                element("registration_cert", WrpTestFixtures.infoData(jwt)),
                                element("registration_cert", WrpTestFixtures.infoData(cwt)),
                                // A compact JWT given as-is is accepted too.
                                element("registration_cert", jwt.compactJwt!!),
                                element("ebwoid", "eyJhbGciOiJFUzI1NiJ9.e30.c2ln"),
                                element("registration_cert", "not-a-certificate"),
                            ),
                        ),
                )

            assertEquals(5, resolved.verifierAttestations?.size)
            val certificates = resolved.registrationCertificates
            assertEquals(4, certificates.size)
            assertEquals(listOf("kyc", "age", "kyc", null), certificates.map { it.payload?.intendedUseId })
            assertEquals(listOf(WrpRegistrationCertificateFormat.JWT, WrpRegistrationCertificateFormat.CWT, WrpRegistrationCertificateFormat.JWT, null), certificates.map { it.format })
            assertEquals(listOf(WrpTestFixtures.PROVIDER), certificates[0].signerChain)
            assertEquals(WrpTestFixtures.infoData(jwt), certificates[0].data)
            assertNotNull(certificates[3].decodeError)
            assertNull(certificates[3].payload)
        }

    @Test
    fun exposesTheAccessCertificateOfAnX509HashClient() =
        runTest {
            val resolved = resolve(verifierInfo = JsonArray(listOf(element("registration_cert", WrpTestFixtures.infoData(jwt)))))

            assertEquals(listOf(WrpTestFixtures.WRPAC, WrpTestFixtures.CA), resolved.verifierInfo.requestObjectCertificateChain)
            val access = assertNotNull(resolved.accessCertificate)
            assertEquals(WrpSubjectKind.LEGAL_PERSON, access.subjectKind)
            assertEquals(WrpTestFixtures.ACCESS_CERTIFICATE_IDENTIFIER, access.identifier?.raw)
            assertEquals("Example Relying Party Service", access.displayName)
            assertEquals("service-1", access.serviceIdentifier)
            assertTrue(resolved.accessCertificateProfileIssues.none { it.severity.name == "ERROR" }, resolved.accessCertificateProfileIssues.toString())
            assertEquals(access.identifier?.raw, resolved.registrationCertificates.single().payload?.sub)
        }

    @Test
    fun requestedCredentialsFeedTheOverAskingEvaluation() =
        runTest {
            val resolved =
                resolve(
                    verifierInfo = JsonArray(listOf(element("registration_cert", WrpTestFixtures.infoData(cwt)))),
                    claims = listOf("given_name"),
                )
            val requested = resolved.requestedCredentials()
            assertEquals(listOf(listOf(JsonPrimitive("given_name"))), requested.single().claimPaths)

            val evaluation = DefaultWrpOverAskingEvaluator().evaluate(requested, resolved.registrationCertificates.single().registeredCredentials)
            assertFalse(evaluation.withinRegistration)
            assertEquals(listOf(listOf(JsonPrimitive("given_name"))), evaluation.results.single().excessClaimPaths)
        }

    @Test
    fun nonX509ClientsHaveNoAccessCertificate() =
        runTest {
            val resolved =
                resolve(
                    verifierInfo = JsonArray(listOf(element("registration_cert", WrpTestFixtures.infoData(jwt)))),
                    clientId = "redirect_uri:https://verifier.example.com/response",
                    x5c = null,
                )
            assertNull(resolved.accessCertificate)
            assertEquals(1, resolved.registrationCertificates.size)
        }

    @Test
    fun requestWithoutVerifierInfoHasNoRegistrationCertificates() =
        runTest {
            val resolved = resolve(verifierInfo = null)
            assertTrue(resolved.registrationCertificates.isEmpty())
            assertNotNull(resolved.accessCertificate)
        }

    private suspend fun resolve(
        verifierInfo: JsonArray?,
        claims: List<String> = listOf("given_name", "family_name"),
        clientId: String = "x509_hash:" + hash(WrpTestFixtures.WRPAC.decodeFrom(Encoding.BASE64), DigestAlg.SHA256).encodeToBase64Url(),
        x5c: List<String>? = listOf(WrpTestFixtures.WRPAC, WrpTestFixtures.CA),
    ): ResolvedOid4vpRequest {
        val dcql =
            Json.parseToJsonElement(
                """{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["$PID_VCT"]},""" +
                    """"claims":[${claims.joinToString(",") { """{"path":["$it"]}""" }}]}]}""",
            )
        val parameters =
            buildMap {
                put("dcql_query", dcql)
                put("response_uri", JsonPrimitive("https://verifier.example.com/response"))
                verifierInfo?.let { put("verifier_info", it) }
                if (x5c != null) {
                    put("__idk_jar_used", JsonPrimitive(true))
                    put("__idk_jar_x5c", JsonArray(x5c.map(::JsonPrimitive)))
                }
            }
        val request =
            AuthorizationRequest(
                clientId = clientId,
                responseType = "vp_token",
                nonce = "nonce-holder-registration",
                responseMode = "direct_post",
                state = "state-1",
                additionalParameters = parameters,
            )
        val result: IdkResult<ResolvedOid4vpRequest, IdkError> = command.resolveAuthorizationRequest(request)
        return result.getOrThrow()
    }

    private fun element(
        format: String,
        data: String,
    ) = buildJsonObject {
        put("format", format)
        put("data", data)
    }

    private class AcceptingValidateClientIdCommand(
        execution: SessionExecution,
    ) : TypedServiceCommandAdapter<ValidateClientIdArgs, ValidateClientIdResult, IdkError>(
            commandId = ValidateClientIdCommand.COMMAND_ID,
            execution = execution,
            inputTypeToken = typeToken<ValidateClientIdArgs>(),
            outputTypeToken = typeToken<ValidateClientIdResult>(),
        ),
        ValidateClientIdCommand {
        override val commandId: String get() = ValidateClientIdCommand.COMMAND_ID

        override suspend fun supports(args: Any): Boolean = args is ValidateClientIdArgs

        override suspend fun doExecute(
            args: ValidateClientIdArgs,
            applyDuring: (ValidateClientIdArgs) -> ValidateClientIdArgs,
        ): IdkResult<ValidateClientIdResult, IdkError> =
            Ok(ValidateClientIdResult(valid = true, scheme = args.parsedClientId.clientIdScheme, clientId = args.parsedClientId.clientId))
    }

    private object NoNetworkHttpClientFactory : HttpClientFactory {
        override fun createClient(options: HttpClientOptions): HttpClient = error("verifier_info decoding must not open an HTTP client")

        override fun isSupportedOptions(options: HttpClientOptions) = true

        override fun getEngineTypesSupported() = listOf(HttpClientEngineType.CIO)

        override fun getEngineTypeDefault() = HttpClientEngineType.CIO
    }

    private companion object {
        const val PID_VCT = "urn:eudi:pid:1"
    }
}
