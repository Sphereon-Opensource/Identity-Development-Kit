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

package com.sphereon.openid.oid4vp.verifier.impl

import com.sphereon.core.api.Encoding
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.decodeFrom
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyInfoType
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.openid.oid4vp.common.ClientIdScheme
import com.sphereon.openid.oid4vp.common.ResponseMode
import com.sphereon.openid.oid4vp.dcql.ClaimsPathPointer
import com.sphereon.openid.oid4vp.dcql.DcqlClaimQuery
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import com.sphereon.openid.oid4vp.dcql.DcqlQuery
import com.sphereon.openid.oid4vp.dcql.sdJwtVcMeta
import com.sphereon.openid.oid4vp.verifier.CreateAuthorizationRequestArgs
import com.sphereon.openid.oid4vp.verifier.CreatedAuthorizationRequest
import com.sphereon.openid.oid4vp.verifier.impl.testutil.Oid4vpVerifierTestContext
import com.sphereon.openid.oid4vp.verifier.requesturi.RequestObjectSigningConfig
import com.sphereon.openid.oid4vp.verifier.requesturi.VerifierSignerBinding
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateFormat
import com.sphereon.trust.eudi.wrp.impl.DefaultWrpRegistrationCertificateCodec
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The verifier presents the registration certificate that covers the DCQL query in `verifier_info`
 * (TS 119 472-2 RO-13..16 as amended by CIR (EU) 2026/1731) and never sends a query its registration does not cover.
 */
class VerifierRegistrationCertificateTest {
    private val testContext = Oid4vpVerifierTestContext("verifier-registration-certificate-test", this)
    private val codec = DefaultWrpRegistrationCertificateCodec()

    private val ageCertificate =
        WrpTestFixtures.configured(
            WrpTestFixtures.payload("age-check", listOf(WrpTestFixtures.sdJwtCredential(PID_VCT, "age_over_18"))),
        )
    private val kycCertificate =
        WrpTestFixtures.configured(
            WrpTestFixtures.payload("kyc", listOf(WrpTestFixtures.sdJwtCredential(PID_VCT, "given_name", "family_name", "age_over_18"))),
        )

    @Test
    fun choosesTheCertificateCoveringTheQueryAndEmitsVerifierInfo() =
        runTest {
            val result = create(config(certificates = listOf(ageCertificate, kycCertificate)), query("given_name", "family_name"))

            val verifierInfo = result.getOrThrow().request.additionalParameters["verifier_info"] as JsonArray
            assertEquals(1, verifierInfo.size)
            val element = verifierInfo[0] as JsonObject
            assertEquals(setOf("format", "data"), element.keys)
            assertEquals("registration_cert", element["format"]!!.jsonPrimitive.content)
            // OIDFVP-HAIP-COMMON-REQ-RO-16: base64url of the serialized registration certificate.
            val data = element["data"]!!.jsonPrimitive.content
            assertEquals(kycCertificate.encodeToByteArray().encodeToBase64Url(), data)
            val decoded = codec.decode(codec.fromInfoData(data).getOrThrow()).getOrThrow()
            assertEquals("kyc", decoded.payload.intendedUseId)
        }

    @Test
    fun firstCoveringCertificateWinsForANarrowQuery() =
        runTest {
            val result = create(config(certificates = listOf(ageCertificate, kycCertificate)), query("age_over_18"))
            assertEquals("age-check", presentedIntendedUse(result.getOrThrow()))
        }

    @Test
    fun refusesAQueryNoRegistrationCovers() =
        runTest {
            val result = create(config(certificates = listOf(ageCertificate, kycCertificate)), query("given_name", "birth_date"))

            assertTrue(result.isErr)
            assertEquals(VerifierRegistrationCertificateErrors.NOT_COVERED, result.error.code)
            assertTrue(result.error.message.defaultMessage.contains("birth_date"), result.error.message.defaultMessage)
        }

    @Test
    fun refusesAWholeCredentialRequestAgainstClaimRegistrations() =
        runTest {
            val result = create(config(certificates = listOf(kycCertificate)), query())
            assertEquals(VerifierRegistrationCertificateErrors.NOT_COVERED, result.error.code)
        }

    @Test
    fun pinnedIntendedUseMustCoverTheQuery() =
        runTest {
            val certificates = config(certificates = listOf(ageCertificate, kycCertificate))

            val pinnedCovering = create(certificates, query("age_over_18"), intendedUseId = "kyc")
            assertEquals("kyc", presentedIntendedUse(pinnedCovering.getOrThrow()))

            val pinnedNotCovering = create(certificates, query("given_name"), intendedUseId = "age-check")
            assertEquals(VerifierRegistrationCertificateErrors.NOT_COVERED, pinnedNotCovering.error.code)

            val unknown = create(certificates, query("age_over_18"), intendedUseId = "marketing")
            assertEquals(VerifierRegistrationCertificateErrors.INTENDED_USE_UNKNOWN, unknown.error.code)
        }

    @Test
    fun expiredCertificatesAreNotPresented() =
        runTest {
            val expired =
                WrpTestFixtures.configured(
                    WrpTestFixtures.payload("kyc-old", listOf(WrpTestFixtures.sdJwtCredential(PID_VCT, "given_name")), expiresInSeconds = -3600),
                )
            val result = create(config(certificates = listOf(expired, kycCertificate)), query("given_name"))
            assertEquals("kyc", presentedIntendedUse(result.getOrThrow()))
        }

    @Test
    fun acceptsCwtRegistrationCertificatesAsBase64Url() =
        runTest {
            val cwt =
                WrpTestFixtures.configured(
                    WrpTestFixtures.payload("kyc-cwt", listOf(WrpTestFixtures.sdJwtCredential(PID_VCT, "given_name"))),
                    WrpRegistrationCertificateFormat.CWT,
                )
            val result = create(config(certificates = listOf(cwt)), query("given_name"))
            val data = ((result.getOrThrow().request.additionalParameters["verifier_info"] as JsonArray)[0] as JsonObject)["data"]!!.jsonPrimitive.content
            assertEquals(cwt, data)
            assertEquals(WrpRegistrationCertificateFormat.CWT, codec.fromInfoData(data).getOrThrow().format)
        }

    @Test
    fun withoutRegistrationCertificatesNothingIsEmitted() =
        runTest {
            val result = create(config(certificates = emptyList()), query("given_name"))
            assertNull(result.getOrThrow().request.additionalParameters["verifier_info"])
        }

    @Test
    fun invalidConfiguredCertificateFailsTheRequest() =
        runTest {
            val result = create(config(certificates = listOf("not-a-registration-certificate")), query("given_name"))
            assertEquals(VerifierRegistrationCertificateErrors.INVALID, result.error.code)
        }

    @Test
    fun eudiProfileAcceptsAnAccessCertificateWithX509Hash() =
        runTest {
            val result = create(config(eudiProfile = true, certificates = listOf(kycCertificate), chain = listOf(WrpTestFixtures.WRPAC)), query("given_name"))

            val request = result.getOrThrow().request
            assertTrue(request.clientId.startsWith("x509_hash:"), request.clientId)
            assertEquals(x509Hash(WrpTestFixtures.WRPAC), request.clientId.removePrefix("x509_hash:"))
            assertEquals("kyc", presentedIntendedUse(result.getOrThrow()))
        }

    @Test
    fun eudiProfileRequiresARegistrationCertificate() =
        runTest {
            val result = create(config(eudiProfile = true, certificates = emptyList(), chain = listOf(WrpTestFixtures.WRPAC)), query("given_name"))
            assertEquals(VerifierRegistrationCertificateErrors.MISSING, result.error.code)
        }

    @Test
    fun eudiProfileRequiresSigning() =
        runTest {
            val result = create(config(eudiProfile = true, enabled = false, certificates = listOf(kycCertificate)), query("given_name"))
            assertEquals(VerifierRegistrationCertificateErrors.EUDI_PROFILE, result.error.code)
        }

    @Test
    fun eudiProfileRefusesASigningCertificateThatIsNoAccessCertificate() =
        runTest {
            val result = create(config(eudiProfile = true, certificates = listOf(kycCertificate), chain = listOf(WrpTestFixtures.NOT_WRPAC)), query("given_name"))
            assertEquals(VerifierRegistrationCertificateErrors.ACCESS_CERTIFICATE, result.error.code)
            assertTrue(result.error.message.defaultMessage.contains("GEN-6.6.1-03"), result.error.message.defaultMessage)
        }

    @Test
    fun eudiProfileRequiresEs256() =
        runTest {
            val result = create(config(eudiProfile = true, certificates = listOf(kycCertificate), chain = listOf(WrpTestFixtures.WRPAC_P384)), query("given_name"))
            assertEquals(VerifierRegistrationCertificateErrors.EUDI_PROFILE, result.error.code)
        }

    @Test
    fun eudiProfileRequiresTheRegistrationCertificateToNameTheAccessCertificateSubject() =
        runTest {
            val foreign =
                WrpTestFixtures.configured(
                    WrpTestFixtures.payload("kyc", listOf(WrpTestFixtures.sdJwtCredential(PID_VCT, "given_name")), sub = "NTRNL-99999999"),
                )
            val profile = create(config(eudiProfile = true, certificates = listOf(foreign), chain = listOf(WrpTestFixtures.WRPAC)), query("given_name"))
            assertEquals(VerifierRegistrationCertificateErrors.EUDI_PROFILE, profile.error.code)

            // Outside the profile the mismatch is logged and the request still goes out.
            val lenient = create(config(accessCertificate = true, certificates = listOf(foreign), chain = listOf(WrpTestFixtures.WRPAC)), query("given_name"))
            assertEquals("kyc", presentedIntendedUse(lenient.getOrThrow()))
        }

    @Test
    fun eudiProfileRefusesANonX509ClientIdentifier() =
        runTest {
            val result =
                create(
                    config(eudiProfile = true, certificates = listOf(kycCertificate), chain = listOf(WrpTestFixtures.WRPAC)),
                    query("given_name"),
                    clientId = "decentralized_identifier:did:jwk:abc",
                )
            assertEquals(VerifierRegistrationCertificateErrors.EUDI_PROFILE, result.error.code)
        }

    private suspend fun create(
        config: RequestObjectSigningConfig,
        query: DcqlQuery,
        intendedUseId: String? = null,
        clientId: String = "https://verifier.example.com",
    ): IdkResult<CreatedAuthorizationRequest, IdkError> =
        CreateAuthorizationRequestCommandImpl(
            execution = testContext.execution,
            authorizationSessionStore = TestAuthorizationSessionStore(),
            parseTransactionDataCommand = com.sphereon.openid.oid4vp.common.impl.ParseTransactionDataCommandImpl(testContext.execution),
            requestObjectSigningConfig = config,
        ).createAuthorizationRequest(
            CreateAuthorizationRequestArgs(
                instanceId = "rp-certs",
                dcqlQuery = query,
                clientId = clientId,
                responseUri = "https://verifier.example.com/response",
                responseMode = ResponseMode.DIRECT_POST,
                nonce = "nonce-registration-certificate",
                intendedUseId = intendedUseId,
            ),
        )

    private fun presentedIntendedUse(created: CreatedAuthorizationRequest): String? {
        val element = (created.request.additionalParameters["verifier_info"] as JsonArray)[0] as JsonObject
        val data = (element["data"] as JsonPrimitive).content
        return codec.decode(codec.fromInfoData(data).getOrThrow()).getOrThrow().payload.intendedUseId
    }

    private fun query(vararg claims: String): DcqlQuery =
        DcqlQuery(
            credentials =
                listOf(
                    DcqlCredentialQuery(
                        id = "pid",
                        format = "dc+sd-jwt",
                        meta = sdJwtVcMeta(PID_VCT),
                        claims = claims.map { DcqlClaimQuery(path = ClaimsPathPointer(listOf(JsonPrimitive(it)))) }.takeIf { it.isNotEmpty() },
                    ),
                ),
        )

    private fun x509Hash(leafBase64: String): String = hash(leafBase64.decodeFrom(Encoding.BASE64), DigestAlg.SHA256).encodeToBase64Url()

    private fun config(
        certificates: List<String>,
        eudiProfile: Boolean = false,
        accessCertificate: Boolean = false,
        enabled: Boolean = eudiProfile || accessCertificate,
        chain: List<String> = emptyList(),
    ): RequestObjectSigningConfig =
        object : RequestObjectSigningConfig {
            override val enabled: Boolean = enabled
            override val audience: String = "https://self-issued.me/v2"
            override val expirationSeconds: Long = 60
            override val eudiProfile: Boolean = eudiProfile
            override val accessCertificate: Boolean = accessCertificate

            override suspend fun resolveSigningKey(): KeyInfoType<*> = KeyInfo<Nothing>(alias = "rp-access-certificate")

            override suspend fun resolveSignerBinding(scheme: ClientIdScheme?): VerifierSignerBinding? =
                if (chain.isEmpty()) {
                    null
                } else {
                    VerifierSignerBinding.X509Hash(certificateHash = x509Hash(chain.first()), certificateChain = chain)
                }

            override suspend fun registrationCertificates(): List<String> = certificates
        }

    private companion object {
        const val PID_VCT = "urn:eudi:pid:1"
    }
}
