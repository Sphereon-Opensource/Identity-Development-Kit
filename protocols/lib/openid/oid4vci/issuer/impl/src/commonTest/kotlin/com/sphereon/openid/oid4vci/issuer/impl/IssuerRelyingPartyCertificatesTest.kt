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

package com.sphereon.openid.oid4vci.issuer.impl

import com.sphereon.core.api.Encoding
import com.sphereon.core.api.decodeFrom
import com.sphereon.openid.oid4vci.common.Oid4vciJson
import com.sphereon.openid.oid4vci.common.issuerInfo
import com.sphereon.openid.oid4vci.common.issuerInfoRegistrationCertificates
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialIssuerMetadata
import com.sphereon.openid.oid4vci.common.withIssuerInfo
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerRelyingPartyCertificateErrors
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerRelyingPartyCertificates
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateFormat
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Issuer access certificate and `issuer_info` handling (ETSI TS 119 472-3 as amended by CIR (EU) 2026/1731). */
class IssuerRelyingPartyCertificatesTest {
    private val certificates = IssuerRelyingPartyCertificates()

    private val configurations =
        mapOf(
            "pid" to CredentialConfigurationSupported(format = "dc+sd-jwt", vct = PID_VCT),
            "mdl" to CredentialConfigurationSupported(format = "mso_mdoc", doctype = MDL_DOCTYPE),
        )

    private val providing =
        WrpTestFixtures.payload(
            providesAttestations =
                listOf(
                    WrpTestFixtures.sdJwtCredential(PID_VCT),
                    WrpTestFixtures.mdocCredential(MDL_DOCTYPE, "org.iso.18013.5.1"),
                ),
        )

    @Test
    fun accessCertificateChainDropsTheTrustAnchor() {
        val chain = certificates.accessCertificateChain(listOf(WrpTestFixtures.WRPAC, WrpTestFixtures.CA), eudiProfile = true).getOrThrow()
        // ISS-MDATA-ACC_CERT-4.2.2-02/03: signing certificate first, path without the trust anchor.
        assertEquals(listOf(WrpTestFixtures.WRPAC), chain.x5c)
        assertEquals(WrpTestFixtures.ACCESS_CERTIFICATE_IDENTIFIER, chain.accessCertificate.identifier?.raw)
    }

    @Test
    fun accessCertificateProfileIsEnforced() {
        val notAccess = certificates.accessCertificateChain(listOf(WrpTestFixtures.NOT_WRPAC, WrpTestFixtures.CA), eudiProfile = false)
        assertEquals(IssuerRelyingPartyCertificateErrors.ACCESS_CERTIFICATE, notAccess.error.code)

        val p384 = certificates.accessCertificateChain(listOf(WrpTestFixtures.WRPAC_P384), eudiProfile = true)
        assertEquals(IssuerRelyingPartyCertificateErrors.EUDI_PROFILE, p384.error.code)

        val empty = certificates.accessCertificateChain(emptyList(), eudiProfile = false)
        assertEquals(IssuerRelyingPartyCertificateErrors.ACCESS_CERTIFICATE, empty.error.code)
    }

    @Test
    fun issuerInfoCarriesTheRegistrationCertificateItself() {
        val jwt = WrpTestFixtures.configured(providing)
        val access = certificates.accessCertificateChain(listOf(WrpTestFixtures.WRPAC), eudiProfile = true).getOrThrow().accessCertificate

        val publication = certificates.issuerInfo(listOf(jwt), configurations, access, eudiProfile = true).getOrThrow()

        assertTrue(publication.warnings.isEmpty(), publication.warnings.toString())
        val element = publication.elements.single()
        assertEquals("registration_cert", element.format)
        // ISS-MDATA-REG_CERT-4.2.3-06: the data member is the registration certificate (a compact JWT).
        assertEquals(jwt, element.dataString)
    }

    @Test
    fun issuerInfoIsATopLevelMetadataParameter() {
        val jwt = WrpTestFixtures.configured(providing)
        val publication = certificates.issuerInfo(listOf(jwt), configurations, null, eudiProfile = false).getOrThrow()
        val metadata =
            CredentialIssuerMetadata(
                credentialIssuer = "https://issuer.example.com",
                credentialEndpoint = "https://issuer.example.com/credential",
                credentialConfigurationsSupported = configurations,
            ).withIssuerInfo(publication.elements)

        val payload = Oid4vciJson.lenientNoDefaults.encodeToJsonElement(CredentialIssuerMetadata.serializer(), metadata).jsonObject
        val issuerInfo = payload["issuer_info"] as JsonArray
        assertEquals("registration_cert", (issuerInfo[0] as JsonObject)["format"]!!.jsonPrimitive.content)
        assertEquals(jwt, (issuerInfo[0] as JsonObject)["data"]!!.jsonPrimitive.content)

        val decoded = Oid4vciJson.lenient.decodeFromJsonElement(CredentialIssuerMetadata.serializer(), payload)
        assertEquals(listOf(jwt), decoded.issuerInfoRegistrationCertificates)
        assertEquals(1, decoded.issuerInfo.size)
    }

    @Test
    fun cwtRegistrationCertificateTravelsAsBase64Url() {
        val cwt = WrpTestFixtures.configured(providing, WrpRegistrationCertificateFormat.CWT)
        val publication = certificates.issuerInfo(listOf(cwt), configurations, null, eudiProfile = false).getOrThrow()
        val data = publication.elements.single().dataString!!
        assertEquals(cwt, data)
        assertTrue(data.decodeFrom(Encoding.BASE64URL).isNotEmpty())
    }

    @Test
    fun uncoveredConfigurationsWarnOrRefuseInTheProfile() {
        val pidOnly = WrpTestFixtures.configured(WrpTestFixtures.payload(providesAttestations = listOf(WrpTestFixtures.sdJwtCredential(PID_VCT))))

        val lenient = certificates.issuerInfo(listOf(pidOnly), configurations, null, eudiProfile = false).getOrThrow()
        assertEquals(1, lenient.elements.size)
        assertTrue(lenient.warnings.single().contains("mdl"), lenient.warnings.toString())

        val profile = certificates.issuerInfo(listOf(pidOnly), configurations, null, eudiProfile = true)
        assertEquals(IssuerRelyingPartyCertificateErrors.EUDI_PROFILE, profile.error.code)
    }

    @Test
    fun registrationCertificateMustNameTheAccessCertificateSubjectInTheProfile() {
        val foreign = WrpTestFixtures.configured(WrpTestFixtures.payload(providesAttestations = providing.providesAttestations, sub = "NTRNL-99999999"))
        val access = certificates.accessCertificateChain(listOf(WrpTestFixtures.WRPAC), eudiProfile = false).getOrThrow().accessCertificate

        val lenient = certificates.issuerInfo(listOf(foreign), configurations, access, eudiProfile = false).getOrThrow()
        assertTrue(lenient.warnings.any { it.contains("GEN-5.2.4-02") }, lenient.warnings.toString())

        val profile = certificates.issuerInfo(listOf(foreign), configurations, access, eudiProfile = true)
        assertEquals(IssuerRelyingPartyCertificateErrors.EUDI_PROFILE, profile.error.code)
    }

    @Test
    fun profileRequiresARegistrationCertificate() {
        assertEquals(IssuerRelyingPartyCertificateErrors.EUDI_PROFILE, certificates.issuerInfo(emptyList(), configurations, null, eudiProfile = true).error.code)
        assertTrue(certificates.issuerInfo(emptyList(), configurations, null, eudiProfile = false).getOrThrow().elements.isEmpty())
        assertEquals(
            IssuerRelyingPartyCertificateErrors.REGISTRATION_CERTIFICATE,
            certificates.issuerInfo(listOf("garbage"), configurations, null, eudiProfile = false).error.code,
        )
    }

    private companion object {
        const val PID_VCT = "urn:eudi:pid:1"
        const val MDL_DOCTYPE = "org.iso.18013.5.1.mDL"
    }
}
