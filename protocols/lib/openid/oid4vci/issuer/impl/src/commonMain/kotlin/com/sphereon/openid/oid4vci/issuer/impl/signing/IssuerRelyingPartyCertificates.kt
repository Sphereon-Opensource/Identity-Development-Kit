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

package com.sphereon.openid.oid4vci.issuer.impl.signing

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.interop.getPublicKeyJwk
import com.sphereon.crypto.core.jose.JwaCurve
import com.sphereon.crypto.core.x509.certificateFromBase64Der
import com.sphereon.openid.oid4vci.common.Oid4vciIssuerInfoElement
import com.sphereon.openid.oid4vci.common.checkIssuerRegistrationCertificate
import com.sphereon.openid.oid4vci.common.providesAttestationsCover
import com.sphereon.openid.oid4vci.common.registrationCertificateIssuerInfo
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.trust.eudi.wrp.WrpAccessCertificate
import com.sphereon.trust.eudi.wrp.WrpAccessCertificateParser
import com.sphereon.trust.eudi.wrp.WrpIssueSeverity
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificate
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateCodec
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateFormat
import com.sphereon.trust.eudi.wrp.impl.DefaultWrpAccessCertificateParser
import com.sphereon.trust.eudi.wrp.impl.DefaultWrpRegistrationCertificateCodec
import kotlin.time.Clock
import kotlin.time.Instant

/** The metadata signing chain of an access certificate: `x5c` without the trust anchor and the parsed leaf. */
data class IssuerAccessCertificateChain(
    val x5c: List<String>,
    val accessCertificate: WrpAccessCertificate,
)

/** The `issuer_info` elements to publish and the findings that did not stop publication. */
data class IssuerInfoPublication(
    val elements: List<Oid4vciIssuerInfoElement>,
    val registrationCertificates: List<WrpRegistrationCertificate>,
    val warnings: List<String>,
)

/** Stable error codes of the issuer's access / registration certificate handling. */
object IssuerRelyingPartyCertificateErrors {
    const val ACCESS_CERTIFICATE = "oid4vci_access_certificate_invalid"
    const val REGISTRATION_CERTIFICATE = "oid4vci_registration_certificate_invalid"
    const val EUDI_PROFILE = "oid4vci_eudi_profile_violation"
}

/**
 * Issuer side of the EUDI relying-party certificates (ETSI TS 119 472-3 as amended by CIR (EU) 2026/1731):
 *
 * - the metadata signing certificate is the issuer's access certificate (ISS-MDATA-4.2.1-02), sent in `x5c` with its
 *   path but without the trust anchor (ISS-MDATA-ACC_CERT-4.2.2-01..03);
 * - `issuer_info` carries the registration certificate (ISS-MDATA-REG_CERT-4.2.3-01..06), whose
 *   `provides_attestations` should cover every offered credential configuration and whose `sub` names the access
 *   certificate subject.
 *
 * Outside the EUDI profile a coverage or subject gap is a warning; in the profile it refuses the metadata.
 */
class IssuerRelyingPartyCertificates(
    private val codec: WrpRegistrationCertificateCodec = DefaultWrpRegistrationCertificateCodec(),
    private val accessCertificateParser: WrpAccessCertificateParser = DefaultWrpAccessCertificateParser(),
    private val clock: () -> Instant = { Clock.System.now() },
) {
    /**
     * Turns the stored signing chain (leaf first, possibly ending in the root) into the `x5c` to publish and checks the
     * leaf against the access certificate profile. The EUDI profile also requires a P-256 (ES256) key.
     */
    fun accessCertificateChain(
        storedChain: List<String>,
        eudiProfile: Boolean,
    ): IdkResult<IssuerAccessCertificateChain, IdkError> {
        if (storedChain.isEmpty()) {
            return error(IssuerRelyingPartyCertificateErrors.ACCESS_CERTIFICATE, "The metadata signing key has no certificate chain")
        }
        val certificates =
            try {
                storedChain.map { certificateFromBase64Der(it) }
            } catch (expected: Exception) {
                return error(IssuerRelyingPartyCertificateErrors.ACCESS_CERTIFICATE, "The metadata signing chain cannot be decoded: ${expected.message}")
            }
        val leaf = certificates.first()
        val terminal = certificates.last()
        val x5c = if (certificates.size > 1 && terminal.issuerDN == terminal.subjectDN) storedChain.dropLast(1) else storedChain
        val issues = accessCertificateParser.validateProfile(leaf, clock()).filter { it.severity == WrpIssueSeverity.ERROR }
        if (issues.isNotEmpty()) {
            return error(
                IssuerRelyingPartyCertificateErrors.ACCESS_CERTIFICATE,
                "The metadata signing certificate is not a valid access certificate: " + issues.joinToString("; ") { "${it.requirementId}: ${it.message}" },
            )
        }
        if (eudiProfile) {
            val crv =
                try {
                    leaf.getPublicKeyJwk().crv
                } catch (expected: Exception) {
                    null
                }
            if (crv != JwaCurve.P_256) {
                return error(IssuerRelyingPartyCertificateErrors.EUDI_PROFILE, "The EUDI profile requires an ES256 (P-256) metadata signing key, found curve '$crv'")
            }
        }
        val accessCertificate = accessCertificateParser.parse(leaf).getOrElse { return Err(it) }
        return Ok(IssuerAccessCertificateChain(x5c = x5c, accessCertificate = accessCertificate))
    }

    /**
     * Builds the `issuer_info` elements from the [configured] registration certificates and checks them against the
     * offered [configurations] and the [accessCertificate].
     */
    fun issuerInfo(
        configured: List<String>,
        configurations: Map<String, CredentialConfigurationSupported>,
        accessCertificate: WrpAccessCertificate?,
        eudiProfile: Boolean,
    ): IdkResult<IssuerInfoPublication, IdkError> {
        if (configured.isEmpty()) {
            return if (eudiProfile) {
                error(IssuerRelyingPartyCertificateErrors.EUDI_PROFILE, "The EUDI profile requires a registration certificate in issuer_info; none is configured")
            } else {
                Ok(IssuerInfoPublication(emptyList(), emptyList(), emptyList()))
            }
        }
        val warnings = mutableListOf<String>()
        val elements = mutableListOf<Oid4vciIssuerInfoElement>()
        val payloads = mutableListOf<WrpRegistrationCertificate>()
        val now = clock().epochSeconds
        for (raw in configured) {
            val serialized =
                codec.fromInfoData(raw).getOrElse {
                    return error(IssuerRelyingPartyCertificateErrors.REGISTRATION_CERTIFICATE, "A configured registration certificate cannot be read: ${it.message.defaultMessage}")
                }
            val decoded =
                codec.decode(serialized).getOrElse {
                    return error(IssuerRelyingPartyCertificateErrors.REGISTRATION_CERTIFICATE, "A configured registration certificate cannot be decoded: ${it.message.defaultMessage}")
                }
            val payload = decoded.payload
            if (payload.exp != null && payload.exp!! <= now) {
                warnings += "Registration certificate ${payload.sub ?: ""} expired at ${payload.exp}; it is not published"
                continue
            }
            if (payload.providesAttestations.isNullOrEmpty()) {
                warnings += "Registration certificate ${payload.sub ?: ""} has no provides_attestations"
            }
            if (accessCertificate != null) {
                val check = checkIssuerRegistrationCertificate(payload, accessCertificate, emptyMap())
                if (check.subjectMatches == false) {
                    val message =
                        "Registration certificate sub '${payload.sub}' does not name the access certificate subject " +
                            "'${accessCertificate.identifier?.raw}' (TS 119 475 GEN-5.2.4-02)"
                    if (eudiProfile) return error(IssuerRelyingPartyCertificateErrors.EUDI_PROFILE, message)
                    warnings += message
                }
            }
            // ISS-MDATA-REG_CERT-4.2.3-06: the data member is the registration certificate itself. A CWT is binary, so
            // it travels as base64url like the OpenID4VP verifier_info data member.
            val data =
                when (serialized.format) {
                    WrpRegistrationCertificateFormat.JWT -> serialized.compactJwt!!
                    WrpRegistrationCertificateFormat.CWT -> serialized.value.encodeToBase64Url()
                }
            elements += registrationCertificateIssuerInfo(data)
            payloads += payload
        }
        if (eudiProfile && elements.isEmpty()) {
            return error(IssuerRelyingPartyCertificateErrors.EUDI_PROFILE, "The EUDI profile requires a valid registration certificate in issuer_info")
        }
        val uncovered =
            configurations
                .filterValues { configuration -> payloads.none { providesAttestationsCover(it.providesAttestations, configuration) } }
                .keys
        if (uncovered.isNotEmpty()) {
            val message = "Credential configurations not covered by provides_attestations of the registration certificate: ${uncovered.joinToString()}"
            if (eudiProfile) return error(IssuerRelyingPartyCertificateErrors.EUDI_PROFILE, message)
            warnings += message
        }
        return Ok(IssuerInfoPublication(elements = elements, registrationCertificates = payloads, warnings = warnings))
    }

    private fun <T> error(
        code: String,
        message: String,
    ): IdkResult<T, IdkError> = Err(IdkError.fromString(code = code, message = message, category = ErrorCategory.PRECONDITION_FAILED))
}
