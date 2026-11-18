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

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.interop.getPublicKeyJwk
import com.sphereon.crypto.core.jose.JwaCurve
import com.sphereon.crypto.core.x509.certificateFromBase64Der
import com.sphereon.openid.oid4vp.common.VerifierAttestation
import com.sphereon.openid.oid4vp.common.registrationCertificateVerifierInfo
import com.sphereon.openid.oid4vp.common.toWrpRequestedCredentials
import com.sphereon.openid.oid4vp.dcql.DcqlQuery
import com.sphereon.trust.eudi.wrp.WrpAccessCertificate
import com.sphereon.trust.eudi.wrp.WrpAccessCertificateParser
import com.sphereon.trust.eudi.wrp.WrpIssueSeverity
import com.sphereon.trust.eudi.wrp.WrpOverAskingEvaluation
import com.sphereon.trust.eudi.wrp.WrpOverAskingEvaluator
import com.sphereon.trust.eudi.wrp.WrpRegisteredCredential
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificate
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateCodec
import com.sphereon.trust.eudi.wrp.WrpSerializedRegistrationCertificate
import kotlin.time.Clock
import kotlin.time.Instant

/** A configured registration certificate, decoded (not verified: it is the verifier's own). */
internal data class ConfiguredRegistrationCertificate(
    val serialized: WrpSerializedRegistrationCertificate,
    val payload: WrpRegistrationCertificate,
)

/** The registration certificate chosen for one request and the `verifier_info` element that presents it. */
internal data class SelectedRegistrationCertificate(
    val certificate: ConfiguredRegistrationCertificate,
    val evaluation: WrpOverAskingEvaluation,
    val verifierInfo: VerifierAttestation,
)

/** Stable error codes of the verifier's registration certificate handling. */
internal object VerifierRegistrationCertificateErrors {
    const val INVALID = "oid4vp_registration_certificate_invalid"
    const val NOT_COVERED = "oid4vp_registration_certificate_overasking"
    const val INTENDED_USE_UNKNOWN = "oid4vp_registration_certificate_intended_use_unknown"
    const val MISSING = "oid4vp_registration_certificate_missing"
    const val EUDI_PROFILE = "oid4vp_eudi_profile_violation"
    const val ACCESS_CERTIFICATE = "oid4vp_access_certificate_invalid"
}

/**
 * Chooses the registration certificate (ETSI TS 119 475) a verifier presents in `verifier_info` and checks the
 * request-object signing certificate against the access certificate profile (ETSI TS 119 411-8).
 *
 * The verifier never over-asks: a DCQL query is sent only with a registration certificate whose `credentials` cover
 * every credential and claim the query may make the wallet disclose (see `toWrpRequestedCredentials`).
 */
internal class VerifierRegistrationCertificateSelector(
    private val codec: WrpRegistrationCertificateCodec,
    private val overAskingEvaluator: WrpOverAskingEvaluator,
    private val accessCertificateParser: WrpAccessCertificateParser,
    private val clock: () -> Instant = { Clock.System.now() },
) {
    /** Decodes every configured certificate; a value that cannot be decoded is a configuration error. */
    fun decode(configured: List<String>): IdkResult<List<ConfiguredRegistrationCertificate>, IdkError> =
        Ok(
            configured.map { raw ->
                val serialized =
                    codec.fromInfoData(raw).getOrElse {
                        return error(VerifierRegistrationCertificateErrors.INVALID, "A configured registration certificate cannot be read: ${it.message.defaultMessage}")
                    }
                val decoded =
                    codec.decode(serialized).getOrElse {
                        return error(VerifierRegistrationCertificateErrors.INVALID, "A configured registration certificate cannot be decoded: ${it.message.defaultMessage}")
                    }
                ConfiguredRegistrationCertificate(serialized = serialized, payload = decoded.payload)
            },
        )

    /**
     * Selects the certificate for [query]. With [intendedUseId] only the certificate registered for that intended use
     * qualifies. Returns null when nothing is configured and nothing is pinned. Expired certificates are skipped.
     */
    fun select(
        configured: List<String>,
        query: DcqlQuery,
        intendedUseId: String?,
    ): IdkResult<SelectedRegistrationCertificate?, IdkError> {
        val pinned = intendedUseId?.trim()?.takeIf { it.isNotEmpty() }
        if (configured.isEmpty()) {
            return if (pinned == null) {
                Ok(null)
            } else {
                error(VerifierRegistrationCertificateErrors.INTENDED_USE_UNKNOWN, "No registration certificate is configured for intended use '$pinned'")
            }
        }
        val certificates = decode(configured).getOrElse { return Err(it) }
        val now = clock().epochSeconds
        val candidates =
            certificates
                .filter { pinned == null || it.payload.intendedUseId == pinned }
                .filter { cert -> cert.payload.exp.let { exp -> exp == null || exp > now } }
        if (candidates.isEmpty()) {
            return if (pinned != null) {
                error(VerifierRegistrationCertificateErrors.INTENDED_USE_UNKNOWN, "No valid registration certificate is configured for intended use '$pinned'")
            } else {
                error(VerifierRegistrationCertificateErrors.MISSING, "None of the configured registration certificates is valid")
            }
        }
        val requested = query.toWrpRequestedCredentials()
        val evaluated =
            candidates.map { candidate ->
                candidate to overAskingEvaluator.evaluate(requested, WrpRegisteredCredential.fromAll(candidate.payload.credentials))
            }
        val chosen =
            evaluated.firstOrNull { (_, evaluation) -> evaluation.withinRegistration }
                ?: return error(
                    VerifierRegistrationCertificateErrors.NOT_COVERED,
                    "The DCQL query asks for more than the registration certificate" +
                        (if (pinned != null) " of intended use '$pinned'" else "s") + " covers: " +
                        evaluated.joinToString("; ") { (candidate, evaluation) -> describe(candidate, evaluation) },
                )
        return Ok(
            SelectedRegistrationCertificate(
                certificate = chosen.first,
                evaluation = chosen.second,
                verifierInfo = registrationCertificateVerifierInfo(codec.toInfoData(chosen.first.serialized)),
            ),
        )
    }

    /**
     * Parses the leaf of the request-object signing chain (base64 DER, leaf first) as an access certificate and refuses
     * it when an error-level profile requirement is not met.
     */
    fun requireAccessCertificate(chain: List<String>): IdkResult<WrpAccessCertificate, IdkError> {
        val leafBase64 =
            chain.firstOrNull()
                ?: return error(VerifierRegistrationCertificateErrors.ACCESS_CERTIFICATE, "The request-object signing key has no certificate chain")
        val leaf =
            try {
                certificateFromBase64Der(leafBase64)
            } catch (expected: Exception) {
                return error(VerifierRegistrationCertificateErrors.ACCESS_CERTIFICATE, "The request-object signing certificate cannot be decoded: ${expected.message}")
            }
        val issues = accessCertificateParser.validateProfile(leaf, clock()).filter { it.severity == WrpIssueSeverity.ERROR }
        if (issues.isNotEmpty()) {
            return error(
                VerifierRegistrationCertificateErrors.ACCESS_CERTIFICATE,
                "The request-object signing certificate is not a valid access certificate: " +
                    issues.joinToString("; ") { "${it.requirementId}: ${it.message}" },
            )
        }
        return accessCertificateParser.parse(leaf).mapError { it }
    }

    /** The EUDI profile signs with ES256 (P-256), WE BUILD CS-002 and HAIP 1.0. */
    fun requireEs256(chain: List<String>): IdkResult<Unit, IdkError> {
        val leafBase64 = chain.firstOrNull() ?: return error(VerifierRegistrationCertificateErrors.EUDI_PROFILE, "The EUDI profile requires an x5c chain")
        val crv =
            try {
                certificateFromBase64Der(leafBase64).getPublicKeyJwk().crv
            } catch (expected: Exception) {
                return error(VerifierRegistrationCertificateErrors.EUDI_PROFILE, "The request-object signing key cannot be read: ${expected.message}")
            }
        return if (crv == JwaCurve.P_256) {
            Ok(Unit)
        } else {
            error(VerifierRegistrationCertificateErrors.EUDI_PROFILE, "The EUDI profile requires an ES256 (P-256) request-object signing key, found curve '$crv'")
        }
    }

    /**
     * Checks that the registration certificate `sub` (or the intermediary `act.sub` / `intermediary.sub`) names the
     * party of the access certificate (ETSI TS 119 475 GEN-5.2.4-02).
     */
    fun subjectMatches(
        accessCertificate: WrpAccessCertificate,
        registrationCertificate: WrpRegistrationCertificate,
    ): Boolean {
        val identifier = accessCertificate.identifier?.raw ?: return false
        return registrationCertificate.sub == identifier ||
            registrationCertificate.intermediary?.sub == identifier ||
            registrationCertificate.act?.sub == identifier
    }

    private fun describe(
        candidate: ConfiguredRegistrationCertificate,
        evaluation: WrpOverAskingEvaluation,
    ): String {
        val label = candidate.payload.intendedUseId ?: "(no intended_use_id)"
        val gaps =
            evaluation.results.filterNot { it.covered }.joinToString(", ") { result ->
                val id = result.requested.id ?: result.requested.format
                when {
                    result.unmatchedCredential -> "$id not registered"
                    result.excessClaimPaths.isEmpty() -> "$id requested as a whole credential"
                    else -> "$id claims " + result.excessClaimPaths.joinToString(" ") { path -> path.joinToString(",", "[", "]") }
                }
            }
        return "$label: $gaps"
    }

    private fun <T> error(
        code: String,
        message: String,
    ): IdkResult<T, IdkError> = Err(IdkError.fromString(code = code, message = message, category = ErrorCategory.PRECONDITION_FAILED))
}
