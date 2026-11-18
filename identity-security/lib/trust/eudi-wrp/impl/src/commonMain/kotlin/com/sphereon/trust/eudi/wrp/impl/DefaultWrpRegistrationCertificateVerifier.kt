/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.interop.getPublicKeyJwk
import com.sphereon.di.session.SessionScope
import com.sphereon.trust.eudi.wrp.WrpDecodedRegistrationCertificate
import com.sphereon.trust.eudi.wrp.WrpEntitlements
import com.sphereon.trust.eudi.wrp.WrpEvaluationStatus
import com.sphereon.trust.eudi.wrp.WrpIssueSeverity
import com.sphereon.trust.eudi.wrp.WrpOids
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateCodec
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateFormat
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateVerification
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateVerifier
import com.sphereon.trust.eudi.wrp.WrpSerializedRegistrationCertificate
import com.sphereon.trust.eudi.wrp.WrpSignerTrustEvaluator
import com.sphereon.trust.eudi.wrp.WrpSignerTrustResult
import com.sphereon.trust.eudi.wrp.WrpStatusResolver
import com.sphereon.trust.eudi.wrp.WrpStatusResult
import com.sphereon.trust.eudi.wrp.WrpUris
import com.sphereon.trust.eudi.wrp.WrpVerificationCodes as Codes
import com.sphereon.trust.eudi.wrp.WrpVerificationContext
import com.sphereon.trust.eudi.wrp.WrpVerificationIssue
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.binding
import kotlinx.datetime.DateTimeUnit
import kotlinx.datetime.TimeZone
import kotlinx.datetime.plus
import kotlin.time.Instant

/** Registration certificate verification, ETSI TS 119 475 clause 5 and 6.2.6 (see [WrpRegistrationCertificateVerifier]). */
@Inject
@ContributesBinding(SessionScope::class, binding = binding<WrpRegistrationCertificateVerifier>())
class DefaultWrpRegistrationCertificateVerifier(
    private val codec: WrpRegistrationCertificateCodec,
    private val trustEvaluator: WrpSignerTrustEvaluator,
    private val statusResolver: WrpStatusResolver,
) : WrpRegistrationCertificateVerifier {
    override suspend fun verify(
        serialized: WrpSerializedRegistrationCertificate,
        context: WrpVerificationContext,
    ): IdkResult<WrpRegistrationCertificateVerification, IdkError> {
        val decoded = codec.decode(serialized).getOrElse { return Err(it) }
        val issues = mutableListOf<WrpVerificationIssue>()
        val payload = decoded.payload

        checkHeader(decoded, context, issues)
        val signatureValid = checkSignature(decoded, context, issues)
        checkPayload(decoded, context, issues)
        checkBinding(decoded, context, issues)

        val trust =
            if (decoded.chain.isEmpty()) {
                WrpSignerTrustResult(WrpEvaluationStatus.NOT_EVALUATED, "No signer chain")
            } else {
                runCatchingResult { trustEvaluator.evaluate(decoded.chain, context) }
                    ?: WrpSignerTrustResult(WrpEvaluationStatus.NOT_EVALUATED, "The signer trust evaluation failed")
            }
        if (trust.status != WrpEvaluationStatus.PASSED) {
            // TS 119 475 GEN-5.2.1-03 and the WRPRC providers list: the signer must anchor in a trusted provider.
            issues += WrpVerificationIssue(Codes.TRUST_FAILED, "GEN-5.2.1-03", "Signer chain not trusted: ${trust.status} ${trust.detail.orEmpty()}".trim())
        }

        val statusReference = payload.status?.statusList
        val status =
            if (statusReference == null) {
                WrpStatusResult(WrpEvaluationStatus.NOT_EVALUATED, detail = "No status reference")
            } else {
                runCatchingResult { statusResolver.resolve(statusReference, context) }
                    ?: WrpStatusResult(WrpEvaluationStatus.NOT_EVALUATED, detail = "The status lookup failed")
            }
        if (statusReference == null) {
            issues += WrpVerificationIssue(Codes.STATUS_MISSING, "REV-6.2.6.2-03", "The registration certificate has no status list reference")
        } else if (status.status != WrpEvaluationStatus.PASSED) {
            issues += WrpVerificationIssue(Codes.STATUS_FAILED, "REV-6.2.6.2-04", "Status not valid: ${status.status} ${status.detail.orEmpty()}".trim())
        }

        return Ok(
            WrpRegistrationCertificateVerification(
                format = decoded.format,
                header = decoded.header,
                payload = payload,
                signerChain = decoded.chain,
                signatureValid = signatureValid,
                trust = trust,
                status = status,
                issues = issues,
            ),
        )
    }

    private fun checkHeader(
        decoded: WrpDecodedRegistrationCertificate,
        context: WrpVerificationContext,
        issues: MutableList<WrpVerificationIssue>,
    ) {
        if (context.expectedFormat != null && context.expectedFormat != decoded.format) {
            issues += WrpVerificationIssue(Codes.FORMAT, "GEN-5.2.1-01", "Expected a ${context.expectedFormat} registration certificate, got ${decoded.format}")
        }
        val expectedTyp = if (decoded.format == WrpRegistrationCertificateFormat.JWT) WrpUris.TYP_JWT else WrpUris.TYP_CWT
        val requirement = if (decoded.format == WrpRegistrationCertificateFormat.JWT) "GEN-5.2.2-01" else "GEN-5.2.3-01"
        if (decoded.header.typ != expectedTyp) {
            issues += WrpVerificationIssue(Codes.TYP, requirement, "typ must be '$expectedTyp', got '${decoded.header.typ}'")
        }
        if (decoded.chain.isEmpty()) {
            issues += WrpVerificationIssue(Codes.X5C_MISSING, requirement, "The header carries no certificate chain")
        }
    }

    private suspend fun checkSignature(
        decoded: WrpDecodedRegistrationCertificate,
        context: WrpVerificationContext,
        issues: MutableList<WrpVerificationIssue>,
    ): Boolean {
        val alg = decoded.header.alg
        if (alg == null || alg !in WrpSignatures.SUPPORTED_ALGORITHMS) {
            issues += WrpVerificationIssue(Codes.ALG, "GEN-5.2.1-04", "Unsupported or missing alg '$alg'")
            return false
        }
        val leaf = decoded.chain.firstOrNull() ?: return false
        val valid =
            try {
                WrpSignatures.verify(alg, leaf.getPublicKeyJwk(), decoded.signedBytes, decoded.signature)
            } catch (_: Exception) {
                false
            }
        if (!valid) {
            issues += WrpVerificationIssue(Codes.SIGNATURE, "GEN-5.2.1-03", "The signature does not verify with the leaf certificate key")
        }
        if (context.now < leaf.notBefore || context.now > leaf.notAfter) {
            issues += WrpVerificationIssue(Codes.SIGNER_VALIDITY, "GEN-5.2.1-03", "The signer certificate is not valid at ${context.now}")
        }
        return valid
    }

    private fun checkPayload(
        decoded: WrpDecodedRegistrationCertificate,
        context: WrpVerificationContext,
        issues: MutableList<WrpVerificationIssue>,
    ) {
        val payload = decoded.payload
        // OVR-6.1.3-01: the WRPRC policy identifier.
        if (payload.policyId?.contains(WrpOids.REGISTRATION_CERTIFICATE_POLICY) != true) {
            issues += WrpVerificationIssue(Codes.POLICY_ID, "OVR-6.1.3-01", "policy_id does not contain ${WrpOids.REGISTRATION_CERTIFICATE_POLICY}")
        }
        if (payload.name.isNullOrBlank()) {
            issues += WrpVerificationIssue(Codes.NAME_MISSING, "GEN-5.2.4-01", "The trade name (name) is missing", WrpIssueSeverity.WARNING)
        }
        // GEN-5.2.4-01 iat, GEN-5.2.4-08 exp within 12 months of iat.
        val iat = payload.iat
        if (iat == null) {
            issues += WrpVerificationIssue(Codes.IAT_MISSING, "GEN-5.2.4-01", "iat is missing")
        } else {
            val issuedAt = Instant.fromEpochSeconds(iat)
            if (issuedAt > context.now + context.clockSkew) {
                issues += WrpVerificationIssue(Codes.IAT_FUTURE, "GEN-5.2.4-01", "iat $issuedAt is in the future")
            }
            payload.exp?.let { exp ->
                val latest = issuedAt.plus(MAX_VALIDITY_MONTHS, DateTimeUnit.MONTH, TimeZone.UTC)
                if (Instant.fromEpochSeconds(exp) > latest) {
                    issues += WrpVerificationIssue(Codes.EXP_TOO_LONG, "GEN-5.2.4-08", "exp is more than 12 months after iat")
                }
            }
        }
        payload.exp?.let { exp ->
            if (Instant.fromEpochSeconds(exp) < context.now - context.clockSkew) {
                issues += WrpVerificationIssue(Codes.EXPIRED, "GEN-5.2.4-07", "The registration certificate expired at ${Instant.fromEpochSeconds(exp)}")
            }
        }
        // GEN-5.2.4-03 at least one entitlement of clause A.2; GEN-5.2.4-04 sub-entitlements need a PSP sub-entitlement.
        val entitlements = payload.entitlements.orEmpty()
        if (entitlements.none { it in WrpEntitlements.ENTITLEMENTS }) {
            issues += WrpVerificationIssue(Codes.ENTITLEMENTS_MISSING, "GEN-5.2.4-03", "No entitlement of TS 119 475 clause A.2")
        }
        entitlements
            .filterNot { it in WrpEntitlements.ENTITLEMENTS || it.startsWith(WrpUris.SUB_ENTITLEMENT_PREFIX) }
            .forEach { issues += WrpVerificationIssue(Codes.ENTITLEMENT_UNKNOWN, "GEN-5.2.4-03", "Unknown entitlement '$it'", WrpIssueSeverity.WARNING) }
        val subEntitlements = entitlements.filter { it.startsWith(WrpUris.SUB_ENTITLEMENT_PREFIX) }
        if (subEntitlements.isNotEmpty() && subEntitlements.none { it in WrpEntitlements.PSP_SUB_ENTITLEMENTS }) {
            issues += WrpVerificationIssue(Codes.SUB_ENTITLEMENT_WITHOUT_PSP, "GEN-5.2.4-04", "Sub-entitlements without a clause A.3.1 identifier")
        }
    }

    /** GEN-5.1.1-02 / GEN-5.2.4-02 / GEN-5.2.4-09: `sub` (or the intermediary) equals the access certificate identifier. */
    private fun checkBinding(
        decoded: WrpDecodedRegistrationCertificate,
        context: WrpVerificationContext,
        issues: MutableList<WrpVerificationIssue>,
    ) {
        val payload = decoded.payload
        val sub = payload.sub
        if (sub.isNullOrBlank()) {
            issues += WrpVerificationIssue(Codes.SUB_MISSING, "GEN-5.2.4-02", "sub is missing")
        }
        val access = context.accessCertificate
        if (access == null) {
            issues += WrpVerificationIssue(Codes.ACCESS_CERTIFICATE_MISSING, "GEN-5.1.1-02", "No access certificate to bind the registration certificate to")
            return
        }
        val accessId = access.identifier?.raw
        val intermediaryIds = listOfNotNull(payload.intermediary?.sub, payload.act?.sub).filter { it.isNotBlank() }
        if (intermediaryIds.isNotEmpty()) {
            // The intermediary presents its own WRPAC; sub names the intermediated relying party (Table 7 NOTE 2).
            if (accessId == null || intermediaryIds.none { it == accessId }) {
                issues += WrpVerificationIssue(Codes.INTERMEDIARY_MISMATCH, "GEN-5.2.4-09", "Neither intermediary.sub nor act.sub equals the access certificate identifier '$accessId'")
            }
            if (payload.intermediary != null && payload.act != null && payload.intermediary?.sub != payload.act?.sub) {
                issues += WrpVerificationIssue(Codes.INTERMEDIARY_MISMATCH, "GEN-5.2.4-09", "intermediary.sub and act.sub differ")
            }
        } else if (!sub.isNullOrBlank() && sub != accessId) {
            issues += WrpVerificationIssue(Codes.SUB_MISMATCH, "GEN-5.2.4-02", "sub '$sub' does not equal the access certificate identifier '$accessId'")
        }
        // Service binding: the access certificate OU carries the service identifier (TS 119 411-8 GEN-6.6.1-08).
        val serviceId = payload.serviceId
        if (intermediaryIds.isEmpty() && serviceId != null && access.organizationalUnits.isNotEmpty() && serviceId !in access.organizationalUnits) {
            issues += WrpVerificationIssue(Codes.SERVICE_MISMATCH, "GEN-6.6.1-08", "service_id '$serviceId' is not an OU of the access certificate")
        }
    }

    private inline fun <T> runCatchingResult(block: () -> T): T? =
        try {
            block()
        } catch (e: Exception) {
            if (e is kotlin.coroutines.cancellation.CancellationException) throw e
            null
        }

    companion object {
        private const val MAX_VALIDITY_MONTHS = 12
    }
}
