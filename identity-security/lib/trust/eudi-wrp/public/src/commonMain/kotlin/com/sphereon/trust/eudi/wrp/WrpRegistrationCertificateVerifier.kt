/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.x509.Certificate
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/** Outcome of evaluating the registration certificate signer chain or its status. */
enum class WrpEvaluationStatus {
    /** The check passed: the chain is trusted, or the status is valid. */
    PASSED,

    /** The check ran and failed: the chain is not trusted, or the certificate is revoked or suspended. */
    FAILED,

    /** The check could not run (no evaluator, no status reference, lookup error). Treated as a failure. */
    NOT_EVALUATED,
}

/** Result of [WrpSignerTrustEvaluator.evaluate]. */
data class WrpSignerTrustResult(
    val status: WrpEvaluationStatus,
    val detail: String? = null,
    /** Identifier of the trust anchor or trust domain that admitted the chain, when known. */
    val anchor: String? = null,
)

/** Result of [WrpStatusResolver.resolve]. */
data class WrpStatusResult(
    val status: WrpEvaluationStatus,
    /** Token Status List value when one was read (0 valid, 1 invalid, 2 suspended). */
    val statusValue: Int? = null,
    val detail: String? = null,
)

/**
 * Evaluates whether the registration certificate signer chain anchors in a registration certificate provider list.
 * Wallets supply a trust-domain backed implementation; the default reports [WrpEvaluationStatus.NOT_EVALUATED].
 */
interface WrpSignerTrustEvaluator {
    suspend fun evaluate(
        chain: List<Certificate>,
        context: WrpVerificationContext,
    ): WrpSignerTrustResult
}

/**
 * Resolves the Token Status List entry of a registration certificate (TS 119 475 clause 6.2.6). The default reports
 * [WrpEvaluationStatus.NOT_EVALUATED].
 */
interface WrpStatusResolver {
    suspend fun resolve(
        status: WrpStatusListReference,
        context: WrpVerificationContext,
    ): WrpStatusResult
}

/**
 * Inputs of a registration certificate verification.
 *
 * @property accessCertificate the presenting party's access certificate. Without it the `sub` binding cannot be
 *   checked and an error issue is reported.
 * @property expectedFormat refuse a token of another format, for example a CWT where only JWT is allowed.
 * @property clockSkew tolerance for `iat` in the future and `exp` in the past.
 */
data class WrpVerificationContext(
    val accessCertificate: WrpAccessCertificate? = null,
    val now: Instant = Clock.System.now(),
    val clockSkew: Duration = 60.seconds,
    val expectedFormat: WrpRegistrationCertificateFormat? = null,
    /** Free-form attributes for the injected trust evaluator and status resolver (for example a tenant id). */
    val attributes: Map<String, String> = emptyMap(),
)

/** A verification finding keyed by a stable [code] and the requirement it maps to. */
data class WrpVerificationIssue(
    val code: String,
    val requirementId: String?,
    val message: String,
    val severity: WrpIssueSeverity = WrpIssueSeverity.ERROR,
)

/**
 * Result of verifying a registration certificate. [accepted] is true only when the signature verifies, no error issue
 * was found, the signer chain was evaluated as trusted and the status was evaluated as valid (fail closed).
 */
data class WrpRegistrationCertificateVerification(
    val format: WrpRegistrationCertificateFormat,
    val header: WrpRegistrationCertificateHeader,
    val payload: WrpRegistrationCertificate,
    val signerChain: List<Certificate>,
    val signatureValid: Boolean,
    val trust: WrpSignerTrustResult,
    val status: WrpStatusResult,
    val issues: List<WrpVerificationIssue>,
) {
    val errors: List<WrpVerificationIssue> get() = issues.filter { it.severity == WrpIssueSeverity.ERROR }

    val accepted: Boolean
        get() =
            signatureValid &&
                errors.isEmpty() &&
                trust.status == WrpEvaluationStatus.PASSED &&
                status.status == WrpEvaluationStatus.PASSED
}

/** Stable issue codes of [WrpRegistrationCertificateVerifier]. */
object WrpVerificationCodes {
    const val TYP = "wrprc_typ"
    const val FORMAT = "wrprc_format"
    const val ALG = "wrprc_alg"
    const val X5C_MISSING = "wrprc_x5c_missing"
    const val SIGNATURE = "wrprc_signature"
    const val SIGNER_VALIDITY = "wrprc_signer_validity"
    const val POLICY_ID = "wrprc_policy_id"
    const val IAT_MISSING = "wrprc_iat_missing"
    const val IAT_FUTURE = "wrprc_iat_future"
    const val EXPIRED = "wrprc_expired"
    const val EXP_TOO_LONG = "wrprc_exp_beyond_12_months"
    const val SUB_MISSING = "wrprc_sub_missing"
    const val SUB_MISMATCH = "wrprc_sub_mismatch"
    const val INTERMEDIARY_MISMATCH = "wrprc_intermediary_mismatch"
    const val ACCESS_CERTIFICATE_MISSING = "wrprc_access_certificate_missing"
    const val SERVICE_MISMATCH = "wrprc_service_mismatch"
    const val ENTITLEMENTS_MISSING = "wrprc_entitlements_missing"
    const val ENTITLEMENT_UNKNOWN = "wrprc_entitlement_unknown"
    const val SUB_ENTITLEMENT_WITHOUT_PSP = "wrprc_sub_entitlement"
    const val STATUS_MISSING = "wrprc_status_missing"
    const val STATUS_FAILED = "wrprc_status"
    const val TRUST_FAILED = "wrprc_signer_trust"
    const val NAME_MISSING = "wrprc_name_missing"
}

/**
 * Verifies a registration certificate (TS 119 475 clause 5.2) against the presenting party's access certificate.
 *
 * Checks `typ`, the signature with the leaf of `x5c` / `x5chain`, `policy_id` containing `0.4.0.19475.3.1`, `iat` not
 * in the future, `exp` not passed and at most 12 months after `iat`, `sub` against the access certificate identifier
 * (or `intermediary.sub` / `act.sub` when an intermediary presents it), the service identifier when both carry one,
 * and non-empty `entitlements`. Signer trust and status come from [WrpSignerTrustEvaluator] and [WrpStatusResolver].
 *
 * Returns an error only when the input cannot be decoded; content problems are reported as issues.
 */
interface WrpRegistrationCertificateVerifier {
    suspend fun verify(
        serialized: WrpSerializedRegistrationCertificate,
        context: WrpVerificationContext,
    ): IdkResult<WrpRegistrationCertificateVerification, IdkError>
}
