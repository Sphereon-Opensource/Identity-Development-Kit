/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp

import com.sphereon.crypto.core.x509.Certificate
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * Identifiers of the business-wallet `verifier_info` formats a European Business Wallet adds when it requests a
 * presentation from another business wallet (WE BUILD ADR "Mutual identification for European Business Wallet
 * presentation requests", Decision 1).
 */
object WrpBusinessWalletFormats {
    /** An EBWOID presentation (SD-JWT VC, rb-ebwoid) with its Key Binding JWT. */
    const val EBWOID: String = "ebwoid"

    /** A BWUA presentation (the BWIA of CS-05) with its Key Binding JWT. */
    const val WALLET_UNIT: String = "ebw_wallet_unit"

    val FORMATS: Set<String> = setOf(EBWOID, WALLET_UNIT)

    /** rb-ebwoid section 5.1. */
    const val EBWOID_VCT: String = "uri:eu.ebw.oid.1"

    /** SD-JWT VC `typ` values: `dc+sd-jwt` (current draft) and `vc+sd-jwt` (draft-09, the revision rb-ebwoid cites). */
    val SD_JWT_VC_TYPES: Set<String> = setOf("dc+sd-jwt", "vc+sd-jwt")

    /** RFC 9901 section 4.3. */
    const val KEY_BINDING_JWT_TYP: String = "kb+jwt"

    /** CS-05 Annex A.1: the BWIA is an OAuth client attestation JWT. */
    const val BWIA_TYP: String = "oauth-client-attestation+jwt"
}

/**
 * The request a business-wallet element must be bound to (ADR Decision 1, item 2): its Key Binding JWT carries the
 * request [nonce] and, as `aud`, the request [clientId]. [keyBindingMaxAge] bounds how old the Key Binding JWT `iat`
 * may be.
 */
data class WrpPresentationBinding(
    val nonce: String?,
    val clientId: String?,
    val keyBindingMaxAge: Duration = 300.seconds,
)

/**
 * Result of verifying one business-wallet element. Each check reports PASSED, FAILED or NOT_EVALUATED:
 *
 * - [signature]: the issuer signature with the leaf of `x5c` (rb-ebwoid chapter 10 step 1, CS-05 section 7.3);
 * - [content]: the format rules (`typ`, `vct`, mandatory claims, no selective disclosure for the EBWOID, the BWIA
 *   claims of CS-05 section 7.1);
 * - [validity]: `exp`, `iat`, `nbf` and the signer certificate validity period;
 * - [status]: the revocation status (Token Status List);
 * - [keyBinding]: the Key Binding JWT signature with the `cnf` key, `typ`, `nonce`, `aud`, `iat` and `sd_hash`;
 * - [trust]: whether the signer chain anchors in a trusted list, which this module leaves to the caller's evaluator.
 *
 * [accepted] is true only when every check passed and no error issue was found.
 */
data class WrpBusinessWalletElementVerification(
    val format: String,
    val signature: WrpEvaluationStatus,
    val content: WrpEvaluationStatus,
    val validity: WrpEvaluationStatus,
    val status: WrpEvaluationStatus,
    val keyBinding: WrpEvaluationStatus,
    val trust: WrpSignerTrustResult,
    /** The issuer-signed payload as decoded; empty when the element could not be read. */
    val claims: JsonObject = JsonObject(emptyMap()),
    val signerChain: List<Certificate> = emptyList(),
    val issues: List<WrpVerificationIssue> = emptyList(),
) {
    val errors: List<WrpVerificationIssue> get() = issues.filter { it.severity == WrpIssueSeverity.ERROR }

    val accepted: Boolean
        get() =
            errors.isEmpty() &&
                listOf(signature, content, validity, status, keyBinding, trust.status).all { it == WrpEvaluationStatus.PASSED }

    /** EBWOID `id`, or the BWIA `ebwoid_id` of the owner it names (CS-05 Annex A.1). */
    val organizationIdentifier: String?
        get() = claims.string(if (format == WrpBusinessWalletFormats.EBWOID) "id" else "ebwoid_id")

    /** EBWOID `name`, or the BWIA `legal_name`. */
    val organizationName: String?
        get() = claims.string(if (format == WrpBusinessWalletFormats.EBWOID) "name" else "legal_name")

    /** The wallet unit identifier of a BWIA (`sub`, CS-05 Annex A.1); null for an EBWOID. */
    val walletUnitIdentifier: String?
        get() = if (format == WrpBusinessWalletFormats.WALLET_UNIT) claims.string("sub") else null

    private fun JsonObject.string(name: String): String? = (this[name] as? JsonPrimitive)?.takeIf { it.isString }?.content
}

/**
 * Verifies the business-wallet elements of `verifier_info` at the format level: encoding, issuer signature, content,
 * validity, status and the Key Binding JWT against the request. Signer trust is decided by [signerTrust], which the
 * caller supplies for the trust usage that applies to the element; without one the trust check is NOT_EVALUATED and
 * the element is never accepted.
 *
 * Unknown formats and unreadable elements are reported as FAILED checks, never as an error result.
 */
interface WrpBusinessWalletElementVerifier {
    suspend fun verify(
        format: String,
        presentation: String,
        binding: WrpPresentationBinding,
        context: WrpVerificationContext,
        signerTrust: WrpSignerTrustEvaluator? = null,
    ): WrpBusinessWalletElementVerification
}

/**
 * Marks a BWIA whose `ebwoid_id` differs from the `id` of the EBWOID presented in the same request: the wallet unit
 * then belongs to another owner (CS-05 section 8.1, the business subject is anchored by the EBWOID). Elements without
 * both identifiers are returned unchanged.
 */
fun List<WrpBusinessWalletElementVerification>.withOwnerConsistency(): List<WrpBusinessWalletElementVerification> {
    val owners = filter { it.format == WrpBusinessWalletFormats.EBWOID }.mapNotNull { it.organizationIdentifier }.toSet()
    if (owners.isEmpty()) return this
    return map { element ->
        val owner = element.organizationIdentifier
        if (element.format != WrpBusinessWalletFormats.WALLET_UNIT || owner == null || owner in owners) {
            element
        } else {
            element.copy(
                content = WrpEvaluationStatus.FAILED,
                issues =
                    element.issues +
                        WrpVerificationIssue(
                            WrpBusinessWalletCodes.OWNER_MISMATCH,
                            "CS-05 8.1",
                            "The wallet unit names owner '$owner', the EBWOID names ${owners.joinToString()}",
                        ),
            )
        }
    }
}

/** Stable issue codes of [WrpBusinessWalletElementVerifier]. */
object WrpBusinessWalletCodes {
    const val UNSUPPORTED_FORMAT = "ebw_unsupported_format"
    const val NOT_A_PRESENTATION = "ebw_not_a_key_bound_presentation"
    const val UNREADABLE = "ebw_unreadable"
    const val UNEXPECTED_PARTS = "ebw_unexpected_parts"
    const val TYP = "ebw_typ"
    const val VCT = "ebw_vct"
    const val ALG = "ebw_alg"
    const val X5C_MISSING = "ebw_x5c_missing"
    const val SIGNATURE = "ebw_signature"
    const val SIGNER_VALIDITY = "ebw_signer_validity"
    const val SELECTIVE_DISCLOSURE = "ebwoid_selectively_disclosed"
    const val CLAIM_MISSING = "ebw_claim_missing"
    const val LIFETIME_TOO_LONG = "ebw_wallet_unit_lifetime_too_long"
    const val EXP_MISSING = "ebw_exp_missing"
    const val EXPIRED = "ebw_expired"
    const val IAT_FUTURE = "ebw_iat_future"
    const val NOT_YET_VALID = "ebw_not_yet_valid"
    const val STATUS_MISSING = "ebw_status_missing"
    const val STATUS_MECHANISM_UNSPECIFIED = "ebwoid_status_mechanism_unspecified"
    const val STATUS_NOT_REQUIRED = "ebwoid_status_not_required_short_lived"
    const val STATUS_NOT_MAINTAINED = "ebw_wallet_unit_status_not_maintained"
    const val STATUS_FAILED = "ebw_status"
    const val KB_MISSING = "ebw_key_binding_missing"
    const val KB_UNREADABLE = "ebw_key_binding_unreadable"
    const val KB_TYP = "ebw_key_binding_typ"
    const val KB_KEY_MISSING = "ebw_key_binding_cnf_missing"
    const val KB_SIGNATURE = "ebw_key_binding_signature"
    const val KB_NONCE = "ebw_key_binding_nonce_mismatch"
    const val KB_AUDIENCE = "ebw_key_binding_audience_mismatch"
    const val KB_IAT = "ebw_key_binding_iat"
    const val KB_SD_HASH = "ebw_key_binding_sd_hash"
    const val TRUST_NOT_EVALUATED = "ebw_signer_trust_not_evaluated"
    const val TRUST_FAILED = "ebw_signer_trust"
    const val OWNER_MISMATCH = "ebw_wallet_unit_owner_mismatch"
}
