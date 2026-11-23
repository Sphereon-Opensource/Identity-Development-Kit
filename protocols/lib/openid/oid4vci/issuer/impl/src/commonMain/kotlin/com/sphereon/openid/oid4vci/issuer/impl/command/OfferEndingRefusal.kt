/* © 2026 Sphereon International B.V. */
package com.sphereon.openid.oid4vci.issuer.impl.command

import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.log.Log
import com.sphereon.openid.oid4vci.issuer.impl.format.offerEndingCause
import com.sphereon.openid.oid4vci.issuer.store.CredentialIssuanceSessionStore
import com.sphereon.openid.oid4vci.issuer.store.IssuanceFailureCause
import com.sphereon.openid.oid4vci.issuer.store.IssuanceSessionStatus
import com.sphereon.openid.oid4vci.issuer.store.failWithCause

/**
 * Stores the offer-bound issuance session [sessionId] as [IssuanceSessionStatus.FAILED] when [refusal] ends the offer
 * ([offerEndingCauseOf]): it follows from the offer's own data, such as a governed profile that cannot express the offered
 * award, or from the issuer's own configuration, such as a signing suite the credential's contexts cannot be canonicalised
 * under. No later credential request can succeed, so the offer's status shows the refusal at once instead of waiting until
 * the offer expires, and the stored cause tells a reader which of the two it was. Other refusals leave the session as it is,
 * and a session that already reached a final status keeps it. Recording the status is best effort: the refusal stands either
 * way.
 */
internal suspend fun failOfferEndedBy(
    sessionStore: CredentialIssuanceSessionStore,
    sessionId: String?,
    refusal: IdkError,
) {
    if (sessionId == null) return
    val cause = offerEndingCauseOf(refusal) ?: return
    val stored = sessionStore.failWithCause(sessionId, cause)
    if (stored.isErr) Log.app().withTag("Oid4vciCredentialRequest").warn("OID4VCI_OFFER_FAILED_NOT_STORED code=${stored.error.code}")
}

/**
 * Why [refusal] ends the offer, or null when a later credential request may still succeed. A refusal a format handler or a
 * governed transform marked says so itself. A refusal of the issuer's signing configuration ends the offer as
 * [IssuanceFailureCause.ISSUER_CONFIGURATION] wherever it was raised: the configuration does not change between requests.
 */
internal fun offerEndingCauseOf(refusal: IdkError): IssuanceFailureCause? =
    refusal.offerEndingCause
        ?: if (refusal.code in SIGNING_CONFIGURATION_REFUSALS) IssuanceFailureCause.ISSUER_CONFIGURATION else null

/**
 * Refusal codes that only the issuer's own signing configuration causes: a missing key reference, cryptosuite or controller,
 * or a verification method that does not fit the configured signing mode.
 */
private val SIGNING_CONFIGURATION_REFUSALS = setOf("invalid_ldp_vc_signing", "invalid_signing_verification_method")
