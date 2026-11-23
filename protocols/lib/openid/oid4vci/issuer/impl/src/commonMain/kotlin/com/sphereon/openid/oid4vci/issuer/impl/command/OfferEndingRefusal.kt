/* © 2026 Sphereon International B.V. */
package com.sphereon.openid.oid4vci.issuer.impl.command

import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.log.Log
import com.sphereon.openid.oid4vci.issuer.impl.format.endsOffer
import com.sphereon.openid.oid4vci.issuer.store.CredentialIssuanceSessionStore
import com.sphereon.openid.oid4vci.issuer.store.IssuanceSessionStatus
import com.sphereon.openid.oid4vci.issuer.store.advanceStatus

/**
 * Stores the offer-bound issuance session [sessionId] as [IssuanceSessionStatus.FAILED] when [refusal] follows from the
 * offer's own data ([endsOffer]), such as a governed profile that cannot express the offered award. No later credential
 * request can succeed, so the offer's status shows the refusal at once instead of waiting until the offer expires. Other
 * refusals leave the session as it is, and a session that already reached a final status keeps it. Recording the status
 * is best effort: the refusal stands either way.
 */
internal suspend fun failOfferEndedBy(
    sessionStore: CredentialIssuanceSessionStore,
    sessionId: String?,
    refusal: IdkError,
) {
    if (sessionId == null || !refusal.endsOffer) return
    val stored = sessionStore.advanceStatus(sessionId, IssuanceSessionStatus.FAILED)
    if (stored.isErr) Log.app().withTag("Oid4vciCredentialRequest").warn("OID4VCI_OFFER_FAILED_NOT_STORED code=${stored.error.code}")
}
