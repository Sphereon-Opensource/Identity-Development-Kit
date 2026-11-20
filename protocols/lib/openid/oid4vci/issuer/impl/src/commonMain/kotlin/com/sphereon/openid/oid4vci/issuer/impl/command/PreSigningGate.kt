/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.openid.oid4vci.issuer.impl.command

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.log.Log
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.tryGenerateJwkThumbprint
import com.sphereon.openid.oid4vci.common.model.Oid4vciErrors
import com.sphereon.openid.oid4vci.issuer.hook.PreSigningReservation
import com.sphereon.openid.oid4vci.issuer.hook.SigningClaimOutcome
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

/** Code of a credential request that was refused before signing because its invitation could not be reserved. */
internal const val PRE_SIGNING_REFUSED_CODE: String = Oid4vciErrors.CREDENTIAL_REQUEST_DENIED

private val gateLog = Log.app().withTag("PreSigningGate")

/**
 * Reserves the one permitted issuance of a bound usage token and takes its signing claim, before anything is signed.
 *
 * Returns the reservation identity to report against after issuance, or null for a session without a bound usage token,
 * which is not affected. A session with a token and no bound [reservation] is refused: it must never sign unreserved.
 * Every outcome other than a taken claim refuses, because the immediate path has nothing to wait for.
 *
 * The identity is the session qualified by the holder keys the credential is bound to. The same session and key again
 * reserves the same identity, which the reservation treats as idempotent; the same session with another key reserves
 * another identity, which a single-use token refuses.
 *
 * A refusal states only a reason code in the log and a fixed message in the result: neither carries the token.
 */
internal suspend fun claimBeforeSigning(
    boundUsageToken: String?,
    sessionId: String?,
    holderKeys: List<JsonElement>,
    reservation: PreSigningReservation?,
): IdkResult<String?, IdkError> {
    if (boundUsageToken == null) return Ok(null)
    if (sessionId == null) return refuse("no_session")
    if (reservation == null) return refuse("no_reservation_bound")
    val reservationId = reservationIdentity(sessionId, holderKeys)
    val claimed = reservation.claimSigning(boundUsageToken, reservationId)
    if (claimed.isErr) return refuse("reservation_${claimed.error.code}")
    return when (claimed.value) {
        SigningClaimOutcome.CLAIMED -> Ok(reservationId)
        SigningClaimOutcome.IN_PROGRESS -> refuse("claim_in_progress")
        SigningClaimOutcome.REFUSED -> refuse("claim_refused")
    }
}

/**
 * Reserves the one permitted issuance of a bound usage token for a credential the issuer commits to deferring, and takes
 * no signing claim: the claim is taken when the credential is signed on the poll. A session without a bound usage token
 * is not affected. Refuses like [claimBeforeSigning].
 */
internal suspend fun reserveForDeferral(
    boundUsageToken: String?,
    sessionId: String?,
    holderKeys: List<JsonElement>,
    reservation: PreSigningReservation?,
): IdkResult<Unit, IdkError> {
    if (boundUsageToken == null) return Ok(Unit)
    if (sessionId == null) return refuse("no_session")
    if (reservation == null) return refuse("no_reservation_bound")
    val reserved = reservation.reserve(boundUsageToken, reservationIdentity(sessionId, holderKeys))
    if (reserved.isErr) return refuse("reservation_${reserved.error.code}")
    return Ok(Unit)
}

/** The signing claim a deferred poll asked for, with the reservation identity it was asked under. */
internal data class PolledClaim(
    val outcome: SigningClaimOutcome,
    val reservationId: String,
)

/**
 * Takes the signing claim of a bound session on the deferred poll. The reservation exists since the request that
 * deferred, so this is the only reservation call. Unlike [claimBeforeSigning] it reports the outcome instead of
 * refusing: whether to wait or to deny is the poll's decision. An `Err` means no decision could be made, and the poll
 * must not sign.
 */
internal suspend fun claimSigningAtPoll(
    boundUsageToken: String,
    sessionId: String?,
    holderKeys: List<JsonElement>,
    reservation: PreSigningReservation?,
): IdkResult<PolledClaim, IdkError> {
    if (sessionId == null) return refuse("no_session")
    if (reservation == null) return refuse("no_reservation_bound")
    val reservationId = reservationIdentity(sessionId, holderKeys)
    val claimed = reservation.claimSigning(boundUsageToken, reservationId)
    if (claimed.isErr) return refuse("reservation_${claimed.error.code}")
    return Ok(PolledClaim(claimed.value, reservationId))
}

/**
 * Gives the signing claim back unless the credential exists or was delivered, so a retry can sign. Once the session is
 * marked issued the claim is never given back: a failure after that point must not let a second credential be signed.
 */
internal suspend fun releaseSigningClaimUnlessIssued(
    claim: SigningClaim,
    reservation: PreSigningReservation?,
) {
    val held = claim.held ?: return
    claim.held = null
    if (claim.delivered || claim.spent) return
    reservation?.release(held.first, held.second)?.also {
        if (it.isErr) gateLog.warn("OID4VCI_RESERVATION_RELEASE_FAILED code=${it.error.code}")
    }
}

/**
 * The refusal for a request that carries more proofs than may be issued: the advertised `batch_size` (one proof when none is advertised), and for a session
 * bound to an invitation exactly one, because one invitation yields one credential. Null when the count is fine.
 */
internal fun proofCountRefusal(
    proofCount: Int,
    batchSize: Int?,
    boundUsageToken: String?,
): IdkError? {
    val allowed = if (boundUsageToken != null) 1 else batchSize ?: 1
    if (proofCount <= allowed) return null
    gateLog.warn("OID4VCI_PROOFS_REFUSED reason=${if (boundUsageToken != null) "invitation_single_credential" else "beyond_batch_size"}")
    return IdkError.fromString(
        code = Oid4vciErrors.INVALID_CREDENTIAL_REQUEST,
        message = "The credential request carries more proofs than may be issued",
    )
}

private fun refuse(reason: String): IdkResult<Nothing, IdkError> {
    gateLog.warn("OID4VCI_RESERVATION_REFUSED reason=$reason")
    return Err(
        IdkError.fromString(
            code = PRE_SIGNING_REFUSED_CODE,
            message = "The credential cannot be issued for this invitation",
        ),
    )
}

private fun reservationIdentity(sessionId: String, holderKeys: List<JsonElement>): String {
    if (holderKeys.isEmpty()) return sessionId
    val keys = holderKeys.map(::keyFingerprint).sorted().joinToString(",")
    return "$sessionId#${hash(keys.encodeToByteArray(), DigestAlg.SHA256).encodeToBase64Url()}"
}

/** The RFC 7638 thumbprint of a JWK; any other key form is hashed as given, which only ever errs towards refusing a retry. */
private fun keyFingerprint(key: JsonElement): String =
    (key as? JsonObject)
        ?.let { runCatching { Jwk.fromJsonObject(it) }.getOrNull() }
        ?.let { tryGenerateJwkThumbprint(it).getOrNull() }
        ?: hash(key.toString().encodeToByteArray(), DigestAlg.SHA256).encodeToBase64Url()
