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
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

/** Code of a credential request that was refused before signing because its invitation could not be reserved. */
internal const val PRE_SIGNING_REFUSED_CODE: String = "invalid_grant"

private val gateLog = Log.app().withTag("PreSigningGate")

/**
 * Reserves the one permitted issuance of a bound usage token before anything is signed.
 *
 * Returns the reservation identity to report against after issuance, or null for a session without a bound usage token,
 * which is not affected. A session with a token and no bound [reservation] is refused: it must never sign unreserved.
 *
 * The identity is the session qualified by the holder keys the credential is bound to. The same session and key again
 * reserves the same identity, which the reservation treats as idempotent; the same session with another key reserves
 * another identity, which a single-use invitation refuses.
 *
 * A refusal states only a reason code in the log and a fixed message in the result: neither carries the token.
 */
internal suspend fun reserveBeforeSigning(
    boundUsageToken: String?,
    sessionId: String?,
    holderKeys: List<JsonElement>,
    reservation: PreSigningReservation?,
): IdkResult<String?, IdkError> {
    if (boundUsageToken == null) return Ok(null)
    if (sessionId == null) return refuse("no_session")
    if (reservation == null) return refuse("no_reservation_bound")
    val reservationId = reservationIdentity(sessionId, holderKeys)
    val reserved = reservation.reserve(boundUsageToken, reservationId)
    if (reserved.isErr) return refuse("reservation_${reserved.error.code}")
    return Ok(reservationId)
}

/**
 * The refusal for a bound session whose credential would be deferred. A deferred issuance has no signing claim to carry
 * and nothing would complete it, so it is refused at the request instead of hanging as a pending transaction.
 */
internal fun deferralRefusal(): IdkError {
    gateLog.warn("OID4VCI_DEFERRAL_REFUSED reason=invitation_bound_session_cannot_defer")
    return IdkError.fromString(
        code = Oid4vciErrors.INVALID_CREDENTIAL_REQUEST,
        message = "The credential for this invitation cannot be deferred",
    )
}

/**
 * The refusal for a request that carries more proofs than may be issued: the advertised `batch_size`, and for a session
 * bound to an invitation exactly one, because one invitation yields one credential. Null when the count is fine.
 */
internal fun proofCountRefusal(
    proofCount: Int,
    batchSize: Int?,
    boundUsageToken: String?,
): IdkError? {
    val allowed = if (boundUsageToken != null) 1 else batchSize ?: Int.MAX_VALUE
    if (proofCount <= allowed) return null
    gateLog.warn("OID4VCI_PROOFS_REFUSED reason=${if (boundUsageToken != null) "invitation_single_credential" else "beyond_batch_size"}")
    return IdkError.fromString(
        code = Oid4vciErrors.INVALID_CREDENTIAL_REQUEST,
        message = "The credential request carries more proofs than may be issued",
    )
}

private fun refuse(reason: String): IdkResult<String?, IdkError> {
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
