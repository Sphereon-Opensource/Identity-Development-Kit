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
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationGrant
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationPolicySnapshot
import com.sphereon.openid.oid4vci.issuer.bridge.ValidatedTokenContext
import com.sphereon.openid.oid4vci.issuer.hook.CredentialRequestPrincipal
import com.sphereon.openid.oid4vci.issuer.hook.PreSigningReservation
import com.sphereon.openid.oid4vci.issuer.hook.RecipientIdentifierClaim
import com.sphereon.openid.oid4vci.issuer.hook.SigningClaimOutcome
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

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
 * A refusal states only a reason code in the log and a fixed message in the result: neither carries the token. The
 * [principal] is built only when a bound usage token meets a bound reservation, so other requests read no recipient
 * identifier configuration.
 */
internal suspend fun claimBeforeSigning(
    boundUsageToken: String?,
    sessionId: String?,
    holderKeys: List<JsonElement>,
    principal: suspend () -> CredentialRequestPrincipal,
    reservation: PreSigningReservation?,
): IdkResult<String?, IdkError> {
    if (boundUsageToken == null) return Ok(null)
    if (sessionId == null) return refuse("no_session")
    if (reservation == null) return refuse("no_reservation_bound")
    val reservationId = reservationIdentity(sessionId, holderKeys)
    val claimed = reservation.claimSigning(boundUsageToken, reservationId, principal())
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
    principal: suspend () -> CredentialRequestPrincipal,
    reservation: PreSigningReservation?,
): IdkResult<Unit, IdkError> {
    if (boundUsageToken == null) return Ok(Unit)
    if (sessionId == null) return refuse("no_session")
    if (reservation == null) return refuse("no_reservation_bound")
    val reserved = reservation.reserve(boundUsageToken, reservationIdentity(sessionId, holderKeys), principal())
    if (reserved.isErr) return refuse("reservation_${reserved.error.code}")
    return Ok(Unit)
}

/**
 * Asks the reservation whether the signed-in principal of a request on a bound session is admitted, before anything of
 * the request is recorded in the shared issuance session. Nothing is reserved or claimed. A session without a bound usage
 * token is not affected. A refusal, a failure to decide and a missing reservation all refuse like [claimBeforeSigning].
 */
internal suspend fun admitBeforeRecording(
    boundUsageToken: String?,
    sessionId: String,
    principal: suspend () -> CredentialRequestPrincipal,
    reservation: PreSigningReservation?,
): IdkResult<Unit, IdkError> {
    if (boundUsageToken == null) return Ok(Unit)
    if (reservation == null) return refuse("no_reservation_bound")
    val admitted = reservation.admit(boundUsageToken, sessionId, principal())
    if (admitted.isErr) return refuse("reservation_${admitted.error.code}")
    return when (admitted.value) {
        SigningClaimOutcome.CLAIMED -> Ok(Unit)
        SigningClaimOutcome.IN_PROGRESS -> refuse("admission_in_progress")
        SigningClaimOutcome.REFUSED -> refuse("admission_refused")
    }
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
 * must not sign. The poll passes no principal: its token carries no subject, so the reservation may only be claimed, never
 * created.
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
    val claimed = reservation.claimSigning(boundUsageToken, reservationId, principal = null)
    if (claimed.isErr) return refuse("reservation_${claimed.error.code}")
    return Ok(PolledClaim(claimed.value, reservationId))
}

/**
 * The signed-in principal of a credential request, built from the verified [tokenContext], the authorization-server
 * [snapshot] pinned on the issuance session (null when the session pins none), the [grant] the issuance session used and
 * the [designated] identifier claims. A blank token value becomes null. Building it never fails a request.
 */
internal fun credentialRequestPrincipal(
    tokenContext: ValidatedTokenContext,
    snapshot: Oid4vciAuthorizationPolicySnapshot?,
    grant: Oid4vciAuthorizationGrant,
    designated: List<RecipientIdentifierClaim>,
): CredentialRequestPrincipal =
    CredentialRequestPrincipal(
        authorizationServerId = tokenContext.authorizationServerId.takeIf { value -> value.isNotBlank() },
        authorizationServerIssuer = tokenContext.authorizationServerIssuer.takeIf { value -> value.isNotBlank() },
        authorizationServerDeployment = snapshot?.authorizationServerDeployment,
        subject = tokenContext.subject,
        grant = grant,
        upstreamIssuer = tokenContext.upstreamIssuer.takeIf { value -> !value.isNullOrBlank() },
        upstreamSubject = tokenContext.upstreamSubject.takeIf { value -> !value.isNullOrBlank() },
        identifiers = tokenContext.userinfoClaims.provedIdentifiers(designated),
    )

/**
 * Claims, and identifier types, whose value is only a proof of identity when the authorization server marks it verified. A
 * designated claim mapped onto one of these types (`mail=email`) needs its own companion as well.
 */
private val CLAIMS_REQUIRING_VERIFICATION = setOf("email", "phone_number")

/**
 * The value of each [designated] claim the authorization server proved, as identifier type to value. A claim counts when it
 * is a non-blank JSON string. `email` and `phone_number`, as the claim or as the identifier type it maps to, additionally
 * need the claim's own `<claim>_verified` companion to be true; any other claim is dropped when its companion is present and
 * not true. The companion is true when it is the JSON boolean `true`
 * or the JSON string `"true"`, which is how the federated identity linker reads `email_verified` at login, so login and
 * issuance agree on which value is verified. When two designated claims share an identifier type the first one wins.
 */
internal fun Map<String, JsonElement>?.provedIdentifiers(designated: List<RecipientIdentifierClaim>): Map<String, String> {
    val claims = this ?: return emptyMap()
    val proved = LinkedHashMap<String, String>()
    for (entry in designated) {
        val value = (claims[entry.claim] as? JsonPrimitive)?.takeIf { primitive -> primitive.isString }?.content?.takeIf { text -> text.isNotBlank() } ?: continue
        val companion = claims["${entry.claim}_verified"]
        val verified = (companion as? JsonPrimitive)?.content?.toBooleanStrictOrNull() == true
        val needsProof = entry.claim in CLAIMS_REQUIRING_VERIFICATION || entry.identifierType in CLAIMS_REQUIRING_VERIFICATION
        val admitted = if (needsProof) verified else companion == null || verified
        if (admitted && entry.identifierType !in proved) proved[entry.identifierType] = value
    }
    return proved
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
    reservation?.release(held.first, held.second)?.also { released ->
        if (released.isErr) gateLog.warn("OID4VCI_RESERVATION_RELEASE_FAILED code=${released.error.code}")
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
