/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.openid.oid4vci.issuer.hook

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError

/** What taking the signing claim of one issuance came to. */
enum class SigningClaimOutcome {
    /** The claim is now held by the caller, which may sign. */
    CLAIMED,

    /** Another request holds the claim right now; asking again later may succeed. */
    IN_PROGRESS,

    /** The claim cannot be taken: the issuance was already spent, or the reservation is gone or belongs to another identity. */
    REFUSED,
}

/**
 * The decision that one bound usage token yields one credential, taken before the signer runs.
 *
 * The credential endpoint reserves for a session that carries a bound usage token, after the request is verified and
 * before anything is signed, and signs only once it holds the signing claim. A post-issuance hook cannot take this
 * decision: by then the credential exists, and concurrent or repeated requests could each have received one.
 *
 * Two steps make up one issuance. [reserve] binds the token to one [sessionId]; it is what an issuer does when it commits
 * to deferring a credential. [claimSigning] is the one signing claim of that issuance: it succeeds once, and while the
 * claim is held, and after a credential was issued, the same identity is not given it again. The issuer calls [release]
 * only when it knows nothing was delivered (a failure before signing, or before the response is returned), which lets a
 * retry sign. If the process dies while the claim is held it stays held, because integrity matters more here than
 * availability.
 */
interface PreSigningReservation {
    /**
     * Reserves the token's one permitted issuance for [sessionId] and takes no signing claim. Asking again for the same
     * [sessionId] succeeds; any other [sessionId] is refused once a reservation exists. A refusal never carries
     * [boundUsageToken].
     *
     * [principal] is the verified signed-in user making the request. An implementation may refuse a principal that is not
     * the token's recipient; such a refusal reserves nothing.
     */
    suspend fun reserve(
        boundUsageToken: String,
        sessionId: String,
        principal: CredentialRequestPrincipal,
    ): IdkResult<Unit, IdkError>

    /**
     * Asks whether [principal] may take part in this token's issuance, and writes nothing: no reservation is made, no
     * signing claim is taken and nothing is recorded. [CLAIMED][SigningClaimOutcome.CLAIMED] means the principal is
     * admitted; [REFUSED][SigningClaimOutcome.REFUSED] means it is not the token's recipient. An `Err` means no decision
     * could be made, so the caller must treat the principal as not admitted.
     *
     * The credential endpoint asks this before it records anything of the request in the shared issuance session, so
     * that a refused principal leaves no trace there. [reserve] and [claimSigning] keep their own check. The default
     * admits every principal, which is right for an implementation that never refuses by principal.
     */
    suspend fun admit(
        boundUsageToken: String,
        sessionId: String,
        principal: CredentialRequestPrincipal,
    ): IdkResult<SigningClaimOutcome, IdkError> = Ok(SigningClaimOutcome.CLAIMED)

    /**
     * Reserves for [sessionId] when that has not happened yet, then takes its signing claim.
     *
     * [sessionId] identifies the issuance that is about to be signed: the issuer qualifies its session with the holder key
     * the credential is bound to. An `Err` means the decision could not be made, so the caller must not sign. A
     * refusal never carries [boundUsageToken].
     *
     * [principal] is the verified signed-in user making the request. A null [principal] means "claim an existing
     * reservation only; never create one": it is what the deferred poll passes, because the poll's token carries no
     * subject. An implementation may refuse a principal that is not the token's recipient; such a refusal reserves
     * nothing.
     */
    suspend fun claimSigning(
        boundUsageToken: String,
        sessionId: String,
        principal: CredentialRequestPrincipal?,
    ): IdkResult<SigningClaimOutcome, IdkError>

    /**
     * Gives back the signing claim of [sessionId] after a failure that delivered no credential. The token itself stays
     * reserved to this [sessionId]. A claim that is not held is left alone.
     */
    suspend fun release(
        boundUsageToken: String,
        sessionId: String,
    ): IdkResult<Unit, IdkError>
}
