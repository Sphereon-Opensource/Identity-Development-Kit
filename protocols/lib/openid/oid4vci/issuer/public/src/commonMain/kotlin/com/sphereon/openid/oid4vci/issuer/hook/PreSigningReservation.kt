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
import com.sphereon.core.api.error.IdkError

/**
 * The decision that one bound usage token (an invitation) yields one credential, taken before the signer runs.
 *
 * The credential endpoint calls [reserve] for a session that carries a bound usage token, after the request is verified
 * and before anything is signed, and signs only on `Ok`. A post-issuance hook cannot take this decision: by then the
 * credential exists, and concurrent or repeated requests could each have received one.
 *
 * [reserve] is also the one signing claim of that issuance. It succeeds once: while the claim is held, and after a
 * credential was issued, the same identity is refused again. The issuer calls [release] only when it knows nothing was
 * delivered (a failure before signing, or before the response is returned), which lets a retry sign. If the process dies
 * while the claim is held it stays held, because integrity matters more here than availability.
 */
interface PreSigningReservation {
    /**
     * Reserves the invitation's one permitted issuance and claims the signing of it, for [sessionId].
     *
     * [sessionId] identifies the issuance that is about to be signed: the issuer qualifies its session with the holder key
     * the credential is bound to. A [sessionId] whose claim is held or spent is refused, and so is any other [sessionId]
     * once a reservation exists. A refusal never carries [boundUsageToken].
     */
    suspend fun reserve(
        boundUsageToken: String,
        sessionId: String,
    ): IdkResult<Unit, IdkError>

    /**
     * Gives back the signing claim of [sessionId] after a failure that delivered no credential. The invitation itself stays
     * reserved to this [sessionId]. A claim that is not held is left alone.
     */
    suspend fun release(
        boundUsageToken: String,
        sessionId: String,
    ): IdkResult<Unit, IdkError>
}
