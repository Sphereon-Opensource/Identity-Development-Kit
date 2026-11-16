/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.openid.oid4vci.issuer.impl.proof

import com.sphereon.openid.oid4vci.issuer.bridge.TokenClientIdentification
import com.sphereon.openid.oid4vci.issuer.bridge.ValidatedTokenContext

/**
 * The value a proof `iss` must equal (OID4VCI 1.0 appendix F.1), passed to [ProofVerifier.verify] as its expected
 * client id.
 *
 * - A token whose client the token endpoint identified: its `client_id`.
 * - Anonymous pre-authorized access: the `client_id` the wallet sent to the token endpoint without authenticating it,
 *   when it sent one. A proof that names it is accepted, as it was when that value was the token's `client_id`.
 *
 * A proof without `iss` is accepted in every case. `null` leaves a present `iss` unbound, so it is refused unless the
 * issuer ignores unbound proof issuers. A present `iss` that differs from a non-null binding is always refused.
 */
fun expectedProofIssuer(tokenContext: ValidatedTokenContext): String? =
    when (tokenContext.clientIdentification) {
        TokenClientIdentification.AUTHENTICATED_CLIENT -> tokenContext.clientId
        TokenClientIdentification.ANONYMOUS -> tokenContext.claimedClientId
    }
