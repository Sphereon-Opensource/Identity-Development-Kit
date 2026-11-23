/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.sphereon.openid.oid4vp.verifier.impl

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vp.verifier.store.AuthorizationSessionStore
import dev.whyoleg.cryptography.random.CryptographyRandom

/** The number of random bytes in a request `state`: 256 bits, well above the 128 a guess must face. */
internal const val AUTHORIZATION_REQUEST_STATE_BYTES: Int = 32

/**
 * A fresh `state` for an authorization request (OpenID4VP 1.0 §5.1): random bytes in base64url, independent of the
 * session's correlation id. The correlation id travels in the request link, so a `state` derived from it would let anyone
 * who holds the link answer for the wallet without reading the request.
 */
internal fun newAuthorizationRequestState(): String = CryptographyRandom.nextBytes(AUTHORIZATION_REQUEST_STATE_BYTES).encodeToBase64Url()

/**
 * The correlation id of the session a response belongs to. [named] is the one the server already resolved; without it
 * the session is the one whose request carries [state]. A response is never matched by taking its state as a
 * correlation id, because the two are different values.
 */
internal suspend fun AuthorizationSessionStore.correlationIdOfResponse(
    named: String?,
    state: String?,
): IdkResult<String, IdkError> {
    named?.takeIf { it.isNotBlank() }?.let { return Ok(it) }
    val echoed =
        state?.takeIf { it.isNotBlank() }
            ?: return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "OID4VP authorization response has no session correlation state"))
    val session =
        getByState(echoed).getOrElse { return Err(it) }
            ?: return Err(IdkError.NOT_FOUND_ERROR(resource = "authorizationSession", message = "OID4VP authorization session not found"))
    return Ok(session.correlationId)
}
