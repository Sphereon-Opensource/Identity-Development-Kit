/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.openid.oid4vci.issuer.impl.bridge

import com.sphereon.oauth2.common.model.PreAuthorizedAnonymousAccess
import com.sphereon.openid.oid4vci.issuer.bridge.TokenClientIdentification
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive

/**
 * The client facts of a validated access token, derived once where an authorization-server bridge validates the token.
 *
 * [identification] uses the single predicate [PreAuthorizedAnonymousAccess.isIdentifiedClient]. [claimedClientId] is
 * only read for an anonymous token, from the internal [PreAuthorizedAnonymousAccess.CLAIMED_CLIENT_ID_CLAIM] that the
 * authorization server keeps out of the access-token JWT and returns through introspection.
 */
data class TokenClientFacts(
    val identification: TokenClientIdentification,
    val claimedClientId: String?,
) {
    companion object {
        fun of(
            clientId: String?,
            internalClaims: Map<String, JsonElement>,
        ): TokenClientFacts {
            val identification =
                if (PreAuthorizedAnonymousAccess.isIdentifiedClient(clientId)) {
                    TokenClientIdentification.AUTHENTICATED_CLIENT
                } else {
                    TokenClientIdentification.ANONYMOUS
                }
            val claimed =
                if (identification == TokenClientIdentification.ANONYMOUS) {
                    (internalClaims[PreAuthorizedAnonymousAccess.CLAIMED_CLIENT_ID_CLAIM] as? JsonPrimitive)
                        ?.takeIf { it.isString }
                        ?.content
                        ?.takeIf(String::isNotBlank)
                } else {
                    null
                }
            return TokenClientFacts(identification, claimed)
        }
    }
}
