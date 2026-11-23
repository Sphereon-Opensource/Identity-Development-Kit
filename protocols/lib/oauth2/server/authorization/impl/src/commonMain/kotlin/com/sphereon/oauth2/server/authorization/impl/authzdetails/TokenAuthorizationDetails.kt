/*
 * © 2026 Sphereon International B.V.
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

package com.sphereon.oauth2.server.authorization.impl.authzdetails

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.oauth2.server.authorization.authzdetails.AuthorizationDetailsGrantContext
import com.sphereon.oauth2.server.authorization.error.AuthorizationServerError
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject

/**
 * The authorization details of one access token.
 *
 * @property assigned the details assigned to the token, returned in the token response (RFC 9396 section 7) and
 *                    handed to token claim contributors.
 * @property accessToken the assigned details filtered to the token's audience, carried as the top-level
 *                       `authorization_details` claim of the JWT access token and returned by introspection
 *                       (sections 9.1 and 9.2).
 */
internal data class IssuedAuthorizationDetails(
    val assigned: List<JsonObject>,
    val accessToken: List<JsonObject>,
) {
    /** The token response member, or null when the token carries no details. */
    val tokenResponseMember: JsonArray? get() = assigned.takeIf { it.isNotEmpty() }?.let { JsonArray(it) }

    /** The access-token claim, or null when no detail is meant for the token's audience. */
    val accessTokenClaim: JsonArray? get() = accessToken.takeIf { it.isNotEmpty() }?.let { JsonArray(it) }

    companion object {
        val NONE: IssuedAuthorizationDetails = IssuedAuthorizationDetails(emptyList(), emptyList())
    }
}

/**
 * Sections 6, 7 and 9 for one access token: a token request may ask for a subset of [granted] with its
 * `authorization_details` parameter ([requested]); without it the token gets the whole grant. Each detail is then
 * issued for this token and filtered to the token's audience ([AuthorizationDetailsGrantContext.audience]).
 */
internal suspend fun AuthorizationDetailsProcessor.issueForToken(
    granted: List<JsonObject>,
    requested: String?,
    context: AuthorizationDetailsGrantContext,
): IdkResult<IssuedAuthorizationDetails, AuthorizationServerError> {
    val requestedDetails = parse(requested, context.clientId).getOrElse { return Err(it) }
    if (granted.isEmpty() && requestedDetails.isEmpty()) return Ok(IssuedAuthorizationDetails.NONE)
    val selected = select(requestedDetails, granted, context.clientId).getOrElse { return Err(it) }
    val assigned = issue(selected, context).getOrElse { return Err(it) }
    return Ok(IssuedAuthorizationDetails(assigned = assigned, accessToken = forAudience(assigned, context.audience)))
}

/** Reads granted details that the server stored itself; a stored value that does not parse is a server fault. */
internal fun decodeGranted(stored: String?): IdkResult<List<JsonObject>, AuthorizationServerError> =
    AuthorizationDetailsProcessor.decode(stored)?.let { Ok(it) }
        ?: Err(AuthorizationServerError.ServerError(details = "Stored authorization_details are invalid"))
