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

package com.sphereon.oauth2.server.authorization.impl.claims

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.server.authorization.claims.ContributedClaim
import com.sphereon.oauth2.server.authorization.claims.TokenClaimsContext
import com.sphereon.oauth2.server.authorization.claims.TokenClaimsContributor
import com.sphereon.oauth2.server.authorization.claims.TokenClaimsTarget
import com.sphereon.oauth2.server.authorization.claims.TokenSubjectKind
import dev.zacsweers.metro.ContributesIntoSet
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive

/**
 * Puts the authenticated user's `roles` into the access token.
 *
 * `roles` is the RFC 9068 section 2.2.3.1 authorization claim (from SCIM, RFC 7643 section 4.1.2). Its value comes
 * from the claims the user provider resolved at authentication ([TokenClaimsContext.subjectClaims]), which carry it
 * as a string list or a JSON array of strings. Only string entries are kept and an empty list adds no claim.
 *
 * The claim is not re-resolved on refresh: the refresh grant has no authenticated user claims, so a refreshed access
 * token carries no `roles`. ID tokens and userinfo keep receiving `roles` from the user claims directly.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoSet(SessionScope::class, binding = binding<TokenClaimsContributor>())
class AuthenticatedRolesTokenClaimsContributor : TokenClaimsContributor {
    override val id: String = "roles"

    override suspend fun contribute(context: TokenClaimsContext): IdkResult<List<ContributedClaim>, IdkError> {
        if (context.target != TokenClaimsTarget.ACCESS_TOKEN || context.subjectKind != TokenSubjectKind.USER) {
            return Ok(emptyList())
        }
        val roles =
            (context.subjectClaims[ROLES_CLAIM] as? JsonArray)
                ?.mapNotNull { element -> (element as? JsonPrimitive)?.takeIf { it.isString } }
                .orEmpty()
        if (roles.isEmpty()) return Ok(emptyList())
        return Ok(listOf(ContributedClaim(name = ROLES_CLAIM, value = JsonArray(roles), accessToken = true)))
    }

    companion object {
        /** RFC 9068 section 2.2.3.1 / RFC 7643 section 4.1.2 authorization claim name. */
        const val ROLES_CLAIM: String = "roles"
    }
}
