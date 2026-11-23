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

package com.sphereon.oauth2.server.authorization.authzdetails

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.oauth2.server.authorization.claims.TokenSubjectKind
import com.sphereon.oauth2.server.authorization.model.ClientRegistration
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * One RFC 9396 authorization details type the authorization server understands.
 *
 * Handlers are multibound (`@ContributesIntoSet(SessionScope::class, binding = binding<AuthorizationDetailsTypeHandler>())`).
 * The set of handlers is the server's registry: `authorization_details_types_supported` (section 10) lists their
 * [type] values, and a detail of any other type is refused with `invalid_authorization_details` (section 5).
 *
 * Lifecycle of one detail:
 * 1. [validate] when the request arrives (authorization request, pushed authorization request, token request).
 *    The subject is not known yet. The handler checks the shape, refuses unknown fields and may normalise.
 * 2. [authorize] once the subject is known (code issuance, client credentials). The handler accepts, narrows,
 *    enriches (section 7.1) or refuses the detail for that subject, or leaves it out when it is not granted.
 *    What it returns is the granted detail, stored with the authorization code and the refresh token.
 * 3. [isWithin] when a token request asks for a subset of a grant (section 6 and 6.1).
 * 4. [issue] for each access token: the detail as assigned to that token, returned in the token response (section 7).
 * 5. [forAudience] for the JWT access token claim and the introspection member, filtered to the token's audience
 *    (section 9.1 and 9.2).
 *
 * A refusal is an [AuthorizationDetailOutcome] with a [AuthorizationDetailOutcome.rejection] reason and becomes
 * `invalid_authorization_details`. An `Err` is a server failure (a store that cannot be read) and fails the request
 * with a server error; it never silently drops the detail.
 */
interface AuthorizationDetailsTypeHandler {
    /** The `type` value (section 2). An AS-defined string or a URI the deployment controls (section 2.1). */
    val type: String

    /**
     * True when a request may carry at most one detail of this type. Section 2 allows several; a type whose
     * semantics are defined for one occurrence only says so here and the server refuses a second one.
     */
    val singleOccurrence: Boolean get() = false

    /** Request-time check of one detail of this type (section 5). Returns the normalised detail or a refusal. */
    suspend fun validate(
        detail: JsonObject,
        context: AuthorizationDetailsRequestContext,
    ): IdkResult<AuthorizationDetailOutcome, IdkError>

    /**
     * Authorization-time decision for the subject. Returns the granted detail (possibly narrowed or enriched),
     * a refusal, or [AuthorizationDetailOutcome.notGranted]. The default grants the validated detail unchanged.
     */
    suspend fun authorize(
        detail: JsonObject,
        context: AuthorizationDetailsGrantContext,
    ): IdkResult<AuthorizationDetailOutcome, IdkError> = Ok(AuthorizationDetailOutcome.accept(detail))

    /**
     * Section 6.1: true when [requested] asks for no more than [granted]. Both are validated details of this type.
     * The default accepts an identical object, or the granted object itself when the request equals it once the
     * server-added informational fields are ignored ([informationalFields]).
     */
    fun isWithin(
        requested: JsonObject,
        granted: JsonObject,
    ): Boolean = requested == granted || requested == JsonObject(granted.filterKeys { it !in informationalFields })

    /** Fields the server adds to a granted detail for display only; a client never has to repeat them. */
    val informationalFields: Set<String> get() = emptySet()

    /**
     * The detail a token gets when a token request asks for [requested], which [isWithin] accepted against [granted].
     * The default gives the granted detail when the request repeats it (with or without the informational fields)
     * and the narrower request otherwise.
     */
    fun narrow(
        requested: JsonObject,
        granted: JsonObject,
    ): JsonObject =
        if (requested == granted || requested == JsonObject(granted.filterKeys { it !in informationalFields })) granted else requested

    /**
     * The detail as assigned to one access token (section 7). The default returns the granted detail. A type that
     * mints per-token values (for example opaque identifiers) does that here.
     */
    suspend fun issue(
        granted: JsonObject,
        context: AuthorizationDetailsGrantContext,
    ): IdkResult<JsonObject, IdkError> = Ok(granted)

    /**
     * Section 9.1: the detail as carried in a JWT access token and an introspection response for [audience], or null
     * to leave it out. The default keeps a detail without the common `locations` field, and a detail with `locations`
     * only when one of them is in [audience] (or when the audience is unknown).
     */
    fun forAudience(
        assigned: JsonObject,
        audience: List<String>,
    ): JsonObject? {
        val locations = (assigned[LOCATIONS] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
        if (locations.isNullOrEmpty() || audience.isEmpty()) return assigned
        return assigned.takeIf { locations.any { it in audience } }
    }

    companion object {
        /** Section 2: the REQUIRED type field. */
        const val TYPE: String = "type"

        /** Section 2.2 common data fields. */
        const val LOCATIONS: String = "locations"
        const val ACTIONS: String = "actions"
        const val DATATYPES: String = "datatypes"
        const val IDENTIFIER: String = "identifier"
        const val PRIVILEGES: String = "privileges"
    }
}

/**
 * Result of [AuthorizationDetailsTypeHandler.validate] or [AuthorizationDetailsTypeHandler.authorize].
 *
 * Exactly one of these holds: [detail] is set (accepted), [rejection] is set (refused with
 * `invalid_authorization_details`), or neither is set (not granted, only meaningful at authorization time).
 */
data class AuthorizationDetailOutcome(
    val detail: JsonObject? = null,
    val rejection: String? = null,
) {
    companion object {
        fun accept(detail: JsonObject): AuthorizationDetailOutcome = AuthorizationDetailOutcome(detail = detail)

        fun reject(reason: String): AuthorizationDetailOutcome = AuthorizationDetailOutcome(rejection = reason)

        fun notGranted(): AuthorizationDetailOutcome = AuthorizationDetailOutcome()
    }
}

/** Where an `authorization_details` parameter arrived. */
enum class AuthorizationDetailsEndpoint {
    AUTHORIZATION,
    PUSHED_AUTHORIZATION,
    TOKEN,
}

/**
 * Request-time input for [AuthorizationDetailsTypeHandler.validate]. Resolved by the server from the authenticated
 * or registered client; the subject is not known yet.
 */
data class AuthorizationDetailsRequestContext(
    val endpoint: AuthorizationDetailsEndpoint,
    val tenantId: String?,
    val serverId: String?,
    val client: ClientRegistration,
    val grantType: String?,
    val scopes: Set<String>,
    val resources: List<String> = emptyList(),
)

/**
 * Authorization-time and issuance-time input for [AuthorizationDetailsTypeHandler.authorize] and
 * [AuthorizationDetailsTypeHandler.issue]. Every value is resolved by the server.
 *
 * @property subject the end user id, or the client id when [subjectKind] is [TokenSubjectKind.CLIENT].
 * @property audience the access-token audience when it is known (issuance), otherwise the requested resources.
 * @property attributes server-side grant attributes a type may need when issuing, such as an issuance session
 *                      correlation. Never request input.
 */
data class AuthorizationDetailsGrantContext(
    val tenantId: String?,
    val serverId: String?,
    val clientId: String,
    val subject: String,
    val subjectKind: TokenSubjectKind,
    val grantType: String?,
    val scopes: Set<String>,
    val audience: List<String> = emptyList(),
    val attributes: Map<String, String> = emptyMap(),
)
