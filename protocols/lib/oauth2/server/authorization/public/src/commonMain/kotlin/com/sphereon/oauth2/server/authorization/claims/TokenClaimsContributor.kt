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

package com.sphereon.oauth2.server.authorization.claims

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

/** Access-token claim for the SHA-256 digest of the server-side login session identifier. */
const val LOGIN_SESSION_HASH_CLAIM = "login_session_hash"

/**
 * Extension point for adding server-resolved claims to the tokens and responses of the authorization server.
 *
 * Contributors are multibound (`@ContributesIntoSet(SessionScope::class, binding = binding<TokenClaimsContributor>())`).
 * The authorization server calls every contributor whenever it mints an ID token or an access token (authorization
 * code, refresh and client credentials grants) and when it answers a userinfo request. Introspection returns the
 * access-token claims that were stored when the token was minted, so it always describes the token as issued.
 *
 * Release rules, applied by the authorization server and not by the contributor:
 * - ID token and userinfo: a claim is released when one of the granted scopes releases its name (the OpenID Connect
 *   scopes plus every [ContributedScope] of every contributor), when its [ContributedClaim.releasingScope] is granted,
 *   or when the client asked for it by name with the OpenID Connect `claims` request parameter. In the authorization code flow the ID token follows OpenID Connect
 *   Core section 5.4: scope-released claims go to userinfo unless the server embeds userinfo claims in the ID
 *   token, while claims requested for the ID token by name are always embedded.
 * - Access token: only claims with [ContributedClaim.accessToken] set are added, independent of the scope.
 * - A claim named in [PROTECTED_CLAIM_NAMES] or starting with one of [PROTECTED_CLAIM_PREFIXES] is dropped and logged.
 * - When two contributors return the same name, the contributor whose [id] sorts first wins and the other value is
 *   dropped and logged.
 * - A contributor error fails the request. A claim that cannot be resolved must never be silently left out, because
 *   a resource server may read a missing claim as wider access.
 *
 * Contributors resolve every value on the server from [TokenClaimsContext.subject] or [TokenClaimsContext.clientId].
 * They never echo request input, never return empty strings or placeholders (leave the claim out instead) and return
 * nothing for a subject they do not know.
 */
interface TokenClaimsContributor {
    /** Stable identifier, used for ordering and in log lines. */
    val id: String

    /**
     * OpenID Connect scopes this contributor defines and the claim names each one releases in the ID token and
     * userinfo. The authorization server adds them to its scope to claims map and to its discovery metadata
     * (`scopes_supported`, `claims_supported`). Must be constant: no I/O.
     */
    val scopes: List<ContributedScope> get() = emptyList()

    /** Returns the claims for [context]. An empty list means the contributor has nothing for this subject. */
    suspend fun contribute(context: TokenClaimsContext): IdkResult<List<ContributedClaim>, IdkError>

    companion object {
        /**
         * Claim and response member names owned by the authorization server itself: JWT registered claims, OAuth and
         * OpenID Connect protocol claims and RFC 7662 introspection members. Contributors can never set them.
         */
        val PROTECTED_CLAIM_NAMES: Set<String> =
            setOf(
                "iss",
                "sub",
                "aud",
                "exp",
                "iat",
                "nbf",
                "jti",
                "client_id",
                "scope",
                "tenant_id",
                "cnf",
                "acr",
                "amr",
                "sid",
                LOGIN_SESSION_HASH_CLAIM,
                "nonce",
                "auth_time",
                "azp",
                "at_hash",
                "c_hash",
                "typ",
                "token_type",
                "active",
                "username",
                "authorization_details",
                "act",
                "may_act",
            )

        /** Internal metadata namespaces of the authorization server. */
        val PROTECTED_CLAIM_PREFIXES: Set<String> = setOf("oidc.", "oid4vci.")

        /** True when a contributor may not set [name]. */
        fun isProtected(name: String): Boolean =
            name.isBlank() || name in PROTECTED_CLAIM_NAMES || PROTECTED_CLAIM_PREFIXES.any { name.startsWith(it) }
    }
}

/** What the authorization server is producing when it asks the contributors. */
enum class TokenClaimsTarget {
    ID_TOKEN,
    ACCESS_TOKEN,
    USERINFO,
}

/** Whether the token subject is an end user or the client itself (client credentials grant). */
enum class TokenSubjectKind {
    USER,
    CLIENT,
}

/**
 * Input for [TokenClaimsContributor.contribute]. Every field is resolved by the authorization server from the
 * authenticated subject, the authenticated client and the grant; none of it is raw request input.
 *
 * @property target the token or response being produced.
 * @property tenantId the tenant of the request session; null when the session has no tenant (anonymous).
 * @property serverId the configuration key of the authorization server minting the token, matched the way minting
 *                    matches it. Always present when a token is minted in a configured deployment (minting refuses
 *                    to run without it); null only for a process without a configured server.
 * @property subject the token subject: the end user id, or the client id when [subjectKind] is [TokenSubjectKind.CLIENT].
 * @property subjectKind whether [subject] is an end user or the client.
 * @property clientId the authenticated client the token is issued to.
 * @property grantType the OAuth grant type that produced the token; null for userinfo.
 * @property grantedScopes the scopes granted to the token.
 * @property requestedClaims claim names the client asked for with the OpenID Connect `claims` request parameter for
 *                           this target (`id_token` or `userinfo` member). Names only; this never carries values.
 * @property subjectClaims claims of the subject that the authorization server already resolved from its user
 *                         provider for this request; empty when none were resolved (refresh, client credentials).
 * @property authorizationDetails the RFC 9396 authorization details assigned to the token being minted, as they
 *                                appear in the token response. Empty for userinfo and when the token has none.
 *                                The `authorization_details` claim itself is written only by the authorization server.
 */
data class TokenClaimsContext(
    val target: TokenClaimsTarget,
    val tenantId: String?,
    val serverId: String?,
    val subject: String,
    val subjectKind: TokenSubjectKind,
    val clientId: String,
    val grantType: String?,
    val grantedScopes: Set<String>,
    val requestedClaims: Set<String> = emptySet(),
    val subjectClaims: Map<String, JsonElement> = emptyMap(),
    val authorizationDetails: List<JsonObject> = emptyList(),
    /**
     * The OpenID Connect `claims` request parameter of the authorization when it asks for structured claims such as
     * `verified_claims` (OpenID Connect for Identity Assurance), so a contributor can match the requested
     * verification (for example the assurance level). Null otherwise and for client credentials. A contributor uses
     * it only to decide what to release and never echoes it.
     */
    val claimsRequest: JsonObject? = null,
    /** Resolved RFC 8707 resource / target audience for the token being minted, when known. */
    val resolvedAudience: String? = null,
    /** True only when the current authorization flow is bound to an active authentic-source proofing transaction. */
    val proofingTransactionActive: Boolean = false,
)

/**
 * One claim returned by a [TokenClaimsContributor].
 *
 * @property name the claim name.
 * @property value the claim value; never an empty string or a placeholder.
 * @property accessToken true when the claim belongs in access tokens (and therefore in introspection responses).
 *                       Ignored for ID token and userinfo, where the scope rules apply.
 * @property releasingScope for ID token and userinfo only: a scope that releases this value in addition to the
 *                          scopes that declare the claim name. Use it for a registered claim such as `groups` that
 *                          the contributor extends only under its own scope, without making every other source of
 *                          that claim depend on the scope.
 */
data class ContributedClaim(
    val name: String,
    val value: JsonElement,
    val accessToken: Boolean = false,
    val releasingScope: String? = null,
)

/**
 * An OpenID Connect scope defined by a contributor and the claim names it releases in the ID token and userinfo.
 */
data class ContributedScope(
    val scope: String,
    val claims: Set<String>,
)
