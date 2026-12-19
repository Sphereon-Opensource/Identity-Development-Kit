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

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.log.Log
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.common.config.OAuth2ServerInstanceIdProvider
import com.sphereon.oauth2.common.config.OAuth2ServersConfigProvider
import com.sphereon.oauth2.server.authorization.impl.config.NoActiveServerInstance
import com.sphereon.oauth2.server.authorization.impl.config.UnconfiguredServersConfigProvider
import com.sphereon.oauth2.server.authorization.impl.config.activeServerKey
import kotlinx.serialization.json.JsonObject
import com.sphereon.oauth2.server.authorization.claims.TokenClaimsContext
import com.sphereon.oauth2.server.authorization.claims.TokenClaimsContributor
import com.sphereon.oauth2.server.authorization.claims.TokenClaimsTarget
import com.sphereon.oauth2.server.authorization.claims.TokenSubjectKind
import com.sphereon.oauth2.server.authorization.impl.command.putClaims
import com.sphereon.oauth2.server.authorization.impl.oidc.OidcScopeClaimsMapper
import com.sphereon.oauth2.server.authorization.impl.oidc.OidcScopeClaimsMapperImpl
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.Multibinds
import dev.zacsweers.metro.SingleIn
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject

/**
 * Declares the [TokenClaimsContributor] multibinding as allow-empty so a deployment without contributors compiles.
 *
 * SessionScope so contributors can inject tenant-scoped repositories and the request's [com.sphereon.core.api.context.SessionExecution].
 */
@ContributesTo(SessionScope::class)
interface TokenClaimsContributorMultibindings {
    @Multibinds(allowEmpty = true)
    fun tokenClaimsContributors(): Set<TokenClaimsContributor>
}

/**
 * Runs the [TokenClaimsContributor]s and applies the release rules documented on that interface: protected names,
 * first contributor wins on a name clash, scope or `claims` parameter gating for ID token and userinfo, and the
 * per-claim access-token flag for access tokens. A contributor error is returned to the caller, which fails the
 * request.
 */
@Inject
@SingleIn(SessionScope::class)
class TokenClaimContributions(
    private val contributors: Set<TokenClaimsContributor>,
    private val scopeClaimsMapper: OidcScopeClaimsMapper,
    private val asInstanceIdProvider: OAuth2ServerInstanceIdProvider,
    private val configProvider: OAuth2ServersConfigProvider,
) {
    private val ordered: List<TokenClaimsContributor> by lazy { contributors.sortedBy { it.id } }

    /** The configuration key of the authorization server handling the request ([activeServerKey]). */
    fun serverId(): String? = activeServerKey(asInstanceIdProvider, configProvider)

    /**
     * Builds a [TokenClaimsContext] for the authorization server that handles the request. The server key is the one
     * access-token minting selects ([activeServerKey]); minting refuses a configured deployment without it.
     */
    fun context(
        target: TokenClaimsTarget,
        tenantId: String?,
        subject: String,
        subjectKind: TokenSubjectKind,
        clientId: String,
        grantType: String?,
        grantedScopes: Set<String>,
        requestedClaims: Set<String> = emptySet(),
        subjectClaims: Map<String, Any> = emptyMap(),
        authorizationDetails: List<JsonObject> = emptyList(),
        claimsRequest: JsonObject? = null,
        resolvedAudience: String? = null,
        proofingTransactionActive: Boolean = false,
    ): TokenClaimsContext =
        TokenClaimsContext(
            target = target,
            tenantId = tenantId?.takeIf { it.isNotBlank() && it != ANONYMOUS_TENANT },
            serverId = serverId(),
            subject = subject,
            subjectKind = subjectKind,
            clientId = clientId,
            grantType = grantType,
            grantedScopes = grantedScopes,
            requestedClaims = requestedClaims,
            subjectClaims = if (subjectClaims.isEmpty()) emptyMap() else buildJsonObject { putClaims(subjectClaims, reservedClaims = emptySet()) },
            authorizationDetails = authorizationDetails,
            claimsRequest = claimsRequest,
            resolvedAudience = resolvedAudience,
            proofingTransactionActive = proofingTransactionActive,
        )

    /**
     * The released claims for [context], in contributor order. Empty when there are no contributors or the context
     * names no subject or client.
     */
    suspend fun resolve(context: TokenClaimsContext): IdkResult<Map<String, JsonElement>, IdkError> {
        if (ordered.isEmpty() || context.subject.isBlank() || context.clientId.isBlank()) return Ok(emptyMap())
        val releasedNames: Set<String>? =
            when (context.target) {
                TokenClaimsTarget.ACCESS_TOKEN -> null
                TokenClaimsTarget.ID_TOKEN, TokenClaimsTarget.USERINFO ->
                    scopeClaimsMapper.claimsForScopes(context.grantedScopes) + context.requestedClaims
            }
        val seen = HashSet<String>()
        val released = LinkedHashMap<String, JsonElement>()
        for (contributor in ordered) {
            val claims =
                contributor.contribute(context).getOrElse { error ->
                    log.warn(
                        "Token claim contributor failed contributor=${contributor.id} target=${context.target} code=${error.code}",
                    )
                    return Err(error)
                }
            for (claim in claims) {
                when {
                    TokenClaimsContributor.isProtected(claim.name) ->
                        log.warn("Dropped protected claim from contributor=${contributor.id} claim=${claim.name}")
                    !seen.add(claim.name) ->
                        log.warn("Dropped duplicate claim from contributor=${contributor.id} claim=${claim.name}")
                    !hasValue(claim.value) ->
                        log.warn("Dropped empty claim value from contributor=${contributor.id} claim=${claim.name}")
                    context.target == TokenClaimsTarget.ACCESS_TOKEN && !claim.accessToken -> Unit
                    releasedNames != null &&
                        claim.name !in releasedNames &&
                        claim.releasingScope?.let { it in context.grantedScopes } != true -> Unit
                    else -> {
                        released[claim.name] = claim.value
                    }
                }
            }
        }
        return Ok(released)
    }

    private fun hasValue(value: JsonElement): Boolean =
        when (value) {
            is JsonNull -> false
            is JsonPrimitive -> !value.isString || value.content.isNotBlank()
            else -> true
        }

    companion object {
        /**
         * Stored token metadata key listing the contributed access-token claim names, so introspection can return
         * exactly those members. The `oidc.` namespace keeps it out of the JWT payload.
         */
        const val CONTRIBUTED_ACCESS_TOKEN_CLAIMS_KEY: String = "oidc.internal.contributed_claims"

        private const val ANONYMOUS_TENANT = "anonymous"

        private val log = Log.app().withTag("TokenClaimContributions")

        /**
         * An instance outside the DI graph, for direct construction of the grant handlers and commands. By default it
         * carries the built-in [AuthenticatedRolesTokenClaimsContributor] as the graph does.
         */
        fun standalone(
            contributors: Set<TokenClaimsContributor> = setOf(AuthenticatedRolesTokenClaimsContributor()),
            asInstanceIdProvider: OAuth2ServerInstanceIdProvider = NoActiveServerInstance,
            configProvider: OAuth2ServersConfigProvider = UnconfiguredServersConfigProvider,
        ): TokenClaimContributions =
            TokenClaimContributions(contributors, OidcScopeClaimsMapperImpl(contributors), asInstanceIdProvider, configProvider)
    }
}

/**
 * Adds contributed access-token claims to the access-token claim map and records their names under
 * [TokenClaimContributions.CONTRIBUTED_ACCESS_TOKEN_CLAIMS_KEY] for introspection.
 */
internal fun MutableMap<String, Any>.putContributedAccessTokenClaims(claims: Map<String, JsonElement>) {
    if (claims.isEmpty()) return
    putAll(claims)
    put(TokenClaimContributions.CONTRIBUTED_ACCESS_TOKEN_CLAIMS_KEY, claims.keys.toList())
}

/**
 * The contributed access-token claims stored on a token, by the names recorded at issuance. Protected names are
 * never returned, even when stored metadata was tampered with.
 */
internal fun contributedAccessTokenClaims(additionalData: Map<String, Any>): Map<String, Any> {
    val names =
        (additionalData[TokenClaimContributions.CONTRIBUTED_ACCESS_TOKEN_CLAIMS_KEY] as? List<*>)
            ?.filterIsInstance<String>()
            ?.filterNot(TokenClaimsContributor::isProtected)
            ?.toSet()
            .orEmpty()
    if (names.isEmpty()) return emptyMap()
    return additionalData.filterKeys { it in names }
}
