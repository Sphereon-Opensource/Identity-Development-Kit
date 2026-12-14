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

package com.sphereon.oauth2.server.authorization.impl.command.federation

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.server.authorization.command.federation.FederationCompleteOutcome
import com.sphereon.oauth2.server.authorization.command.federation.HandleFederationOutcomeArgs
import com.sphereon.oauth2.server.authorization.command.federation.HandleFederationOutcomeCommand
import com.sphereon.oauth2.server.authorization.provider.AuthenticationError
import com.sphereon.oauth2.server.authorization.provider.FederatedClaimMapper
import com.sphereon.oauth2.server.authorization.provider.FederatedIdentityLinker
import com.sphereon.oauth2.server.authorization.provider.FederationFlowConfig
import com.sphereon.oauth2.server.authorization.provider.LinkFederatedSessionRequest
import com.sphereon.oauth2.server.authorization.storage.CachedUserInfo
import com.sphereon.oauth2.server.authorization.storage.FederationSessionStore
import com.sphereon.oauth2.server.authorization.model.NormalizedAuthenticationEvidence
import com.sphereon.oauth2.server.authorization.model.ProvenancedAuthenticationClaim
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlin.time.Clock

import dev.zacsweers.metro.ExposeImplBinding
/**
 * Normal federation login completion: project upstream claims via [FederatedClaimMapper], link
 * the federated identity to a local Identity via [FederatedIdentityLinker], then atomically
 * flip the pending record's `completed` flag and write the claims cache via
 * [FederationSessionStore.completePendingFederation].
 *
 * Tenant is read from [SessionExecution] at the linker-call site (A1-R1): the pending record
 * intentionally does not carry tenant state, so a stale capture at initiate time cannot override
 * the live session at callback time.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<HandleFederationOutcomeCommand>())
@ExposeImplBinding
class HandleFederationOutcomeCommandImpl(
    execution: SessionExecution,
    private val claimMapper: FederatedClaimMapper,
    private val federatedIdentityLinker: FederatedIdentityLinker,
    private val sessionStore: FederationSessionStore,
    private val flowConfig: FederationFlowConfig,
    private val clock: Clock,
) : TypedServiceCommandAdapter<HandleFederationOutcomeArgs, FederationCompleteOutcome, AuthenticationError>(
        commandId = HandleFederationOutcomeCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<HandleFederationOutcomeArgs>(),
        outputTypeToken = typeToken<FederationCompleteOutcome>(),
    ),
    HandleFederationOutcomeCommand {
    override val commandId: String get() = HandleFederationOutcomeCommand.COMMAND_ID

    override suspend fun supports(args: Any): Boolean = args is HandleFederationOutcomeArgs

    override suspend fun doExecute(
        args: HandleFederationOutcomeArgs,
        applyDuring: (HandleFederationOutcomeArgs) -> HandleFederationOutcomeArgs,
    ): IdkResult<FederationCompleteOutcome, AuthenticationError> {
        val applied = applyDuring(args)
        val exchange = applied.exchange
        val pending = applied.pending
        val providerConfig = applied.providerConfig
        val state = applied.state
        val log = execution.log

        val rawClaims = exchange.claims
        log.debug("Raw claims from upstream (${rawClaims.size} total, keys=${rawClaims.keys})")

        val mergedClaims =
            try {
                claimMapper.map(rawClaims)
            } catch (e: IllegalArgumentException) {
                return Err(
                    AuthenticationError.Generic(
                        description = "Upstream claims rejected: ${e.message ?: "invalid claim mapping"}",
                    ),
                )
            } catch (e: IllegalStateException) {
                return Err(
                    AuthenticationError.Generic(
                        description = "Upstream claims rejected: ${e.message ?: "required claims missing"}",
                    ),
                )
            }

        log.debug("Projected claims (${mergedClaims.size} total, keys=${mergedClaims.keys})")
        val upstreamSub = exchange.upstreamSubject

        val tenant = execution.tenantId
        val now = clock.now()
        val linked =
            federatedIdentityLinker
                .linkFederatedSession(
                    LinkFederatedSessionRequest(
                        tenantId = tenant,
                        sessionId = pending.sessionId,
                        upstreamIssuer = pending.upstreamIssuer,
                        upstreamSub = upstreamSub,
                        identifierClaimName = providerConfig.identifierClaimName,
                        claims = mergedClaims,
                        acr = exchange.upstreamAcr,
                        amr = exchange.upstreamAmr,
                        returnUrl = pending.returnUrl,
                        remoteIp = null,
                        authenticatedAt = now,
                        expiresAt = now + flowConfig.sessionTtl,
                        upstreamSid = exchange.upstreamSid,
                        applicationId = pending.applicationId,
                        upstreamOwnsIdentity = pending.federationBindingId.isNotBlank(),
                        hostedBaseUrl = originOfUrl(pending.callbackRedirectUri),
                        federationBindingId = pending.federationBindingId.takeIf(String::isNotBlank),
                    ),
                ).getOrElse {
                    if (it.code == PENDING_IDV_ERROR_CODE) {
                        val launchUrl = (it.meta["idvLaunchUrl"] ?: it.meta["onboardingRedirectUrl"] ?: it.meta["hostedUrl"])
                            ?.toString()
                            ?.trim()
                            ?.takeIf(String::isNotEmpty)
                        val purpose = it.meta["onboardingIdvPurpose"]
                            ?.toString()
                            ?.trim()
                            ?.takeIf(String::isNotEmpty)
                            ?: DEFAULT_ONBOARDING_IDV_PURPOSE
                        return Err(
                            AuthenticationError.InteractiveVerificationRequired(
                                launchUrl = launchUrl,
                                purpose = purpose,
                            ),
                        )
                    }
                    return Err(
                        AuthenticationError.Generic(
                            exception = it.exception,
                            description = it.message.defaultMessage,
                        ),
                    )
                }
        val userId: String = linked.localIdentityId

        // The linker consumes upstream entitlement inputs. Only the local directory may
        // contribute authority to tokens, cached UserInfo and downstream sessions.
        val claimsAsJson: Map<String, JsonElement> = mergedClaims
            .filterKeys { !isAuthorityClaim(it) }
            .mapValues { (_, v) -> v.toJsonElement() }

        // Synthetic upstream-identity claims injected so they flow through
        // CreateAccessTokenCommandImpl.additionalClaims into the minted access token and are
        // readable on ValidatedTokenContext (upstream_sub, upstream_iss, upstream_acr, upstream_amr).
        val upstreamClaims =
            buildMap<String, JsonElement> {
                put("upstream_sub", JsonPrimitive(upstreamSub))
                put("upstream_iss", JsonPrimitive(pending.upstreamIssuer))
                exchange.upstreamAcr?.let { put("upstream_acr", JsonPrimitive(it)) }
                exchange.upstreamAmr?.let { amr -> put("upstream_amr", buildJsonArray { amr.forEach { add(JsonPrimitive(it)) } }) }
            }

        val cached =
            CachedUserInfo(
                userId = userId,
                claims = claimsAsJson + upstreamClaims,
                cachedAt = clock.now(),
            )
        val selectedRouteBinding = pending.authenticationRoute.eligibleBindings.single { it.bindingId == pending.federationBindingId }
        val governedClaimMappings = selectedRouteBinding.claimsMapping.filterKeys { !it.startsWith(EXTERNAL_PROVISIONING_KEY_PREFIX) }
        if (governedClaimMappings.values.toSet().size != governedClaimMappings.size) {
            return Err(
                AuthenticationError.Generic(
                    description = "Federation claim mapping contains duplicate governed targets",
                ),
            )
        }
        val governedClaims = governedClaimMappings.mapNotNull { (source, target) ->
            if (isAuthorityClaim(source) || isAuthorityClaim(target)) return@mapNotNull null
            rawClaims[source]?.let { value ->
                target to ProvenancedAuthenticationClaim(
                    value = value.toJsonElement(),
                    sourceClaim = source,
                    issuer = pending.upstreamIssuer,
                )
            }
        }.toMap()
        val evidence = NormalizedAuthenticationEvidence(
            hostedAuthorizationServerId = pending.hostedAuthorizationServerId,
            federationBindingId = pending.federationBindingId,
            upstreamIssuer = pending.upstreamIssuer,
            upstreamSubject = upstreamSub,
            localSubject = userId,
            acr = exchange.upstreamAcr,
            amr = exchange.upstreamAmr.orEmpty(),
            authTime = exchange.upstreamAuthTime ?: exchange.validatedAt,
            governedClaims = governedClaims,
            downstreamTransactionId = pending.sessionId,
            upstreamTransactionId = pending.state,
            validatedAt = exchange.validatedAt,
            hostedAuthorizationServerRevision = pending.hostedAuthorizationServerRevision,
            federationBindingRevision = pending.federationBindingRevision,
            upstreamResourceRevision = pending.upstreamAuthorizationServerRevision,
        )
        val completeResult =
            sessionStore.completePendingFederation(
                state = state,
                userId = userId,
                claims = cached,
                claimsTtl = flowConfig.claimsCacheTtl,
                upstreamAcr = exchange.upstreamAcr,
                upstreamAmr = exchange.upstreamAmr,
                evidence = evidence,
            )
        if (completeResult.isErr) {
            return Err(
                AuthenticationError.Generic(
                    description = "Failed to complete federation session: ${completeResult.error.message.defaultMessage}",
                ),
            )
        }

        return Ok(FederationCompleteOutcome(sessionId = pending.sessionId))
    }

    private companion object {
        private val authorityClaims = setOf("roles", "groups", "realm_access", "resource_access")
        private fun isAuthorityClaim(name: String): Boolean = name.substringBefore('.') in authorityClaims

        const val EXTERNAL_PROVISIONING_KEY_PREFIX: String = "vdx.external."
        const val PENDING_IDV_ERROR_CODE: String = "AUTH_EXTERNAL_PROVISIONING_PENDING_IDV"
        const val DEFAULT_ONBOARDING_IDV_PURPOSE: String = "account.onboarding"

        fun originOfUrl(url: String?): String? {
            val trimmed = url?.trim()?.takeIf(String::isNotEmpty) ?: return null
            val schemeEnd = trimmed.indexOf("://")
            if (schemeEnd <= 0) return null
            val scheme = trimmed.substring(0, schemeEnd).lowercase()
            if (scheme != "https" && scheme != "http") return null
            val authorityEnd = trimmed.indexOfAny(charArrayOf('/', '?', '#'), schemeEnd + 3)
                .let { if (it < 0) trimmed.length else it }
            val authority = trimmed.substring(schemeEnd + 3, authorityEnd)
            if (authority.isEmpty() || '@' in authority) return null
            return "$scheme://${authority.lowercase()}"
        }
    }
}

private fun Any?.toJsonElement(): JsonElement =
    when (this) {
        null -> {
            JsonNull
        }

        is JsonElement -> {
            this
        }

        is Boolean -> {
            JsonPrimitive(this)
        }

        is Number -> {
            JsonPrimitive(this)
        }

        is String -> {
            JsonPrimitive(this)
        }

        is Map<*, *> -> {
            JsonObject(
                this.entries.associate { (k, v) -> k.toString() to v.toJsonElement() },
            )
        }

        is Iterable<*> -> {
            JsonArray(this.map { it.toJsonElement() })
        }

        else -> {
            JsonPrimitive(toString())
        }
    }
