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

package com.sphereon.oauth2.server.authorization.impl.command.token.grant

import com.sphereon.oauth2.server.authorization.command.IAE_GRANT_ID
import com.sphereon.oauth2.server.authorization.command.IAE_VERIFIED_CREDENTIAL_DIGEST
import com.sphereon.oauth2.server.authorization.impl.command.token.logTokenRefusal

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.log.SessionLogService
import com.sphereon.oauth2.server.authorization.command.AuthorizationGrantEvent
import com.sphereon.oauth2.server.authorization.command.AuthorizationGrantLifecycleHook
import com.sphereon.oauth2.server.authorization.command.AuthorizationGrantStep
import com.sphereon.oauth2.server.authorization.impl.command.toTokenRefusal
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.common.config.isEnabled
import com.sphereon.oauth2.common.config.isRequired
import com.sphereon.oauth2.common.model.TokenResponse
import com.sphereon.oauth2.server.authorization.command.CreateAccessTokenArgs
import com.sphereon.oauth2.server.authorization.command.CreateAccessTokenCommand
import com.sphereon.oauth2.server.authorization.command.CreateIdTokenArgs
import com.sphereon.oauth2.server.authorization.command.CreateIdTokenCommand
import com.sphereon.oauth2.server.authorization.command.CreateRefreshTokenCommand
import com.sphereon.oauth2.server.authorization.command.CreateTokenResponseArgs
import com.sphereon.oauth2.server.authorization.command.CreateTokenResponseCommand
import com.sphereon.oauth2.server.authorization.command.GrantParameters
import com.sphereon.oauth2.server.authorization.command.VerifiedClientAuthorization
import com.sphereon.oauth2.server.authorization.command.VerifyAuthorizationCodeGrantArgs
import com.sphereon.oauth2.server.authorization.command.VerifyAuthorizationCodeGrantCommand
import com.sphereon.oauth2.server.authorization.command.token.GrantContext
import com.sphereon.oauth2.server.authorization.command.token.GrantHandler
import com.sphereon.oauth2.server.authorization.command.token.GrantHandlerKeys
import com.sphereon.oauth2.server.authorization.impl.command.token.executeWithTrustedClientAuthorization
import com.sphereon.oauth2.server.authorization.impl.command.token.issueForVerifiedAuthorizationCode
import com.sphereon.oauth2.server.authorization.error.AuthorizationServerError
import com.sphereon.oauth2.server.authorization.authzdetails.AuthorizationDetailsGrantContext
import com.sphereon.oauth2.server.authorization.claims.TokenClaimsTarget
import com.sphereon.oauth2.server.authorization.impl.authzdetails.AUTHORIZATION_DETAILS
import com.sphereon.oauth2.server.authorization.impl.authzdetails.AuthorizationDetailsProcessor
import com.sphereon.oauth2.server.authorization.impl.authzdetails.OpenIdCredentialAuthorizationDetailsHandler
import com.sphereon.oauth2.server.authorization.impl.authzdetails.decodeGranted
import com.sphereon.oauth2.server.authorization.impl.authzdetails.issueForToken
import com.sphereon.oauth2.server.authorization.claims.TokenSubjectKind
import com.sphereon.oauth2.server.authorization.impl.claims.TokenClaimContributions
import com.sphereon.oauth2.server.authorization.impl.claims.putContributedAccessTokenClaims
import com.sphereon.oauth2.server.authorization.impl.oidc.OidcScopeClaimsMapper
import com.sphereon.oauth2.server.authorization.impl.oidc.OidcScopeClaimsMapperImpl
import com.sphereon.oauth2.server.authorization.impl.command.putClaims
import com.sphereon.oauth2.server.authorization.model.FederationTokenMetadata
import com.sphereon.oauth2.server.authorization.provider.CredentialIssuerAudienceResolver
import com.sphereon.oauth2.server.authorization.model.SESSION_KEY_OIDC_CLAIMS_ID_TOKEN
import com.sphereon.oauth2.server.authorization.model.SESSION_KEY_OIDC_CLAIMS_USERINFO
import com.sphereon.oauth2.server.authorization.model.SESSION_KEY_OIDC_CLAIMS_REQUEST
import com.sphereon.oauth2.server.authorization.provider.VerifiedClaimsRequests
import com.sphereon.oauth2.server.authorization.wallet.accessTokenClaims
import dev.zacsweers.metro.ContributesIntoMap
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.StringKey
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.putJsonArray

/**
 * RFC 6749 §4.1.3 / OIDC Core 1.0 §3.1.3.3 / OID4VCI 1.1 §7.2 authorization-code grant handler.
 *
 * Verifies the code through [com.sphereon.oauth2.server.authorization.command.VerifyAuthorizationCodeGrantCommand],
 * then mints the access / refresh / id-token triple and assembles the [TokenResponse], including
 * an OID4VCI `authorization_details` array when the original authorization request carried
 * `credential_configuration_ids`. Enforces RFC 9449 §10.1 `dpop_jkt` continuity between the
 * authorization request and the token request, and OIDC scope-filtered id_token claim emission.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoMap(SessionScope::class, binding = binding<GrantHandler>())
@StringKey(GrantHandlerKeys.AUTHORIZATION_CODE)
class AuthorizationCodeGrantHandlerImpl(
    private val authorizationCodeStorage: com.sphereon.oauth2.server.authorization.storage.AuthorizationCodeStorage,
    private val verifyAuthorizationCodeGrant: VerifyAuthorizationCodeGrantCommand,
    private val createAccessToken: CreateAccessTokenCommand,
    private val createRefreshToken: Lazy<CreateRefreshTokenCommand>,
    private val createIdToken: Lazy<CreateIdTokenCommand>,
    private val createTokenResponse: CreateTokenResponseCommand,
    private val credentialIssuerAudienceResolver: CredentialIssuerAudienceResolver,
    private val log: SessionLogService,
    private val scopeClaimsMapper: OidcScopeClaimsMapper = OidcScopeClaimsMapperImpl(),
    private val tokenClaims: TokenClaimContributions = TokenClaimContributions.standalone(),
    private val authorizationDetailsProcessor: AuthorizationDetailsProcessor = AuthorizationDetailsProcessor.standalone(),
    private val grantLifecycleHook: AuthorizationGrantLifecycleHook? = null,
) : GrantHandler {
    override val grantType: String = GrantHandlerKeys.AUTHORIZATION_CODE

    override fun supports(params: GrantParameters): Boolean = params is GrantParameters.AuthorizationCode

    override suspend fun handle(
        params: GrantParameters,
        context: GrantContext,
    ): IdkResult<TokenResponse, IdkError> = handleInternal(params, context, null)

    internal suspend fun handleTrusted(
        params: GrantParameters,
        context: GrantContext,
        clientAuthorization: VerifiedClientAuthorization?,
    ): IdkResult<TokenResponse, IdkError> = handleInternal(params, context, clientAuthorization)

    private suspend fun handleInternal(
        params: GrantParameters,
        context: GrantContext,
        clientAuthorization: VerifiedClientAuthorization?,
    ): IdkResult<TokenResponse, IdkError> {
        val authParams = params as GrantParameters.AuthorizationCode
        val clientId = context.requireClientId().getOrElse { error -> return Err(error) }
        val applied = context.applied
        val proofJkt = context.proofJkt
        val certThumbprint = context.certThumbprintS256

        val verifiedCode =
            verifyAuthorizationCodeGrant
                .executeWithTrustedClientAuthorization(
                    VerifyAuthorizationCodeGrantArgs(
                        code = authParams.code,
                        redirectUri = authParams.redirectUri,
                        clientId = clientId,
                        codeVerifier = authParams.codeVerifier,
                        requestedResource = authParams.resource,
                    ),
                    clientAuthorization,
                ).getOrElse { error ->
                    val code = error.code.takeIf { it.matches(Regex("[A-Za-z0-9_.:-]{1,160}")) } ?: "unavailable"
                    logTokenRefusal(log, "Authorization code grant refused stage=code-verification code=$code")
                    return Err(error)
                }
        // OID4VCI 1.0 §5.1.2 / §6.2: a scope-requested issuance carries the same openid_credential details as a
        // detail-requested one, and the refresh token inherits them.
        val verified = verifiedCode.withScopeCredentialConfigurations(credentialIssuerAudienceResolver)

        // RFC 9449 §10.1 / FAPI2-SP §5.3.2.1 holder-of-key requirement: when the auth request
        // committed a `dpop_jkt` (either explicitly or via a DPoP proof at PAR), the auth code
        // is sender-constrained and the /token redemption MUST present a DPoP proof bound to
        // the same key. Reject when the proof is missing or the thumbprint differs — silently
        // issuing a non-DPoP token in either case downgrades the binding the wallet committed
        // to and lets a stolen auth code be redeemed without proof of possession.
        //
        // Server-level DPoP REQUIRED (FAPI2 / HAIP) widens the same gate: if policy mandates
        // DPoP-bound access tokens, an auth-code redemption that arrives without a proof MUST
        // be refused even when the front channel did not stamp a `dpop_jkt` onto the code (the
        // OIDF `EnsureHolderOfKeyRequired` test exercises this — wallets that present neither
        // a DPoP header nor a `dpop_jkt` form parameter at PAR previously got an unbound token
        // back). RFC 9449 §11.1 lets us answer with `invalid_dpop_proof`, but RFC 6749 §5.2's
        // `invalid_grant` is what every FAPI2 condition (`CheckTokenEndpointReturnedInvalidClient
        // GrantOrRequestError`, the holder-of-key block) accepts in common, so we emit that and
        // keep the per-grant error semantics consistent across grant types.
        val committedJkt = verified.dpopJkt
        val dpopRequired = context.serverConfig.dpop.isRequired
        if (proofJkt == null && (committedJkt != null || dpopRequired)) {
            logTokenRefusal(log, "Authorization code grant refused stage=dpop-proof-missing code_bound=${committedJkt != null} server_required=$dpopRequired")
            val reason =
                if (committedJkt != null) {
                    "Authorization code is DPoP-bound but the token request did not present a DPoP proof"
                } else {
                    "Server policy requires DPoP-bound access tokens but the token request did not present a DPoP proof"
                }
            return errOf(AuthorizationServerError.InvalidGrant(details = reason))
        }
        if (committedJkt != null && proofJkt != null && committedJkt != proofJkt) {
            logTokenRefusal(log, "Authorization code grant refused stage=dpop-key-binding")
            return invalidDpopProof("DPoP proof thumbprint does not match dpop_jkt committed at /authorize")
        }
        val boundJkt = proofJkt ?: committedJkt

        val credentialConfigurationIds =
            (verified.additionalData[CREDENTIAL_CONFIGURATION_IDS_KEY] as? List<*>)
                ?.filterIsInstance<String>()
                .orEmpty()
        val issuerState =
            (verified.additionalData["issuer_state"] as? String)
                ?.takeIf(String::isNotBlank)
        val grantedScopes = verified.scope?.split(" ")?.filter(String::isNotBlank)?.toSet() ?: emptySet()
        val accessTokenAudience =
            verified.codeData.admittedAudiences
                ?: verified.resource
                    .ifEmpty { listOfNotNull(verified.defaultAccessTokenAudience) }
                    .ifEmpty { credentialIssuerAudienceResolver.boundCredentialIssuers().map { it.audience } }

        // RFC 9396 sections 6, 7 and 9: the details granted with the code, plus an openid_credential detail for each
        // credential configuration authorized through a scope (OID4VCI 1.0 section 5.1.2), narrowed to what the token
        // request asks for, issued for this token and filtered to its audience.
        val grantedAuthorizationDetails =
            decodeGranted(verified.additionalData[AUTHORIZATION_DETAILS] as? String)
                .getOrElse { error -> return errOf(error) }
        val authorizationDetails =
            authorizationDetailsProcessor
                .issueForToken(
                    granted = OpenIdCredentialAuthorizationDetailsHandler.withConfigurations(grantedAuthorizationDetails, credentialConfigurationIds),
                    requested = authParams.authorizationDetails,
                    context =
                        AuthorizationDetailsGrantContext(
                            tenantId = context.tenantId.takeIf { it.isNotBlank() && it != "anonymous" },
                            serverId = tokenClaims.serverId(),
                            clientId = clientId,
                            subject = verified.subject,
                            subjectKind = TokenSubjectKind.USER,
                            grantType = grantType,
                            scopes = grantedScopes,
                            audience = accessTokenAudience,
                            attributes = issuerState?.let { mapOf(OpenIdCredentialAuthorizationDetailsHandler.ISSUER_STATE_ATTRIBUTE to it) }.orEmpty(),
                        ),
                ).getOrElse { error ->
                    logTokenRefusal(log, "Authorization code grant refused stage=authorization-details")
                    return errOf(error)
                }

        // The deployment's grant lifecycle hook sees the redemption before a token exists and may refuse it.
        grantLifecycleHook?.let { hook ->
            val event =
                AuthorizationGrantEvent(
                    step = AuthorizationGrantStep.ACCESS_TOKEN,
                    clientId = clientId,
                    subject = verified.subject,
                    scope = verified.scope,
                    authorizationDetails = (verified.additionalData[AUTHORIZATION_DETAILS] as? String)?.takeIf(String::isNotBlank),
                    issuerState = issuerState,
                    credentialConfigurationIds = credentialConfigurationIds,
                    userClaims = buildJsonObject { putClaims(verified.userClaims) },
                    acr = verified.codeData.acr,
                    amr = verified.codeData.amr,
                    authTime = verified.codeData.authTime,
                    grantType = grantType,
                )
            hook.onGrantStep(event).getOrElse { refusal ->
                logTokenRefusal(log, "Authorization code grant refused stage=grant-lifecycle")
                return errOf(refusal.toTokenRefusal())
            }
        }

        // Access token: no identity claims (RFC 9068). The OIDC `claims` request parameter
        // (§5.5) carries through `additionalData` so /userinfo can union the requested per-
        // claim names with the scope-derived set. We pass them via additionalClaims; the
        // create-access-token command filters internal `oidc.*` keys out of the JWT payload
        // (would otherwise leak the userinfo-claim wishlist to RPs reading the JWT) but
        // keeps them on the stored token for the userinfo endpoint to read.
        val federationClaims = FederationTokenMetadata.fromUserClaims(buildJsonObject {
            putClaims(verified.userClaims)
        })
        // Access-token claims from the contributors (RFC 9068 section 2.2.3.1 `roles`, deployment claims). Each
        // contributor marks per claim whether it belongs in access tokens; identity claims stay out.
        val singleResolvedAudience = accessTokenAudience.singleOrNull()
        val proofingTxnActive =
            (verified.additionalData["authentic_source_proofing_active"] as? Boolean) == true ||
                (verified.codeData.additionalData["authentic_source_proofing_active"] as? Boolean) == true
        val contributedAccessTokenClaims =
            tokenClaims
                .resolve(
                    tokenClaims.context(
                        target = TokenClaimsTarget.ACCESS_TOKEN,
                        tenantId = context.tenantId,
                        subject = verified.subject,
                        subjectKind = TokenSubjectKind.USER,
                        clientId = clientId,
                        grantType = grantType,
                        grantedScopes = grantedScopes,
                        subjectClaims = verified.userClaims,
                        authorizationDetails = authorizationDetails.assigned,
                        resolvedAudience = singleResolvedAudience,
                        proofingTransactionActive = proofingTxnActive,
                    ),
                ).getOrElse { error ->
                    logTokenRefusal(log, "Authorization code grant refused stage=access-token-claims")
                    return Err(error)
                }
        val accessTokenAdditional =
            buildMap<String, Any> {
                // Contributed claims go first so the server's own entries below always win a name clash.
                putContributedAccessTokenClaims(contributedAccessTokenClaims)
                federationClaims?.let { put(FederationTokenMetadata.KEY, it) }
                (verified.codeData.additionalData[SESSION_KEY_OIDC_CLAIMS_USERINFO] as? List<*>)
                    ?.filterIsInstance<String>()
                    ?.takeIf { it.isNotEmpty() }
                    ?.let { put(SESSION_KEY_OIDC_CLAIMS_USERINFO, it) }
                // The structured `claims` request (verified_claims) for userinfo; internal namespace, never in the JWT.
                (verified.codeData.additionalData[SESSION_KEY_OIDC_CLAIMS_REQUEST] as? String)
                    ?.let { put(SESSION_KEY_OIDC_CLAIMS_REQUEST, it) }

                context.walletInstanceAttestation?.let { putAll(it.accessTokenClaims()) }
                // RFC 9396 section 9.1: top-level claim, filtered to the token's audience.
                authorizationDetails.accessTokenClaim?.let { put(AUTHORIZATION_DETAILS, it) }
                // Internal AS -> credential-issuer correlation for scope-based OID4VCI
                // authorization requests. Stored token metadata retains this value for
                // introspection while the access-token JWT excludes the internal namespace.
                issuerState?.let { put(INTERNAL_OID4VCI_ISSUER_STATE_CLAIM, it) }
                // Interactive Authorization grant facts: stored token metadata for the Credential Issuer only.
                (verified.additionalData[IAE_GRANT_ID] as? String)?.let { put(IAE_GRANT_ID, it) }
                (verified.additionalData[IAE_VERIFIED_CREDENTIAL_DIGEST] as? String)?.let { put(IAE_VERIFIED_CREDENTIAL_DIGEST, it) }
            }
        val accessToken =
            createAccessToken
                .execute(
                    CreateAccessTokenArgs(
                        subject = verified.subject,
                        clientId = clientId,
                        scope = verified.scope,
                        audience = accessTokenAudience,
                        dpopJkt = boundJkt,
                        certificateThumbprintS256 = certThumbprint,
                        authTime = verified.codeData.authTime,
                        acr = verified.codeData.acr,
                        amr = verified.codeData.amr,
                        loginSessionHash = loginSessionHash(verified.codeData.sessionId),
                        additionalClaims = accessTokenAdditional,
                        baseUrlOverride = applied.baseUrlOverride,
                    ),
                ).getOrElse { error -> return Err(error) }

        // OIDC Core 1.0 §12: persist the original authentication context on the
        // refresh-token row so a future refresh-grant can reissue an id_token with
        // auth_time / acr / amr / nonce / sid pinned to the original authentication.
        val refreshToken =
            createRefreshToken.value
                .issueForVerifiedAuthorizationCode(verified, context, clientAuthorization)
                .getOrElse { error -> return Err(error) }

        // RFC 6749 §10.5: stash the freshly-minted tokens on the (now consumed) auth-code
        // entry so a replay of the same code can fetch them and revoke. Best-effort — a
        // storage failure here is logged inside the storage impl and does not roll back the
        // tokens we've just issued; the worst case is a missed SHOULD-level revocation.
        authorizationCodeStorage.recordIssuedTokensForCode(
            code = authParams.code,
            accessToken = accessToken.value,
            refreshToken = refreshToken.value,
        )

        // Issue ID token when OIDC is enabled and openid scope is granted
        val oidcEnabled = context.serverConfig.oidc.isEnabled
        val idToken =
            if (oidcEnabled && "openid" in grantedScopes) {
                val requestedIdTokenClaims =
                    (verified.codeData.additionalData[SESSION_KEY_OIDC_CLAIMS_ID_TOKEN] as? List<*>)
                        ?.filterIsInstance<String>()
                        ?.toSet()
                        ?: emptySet()
                // Contributed ID-token claims, released by a granted scope or asked for by name (OIDC Core 5.5).
                val contributedIdTokenClaims: Map<String, Any> =
                    tokenClaims
                        .resolve(
                            tokenClaims.context(
                                target = TokenClaimsTarget.ID_TOKEN,
                                tenantId = context.tenantId,
                                subject = verified.subject,
                                subjectKind = TokenSubjectKind.USER,
                                clientId = clientId,
                                grantType = grantType,
                                grantedScopes = grantedScopes,
                                requestedClaims = requestedIdTokenClaims,
                                subjectClaims = verified.userClaims,
                                claimsRequest =
                                    VerifiedClaimsRequests.parse(
                                        verified.codeData.additionalData[SESSION_KEY_OIDC_CLAIMS_REQUEST] as? String,
                                    ),
                                resolvedAudience = singleResolvedAudience,
                                proofingTransactionActive = proofingTxnActive,
                            ),
                        ).getOrElse { error ->
                            logTokenRefusal(log, "Authorization code grant refused stage=id-token-claims")
                            return Err(error)
                        }
                // Scope-based claim filtering for id_token: scope-gated claims (the OIDC scopes plus the scopes
                // contributors declare) are filtered by the granted scopes; other custom claims pass through.
                // Contributed claims replace a provider claim of the same name.
                val idTokenClaims =
                    if (verified.userClaims.isNotEmpty()) {
                        val scopeFiltered = scopeClaimsMapper.filterClaims(verified.userClaims, grantedScopes)
                        val standardClaimKeys = scopeClaimsMapper.allStandardClaimKeys()
                        val customClaims = verified.userClaims.filterKeys { it !in standardClaimKeys }
                        scopeFiltered + customClaims + contributedIdTokenClaims
                    } else {
                        contributedIdTokenClaims
                    }

                // OIDC Core §5.5 — explicit `claims.id_token` request parameter. The
                // RP can ask the AS to embed specific claim names directly into the
                // id_token even when the auth-code flow's default would route them
                // through /userinfo (§5.4). The session bag captured the requested
                // names at /authorize time as a List<String> under
                // SESSION_KEY_OIDC_CLAIMS_ID_TOKEN; we look up the corresponding
                // values from the projected userClaims and feed them through
                // CreateIdTokenArgs.additionalClaims, which CreateIdTokenCommandImpl
                // unconditionally embeds into the id_token (regardless of the
                // server-level `embed-userinfo-claims-in-id-token` knob).
                val explicitIdTokenClaims =
                    if (requestedIdTokenClaims.isNotEmpty()) {
                        (verified.userClaims + contributedIdTokenClaims).filterKeys { it in requestedIdTokenClaims }
                    } else {
                        emptyMap()
                    }

                createIdToken.value
                    .execute(
                        CreateIdTokenArgs(
                            subject = verified.subject,
                            clientId = clientId,
                            nonce = verified.codeData.nonce,
                            authTime = verified.codeData.authTime,
                            acr = verified.codeData.acr,
                            amr = verified.codeData.amr,
                            accessToken = accessToken.value,
                            authorizationCode = authParams.code,
                            userClaims = idTokenClaims,
                            additionalClaims = explicitIdTokenClaims,
                            sessionId = verified.codeData.sessionId,
                            baseUrlOverride = applied.baseUrlOverride,
                        ),
                    ).getOrElse { error -> return Err(error) }
                    .value
            } else {
                null
            }

        // OID4VCI 1.1 Section 7.2: include authorization_details with credential_identifiers
        // when the auth-code grant carried credential configuration IDs (e.g. from authorization_details
        // in the original authorization request), so the wallet knows which credentials to request.
        return createTokenResponse.execute(
            CreateTokenResponseArgs(
                accessToken = accessToken.value,
                tokenType = tokenTypeFor(boundJkt),
                refreshToken = refreshToken.value,
                scope = verified.scope,
                idToken = idToken,
                // RFC 9396 section 7: the details assigned to this access token.
                authorizationDetails = authorizationDetails.tokenResponseMember,
            ),
        )
    }

    private companion object {
        private const val INTERNAL_OID4VCI_ISSUER_STATE_CLAIM = "oid4vci.internal.issuer_state"
    }
}

/**
 * `openid_credential` details with fresh `credential_identifiers` for the pre-authorized code grant, which has no
 * authorization request and therefore no granted details to run through the RFC 9396 registry.
 */
internal fun buildAuthorizationCodeCredentialAuthorizationDetails(
    credentialConfigurationIds: List<String>?,
    issuanceSessionId: String? = null,
    credentialIdentifierProvider: ((String) -> String)? = null,
): JsonArray? =
    credentialConfigurationIds?.takeIf { it.isNotEmpty() }?.let { configIds ->
        JsonArray(
            configIds.map { configId ->
                val identifier =
                    credentialIdentifierProvider?.invoke(configId)
                        ?: OpenIdCredentialAuthorizationDetailsHandler.newCredentialIdentifier(issuanceSessionId)
                buildJsonObject {
                    put("type", JsonPrimitive("openid_credential"))
                    put("credential_configuration_id", JsonPrimitive(configId))
                    // This is an authorization handle for one Credential Dataset, not the
                    // credential_configuration_id and not an OAuth scope value.
                    putJsonArray("credential_identifiers") {
                        add(JsonPrimitive(identifier))
                    }
                }
            },
        )
    }
