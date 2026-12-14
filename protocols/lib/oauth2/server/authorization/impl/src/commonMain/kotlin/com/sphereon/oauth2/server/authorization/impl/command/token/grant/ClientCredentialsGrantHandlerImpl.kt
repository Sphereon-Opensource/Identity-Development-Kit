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

package com.sphereon.oauth2.server.authorization.impl.command.token.grant

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.session.commandStage
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.common.model.TokenResponse
import com.sphereon.oauth2.server.authorization.claims.TokenClaimsTarget
import com.sphereon.oauth2.server.authorization.claims.TokenSubjectKind
import com.sphereon.oauth2.server.authorization.authzdetails.AuthorizationDetailsGrantContext
import com.sphereon.oauth2.server.authorization.impl.authzdetails.AUTHORIZATION_DETAILS
import com.sphereon.oauth2.server.authorization.impl.authzdetails.AuthorizationDetailsProcessor
import com.sphereon.oauth2.server.authorization.impl.authzdetails.issueForToken
import com.sphereon.oauth2.server.authorization.impl.claims.TokenClaimContributions
import com.sphereon.oauth2.server.authorization.impl.claims.putContributedAccessTokenClaims
import com.sphereon.oauth2.server.authorization.command.CreateAccessTokenArgs
import com.sphereon.oauth2.server.authorization.command.CreateAccessTokenCommand
import com.sphereon.oauth2.server.authorization.command.CreateTokenResponseArgs
import com.sphereon.oauth2.server.authorization.command.CreateTokenResponseCommand
import com.sphereon.oauth2.server.authorization.command.GrantParameters
import com.sphereon.oauth2.server.authorization.command.VerifiedClientAuthorization
import com.sphereon.oauth2.server.authorization.command.VerifyClientCredentialsGrantArgs
import com.sphereon.oauth2.server.authorization.command.VerifyClientCredentialsGrantCommand
import com.sphereon.oauth2.server.authorization.command.token.GrantContext
import com.sphereon.oauth2.server.authorization.command.token.GrantHandler
import com.sphereon.oauth2.server.authorization.command.token.GrantHandlerKeys
import com.sphereon.oauth2.server.authorization.impl.command.token.executeWithTrustedClientAuthorization
import dev.zacsweers.metro.ContributesIntoMap
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.StringKey
import dev.zacsweers.metro.binding

/**
 * RFC 6749 section 4.4 client-credentials grant handler.
 *
 * The DPoP proof presented at this first issuance establishes the binding for the access token
 * (RFC 9449 section 10.1). No refresh token is minted; subsequent calls go through this same grant.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoMap(SessionScope::class, binding = binding<GrantHandler>())
@StringKey(GrantHandlerKeys.CLIENT_CREDENTIALS)
class ClientCredentialsGrantHandlerImpl(
    private val verifyClientCredentialsGrant: VerifyClientCredentialsGrantCommand,
    private val createAccessToken: CreateAccessTokenCommand,
    private val createTokenResponse: CreateTokenResponseCommand,
    private val tokenClaims: TokenClaimContributions = TokenClaimContributions.standalone(),
    private val authorizationDetailsProcessor: AuthorizationDetailsProcessor = AuthorizationDetailsProcessor.standalone(),
) : GrantHandler {
    override val grantType: String = GrantHandlerKeys.CLIENT_CREDENTIALS

    override fun supports(params: GrantParameters): Boolean = params is GrantParameters.ClientCredentials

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
        val ccParams = params as GrantParameters.ClientCredentials
        val clientId = context.requireClientId().getOrElse { error -> return Err(error) }
        val applied = context.applied
        val proofJkt = context.proofJkt
        val certThumbprint = context.certThumbprintS256

        val verified =
            commandStage(STAGE_VERIFY_GRANT) {
                verifyClientCredentialsGrant
                    .executeWithTrustedClientAuthorization(
                        VerifyClientCredentialsGrantArgs(
                            clientId = clientId,
                            requestedScope = ccParams.scope,
                            requestedAudience = ccParams.audiences,
                            requestedAuthorizationDetails = ccParams.authorizationDetails,
                        ),
                        clientAuthorization,
                    )
            }.getOrElse { error -> return Err(error) }
        val grantedScopes = verified.scope?.split(" ")?.filter(String::isNotBlank)?.toSet() ?: emptySet()

        // RFC 9396 sections 6, 7 and 9: the verifier granted the requested details under the client's policy; they
        // are issued for this token and filtered to its audience.
        val authorizationDetails =
            commandStage(STAGE_AUTHORIZATION_DETAILS) {
                authorizationDetailsProcessor
                    .issueForToken(
                        granted = verified.authorizationDetails,
                        requested = null,
                        context =
                            AuthorizationDetailsGrantContext(
                                tenantId = context.tenantId.takeIf { it.isNotBlank() && it != "anonymous" },
                                serverId = tokenClaims.serverId(),
                                clientId = clientId,
                                subject = verified.subject,
                                subjectKind = TokenSubjectKind.CLIENT,
                                grantType = grantType,
                                scopes = grantedScopes,
                                audience = verified.audience,
                            ),
                    )
            }.getOrElse { error -> return errOf(error) }

        // Client-bound contributed claims. The subject is the client itself; the registration-sourced claims of the
        // verified grant (tenant_id, roles) are applied after them and win a name clash.
        val contributedAccessTokenClaims =
            commandStage(STAGE_TOKEN_CLAIMS) {
                tokenClaims
                    .resolve(
                        tokenClaims.context(
                            target = TokenClaimsTarget.ACCESS_TOKEN,
                            tenantId = context.tenantId,
                            subject = verified.subject,
                            subjectKind = TokenSubjectKind.CLIENT,
                            clientId = clientId,
                            grantType = grantType,
                            grantedScopes = grantedScopes,
                            authorizationDetails = authorizationDetails.assigned,
                        ),
                    )
            }.getOrElse { error -> return Err(error) }
        val accessTokenAdditional =
            buildMap<String, Any> {
                putContributedAccessTokenClaims(contributedAccessTokenClaims)
                putAll(verified.additionalClaims)
                authorizationDetails.accessTokenClaim?.let { put(AUTHORIZATION_DETAILS, it) }
            }

        // RFC 9449 section 10.1: client_credentials carries no prior commitment, so the
        // proof presented at this first issuance establishes the binding. The
        // proof's thumbprint is pinned as `cnf.jkt` on the access token; subsequent
        // resource-server requests must present a proof from the same key.
        val accessToken =
            commandStage(STAGE_MINT) {
                createAccessToken
                    .execute(
                        CreateAccessTokenArgs(
                            subject = verified.subject,
                            clientId = clientId,
                            scope = verified.scope,
                            audience = verified.audience,
                            dpopJkt = proofJkt,
                            certificateThumbprintS256 = certThumbprint,
                            baseUrlOverride = applied.baseUrlOverride,
                            // RFC 8176: how the client proved itself on this request. The token's `iat` is
                            // that authentication's time. Nothing proven, no `amr`.
                            amr =
                                (clientAuthorization ?: context.clientAuthorization)
                                    ?.takeIf { it.clientId == clientId }
                                    ?.authenticationAmr(),
                            additionalClaims = accessTokenAdditional,
                        ),
                    )
            }.getOrElse { error -> return Err(error) }

        return commandStage(STAGE_TOKEN_RESPONSE) {
            createTokenResponse.execute(
                CreateTokenResponseArgs(
                    accessToken = accessToken.value,
                    tokenType = tokenTypeFor(proofJkt),
                    scope = verified.scope,
                    authorizationDetails = authorizationDetails.tokenResponseMember,
                ),
            )
        }
    }
}

/** Stage names reported inside a stage timing scope; see [com.sphereon.core.api.session.CommandStageLog]. */
private const val STAGE_VERIFY_GRANT: String = "client-credentials.verify-grant"
private const val STAGE_AUTHORIZATION_DETAILS: String = "client-credentials.authorization-details"
private const val STAGE_TOKEN_CLAIMS: String = "client-credentials.token-claims"
private const val STAGE_MINT: String = "client-credentials.mint"
private const val STAGE_TOKEN_RESPONSE: String = "client-credentials.token-response"
