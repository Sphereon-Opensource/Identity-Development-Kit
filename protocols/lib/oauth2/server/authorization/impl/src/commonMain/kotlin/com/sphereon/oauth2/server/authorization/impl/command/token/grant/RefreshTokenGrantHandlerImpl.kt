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

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.common.config.isEnabled
import com.sphereon.oauth2.common.model.ClientAuthenticationConfig
import com.sphereon.oauth2.common.model.GrantType
import com.sphereon.oauth2.common.model.TokenResponse
import com.sphereon.oauth2.server.authorization.audit.OAuth2AuditEmitter
import com.sphereon.oauth2.server.authorization.audit.OAuth2AuditEventType
import com.sphereon.oauth2.server.authorization.command.CreateAccessTokenArgs
import com.sphereon.oauth2.server.authorization.command.CreateAccessTokenCommand
import com.sphereon.oauth2.server.authorization.command.CreateIdTokenArgs
import com.sphereon.oauth2.server.authorization.command.CreateIdTokenCommand
import com.sphereon.oauth2.server.authorization.command.CreateRefreshTokenArgs
import com.sphereon.oauth2.server.authorization.command.CreateRefreshTokenCommand
import com.sphereon.oauth2.server.authorization.command.CreateTokenResponseArgs
import com.sphereon.oauth2.server.authorization.command.CreateTokenResponseCommand
import com.sphereon.oauth2.server.authorization.command.GrantParameters
import com.sphereon.oauth2.server.authorization.command.VerifyRefreshTokenGrantArgs
import com.sphereon.oauth2.server.authorization.command.VerifyRefreshTokenGrantCommand
import com.sphereon.oauth2.server.authorization.command.token.GrantContext
import com.sphereon.oauth2.server.authorization.command.token.GrantHandler
import com.sphereon.oauth2.server.authorization.command.token.GrantHandlerKeys
import com.sphereon.oauth2.server.authorization.claims.TokenClaimsTarget
import com.sphereon.oauth2.server.authorization.claims.TokenSubjectKind
import com.sphereon.oauth2.server.authorization.error.AuthorizationServerError
import com.sphereon.oauth2.server.authorization.authzdetails.AuthorizationDetailsGrantContext
import com.sphereon.oauth2.server.authorization.impl.authzdetails.AUTHORIZATION_DETAILS
import com.sphereon.oauth2.server.authorization.impl.authzdetails.AuthorizationDetailsProcessor
import com.sphereon.oauth2.server.authorization.impl.authzdetails.OpenIdCredentialAuthorizationDetailsHandler
import com.sphereon.oauth2.server.authorization.impl.authzdetails.decodeGranted
import com.sphereon.oauth2.server.authorization.impl.authzdetails.issueForToken
import com.sphereon.oauth2.server.authorization.impl.claims.TokenClaimContributions
import com.sphereon.oauth2.server.authorization.impl.claims.putContributedAccessTokenClaims
import com.sphereon.oauth2.server.authorization.impl.command.token.VerifyRefreshTokenGrantCommandImpl
import com.sphereon.oauth2.server.authorization.impl.command.token.isRefreshTokenRevokedByWatermark
import com.sphereon.oauth2.server.authorization.storage.SubjectRevocationWatermarkProvider
import com.sphereon.oauth2.server.authorization.storage.TokenStorage
import com.sphereon.oauth2.server.authorization.model.FederationTokenMetadata
import com.sphereon.oauth2.server.authorization.provider.CredentialIssuerAudienceResolver
import dev.zacsweers.metro.ContributesIntoMap
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.StringKey
import dev.zacsweers.metro.binding
import kotlin.coroutines.cancellation.CancellationException

/**
 * RFC 6749 §6 / RFC 6819 §5.2.2.3 / OIDC Core 1.0 §12 refresh-token grant handler.
 *
 * Verifies the presented refresh token, optionally rotates it (atomically marking the consumed
 * token used+revoked through [TokenStorage.consumeRefreshToken]), and reissues an access token
 * plus a fresh id_token when the original chain carried `openid`. Enforces RFC 9449 §10.1
 * proof-jkt continuity: a refresh chain originally bound to a DPoP key MUST be re-presented with
 * a proof from that same key.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoMap(SessionScope::class, binding = binding<GrantHandler>())
@StringKey(GrantHandlerKeys.REFRESH_TOKEN)
class RefreshTokenGrantHandlerImpl(
    private val tokenStorage: TokenStorage,
    private val auditEmitter: OAuth2AuditEmitter,
    private val verifyRefreshTokenGrant: VerifyRefreshTokenGrantCommand,
    private val createAccessToken: CreateAccessTokenCommand,
    private val createRefreshToken: Lazy<CreateRefreshTokenCommand>,
    private val createIdToken: Lazy<CreateIdTokenCommand>,
    private val createTokenResponse: CreateTokenResponseCommand,
    private val credentialIssuerAudienceResolver: CredentialIssuerAudienceResolver,
    private val tokenClaims: TokenClaimContributions = TokenClaimContributions.standalone(),
    private val authorizationDetailsProcessor: AuthorizationDetailsProcessor = AuthorizationDetailsProcessor.standalone(),
    private val accountRevocationWatermarkProvider: SubjectRevocationWatermarkProvider? = null,
) : GrantHandler {
    override val grantType: String = GrantHandlerKeys.REFRESH_TOKEN

    override fun supports(params: GrantParameters): Boolean = params is GrantParameters.RefreshToken

    override suspend fun handle(
        params: GrantParameters,
        context: GrantContext,
    ): IdkResult<TokenResponse, IdkError> {
        val rtParams = params as GrantParameters.RefreshToken
        val tokenRequest = context.tokenRequest
        val clientId = context.requireClientId().getOrElse { error -> return Err(error) }
        val applied = context.applied
        val proofJkt = context.proofJkt
        val certThumbprint = context.certThumbprintS256
        val serverConfig = context.serverConfig

        // RFC 6819 §5.2.2.3 + RFC 6749 §6: refresh-token rotation. When enabled
        // (default), the consumed refresh token is atomically marked used+revoked
        // via TokenStorage.consumeRefreshToken so a replay surfaces invalid_grant
        // through the verifier's revoked-flag check on the next call. Verify and
        // consume must be atomic in any persistent backing store: a concurrent
        // pair of refreshes that both pass verify before either reaches consume
        // would otherwise both succeed. The in-memory store collapses the two
        // calls into a single atomic update; durable backings must preserve that
        // contract.
        val rotateRefreshToken = serverConfig.refreshTokenRotation

        val verifyResult =
            verifyRefreshTokenGrant
                .execute(
                    VerifyRefreshTokenGrantArgs(
                        refreshToken = rtParams.refreshToken,
                        clientId = clientId,
                        clientInstanceKeyJkt = context.clientInstanceKeyJkt,
                        requestedScope = rtParams.scope,
                        requestedResource = rtParams.resource,
                        clientAuthorization = context.clientAuthorization,
                    ),
                )
        if (!verifyResult.isOk) {
            // RFC 6749 §10.4 / OAuth 2.1 reuse detection. The verifier sets a structured meta
            // marker on the InvalidGrant when the rejection reason is the revoked-flag
            // (i.e. the chain was previously rotated and the consumed token is being replayed).
            // We surface this as a distinct ERROR-severity audit event so SIEM rules can alert
            // on it separately from generic invalid_grant noise — reuse means either an
            // attacker captured the token before rotation or the client is broken; both warrant
            // operator attention. The wire response stays `invalid_grant` to avoid leaking the
            // detection signal back to the caller.
            //
            // The verifier wraps its AuthorizationServerError into an IdkError via
            // `IdkError.fromDTO`, which copies the source `meta` map across (see Error.kt
            // `fromDTO`). We therefore check meta on the resulting IdkError directly rather
            // than down-casting back to InvalidGrant.
            val error = verifyResult.error
            val isReuseDetection =
                error.code == "invalid_grant" &&
                    error.meta[VerifyRefreshTokenGrantCommandImpl.REUSE_DETECTED_META_KEY] == true
            if (isReuseDetection) {
                auditEmitter.emit(
                    type = OAuth2AuditEventType.REFRESH_TOKEN_REUSE_DETECTED,
                    tenantId = context.tenantId,
                    clientId = clientId,
                    metadata = mapOf("grant_type" to GrantType.REFRESH_TOKEN.value),
                    errorCode = error.code,
                    errorMessage = error.message.defaultMessage,
                )
            }
            return Err(error)
        }
        val verified = verifyResult.value

        // Continuous Access Evaluation (CAE): enforce BOTH the hosted AS subject revocation
        // watermark and (when wired) the account-level identity-assurance revocation watermark
        // before minting fresh access/refresh/ID tokens. Failing to read either watermark fails
        // closed rather than silently issuing refreshed tokens.
        val subjectWatermark =
            tokenStorage
                .getSubjectRevocationWatermark(verified.subject)
                .getOrElse { error ->
                    return errOf(
                        AuthorizationServerError.ServerError(
                            details = "Failed to check subject revocation watermark: ${error.details}",
                            exception = error.exception,
                        ),
                    )
                }
        if (subjectWatermark != null && isRefreshTokenRevokedByWatermark(verified.issuedAt, verified.authTime, subjectWatermark)) {
            bestEffortRevokeRefreshToken(verified.refreshTokenId)
            return errOf(
                AuthorizationServerError.InvalidGrant(
                    details = "Refresh token has been revoked by subject revocation watermark",
                ),
            )
        }
        if (accountRevocationWatermarkProvider != null) {
            val tenantId = context.tenantId.takeIf { it.isNotBlank() && it != "anonymous" }
            val accountWatermarkResult =
                try {
                    accountRevocationWatermarkProvider.revocationWatermark(
                        tenantId = tenantId,
                        subject = verified.subject,
                    )
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (failure: Exception) {
                    return errOf(
                        AuthorizationServerError.ServerError(
                            details = "Failed to check account revocation watermark: ${failure::class.simpleName}",
                            exception = failure,
                        ),
                    )
                }
            val accountWatermark =
                accountWatermarkResult.getOrElse { error ->
                    return Err(error)
                }
            if (accountWatermark != null && isRefreshTokenRevokedByWatermark(verified.issuedAt, verified.authTime, accountWatermark)) {
                bestEffortRevokeRefreshToken(verified.refreshTokenId)
                return errOf(
                    AuthorizationServerError.InvalidGrant(
                        details = "Refresh token has been revoked by account assurance revocation watermark",
                    ),
                )
            }
        }

        // RFC 9449 §5: refresh-token rotation. Public clients MUST re-present the same
        // DPoP key for the entire chain (the AS pinned the refresh token to the original
        // proof's jkt, so any other key is `invalid_dpop_proof`). Confidential clients
        // (anything that authenticates beyond `none` — Basic, Post, SecretJwt,
        // PrivateKeyJwt, AttestationJwt, MutualTls) MAY rotate the DPoP key on refresh
        // because client identity is already established by the client-auth credential;
        // FAPI2 conformance's `…-refresh-token` test relies on this and presents a fresh
        // DPoP key on the refresh request. In that case we rebind the new access (and
        // rotated refresh) token to the freshly presented key.
        val storedJkt = verified.dpopJkt
        val isPublicClient = tokenRequest.clientAuthentication is ClientAuthenticationConfig.None
        if (isPublicClient && storedJkt != null && proofJkt != null && storedJkt != proofJkt) {
            return invalidDpopProof("DPoP proof thumbprint does not match the key bound to this refresh token")
        }
        if (storedJkt != null && proofJkt == null) {
            // RFC 6749 §5.2: token-endpoint errors take their values from the limited list there
            // (`invalid_request`, `invalid_grant`, `invalid_client`, ...). RFC 9449 §11.1 added
            // `invalid_dpop_proof`, but the FAPI2 conformance suite's
            // `CheckTokenEndpointReturnedInvalidClientGrantOrRequestError` predates that
            // extension and only accepts the original codes. Fail the grant — the bound refresh
            // token cannot be redeemed without a DPoP proof of possession.
            return errOf(
                AuthorizationServerError.InvalidGrant(
                    details = "Refresh token is DPoP-bound but request did not present a DPoP proof",
                ),
            )
        }
        // Confidential client rotation: prefer the freshly presented proof's jkt; fall
        // back to the stored binding when no proof was presented (which only reaches here
        // for non-DPoP refresh-token chains since the previous block returned).
        val refreshBoundJkt = proofJkt ?: storedJkt
        val federationClaims = verified.federationClaims?.let {
            FederationTokenMetadata.decode(it)
                ?: return Err(IdkError.INVALID_STATE(message = "Stored refresh-token federation metadata is invalid"))
        }
        val refreshGrantedScopes = verified.scope?.split(" ")?.filter(String::isNotBlank)?.toSet() ?: emptySet()
        val accessTokenAudience =
            verified.resource
                .ifEmpty { listOfNotNull(verified.defaultAccessTokenAudience) }
                .ifEmpty { credentialIssuerAudienceResolver.boundCredentialIssuers().map { it.audience } }

        // RFC 9396 section 6: a refresh request may ask for a subset of the chain's grant; without the parameter the
        // new token gets the whole grant. The refresh token itself keeps the full grant. Every refreshed access token
        // is issued anew, so per-token values (openid_credential credential_identifiers) never outlive their token:
        // the chain stores only granted details and configuration ids, never issued identifiers.
        val grantedAuthorizationDetails =
            decodeGranted(verified.authorizationDetails).getOrElse { error -> return errOf(error) }
        val authorizationDetails =
            authorizationDetailsProcessor
                .issueForToken(
                    granted = OpenIdCredentialAuthorizationDetailsHandler.withConfigurations(grantedAuthorizationDetails, verified.credentialConfigurationIds),
                    requested = rtParams.authorizationDetails,
                    context =
                        AuthorizationDetailsGrantContext(
                            tenantId = context.tenantId.takeIf { it.isNotBlank() && it != "anonymous" },
                            serverId = tokenClaims.serverId(),
                            clientId = clientId,
                            subject = verified.subject,
                            subjectKind = TokenSubjectKind.USER,
                            grantType = grantType,
                            scopes = refreshGrantedScopes,
                            audience = accessTokenAudience,
                            attributes =
                                verified.oid4vciIssuerState
                                    ?.let { mapOf(OpenIdCredentialAuthorizationDetailsHandler.ISSUER_STATE_ATTRIBUTE to it) }
                                    .orEmpty(),
                        ),
                ).getOrElse { error -> return errOf(error) }

        // Contributed claims are resolved again on every refresh, so a change of the underlying data reaches the
        // refreshed tokens. The refresh grant has no authenticated user claims, so claims derived from them
        // (`roles`) are not carried over.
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
                        grantedScopes = refreshGrantedScopes,
                        authorizationDetails = authorizationDetails.assigned,
                    ),
                ).getOrElse { error -> return Err(error) }
        val refreshedAccessTokenClaims =
            buildMap<String, Any> {
                // Contributed claims go first so the server's own entries below always win a name clash.
                putContributedAccessTokenClaims(contributedAccessTokenClaims)
                federationClaims?.let { put(FederationTokenMetadata.KEY, it) }
                authorizationDetails.accessTokenClaim?.let { put(AUTHORIZATION_DETAILS, it) }
                verified.oid4vciIssuerState?.let { put(INTERNAL_OID4VCI_ISSUER_STATE_CLAIM, it) }
            }

        // Create new access token
        val accessToken =
            createAccessToken
                .execute(
                    CreateAccessTokenArgs(
                        subject = verified.subject,
                        clientId = clientId,
                        scope = verified.scope,
                        audience = accessTokenAudience,
                        dpopJkt = refreshBoundJkt,
                        certificateThumbprintS256 = certThumbprint,
                        authTime = verified.authTime,
                        acr = verified.acr,
                        amr = verified.amr,
                        loginSessionHash = loginSessionHash(verified.loginSessionId),
                        additionalClaims = refreshedAccessTokenClaims,
                        baseUrlOverride = applied.baseUrlOverride,
                    ),
                ).getOrElse { error -> return Err(error) }

        val responseRefreshToken =
            if (rotateRefreshToken) {
                verified.replacementRefreshToken ?: run {
                    // Mint one successor and atomically attach it to the consumed row. If two
                    // requests race, storage keeps the first successor and both responses use
                    // that authoritative value rather than branching the refresh-token chain.
                    val candidate =
                        createRefreshToken.value
                            .execute(
                                CreateRefreshTokenArgs(
                                    subject = verified.subject,
                                    clientId = clientId,
                                    scope = verified.scope,
                                    resource = verified.resource,
                                    defaultAccessTokenAudience = verified.defaultAccessTokenAudience,
                                    credentialConfigurationIds = verified.credentialConfigurationIds,
                                    oid4vciIssuerState = verified.oid4vciIssuerState,
                                    dpopJkt = refreshBoundJkt,
                                    clientInstanceKeyJkt = verified.clientInstanceKeyJkt,
                                    authTime = verified.authTime,
                                    acr = verified.acr,
                                    amr = verified.amr,
                                    nonce = verified.nonce,
                                    loginSessionId = verified.loginSessionId,
                                    federationClaims = federationClaims?.toString(),
                                    // The successor keeps the chain's full grant, not the subset this request took.
                                    authorizationDetails = verified.authorizationDetails,
                                ),
                            ).getOrElse { error -> return Err(error) }
                            .value
                    val rotated =
                        tokenStorage
                            .rotateRefreshToken(
                                token = verified.refreshTokenId,
                                replacementRefreshToken = candidate,
                                rotatedAt = kotlin.time.Clock.System.now(),
                            ).getOrElse { error -> return Err(IdkError.fromDTO(error)) }
                    rotated?.replacementRefreshToken ?: candidate
                }
            } else {
                // Rotation disabled: reuse the presented refresh token (RFC 6749 §6
                // permits this) and leave the stored entry untouched so it remains
                // valid for the next refresh.
                rtParams.refreshToken
            }

        // OIDC Core 1.0 §12: when the original grant carried `openid`, the AS MAY
        // reissue an id_token on refresh. We do so with the preserved authentication
        // context (auth_time / acr / amr / nonce / sid) so the refreshed id_token is
        // bound to the same authentication event as the original.
        val refreshOidcEnabled = serverConfig.oidc.isEnabled
        val refreshedIdToken =
            if (refreshOidcEnabled && "openid" in refreshGrantedScopes) {
                // Scope-released contributed claims, resolved again. The refresh token keeps no `claims` request
                // parameter, so only scopes release them; they follow the same OIDC Core 5.4 placement rule.
                val contributedIdTokenClaims =
                    tokenClaims
                        .resolve(
                            tokenClaims.context(
                                target = TokenClaimsTarget.ID_TOKEN,
                                tenantId = context.tenantId,
                                subject = verified.subject,
                                subjectKind = TokenSubjectKind.USER,
                                clientId = clientId,
                                grantType = grantType,
                                grantedScopes = refreshGrantedScopes,
                            ),
                        ).getOrElse { error -> return Err(error) }
                createIdToken.value
                    .execute(
                        CreateIdTokenArgs(
                            subject = verified.subject,
                            clientId = clientId,
                            nonce = verified.nonce,
                            authTime = verified.authTime,
                            acr = verified.acr,
                            amr = verified.amr,
                            accessToken = accessToken.value,
                            userClaims = contributedIdTokenClaims,
                            sessionId = verified.loginSessionId,
                            baseUrlOverride = applied.baseUrlOverride,
                        ),
                    ).getOrElse { error -> return Err(error) }
                    .value
            } else {
                null
            }

        return createTokenResponse.execute(
            CreateTokenResponseArgs(
                accessToken = accessToken.value,
                tokenType = tokenTypeFor(refreshBoundJkt),
                refreshToken = responseRefreshToken,
                scope = verified.scope,
                idToken = refreshedIdToken,
                // RFC 9396 section 7: the details assigned to this access token.
                authorizationDetails = authorizationDetails.tokenResponseMember,
            ),
        )
    }

    private suspend fun bestEffortRevokeRefreshToken(refreshTokenId: String) {
        try {
            tokenStorage.revokeRefreshToken(refreshTokenId)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            // Best-effort revocation; the grant is rejected regardless.
        }
    }

    private companion object {
        const val INTERNAL_OID4VCI_ISSUER_STATE_CLAIM = "oid4vci.internal.issuer_state"
    }
}
