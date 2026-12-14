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

package com.sphereon.oauth2.server.authorization.impl.command.token

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.common.config.OAuth2ServersConfigProvider
import com.sphereon.oauth2.common.model.ClientAuthenticationMethod
import com.sphereon.oauth2.server.authorization.command.VerifiedClientAuthorization
import com.sphereon.oauth2.server.authorization.command.VerifiedRefreshTokenGrant
import com.sphereon.oauth2.server.authorization.command.VerifyRefreshTokenGrantArgs
import com.sphereon.oauth2.server.authorization.command.VerifyRefreshTokenGrantCommand
import com.sphereon.oauth2.server.authorization.error.AuthorizationServerError
import com.sphereon.oauth2.server.authorization.model.ClientType
import com.sphereon.oauth2.server.authorization.storage.ClientRegistry
import com.sphereon.oauth2.server.authorization.storage.TokenStorage
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import kotlin.coroutines.cancellation.CancellationException
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName
import kotlin.time.Clock
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

import dev.zacsweers.metro.ExposeImplBinding
@Inject
@SingleIn(SessionScope::class)
@OptIn(ExperimentalObjCName::class)
@ObjCName("VerifyRefreshTokenGrantCommandImpl", exact = true)
@ExposeImplBinding
class VerifyRefreshTokenGrantCommandImpl(
    execution: SessionExecution,
    private val tokenStorage: TokenStorage,
    private val configProvider: OAuth2ServersConfigProvider,
    private val clientRegistry: ClientRegistry,
) : TypedServiceCommandAdapter<VerifyRefreshTokenGrantArgs, VerifiedRefreshTokenGrant, IdkError>(
        commandId = VerifyRefreshTokenGrantCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<VerifyRefreshTokenGrantArgs>(),
        outputTypeToken = typeToken<VerifiedRefreshTokenGrant>(),
    ),
    VerifyRefreshTokenGrantCommand {
    override val commandId: String get() = VerifyRefreshTokenGrantCommand.COMMAND_ID

    override suspend fun supports(args: Any): Boolean = args is VerifyRefreshTokenGrantArgs

    override suspend fun doExecute(
        args: VerifyRefreshTokenGrantArgs,
        applyDuring: (VerifyRefreshTokenGrantArgs) -> VerifyRefreshTokenGrantArgs,
    ): IdkResult<VerifiedRefreshTokenGrant, IdkError> {
        val applied = applyDuring(args)
        return executeInternal(
            applied.refreshToken,
            applied.clientId,
            applied.clientInstanceKeyJkt,
            applied.requestedScope,
            applied.requestedResource,
            applied.clientAuthorization,
        ).mapError { IdkError.fromDTO(it) }
    }

    private suspend fun executeInternal(
        refreshToken: String,
        clientId: String,
        clientInstanceKeyJkt: String?,
        requestedScope: String?,
        requestedResource: List<String>,
        clientAuthorization: VerifiedClientAuthorization?,
    ): IdkResult<VerifiedRefreshTokenGrant, AuthorizationServerError> {
        // Retrieve refresh token data
        val tokenData =
            tokenStorage
                .getRefreshToken(refreshToken)
                .mapError { error ->
                    AuthorizationServerError.ServerError(
                        details = "Failed to retrieve refresh token: $error",
                        exception = null,
                    )
                }.getOrElse { return Err(it) }

        // Check if token was found
        if (tokenData == null) {
            if (clientRegistry.getClient(clientId).getOrElse { error ->
                    return Err(AuthorizationServerError.ServerError(details = "Failed to retrieve client registration: $error"))
                } == null
            ) {
                return Err(AuthorizationServerError.InvalidClient(details = "Unknown client '$clientId'"))
            }
            return Err(
                AuthorizationServerError.InvalidGrant(
                    details = "Invalid or expired refresh token",
                ),
            )
        }

        val registeredClient = clientRegistry.getClient(clientId).getOrElse { error ->
            return Err(AuthorizationServerError.ServerError(details = "Failed to retrieve client registration: $error"))
        }
        if (clientAuthorization != null && clientAuthorization.clientId != clientId) {
            return Err(AuthorizationServerError.InvalidClient(details = "Authenticated client does not match refresh token client"))
        }
        if (clientAuthorization == null && registeredClient != null &&
            (registeredClient.clientType != ClientType.PUBLIC ||
                registeredClient.tokenEndpointAuthMethod != ClientAuthenticationMethod.NONE)
        ) {
            return Err(AuthorizationServerError.InvalidClient(details = "Client authentication is required"))
        }

        // Verify token is not expired (nullable for refresh tokens)
        val expiresAt = tokenData.expiresAt
        val now = Clock.System.now()
        if (expiresAt != null && expiresAt < now) {
            return Err(
                AuthorizationServerError.InvalidGrant(
                    details = "Refresh token has expired",
                ),
            )
        }

        // Continuous Access Evaluation (CAE): reject refresh tokens invalidated by the hosted
        // authorization server's subject revocation watermark BEFORE checking the rotation retry
        // grace period so a recently-rotated token cannot slip through after subject revocation.
        val subjectRevokedAt =
            tokenStorage
                .getSubjectRevocationWatermark(tokenData.subject)
                .mapError { error ->
                    AuthorizationServerError.ServerError(
                        details = "Failed to check subject revocation watermark: $error",
                        exception = null,
                    )
                }.getOrElse { return Err(it) }
        if (subjectRevokedAt != null && isRefreshTokenRevokedByWatermark(tokenData.issuedAt, tokenData.authTime, subjectRevokedAt)) {
            if (!tokenData.revoked) {
                try {
                    tokenStorage.revokeRefreshToken(tokenData.refreshToken)
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (_: Exception) {
                    // Best-effort revocation; the grant is rejected regardless.
                }
            }
            return Err(
                AuthorizationServerError.InvalidGrant(
                    details = "Refresh token has been revoked by subject revocation watermark",
                ),
            )
        }

        // Verify token is not revoked. The wire shape stays `invalid_grant` per RFC 6749 §5.2;
        // the structured meta key lets the grant handler upstream tell apart reuse-detection
        // (a previously-rotated chain replayed) from other invalid_grant flavors so it can emit
        // an OAuth2AuditEventType.REFRESH_TOKEN_REUSE_DETECTED event without parsing the
        // human-readable details string.
        val replacementRefreshToken =
            if (tokenData.revoked) {
                val rotatedAt = tokenData.rotatedAt
                val replacement = tokenData.replacementRefreshToken
                val gracePeriod = configProvider.serverConfig.refreshTokenRetryGracePeriodSeconds.seconds
                if (rotatedAt != null && replacement != null && now <= rotatedAt + gracePeriod) {
                    replacement
                } else {
                    return Err(
                        AuthorizationServerError.InvalidGrant(
                            details = "Refresh token has been revoked",
                            meta = mapOf(REUSE_DETECTED_META_KEY to true),
                        ),
                    )
                }
            } else {
                null
            }

        // OAuth2-ATCA section 10.3 binds a refresh-token chain to the client instance key,
        // not merely to the client_id. A newly minted attestation for the same client using a
        // different cnf.jwk must therefore fail the grant.
        if (tokenData.clientInstanceKeyJkt != clientInstanceKeyJkt) {
            return Err(
                AuthorizationServerError.InvalidGrant(
                    details = "Refresh token is bound to a different client instance key",
                ),
            )
        }

        // Verify client_id matches
        if (tokenData.clientId != clientId) {
            return Err(
                AuthorizationServerError.InvalidGrant(
                    details = "Refresh token was issued to a different client",
                ),
            )
        }

        if (requestedResource.any { !isSecureResourceIndicator(it) }) {
            return Err(AuthorizationServerError.InvalidTarget(resource = requestedResource.first(), reason = "resource must be a secure absolute URI without a fragment"))
        }
        if (requestedResource.isNotEmpty() && requestedResource != tokenData.resource) {
            return Err(AuthorizationServerError.InvalidGrant(details = "resource does not match refresh token grant"))
        }

        // Verify requested scope (if provided)
        if (requestedScope != null && requestedScope.isNotBlank()) {
            val originalScope = tokenData.scope
            if (originalScope == null) {
                return Err(
                    AuthorizationServerError.InvalidScope(
                        scope = requestedScope,
                    ),
                )
            }

            // Parse scopes
            val originalScopes = originalScope.split(" ").toSet()
            val requestedScopes = requestedScope.split(" ").toSet()

            // Verify requested scopes are subset of original scopes
            if (!originalScopes.containsAll(requestedScopes)) {
                return Err(
                    AuthorizationServerError.InvalidScope(
                        scope = requestedScope,
                        allowedScopes = originalScopes.toList(),
                    ),
                )
            }
        }

        // Determine final scope (use requested if provided, otherwise original)
        val finalScope =
            if (requestedScope != null && requestedScope.isNotBlank()) {
                requestedScope
            } else {
                tokenData.scope
            }

        // Return verified grant. OIDC Core 1.0 §12: the refresh-token grant MAY reissue an
        // id_token; downstream orchestration uses the preserved authTime/acr/amr/nonce/sid
        // surfaced here so the refreshed id_token mirrors the original authentication context.
        return Ok(
            VerifiedRefreshTokenGrant(
                subject = tokenData.subject,
                clientId = tokenData.clientId,
                scope = finalScope,
                resource = tokenData.resource,
                defaultAccessTokenAudience = tokenData.defaultAccessTokenAudience,
                credentialConfigurationIds = tokenData.credentialConfigurationIds,
                oid4vciIssuerState = tokenData.oid4vciIssuerState,
                dpopJkt = tokenData.dpopJkt,
                clientInstanceKeyJkt = tokenData.clientInstanceKeyJkt,
                replacementRefreshToken = replacementRefreshToken,
                refreshTokenId = tokenData.refreshToken,
                authTime = tokenData.authTime,
                acr = tokenData.acr,
                amr = tokenData.amr,
                nonce = tokenData.nonce,
                loginSessionId = tokenData.loginSessionId,
                federationClaims = tokenData.federationClaims,
                authorizationDetails = tokenData.authorizationDetails,
                issuedAt = tokenData.issuedAt,
            ),
        )
    }

    companion object {
        /**
         * Meta key set on the [AuthorizationServerError.InvalidGrant] returned when a presented
         * refresh token is rejected because its `revoked` flag is set. Set means: the chain was
         * already rotated and the consumed token is being replayed, which is the OAuth 2.1
         * RFC 6749 §10.4 reuse-detection signal. Consumers (the grant handler upstream) inspect
         * this key to emit `OAuth2AuditEventType.REFRESH_TOKEN_REUSE_DETECTED` separately from
         * the generic `invalid_grant` flow.
         */
        const val REUSE_DETECTED_META_KEY: String = "refresh_token_reuse_detected"
    }
}

private fun isSecureResourceIndicator(value: String): Boolean =
    SECURE_RESOURCE_URI.matches(value)

/**
 * Returns true when a refresh token issued at [issuedAt] (and/or descending from an original
 * authentication at [authTime] epoch seconds) is invalidated by a revocation watermark at
 * [watermark]. Fails closed (returns true) when neither timestamp is present.
 */
internal fun isRefreshTokenRevokedByWatermark(
    issuedAt: Instant?,
    authTime: Long?,
    watermark: Instant,
): Boolean {
    if (issuedAt != null && issuedAt <= watermark) return true
    if (authTime != null && Instant.fromEpochSeconds(authTime) <= watermark) return true
    return issuedAt == null && authTime == null
}

private val SECURE_RESOURCE_URI = Regex("^https://[a-z0-9.-]+(?::[0-9]{1,5})?(?:/[^#\\s]*)?$", RegexOption.IGNORE_CASE)
