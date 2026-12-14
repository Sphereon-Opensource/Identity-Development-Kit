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
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.StringResult
import com.sphereon.oauth2.common.config.OAuth2ServerInstanceConfig
import com.sphereon.oauth2.common.config.OAuth2ServersConfig
import com.sphereon.oauth2.common.model.ClientAuthenticationConfig
import com.sphereon.oauth2.common.model.ClientAuthenticationMethod
import com.sphereon.oauth2.common.model.GrantType
import com.sphereon.oauth2.common.model.TokenResponse
import com.sphereon.oauth2.server.authorization.audit.NoOpOAuth2AuditEmitter
import com.sphereon.oauth2.server.authorization.command.CreateAccessTokenArgs
import com.sphereon.oauth2.server.authorization.command.CreateAccessTokenCommand
import com.sphereon.oauth2.server.authorization.command.CreateIdTokenArgs
import com.sphereon.oauth2.server.authorization.command.CreateIdTokenCommand
import com.sphereon.oauth2.server.authorization.command.CreateRefreshTokenArgs
import com.sphereon.oauth2.server.authorization.command.CreateRefreshTokenCommand
import com.sphereon.oauth2.server.authorization.command.CreateTokenResponseArgs
import com.sphereon.oauth2.server.authorization.command.CreateTokenResponseCommand
import com.sphereon.oauth2.server.authorization.command.GrantParameters
import com.sphereon.oauth2.server.authorization.command.TokenRequestData
import com.sphereon.oauth2.server.authorization.command.token.GrantContext
import com.sphereon.oauth2.server.authorization.command.token.HandleTokenRequestArgs
import com.sphereon.oauth2.server.authorization.error.AuthorizationServerError
import com.sphereon.oauth2.server.authorization.impl.command.token.grant.RefreshTokenGrantHandlerImpl
import com.sphereon.oauth2.server.authorization.impl.provider.NoCredentialIssuerAudienceResolver
import com.sphereon.oauth2.server.authorization.impl.storage.memory.InMemoryOAuth2BackingStorageImpl
import com.sphereon.oauth2.server.authorization.impl.storage.memory.InMemoryTokenStorageImpl
import com.sphereon.oauth2.server.authorization.impl.testutil.OAuth2ServerTestContext
import com.sphereon.oauth2.server.authorization.impl.testutil.TestOAuth2ServersConfigProvider
import com.sphereon.oauth2.server.authorization.model.ClientRegistration
import com.sphereon.oauth2.server.authorization.model.ClientType
import com.sphereon.oauth2.server.authorization.model.RefreshTokenData
import com.sphereon.oauth2.server.authorization.storage.ClientRegistry
import com.sphereon.oauth2.server.authorization.storage.SubjectRevocationWatermarkProvider
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/**
 * Unit tests for Continuous Access Evaluation (CAE) revocation watermark enforcement during
 * refresh-token grant exchanges ([VerifyRefreshTokenGrantCommandImpl] and
 * [RefreshTokenGrantHandlerImpl]).
 */
class RefreshTokenCaeWatermarkTest {
    private val ctx = OAuth2ServerTestContext("refresh-token-cae-watermark-test", this)
    private val issuer = "https://as.example.com"
    private val clientId = "public-client"
    private val subject = "user-cae-1"

    @Test
    fun rejectsRefreshTokenWhenHostedSubjectWatermarkEqualsOrExceedsIssuedAt() =
        runTest {
            val issuedAt = Clock.System.now() - 60.seconds
            val tokenStorage = InMemoryTokenStorageImpl(InMemoryOAuth2BackingStorageImpl())
            storeRefreshToken(tokenStorage, "rt-subject-revoked", issuedAt = issuedAt)
            tokenStorage.recordSubjectRevocationWatermark(subject, issuedAt)

            var minted = false
            val handler = buildHandler(tokenStorage, accountWatermarkProvider = null) { minted = true }
            val result = handler.handle(GrantParameters.RefreshToken("rt-subject-revoked"), grantContext("rt-subject-revoked"))

            assertTrue(result.isErr)
            assertEquals("invalid_grant", result.error.code)
            assertEquals(false, minted, "No access token may be minted when subject revocation watermark covers the refresh token")
            assertEquals(true, tokenStorage.getRefreshToken("rt-subject-revoked").value?.revoked)
        }

    @Test
    fun rejectsRotatedRefreshTokenEvenWithinRetryGracePeriodAfterSubjectRevocation() =
        runTest {
            val now = Clock.System.now()
            val issuedAt = now - 30.seconds
            val tokenStorage = InMemoryTokenStorageImpl(InMemoryOAuth2BackingStorageImpl())
            tokenStorage.storeRefreshToken(
                "rt-rotated",
                RefreshTokenData(
                    refreshToken = "rt-rotated",
                    clientId = clientId,
                    subject = subject,
                    scope = "openid",
                    issuedAt = issuedAt,
                    expiresAt = now + 1.hours,
                    revoked = true,
                    used = true,
                    rotatedAt = now - 2.seconds,
                    replacementRefreshToken = "rt-successor",
                ),
            )
            tokenStorage.recordSubjectRevocationWatermark(subject, now - 1.seconds)

            val handler = buildHandler(tokenStorage, accountWatermarkProvider = null)
            val result = handler.handle(GrantParameters.RefreshToken("rt-rotated"), grantContext("rt-rotated"))

            assertTrue(result.isErr)
            assertEquals("invalid_grant", result.error.code)
        }

    @Test
    fun rejectsRefreshTokenWhenAccountAssuranceRevocationWatermarkCoversIssuedAtAndRevokesToken() =
        runTest {
            val issuedAt = Clock.System.now() - 60.seconds
            val revokedAt = issuedAt + 10.seconds
            val tokenStorage = InMemoryTokenStorageImpl(InMemoryOAuth2BackingStorageImpl())
            storeRefreshToken(tokenStorage, "rt-acct-revoked", issuedAt = issuedAt)

            var minted = false
            val accountWatermark = SubjectRevocationWatermarkProvider { _, _ -> Ok(revokedAt) }
            val handler = buildHandler(tokenStorage, accountWatermarkProvider = accountWatermark) { minted = true }
            val result = handler.handle(GrantParameters.RefreshToken("rt-acct-revoked"), grantContext("rt-acct-revoked"))

            assertTrue(result.isErr)
            assertEquals("invalid_grant", result.error.code)
            assertEquals(false, minted)
            assertEquals(true, tokenStorage.getRefreshToken("rt-acct-revoked").value?.revoked)
        }

    @Test
    fun failsClosedWhenAccountAssuranceWatermarkProviderReturnsError() =
        runTest {
            val issuedAt = Clock.System.now() - 60.seconds
            val tokenStorage = InMemoryTokenStorageImpl(InMemoryOAuth2BackingStorageImpl())
            storeRefreshToken(tokenStorage, "rt-provider-err", issuedAt = issuedAt)

            var minted = false
            val failingProvider =
                SubjectRevocationWatermarkProvider { _, _ ->
                    Err(IdkError.SERVICE_UNAVAILABLE_ERROR(message = "account store unavailable"))
                }
            val handler = buildHandler(tokenStorage, accountWatermarkProvider = failingProvider) { minted = true }
            val result = handler.handle(GrantParameters.RefreshToken("rt-provider-err"), grantContext("rt-provider-err"))

            assertTrue(result.isErr)
            assertEquals(false, minted)
        }

    @Test
    fun allowsRefreshTokenIssuedStrictlyAfterBothHostedAndAccountWatermarks() =
        runTest {
            val now = Clock.System.now()
            val watermark = now - 120.seconds
            val issuedAt = now - 30.seconds
            val authTime = (now - 30.seconds).epochSeconds
            val tokenStorage = InMemoryTokenStorageImpl(InMemoryOAuth2BackingStorageImpl())
            storeRefreshToken(tokenStorage, "rt-fresh", issuedAt = issuedAt, authTime = authTime)
            tokenStorage.recordSubjectRevocationWatermark(subject, watermark)

            val accountWatermark = SubjectRevocationWatermarkProvider { _, _ -> Ok(watermark) }
            val handler = buildHandler(tokenStorage, accountWatermarkProvider = accountWatermark)
            val result = handler.handle(GrantParameters.RefreshToken("rt-fresh"), grantContext("rt-fresh"))

            assertTrue(result.isOk, "Expected refresh token issued strictly after watermark to succeed: $result")
            assertEquals("AT-new", result.value.accessToken)
        }

    @Test
    fun rejectsRotatedRefreshTokenWhoseOriginalAuthTimeIsAtOrBeforeAccountWatermark() =
        runTest {
            val now = Clock.System.now()
            val originalAuth = now - 300.seconds
            val watermark = now - 120.seconds
            val rotatedIssuedAt = now - 30.seconds
            val tokenStorage = InMemoryTokenStorageImpl(InMemoryOAuth2BackingStorageImpl())
            storeRefreshToken(tokenStorage, "rt-old-lineage", issuedAt = rotatedIssuedAt, authTime = originalAuth.epochSeconds)

            val accountWatermark = SubjectRevocationWatermarkProvider { _, _ -> Ok(watermark) }
            val handler = buildHandler(tokenStorage, accountWatermarkProvider = accountWatermark)
            val result = handler.handle(GrantParameters.RefreshToken("rt-old-lineage"), grantContext("rt-old-lineage"))

            assertTrue(result.isErr)
            assertEquals("invalid_grant", result.error.code)
        }

    private suspend fun storeRefreshToken(
        storage: InMemoryTokenStorageImpl,
        token: String,
        issuedAt: Instant,
        authTime: Long? = issuedAt.epochSeconds,
    ) {
        storage.storeRefreshToken(
            token,
            RefreshTokenData(
                refreshToken = token,
                clientId = clientId,
                subject = subject,
                scope = "openid profile",
                issuedAt = issuedAt,
                expiresAt = Clock.System.now() + 1.hours,
                authTime = authTime,
            ),
        )
    }

    private fun buildHandler(
        tokenStorage: InMemoryTokenStorageImpl,
        accountWatermarkProvider: SubjectRevocationWatermarkProvider?,
        onAccessTokenMint: () -> Unit = {},
    ): RefreshTokenGrantHandlerImpl {
        val serverConfig = OAuth2ServerInstanceConfig(issuer = issuer, refreshTokenRotation = false)
        val configProvider = TestOAuth2ServersConfigProvider(OAuth2ServersConfig(servers = mapOf("default" to serverConfig)))
        val verifyCommand =
            VerifyRefreshTokenGrantCommandImpl(
                execution = ctx.execution,
                tokenStorage = tokenStorage,
                configProvider = configProvider,
                clientRegistry = PublicClientRegistry(clientId),
            )
        val createAccessToken =
            object : CreateAccessTokenCommand {
                override val inputTypeToken = typeToken<CreateAccessTokenArgs>()
                override val outputTypeToken = typeToken<StringResult>()
                override val isEnabled = true

                override suspend fun execute(args: CreateAccessTokenArgs): IdkResult<StringResult, IdkError> {
                    onAccessTokenMint()
                    return Ok(StringResult("AT-new"))
                }
            }
        val createRefreshToken =
            object : CreateRefreshTokenCommand {
                override val inputTypeToken = typeToken<CreateRefreshTokenArgs>()
                override val outputTypeToken = typeToken<StringResult>()
                override val isEnabled = true

                override suspend fun execute(args: CreateRefreshTokenArgs) = Ok(StringResult("RT-new"))
            }
        val createIdToken =
            object : CreateIdTokenCommand {
                override val inputTypeToken = typeToken<CreateIdTokenArgs>()
                override val outputTypeToken = typeToken<StringResult>()
                override val isEnabled = true

                override suspend fun execute(args: CreateIdTokenArgs) = Ok(StringResult("ID-new"))
            }
        val createTokenResponse =
            object : CreateTokenResponseCommand {
                override val inputTypeToken = typeToken<CreateTokenResponseArgs>()
                override val outputTypeToken = typeToken<TokenResponse>()
                override val isEnabled = true

                override suspend fun execute(args: CreateTokenResponseArgs) =
                    Ok(
                        TokenResponse(
                            accessToken = args.accessToken,
                            tokenType = args.tokenType,
                            expiresIn = args.expiresIn,
                            refreshToken = args.refreshToken,
                            scope = args.scope,
                            idToken = args.idToken,
                        ),
                    )
            }
        return RefreshTokenGrantHandlerImpl(
            tokenStorage = tokenStorage,
            auditEmitter = NoOpOAuth2AuditEmitter,
            verifyRefreshTokenGrant = verifyCommand,
            createAccessToken = createAccessToken,
            createRefreshToken = lazy { createRefreshToken },
            createIdToken = lazy { createIdToken },
            createTokenResponse = createTokenResponse,
            credentialIssuerAudienceResolver = NoCredentialIssuerAudienceResolver(),
            accountRevocationWatermarkProvider = accountWatermarkProvider,
        )
    }

    private fun grantContext(refreshToken: String): GrantContext {
        val params = GrantParameters.RefreshToken(refreshToken = refreshToken)
        val serverConfig = OAuth2ServerInstanceConfig(issuer = issuer, refreshTokenRotation = false)
        return GrantContext(
            tokenRequest =
                TokenRequestData(
                    grantType = GrantType.REFRESH_TOKEN,
                    clientId = clientId,
                    clientAuthentication = ClientAuthenticationConfig.None(clientId = clientId),
                    grantParameters = params,
                    httpUrl = "$issuer/token",
                ),
            tenantId = ctx.execution.tenantId,
            resolvedClientId = clientId,
            proofJkt = null,
            certThumbprintS256 = null,
            applied =
                HandleTokenRequestArgs(
                    requestBody = mapOf("grant_type" to listOf("refresh_token"), "refresh_token" to listOf(refreshToken)),
                    requestHeaders = emptyMap(),
                    httpUrl = "$issuer/token",
                ),
            serverConfig = serverConfig,
        )
    }

    private class PublicClientRegistry(
        private val allowedClientId: String,
    ) : ClientRegistry {
        override suspend fun getClient(clientId: String): IdkResult<ClientRegistration?, AuthorizationServerError.StorageError> =
            if (clientId == allowedClientId) {
                Ok(
                    ClientRegistration(
                        clientId = clientId,
                        clientType = ClientType.PUBLIC,
                        grantTypes = listOf(GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN),
                        tokenEndpointAuthMethod = ClientAuthenticationMethod.NONE,
                    ),
                )
            } else {
                Ok(null)
            }

        override suspend fun registerClient(registration: ClientRegistration) = Ok(registration)

        override suspend fun updateClient(
            clientId: String,
            registration: ClientRegistration,
        ) = Ok(registration)

        override suspend fun deleteClient(clientId: String): IdkResult<Unit, AuthorizationServerError> = Ok(Unit)

        override suspend fun listClients(
            limit: Int,
            offset: Int,
        ) = Ok(emptyList<ClientRegistration>())

        override suspend fun findClientsByName(name: String) = Ok(emptyList<ClientRegistration>())

        override suspend fun clientExists(clientId: String) = Ok(clientId == allowedClientId)

        override suspend fun verifyClientCredentials(
            clientId: String,
            clientSecret: String,
        ) = Ok(false)
    }
}
