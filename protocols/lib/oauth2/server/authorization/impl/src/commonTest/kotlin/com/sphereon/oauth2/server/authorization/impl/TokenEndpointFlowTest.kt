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

package com.sphereon.oauth2.server.authorization.impl

import com.sphereon.core.api.Ok
import com.sphereon.core.defaults.random.defaultSecureRandom
import com.sphereon.oauth2.common.model.GrantType
import com.sphereon.oauth2.common.model.PkceMethod
import com.sphereon.oauth2.common.model.ClientAuthenticationMethod
import com.sphereon.oauth2.common.model.ResponseType
import com.sphereon.oauth2.server.authorization.command.CreateRefreshTokenArgs
import com.sphereon.oauth2.server.authorization.command.IntrospectTokenArgs
import com.sphereon.oauth2.server.authorization.command.VerifyAuthorizationCodeGrantArgs
import com.sphereon.oauth2.server.authorization.command.VerifyClientCredentialsGrantArgs
import com.sphereon.oauth2.server.authorization.command.VerifyRefreshTokenGrantArgs
import com.sphereon.oauth2.server.authorization.command.VerifiedClientAuthorization
import com.sphereon.oauth2.server.authorization.impl.command.introspection.AuthServerIntrospectTokenCommandImpl
import com.sphereon.oauth2.server.authorization.impl.command.introspection.InternalIntrospectionClientAuthorizer
import com.sphereon.oauth2.server.authorization.impl.command.token.CreateRefreshTokenCommandImpl
import com.sphereon.oauth2.server.authorization.impl.command.token.VerifyAuthorizationCodeGrantCommandImpl
import com.sphereon.oauth2.server.authorization.impl.command.token.VerifyClientCredentialsGrantCommandImpl
import com.sphereon.oauth2.server.authorization.impl.command.token.VerifyRefreshTokenGrantCommandImpl
import com.sphereon.oauth2.server.authorization.impl.storage.memory.InMemoryAuthorizationCodeStorageImpl
import com.sphereon.oauth2.server.authorization.impl.storage.memory.InMemoryClientRegistryImpl
import com.sphereon.oauth2.server.authorization.impl.storage.memory.InMemoryOAuth2BackingStorageImpl
import com.sphereon.oauth2.server.authorization.impl.storage.memory.InMemoryTokenStorageImpl
import com.sphereon.oauth2.server.authorization.impl.testutil.OAuth2ServerTestContext
import com.sphereon.oauth2.server.authorization.impl.testutil.TestOAuth2ServersConfigProvider
import com.sphereon.oauth2.server.authorization.model.AuthorizationCodeData
import com.sphereon.oauth2.server.authorization.model.ClientRegistration
import com.sphereon.oauth2.server.authorization.model.ClientType
import com.sphereon.oauth2.server.authorization.model.RefreshTokenData
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/**
 * Integration tests for token endpoint operations
 *
 * Tests various grant types and token operations:
 * - Authorization code grant with PKCE
 * - Refresh token grant
 * - Client credentials grant
 * - Token introspection
 * - Token revocation
 */
class TokenEndpointFlowTest {
    private val ctx = OAuth2ServerTestContext("token-endpoint-test", this)
    private val execution = ctx.execution
    private val configProvider = TestOAuth2ServersConfigProvider()

    @Test
    fun admittedWalletAuthorizationCodeIsBoundToItsPersistedClient() = runTest {
        val backing = InMemoryOAuth2BackingStorageImpl()
        val codes = InMemoryAuthorizationCodeStorageImpl(backing)
        val now = Clock.System.now()
        val admittedClient = ClientRegistration(
            clientId = "wallet-admitted-at-par",
            clientType = ClientType.PUBLIC,
            grantTypes = listOf(GrantType.AUTHORIZATION_CODE),
            responseTypes = listOf(ResponseType.CODE),
            tokenEndpointAuthMethod = ClientAuthenticationMethod.NONE,
            requirePkce = true,
        )
        val codeData = AuthorizationCodeData(
            code = "admitted-wallet-code",
            clientId = admittedClient.clientId,
            subject = "user-admitted",
            redirectUri = "wallet://callback",
            codeChallenge = TestFixtures.Pkce.CODE_CHALLENGE_S256,
            codeChallengeMethod = PkceMethod.S256,
            issuedAt = now,
            expiresAt = now + 10.minutes,
            admittedClient = admittedClient,
            admittedAudiences = listOf("https://issuer.example"),
        )
        assertTrue(codes.storeAuthorizationCode(codeData.code, codeData).isOk)
        val verifier = VerifyAuthorizationCodeGrantCommandImpl(
            execution = execution,
            authorizationCodeStorage = codes,
            tokenStorage = InMemoryTokenStorageImpl(backing),
            clientRegistry = InMemoryClientRegistryImpl(backing),
            configProvider = configProvider,
        )

        val accepted = verifier.execute(
            VerifyAuthorizationCodeGrantArgs(
                code = codeData.code,
                redirectUri = codeData.redirectUri,
                clientId = admittedClient.clientId,
                codeVerifier = TestFixtures.Pkce.CODE_VERIFIER,
            ),
        )
        assertTrue(accepted.isOk)
        assertEquals(admittedClient.clientId, accepted.value.clientId)
        assertEquals(listOf("https://issuer.example"), accepted.value.codeData.admittedAudiences)

        val otherCode = codeData.copy(code = "admitted-wallet-code-other")
        assertTrue(codes.storeAuthorizationCode(otherCode.code, otherCode).isOk)
        val rejected = verifier.execute(
            VerifyAuthorizationCodeGrantArgs(
                code = otherCode.code,
                redirectUri = otherCode.redirectUri,
                clientId = "different-unknown-wallet",
                codeVerifier = TestFixtures.Pkce.CODE_VERIFIER,
            ),
        )
        assertTrue(rejected.isErr)
        assertTrue(rejected.error.code in setOf("invalid_client", "invalid_grant"))
    }

    @Test
    fun `test authorization code grant verification with S256 PKCE`() =
        runTest {
            val storage = InMemoryOAuth2BackingStorageImpl()
            val codeStorage = InMemoryAuthorizationCodeStorageImpl(storage)
            val clientRegistry = InMemoryClientRegistryImpl(storage)

            // Register client
            val registerResult = clientRegistry.registerClient(TestFixtures.publicClient)
            assertTrue(registerResult.isOk)

            // Create authorization code with PKCE
            val now = Clock.System.now()
            val codeData =
                AuthorizationCodeData(
                    code = "test-auth-code-123",
                    clientId = TestFixtures.publicClient.clientId,
                    subject = "user123",
                    redirectUri = TestFixtures.publicClient.redirectUris.first(),
                    scope = "read write",
                    codeChallenge = TestFixtures.Pkce.CODE_CHALLENGE_S256,
                    codeChallengeMethod = PkceMethod.S256,
                    dpopJkt = null,
                    issuedAt = now,
                    expiresAt = now + 10.minutes,
                    used = false,
                    additionalData = emptyMap(),
                )

            val storeResult = codeStorage.storeAuthorizationCode(codeData.code, codeData)
            assertTrue(storeResult.isOk)

            // Verify grant with correct code verifier
            val verifyCommand =
                VerifyAuthorizationCodeGrantCommandImpl(
                    execution = execution,
                    authorizationCodeStorage = codeStorage,
                    tokenStorage = InMemoryTokenStorageImpl(storage),
                    clientRegistry = clientRegistry,
                    configProvider = configProvider,
                )

            val result =
                verifyCommand.execute(
                    VerifyAuthorizationCodeGrantArgs(
                        code = "test-auth-code-123",
                        redirectUri = TestFixtures.publicClient.redirectUris.first(),
                        clientId = TestFixtures.publicClient.clientId,
                        codeVerifier = TestFixtures.Pkce.CODE_VERIFIER,
                    ),
                )
            assertTrue(result.isOk)

            assertEquals("user123", result.value.subject)
            assertEquals(TestFixtures.publicClient.clientId, result.value.clientId)
            assertEquals("read write", result.value.scope)

            // Verify code is marked as used (single-use)
            val secondAttempt =
                verifyCommand.execute(
                    VerifyAuthorizationCodeGrantArgs(
                        code = "test-auth-code-123",
                        redirectUri = TestFixtures.publicClient.redirectUris.first(),
                        clientId = TestFixtures.publicClient.clientId,
                        codeVerifier = TestFixtures.Pkce.CODE_VERIFIER,
                    ),
                )

            assertTrue(secondAttempt.isErr)
        }

    @Test
    fun `authorization code uses verified non-secret client authorization without a registry reread`() =
        runTest {
            val storage = InMemoryOAuth2BackingStorageImpl()
            val codeStorage = InMemoryAuthorizationCodeStorageImpl(storage)
            val now = Clock.System.now()
            val codeData =
                AuthorizationCodeData(
                    code = "verified-client-code",
                    clientId = TestFixtures.publicClient.clientId,
                    subject = "user123",
                    redirectUri = TestFixtures.publicClient.redirectUris.first(),
                    scope = "read",
                    codeChallenge = TestFixtures.Pkce.CODE_CHALLENGE_S256,
                    codeChallengeMethod = PkceMethod.S256,
                    issuedAt = now,
                    expiresAt = now + 10.minutes,
                )
            assertTrue(codeStorage.storeAuthorizationCode(codeData.code, codeData).isOk)

            val command =
                VerifyAuthorizationCodeGrantCommandImpl(
                    execution = execution,
                    authorizationCodeStorage = codeStorage,
                    tokenStorage = InMemoryTokenStorageImpl(storage),
                    clientRegistry = InMemoryClientRegistryImpl(storage),
                    configProvider = configProvider,
                )
            val result =
                command.verifyWithTrustedClientAuthorization(
                    VerifyAuthorizationCodeGrantArgs(
                        code = codeData.code,
                        redirectUri = codeData.redirectUri,
                        clientId = codeData.clientId,
                        codeVerifier = TestFixtures.Pkce.CODE_VERIFIER,
                    ),
                    VerifiedClientAuthorization(
                        clientId = codeData.clientId,
                        grantTypes = listOf(GrantType.AUTHORIZATION_CODE),
                        requirePkce = true,
                    ),
                )

            assertTrue(result.isOk)
        }

    @Test
    fun `authorization code redemption rejects a different RFC8707 resource`() =
        runTest {
            val storage = InMemoryOAuth2BackingStorageImpl()
            val codeStorage = InMemoryAuthorizationCodeStorageImpl(storage)
            val clientRegistry = InMemoryClientRegistryImpl(storage)
            assertTrue(clientRegistry.registerClient(TestFixtures.publicClient).isOk)
            val now = Clock.System.now()
            val codeData = AuthorizationCodeData(
                code = "resource-bound-code",
                clientId = TestFixtures.publicClient.clientId,
                subject = "user-resource",
                redirectUri = TestFixtures.publicClient.redirectUris.first(),
                resource = listOf("https://issuer.example.test/api/developer/v1"),
                scope = "read",
                codeChallenge = TestFixtures.Pkce.CODE_CHALLENGE_S256,
                codeChallengeMethod = PkceMethod.S256,
                issuedAt = now,
                expiresAt = now + 10.minutes,
            )
            assertTrue(codeStorage.storeAuthorizationCode(codeData.code, codeData).isOk)
            val verifier = VerifyAuthorizationCodeGrantCommandImpl(
                execution = execution,
                authorizationCodeStorage = codeStorage,
                tokenStorage = InMemoryTokenStorageImpl(storage),
                clientRegistry = clientRegistry,
                configProvider = configProvider,
            )

            val result = verifier.execute(
                VerifyAuthorizationCodeGrantArgs(
                    code = codeData.code,
                    redirectUri = codeData.redirectUri,
                    clientId = codeData.clientId,
                    codeVerifier = TestFixtures.Pkce.CODE_VERIFIER,
                    requestedResource = listOf("https://verifier.example.test/api/developer/v1"),
                ),
            )

            assertTrue(result.isErr)
        }

    @Test
    fun `test authorization code grant with wrong PKCE verifier fails`() =
        runTest {
            val storage = InMemoryOAuth2BackingStorageImpl()
            val codeStorage = InMemoryAuthorizationCodeStorageImpl(storage)

            // Create authorization code with PKCE
            val now = Clock.System.now()
            val codeData =
                AuthorizationCodeData(
                    code = "test-code-456",
                    clientId = TestFixtures.publicClient.clientId,
                    subject = "user456",
                    redirectUri = TestFixtures.publicClient.redirectUris.first(),
                    scope = "read",
                    codeChallenge = TestFixtures.Pkce.CODE_CHALLENGE_S256,
                    codeChallengeMethod = PkceMethod.S256,
                    dpopJkt = null,
                    issuedAt = now,
                    expiresAt = now + 10.minutes,
                    used = false,
                    additionalData = emptyMap(),
                )

            val storeResult = codeStorage.storeAuthorizationCode(codeData.code, codeData)
            assertTrue(storeResult.isOk)

            val verifyCommand =
                VerifyAuthorizationCodeGrantCommandImpl(
                    execution = execution,
                    authorizationCodeStorage = codeStorage,
                    tokenStorage = InMemoryTokenStorageImpl(storage),
                    clientRegistry = InMemoryClientRegistryImpl(storage),
                    configProvider = configProvider,
                )

            // Try with wrong verifier
            val result =
                verifyCommand.execute(
                    VerifyAuthorizationCodeGrantArgs(
                        code = "test-code-456",
                        redirectUri = TestFixtures.publicClient.redirectUris.first(),
                        clientId = TestFixtures.publicClient.clientId,
                        codeVerifier = "wrong-verifier",
                    ),
                )

            assertTrue(result.isErr)
        }

    @Test
    fun `test refresh token grant verification`() =
        runTest {
            val storage = InMemoryOAuth2BackingStorageImpl()
            val tokenStorage = InMemoryTokenStorageImpl(storage)
            val clientRegistry = InMemoryClientRegistryImpl(storage)

            // Register client
            val registerResult = clientRegistry.registerClient(TestFixtures.confidentialClient)
            assertTrue(registerResult.isOk)

            // Create refresh token
            val createCommand =
                CreateRefreshTokenCommandImpl(
                    execution = execution,
                    tokenStorage = tokenStorage,
                    configProvider = configProvider,
                    secureRandom = defaultSecureRandom(),
                )

            val createResult =
                createCommand.execute(
                    CreateRefreshTokenArgs(
                        subject = "user789",
                        clientId = TestFixtures.confidentialClient.clientId,
                        scope = "read write",
                        expiresInSeconds = 86400,
                    ),
                )
            assertTrue(createResult.isOk)
            val refreshToken = createResult.value.value

            assertNotNull(refreshToken)

            // Verify refresh token grant
            val verifyCommand =
                VerifyRefreshTokenGrantCommandImpl(
                    execution = execution,
                    tokenStorage = tokenStorage,
                    configProvider = configProvider,
                    clientRegistry = com.sphereon.oauth2.server.authorization.impl.testutil.StubClientRegistry(),
                )

            val result =
                verifyCommand.execute(
                    VerifyRefreshTokenGrantArgs(
                        refreshToken = refreshToken,
                        clientId = TestFixtures.confidentialClient.clientId,
                        requestedScope = "read", // Subset of original scope
                    ),
                )
            assertTrue(result.isOk)

            assertEquals("user789", result.value.subject)
            assertEquals(TestFixtures.confidentialClient.clientId, result.value.clientId)
            assertEquals("read", result.value.scope) // Should be the requested subset
        }

    @Test
    fun refreshFederationMetadataSurvivesSerializedStorageAndVerification() = runTest {
        val tokenStorage = InMemoryTokenStorageImpl(InMemoryOAuth2BackingStorageImpl())
        val metadata = """{"upstream_iss":"https://idp.example.test","upstream_sub":"idp-42","userinfo":{"given_name":"Ada"}}"""
        val created = CreateRefreshTokenCommandImpl(execution, tokenStorage, configProvider, defaultSecureRandom())
            .execute(CreateRefreshTokenArgs(subject = "local-user", clientId = "wallet", federationClaims = metadata))
        assertTrue(created.isOk)
        val token = created.value.value
        val stored = assertNotNull(tokenStorage.getRefreshToken(token).value)
        assertEquals(metadata, stored.federationClaims)
        val serialized = Json.encodeToString(RefreshTokenData.serializer(), stored)
        val restored = Json.decodeFromString(RefreshTokenData.serializer(), serialized)
        assertEquals(metadata, restored.federationClaims)
        assertTrue(tokenStorage.storeRefreshToken(token, restored).isOk)
        val verified = VerifyRefreshTokenGrantCommandImpl(execution, tokenStorage, configProvider, com.sphereon.oauth2.server.authorization.impl.testutil.StubClientRegistry())
            .execute(VerifyRefreshTokenGrantArgs(refreshToken = token, clientId = "wallet"))
        assertTrue(verified.isOk)
        assertEquals(metadata, verified.value.federationClaims)

        val oldRow = JsonObject((Json.parseToJsonElement(serialized) as JsonObject).filterKeys { it != "federationClaims" })
        assertEquals(null, Json.decodeFromString(RefreshTokenData.serializer(), oldRow.toString()).federationClaims)
    }

    @Test
    fun `test refresh token with broader scope than original fails`() =
        runTest {
            val storage = InMemoryOAuth2BackingStorageImpl()
            val tokenStorage = InMemoryTokenStorageImpl(storage)

            // Create refresh token with limited scope
            val createCommand =
                CreateRefreshTokenCommandImpl(
                    execution = execution,
                    tokenStorage = tokenStorage,
                    configProvider = configProvider,
                    secureRandom = defaultSecureRandom(),
                )

            val createResult =
                createCommand.execute(
                    CreateRefreshTokenArgs(
                        subject = "user-limited",
                        clientId = TestFixtures.confidentialClient.clientId,
                        scope = "read", // Only read scope
                        expiresInSeconds = 86400,
                    ),
                )
            assertTrue(createResult.isOk)
            val refreshToken = createResult.value.value

            // Try to get broader scope
            val verifyCommand =
                VerifyRefreshTokenGrantCommandImpl(
                    execution = execution,
                    tokenStorage = tokenStorage,
                    configProvider = configProvider,
                    clientRegistry = com.sphereon.oauth2.server.authorization.impl.testutil.StubClientRegistry(),
                )

            val result =
                verifyCommand.execute(
                    VerifyRefreshTokenGrantArgs(
                        refreshToken = refreshToken,
                        clientId = TestFixtures.confidentialClient.clientId,
                        requestedScope = "read write admin", // Broader than original!
                    ),
                )

            assertTrue(result.isErr)
        }

    @Test
    fun `rotated refresh token retry returns its existing successor inside grace period`() =
        runTest {
            val tokenStorage = InMemoryTokenStorageImpl(InMemoryOAuth2BackingStorageImpl())
            val createCommand =
                CreateRefreshTokenCommandImpl(execution, tokenStorage, configProvider, defaultSecureRandom())
            val original =
                createCommand
                    .execute(
                        CreateRefreshTokenArgs(
                            subject = "user-grace",
                            clientId = "wallet-client",
                            scope = "eu_pid",
                            clientInstanceKeyJkt = "instance-key-1",
                        ),
                    ).value.value
            tokenStorage.rotateRefreshToken(original, "successor-token", Clock.System.now())

            val verified =
                VerifyRefreshTokenGrantCommandImpl(execution, tokenStorage, configProvider, com.sphereon.oauth2.server.authorization.impl.testutil.StubClientRegistry())
                    .execute(
                        VerifyRefreshTokenGrantArgs(
                            refreshToken = original,
                            clientId = "wallet-client",
                            clientInstanceKeyJkt = "instance-key-1",
                            requestedScope = "eu_pid",
                        ),
                    )

            assertTrue(verified.isOk)
            assertEquals("successor-token", verified.value.replacementRefreshToken)
        }

    @Test
    fun `refresh token chain rejects a different attested client instance key`() =
        runTest {
            val tokenStorage = InMemoryTokenStorageImpl(InMemoryOAuth2BackingStorageImpl())
            val original =
                CreateRefreshTokenCommandImpl(execution, tokenStorage, configProvider, defaultSecureRandom())
                    .execute(
                        CreateRefreshTokenArgs(
                            subject = "user-bound",
                            clientId = "wallet-client",
                            clientInstanceKeyJkt = "instance-key-1",
                        ),
                    ).value.value

            val verified =
                VerifyRefreshTokenGrantCommandImpl(execution, tokenStorage, configProvider, com.sphereon.oauth2.server.authorization.impl.testutil.StubClientRegistry())
                    .execute(
                        VerifyRefreshTokenGrantArgs(
                            refreshToken = original,
                            clientId = "wallet-client",
                            clientInstanceKeyJkt = "instance-key-2",
                        ),
                    )

            assertTrue(verified.isErr)
            assertEquals("invalid_grant", verified.error.code)
        }

    @Test
    fun `rotated refresh token retry is rejected after grace period`() =
        runTest {
            val tokenStorage = InMemoryTokenStorageImpl(InMemoryOAuth2BackingStorageImpl())
            val original =
                CreateRefreshTokenCommandImpl(execution, tokenStorage, configProvider, defaultSecureRandom())
                    .execute(CreateRefreshTokenArgs(subject = "user-expired-grace", clientId = "wallet-client"))
                    .value.value
            tokenStorage.rotateRefreshToken(original, "successor-token", Clock.System.now() - 61.seconds)

            val verified =
                VerifyRefreshTokenGrantCommandImpl(execution, tokenStorage, configProvider, com.sphereon.oauth2.server.authorization.impl.testutil.StubClientRegistry())
                    .execute(VerifyRefreshTokenGrantArgs(refreshToken = original, clientId = "wallet-client"))

            assertTrue(verified.isErr)
            assertEquals("invalid_grant", verified.error.code)
        }

    @Test
    fun `test client credentials grant verification`() =
        runTest {
            val storage = InMemoryOAuth2BackingStorageImpl()
            val clientRegistry = InMemoryClientRegistryImpl(storage)

            // Register client with client_credentials grant
            val client =
                TestFixtures.confidentialClient.copy(
                    defaultAccessTokenAudience = "enterprise-platform",
                    additionalMetadata = mapOf("tenant_id" to "tenant-acme"),
                )
            val verifyCommand =
                VerifyClientCredentialsGrantCommandImpl(
                    execution = execution,
                    clientRegistry = clientRegistry,
                )

            val result =
                verifyCommand.verifyWithTrustedClientAuthorization(
                    VerifyClientCredentialsGrantArgs(
                        clientId = client.clientId,
                        requestedScope = "read",
                    ),
                    VerifiedClientAuthorization(
                        clientId = client.clientId,
                        grantTypes = client.grantTypes,
                        allowedScopes = client.allowedScopes,
                        defaultAccessTokenAudience = client.defaultAccessTokenAudience,
                        tenantId = "tenant-acme",
                    ),
                )
            assertTrue(result.isOk)

            assertEquals(client.clientId, result.value.clientId)
            assertEquals("read", result.value.scope)
            assertEquals(listOf("enterprise-platform"), result.value.audience)
            assertEquals(mapOf("tenant_id" to "tenant-acme", "gty" to "client_credentials"), result.value.additionalClaims)
        }

    @Test
    fun `client credentials uses the registered default audience when omitted`() =
        runTest {
            val storage = InMemoryOAuth2BackingStorageImpl()
            val clientRegistry = InMemoryClientRegistryImpl(storage)
            val client = TestFixtures.confidentialClient.copy(
                clientId = "portal-bff",
                defaultAccessTokenAudience = "application-bff-oauth-client",
            )
            assertTrue(clientRegistry.registerClient(client).isOk)

            val result = VerifyClientCredentialsGrantCommandImpl(execution, clientRegistry).execute(
                VerifyClientCredentialsGrantArgs(clientId = client.clientId, requestedScope = "read"),
            )

            assertTrue(result.isOk)
            assertEquals(listOf("application-bff-oauth-client"), result.value.audience)
        }

    @Test
    fun `client credentials accepts the default and an explicitly allowed audience`() =
        runTest {
            val storage = InMemoryOAuth2BackingStorageImpl()
            val clientRegistry = InMemoryClientRegistryImpl(storage)
            val client = TestFixtures.confidentialClient.copy(
                clientId = "issuer-service",
                defaultAccessTokenAudience = "enterprise-platform",
                allowedAccessTokenAudiences = setOf("enterprise-tenant-kms", "enterprise-wallet-interaction"),
            )
            assertTrue(clientRegistry.registerClient(client).isOk)
            val command = VerifyClientCredentialsGrantCommandImpl(execution, clientRegistry)

            val firstTarget = command.execute(
                VerifyClientCredentialsGrantArgs(
                    clientId = client.clientId,
                    requestedScope = "read",
                    requestedAudience = listOf("enterprise-tenant-kms"),
                ),
            )
            val secondTarget = command.execute(
                VerifyClientCredentialsGrantArgs(
                    clientId = client.clientId,
                    requestedScope = "read",
                    requestedAudience = listOf("enterprise-wallet-interaction"),
                ),
            )

            assertTrue(firstTarget.isOk)
            assertEquals(listOf("enterprise-tenant-kms"), firstTarget.value.audience)
            assertTrue(secondTarget.isOk)
            assertEquals(listOf("enterprise-wallet-interaction"), secondTarget.value.audience)
        }

    @Test
    fun `client credentials rejects unregistered audiences and grants several registered ones`() =
        runTest {
            val storage = InMemoryOAuth2BackingStorageImpl()
            val clientRegistry = InMemoryClientRegistryImpl(storage)
            val client =
                TestFixtures.confidentialClient.copy(
                    clientId = "issuer-service",
                    defaultAccessTokenAudience = "enterprise-platform",
                    allowedAccessTokenAudiences = setOf("enterprise-tenant-kms", "enterprise-wallet-interaction"),
                )
            assertTrue(clientRegistry.registerClient(client).isOk)
            val command = VerifyClientCredentialsGrantCommandImpl(execution, clientRegistry)

            val unregistered = command.execute(
                VerifyClientCredentialsGrantArgs(
                    clientId = client.clientId,
                    requestedScope = "read",
                    requestedAudience = listOf("enterprise-wallet-unit"),
                ),
            )
            val multiple = command.execute(
                VerifyClientCredentialsGrantArgs(
                    clientId = client.clientId,
                    requestedScope = "read",
                    requestedAudience = listOf("enterprise-tenant-kms", "enterprise-wallet-interaction"),
                ),
            )
            val partlyUnregistered = command.execute(
                VerifyClientCredentialsGrantArgs(
                    clientId = client.clientId,
                    requestedScope = "read",
                    requestedAudience = listOf("enterprise-tenant-kms", "enterprise-wallet-unit"),
                ),
            )

            assertTrue(unregistered.isErr)
            assertEquals("invalid_target", unregistered.error.code)
            assertTrue(multiple.isOk)
            assertEquals(listOf("enterprise-tenant-kms", "enterprise-wallet-interaction"), multiple.value.audience)
            assertTrue(partlyUnregistered.isErr)
            assertEquals("invalid_target", partlyUnregistered.error.code)
        }

    @Test
    fun `client credentials rejects an omitted audience when no default is registered`() =
        runTest {
            val storage = InMemoryOAuth2BackingStorageImpl()
            val clientRegistry = InMemoryClientRegistryImpl(storage)
            val client =
                TestFixtures.confidentialClient.copy(
                    clientId = "issuer-service",
                    allowedAccessTokenAudiences = setOf("enterprise-wallet-interaction"),
                )
            assertTrue(clientRegistry.registerClient(client).isOk)

            val result =
                VerifyClientCredentialsGrantCommandImpl(execution, clientRegistry).execute(
                    VerifyClientCredentialsGrantArgs(clientId = client.clientId, requestedScope = "read"),
                )

            assertTrue(result.isErr)
            assertEquals("invalid_target", result.error.code)
        }

    @Test
    fun `test client credentials grant with unauthorized grant type fails`() =
        runTest {
            val storage = InMemoryOAuth2BackingStorageImpl()
            val clientRegistry = InMemoryClientRegistryImpl(storage)

            // Register client without client_credentials grant
            val client =
                TestFixtures.publicClient.copy(
                    grantTypes = listOf(GrantType.AUTHORIZATION_CODE), // Only auth code
                )
            val registerResult = clientRegistry.registerClient(client)
            assertTrue(registerResult.isOk)

            val verifyCommand =
                VerifyClientCredentialsGrantCommandImpl(
                    execution = execution,
                    clientRegistry = clientRegistry,
                )

            val result =
                verifyCommand.execute(
                    VerifyClientCredentialsGrantArgs(
                        clientId = client.clientId,
                        requestedScope = "read",
                    ),
                )

            assertTrue(result.isErr)
        }

    @Test
    fun `test token introspection for active token`() =
        runTest {
            val storage = InMemoryOAuth2BackingStorageImpl()
            val tokenStorage = InMemoryTokenStorageImpl(storage)

            // Create access token
            val accessToken =
                TestFixtures.createAccessToken(
                    accessToken = "active-token-123",
                    clientId = TestFixtures.confidentialClient.clientId,
                    subject = "user-active",
                    scope = "read write",
                )

            val storeResult = tokenStorage.storeAccessToken(accessToken.accessToken, accessToken)
            assertTrue(storeResult.isOk)

            // Introspect token
            val introspectCommand =
                AuthServerIntrospectTokenCommandImpl(
                    execution = execution,
                    tokenStorage = tokenStorage,
                    configProvider = configProvider,
                    internalClientAuthorizer = InternalIntrospectionClientAuthorizer { Ok(false) },
                )

            val result =
                introspectCommand.execute(
                    IntrospectTokenArgs(
                        token = "active-token-123",
                        tokenTypeHint = "access_token",
                        clientId = TestFixtures.confidentialClient.clientId,
                    ),
                )
            assertTrue(result.isOk)

            assertTrue(result.value.active)
            assertEquals("user-active", result.value.username)
            assertEquals(TestFixtures.confidentialClient.clientId, result.value.clientId)
            assertEquals("read write", result.value.scope)
            assertNotNull(result.value.exp)
        }

    @Test
    fun `test token introspection for revoked token`() =
        runTest {
            val storage = InMemoryOAuth2BackingStorageImpl()
            val tokenStorage = InMemoryTokenStorageImpl(storage)

            // Create revoked access token
            val accessToken =
                TestFixtures
                    .createAccessToken(
                        accessToken = "revoked-token-456",
                        clientId = TestFixtures.confidentialClient.clientId,
                        subject = "user-revoked",
                    ).copy(revoked = true)

            val storeResult = tokenStorage.storeAccessToken(accessToken.accessToken, accessToken)
            assertTrue(storeResult.isOk)

            // Introspect token
            val introspectCommand =
                AuthServerIntrospectTokenCommandImpl(
                    execution = execution,
                    tokenStorage = tokenStorage,
                    configProvider = configProvider,
                    internalClientAuthorizer = InternalIntrospectionClientAuthorizer { Ok(false) },
                )

            val result =
                introspectCommand.execute(
                    IntrospectTokenArgs(
                        token = "revoked-token-456",
                        tokenTypeHint = "access_token",
                        clientId = TestFixtures.confidentialClient.clientId,
                    ),
                )
            assertTrue(result.isOk)

            assertFalse(result.value.active) // Should be inactive
        }

    @Test
    fun `test token introspection for non-existent token`() =
        runTest {
            val storage = InMemoryOAuth2BackingStorageImpl()
            val tokenStorage = InMemoryTokenStorageImpl(storage)

            val introspectCommand =
                AuthServerIntrospectTokenCommandImpl(
                    execution = execution,
                    tokenStorage = tokenStorage,
                    configProvider = configProvider,
                    internalClientAuthorizer = InternalIntrospectionClientAuthorizer { Ok(false) },
                )

            val result =
                introspectCommand.execute(
                    IntrospectTokenArgs(
                        token = "non-existent-token",
                        tokenTypeHint = "access_token",
                        clientId = TestFixtures.confidentialClient.clientId,
                    ),
                )
            assertTrue(result.isOk)

            assertFalse(result.value.active) // Should be inactive
        }
}
