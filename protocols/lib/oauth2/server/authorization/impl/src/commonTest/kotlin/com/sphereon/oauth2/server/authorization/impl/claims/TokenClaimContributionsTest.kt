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
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.StringResult
import com.sphereon.oauth2.common.config.FeaturePolicy
import com.sphereon.oauth2.common.config.OAuth2ServerInstanceConfig
import com.sphereon.oauth2.common.config.OAuth2ServersConfig
import com.sphereon.oauth2.common.model.ClientAuthenticationConfig
import com.sphereon.oauth2.common.model.GrantType
import com.sphereon.oauth2.common.model.TokenResponse
import com.sphereon.oauth2.server.authorization.claims.ContributedClaim
import com.sphereon.oauth2.server.authorization.claims.ContributedScope
import com.sphereon.oauth2.server.authorization.claims.TokenClaimsContext
import com.sphereon.oauth2.server.authorization.claims.TokenClaimsContributor
import com.sphereon.oauth2.server.authorization.claims.TokenClaimsTarget
import com.sphereon.oauth2.server.authorization.claims.TokenSubjectKind
import com.sphereon.oauth2.server.authorization.command.BuildServerMetadataArgs
import com.sphereon.oauth2.server.authorization.command.CreateAccessTokenArgs
import com.sphereon.oauth2.server.authorization.command.CreateAccessTokenCommand
import com.sphereon.oauth2.server.authorization.command.CreateIdTokenArgs
import com.sphereon.oauth2.server.authorization.command.CreateIdTokenCommand
import com.sphereon.oauth2.server.authorization.command.CreateRefreshTokenArgs
import com.sphereon.oauth2.server.authorization.command.CreateRefreshTokenCommand
import com.sphereon.oauth2.server.authorization.command.CreateTokenResponseArgs
import com.sphereon.oauth2.server.authorization.command.CreateTokenResponseCommand
import com.sphereon.oauth2.server.authorization.command.GetUserInfoArgs
import com.sphereon.oauth2.server.authorization.command.GrantParameters
import com.sphereon.oauth2.server.authorization.command.IntrospectTokenArgs
import com.sphereon.oauth2.server.authorization.command.TokenRequestData
import com.sphereon.oauth2.server.authorization.command.VerifiedRefreshTokenGrant
import com.sphereon.oauth2.server.authorization.command.VerifyRefreshTokenGrantArgs
import com.sphereon.oauth2.server.authorization.command.VerifyRefreshTokenGrantCommand
import com.sphereon.oauth2.server.authorization.command.token.GrantContext
import com.sphereon.oauth2.server.authorization.command.token.HandleTokenRequestArgs
import com.sphereon.oauth2.server.authorization.impl.command.discovery.BuildServerMetadataCommandImpl
import com.sphereon.oauth2.server.authorization.impl.command.introspection.AuthServerIntrospectTokenCommandImpl
import com.sphereon.oauth2.server.authorization.impl.command.introspection.InternalIntrospectionClientAuthorizer
import com.sphereon.oauth2.server.authorization.impl.command.oidc.GetUserInfoCommandImpl
import com.sphereon.oauth2.server.authorization.impl.command.token.grant.RefreshTokenGrantHandlerImpl
import com.sphereon.oauth2.server.authorization.impl.oidc.OidcScopeClaimsMapperImpl
import com.sphereon.oauth2.server.authorization.impl.provider.NoCredentialIssuerAudienceResolver
import com.sphereon.oauth2.server.authorization.impl.storage.memory.InMemoryOAuth2BackingStorageImpl
import com.sphereon.oauth2.server.authorization.impl.storage.memory.InMemoryTokenStorageImpl
import com.sphereon.oauth2.server.authorization.impl.testutil.OAuth2ServerTestContext
import com.sphereon.oauth2.server.authorization.impl.testutil.StubBuildSignedAuthorizationServerMetadataCommand
import com.sphereon.oauth2.server.authorization.impl.testutil.TestOAuth2ServersConfigProvider
import com.sphereon.oauth2.server.authorization.impl.testutil.TestUserAuthenticationProvider
import com.sphereon.oauth2.server.authorization.impl.testutil.fixedAsInstanceIdProvider
import com.sphereon.oauth2.server.authorization.impl.testutil.fixedSigningIdentifierResolver
import com.sphereon.oauth2.server.authorization.model.AccessTokenData
import com.sphereon.oauth2.server.authorization.provider.AuthenticationError
import com.sphereon.oauth2.server.authorization.provider.UserInfo
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyType
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.resolution.managed.ManagedOptsKeyInfo
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes

class TokenClaimContributionsTest {
    private val ctx = OAuth2ServerTestContext("token-claims-test", this)

    /** Contributor returning a fixed claim list, recording every context it was asked for. */
    private class FixedContributor(
        override val id: String,
        override val scopes: List<ContributedScope> = emptyList(),
        var claims: (TokenClaimsContext) -> List<ContributedClaim>,
    ) : TokenClaimsContributor {
        val seen = mutableListOf<TokenClaimsContext>()

        override suspend fun contribute(context: TokenClaimsContext): IdkResult<List<ContributedClaim>, IdkError> {
            seen += context
            return Ok(claims(context))
        }
    }

    private val departmentScope = ContributedScope(scope = "department", claims = setOf("department"))

    private fun departmentContributor(value: String = "sales") =
        FixedContributor(
            id = "department",
            scopes = listOf(departmentScope),
            claims = { context ->
                if (context.target == TokenClaimsTarget.ACCESS_TOKEN) {
                    listOf(ContributedClaim("department", JsonPrimitive("$value-id"), accessToken = true))
                } else {
                    listOf(
                        ContributedClaim("department", JsonPrimitive(value)),
                        ContributedClaim("department_label", JsonPrimitive("Label $value")),
                    )
                }
            },
        )

    private fun contextFor(
        contributions: TokenClaimContributions,
        target: TokenClaimsTarget,
        scopes: Set<String>,
        requested: Set<String> = emptySet(),
        subject: String = "user-1",
    ): TokenClaimsContext =
        contributions.context(
            target = target,
            tenantId = "tenant-1",
            subject = subject,
            subjectKind = TokenSubjectKind.USER,
            clientId = "client-1",
            grantType = "authorization_code",
            grantedScopes = scopes,
            requestedClaims = requested,
        )

    @Test
    fun idTokenAndUserinfoClaimsNeedTheirScopeOrAnExplicitRequest() =
        runTest {
            val contributions = TokenClaimContributions.standalone(setOf(departmentContributor()))
            for (target in listOf(TokenClaimsTarget.ID_TOKEN, TokenClaimsTarget.USERINFO)) {
                val withoutScope = contributions.resolve(contextFor(contributions, target, setOf("openid"))).value
                assertTrue(withoutScope.isEmpty(), "no scope and no request releases nothing for $target")

                val withScope = contributions.resolve(contextFor(contributions, target, setOf("openid", "department"))).value
                assertEquals(mapOf<String, JsonElement>("department" to JsonPrimitive("sales")), withScope)

                val requested =
                    contributions.resolve(contextFor(contributions, target, setOf("openid"), requested = setOf("department_label"))).value
                assertEquals(mapOf<String, JsonElement>("department_label" to JsonPrimitive("Label sales")), requested)
            }
        }

    @Test
    fun accessTokensCarryOnlyClaimsFlaggedForThemWhateverTheScope() =
        runTest {
            val contributor =
                FixedContributor(
                    id = "mixed",
                    claims = {
                        listOf(
                            ContributedClaim("unit", JsonPrimitive("u-1"), accessToken = true),
                            ContributedClaim("display_only", JsonPrimitive("x")),
                        )
                    },
                )
            val contributions = TokenClaimContributions.standalone(setOf(contributor))
            val claims = contributions.resolve(contextFor(contributions, TokenClaimsTarget.ACCESS_TOKEN, emptySet())).value
            assertEquals(mapOf<String, JsonElement>("unit" to JsonPrimitive("u-1")), claims)
        }

    @Test
    fun protectedNamesEmptyValuesAndClashesAreDropped() =
        runTest {
            val first =
                FixedContributor(
                    id = "a-first",
                    claims = {
                        listOf(
                            ContributedClaim("sub", JsonPrimitive("attacker"), accessToken = true),
                            ContributedClaim("tenant_id", JsonPrimitive("other-tenant"), accessToken = true),
                            ContributedClaim("client_id", JsonPrimitive("other-client"), accessToken = true),
                            ContributedClaim("oidc.internal.injected", JsonPrimitive("x"), accessToken = true),
                            ContributedClaim("blank", JsonPrimitive("  "), accessToken = true),
                            ContributedClaim("nothing", JsonNull, accessToken = true),
                            ContributedClaim("shared", JsonPrimitive("from-first"), accessToken = true),
                        )
                    },
                )
            val second =
                FixedContributor(
                    id = "b-second",
                    claims = { listOf(ContributedClaim("shared", JsonPrimitive("from-second"), accessToken = true)) },
                )
            val contributions = TokenClaimContributions.standalone(setOf(second, first))
            val claims = contributions.resolve(contextFor(contributions, TokenClaimsTarget.ACCESS_TOKEN, emptySet())).value
            assertEquals(mapOf<String, JsonElement>("shared" to JsonPrimitive("from-first")), claims)
            for (name in TokenClaimsContributor.PROTECTED_CLAIM_NAMES) {
                assertTrue(TokenClaimsContributor.isProtected(name), name)
            }
        }

    @Test
    fun aContributorErrorFailsResolutionAndNoSubjectMeansNoClaims() =
        runTest {
            val failing =
                object : TokenClaimsContributor {
                    override val id: String = "failing"

                    override suspend fun contribute(context: TokenClaimsContext): IdkResult<List<ContributedClaim>, IdkError> =
                        Err(IdkError.INVALID_STATE(message = "store unavailable"))
                }
            val contributions = TokenClaimContributions.standalone(setOf(failing))
            assertTrue(contributions.resolve(contextFor(contributions, TokenClaimsTarget.ACCESS_TOKEN, emptySet())).isErr)

            val blankSubject = contributions.resolve(contextFor(contributions, TokenClaimsTarget.ACCESS_TOKEN, emptySet(), subject = " "))
            assertTrue(blankSubject.isOk)
            assertTrue(blankSubject.value.isEmpty())
        }

    @Test
    fun anonymousTenantIsNotPassedToContributors() {
        val contributions = TokenClaimContributions.standalone(emptySet())
        val context =
            contributions.context(
                target = TokenClaimsTarget.ACCESS_TOKEN,
                tenantId = "anonymous",
                subject = "user-1",
                subjectKind = TokenSubjectKind.USER,
                clientId = "client-1",
                grantType = null,
                grantedScopes = emptySet(),
            )
        assertNull(context.tenantId)
    }

    @Test
    fun rolesKeepTheirAccessTokenBehaviourThroughTheSeam() =
        runTest {
            val contributions = TokenClaimContributions.standalone()
            val context =
                contributions.context(
                    target = TokenClaimsTarget.ACCESS_TOKEN,
                    tenantId = "tenant-1",
                    subject = "user-1",
                    subjectKind = TokenSubjectKind.USER,
                    clientId = "client-1",
                    grantType = "authorization_code",
                    grantedScopes = setOf("openid"),
                    subjectClaims = mapOf("roles" to listOf("tenant-admin"), "email" to "a@example.com"),
                )
            assertEquals(
                mapOf<String, JsonElement>("roles" to JsonArray(listOf(JsonPrimitive("tenant-admin")))),
                contributions.resolve(context).value,
            )
            val idToken = contributions.resolve(context.copy(target = TokenClaimsTarget.ID_TOKEN)).value
            assertTrue(idToken.isEmpty(), "roles reach ID tokens through the user claims, not the contributor")
        }

    @Test
    fun refreshResolvesContributedClaimsAgain() =
        runTest {
            val contributor = departmentContributor("sales")
            val contributions = TokenClaimContributions.standalone(setOf(contributor))
            val captured = mutableListOf<CreateAccessTokenArgs>()
            val handler =
                RefreshTokenGrantHandlerImpl(
                    tokenStorage = InMemoryTokenStorageImpl(InMemoryOAuth2BackingStorageImpl()),
                    auditEmitter = com.sphereon.oauth2.server.authorization.audit.NoOpOAuth2AuditEmitter,
                    verifyRefreshTokenGrant = refreshVerifier(),
                    createAccessToken = capturingAccessTokenCommand(captured),
                    createRefreshToken = lazy { unusedRefreshTokenCommand() },
                    createIdToken = lazy { idTokenCommand() },
                    createTokenResponse = tokenResponseCommand(),
                    credentialIssuerAudienceResolver = NoCredentialIssuerAudienceResolver(),
                    tokenClaims = contributions,
                )
            val context = refreshGrantContext()

            assertTrue(handler.handle(context.tokenRequest.grantParameters, context).isOk)
            contributor.claims = { listOf(ContributedClaim("department", JsonPrimitive("marketing-id"), accessToken = true)) }
            assertTrue(handler.handle(context.tokenRequest.grantParameters, context).isOk)

            assertEquals(JsonPrimitive("sales-id"), captured[0].additionalClaims["department"])
            assertEquals(JsonPrimitive("marketing-id"), captured[1].additionalClaims["department"])
            assertEquals(listOf("department"), captured[1].additionalClaims[TokenClaimContributions.CONTRIBUTED_ACCESS_TOKEN_CLAIMS_KEY])
            val asked = contributor.seen.first { it.target == TokenClaimsTarget.ACCESS_TOKEN }
            assertEquals("refresh_token", asked.grantType)
            assertEquals("tenant-test", asked.tenantId)
        }

    @Test
    fun userinfoReleasesContributedClaimsByScopeOnly() =
        runTest {
            val contributors = setOf<TokenClaimsContributor>(departmentContributor())
            val storage = InMemoryTokenStorageImpl(InMemoryOAuth2BackingStorageImpl())
            val command =
                GetUserInfoCommandImpl(
                    execution = ctx.execution,
                    tokenStorage = storage,
                    userAuthenticationProvider =
                        object : TestUserAuthenticationProvider() {
                            override suspend fun getUserInfo(userId: String): IdkResult<UserInfo, AuthenticationError> =
                                Ok(UserInfo(userId = userId, attributes = mapOf("department" to "from-provider")))
                        },
                    scopeClaimsMapper = OidcScopeClaimsMapperImpl(contributors),
                    tokenClaims = TokenClaimContributions.standalone(contributors),
                )
            storage.storeAccessToken("at-plain", accessToken("at-plain", scope = "openid"))
            storage.storeAccessToken("at-scoped", accessToken("at-scoped", scope = "openid department"))

            val plain = command.execute(GetUserInfoArgs(accessToken = "at-plain")).value.claims
            assertFalse("department" in plain, "the provider attribute is scope-gated once a contributor declares the claim")

            val scoped = command.execute(GetUserInfoArgs(accessToken = "at-scoped")).value.claims
            assertEquals(JsonPrimitive("sales"), scoped["department"])
            assertEquals(JsonPrimitive("user-1"), scoped["sub"])
            assertFalse("department_label" in scoped)
        }

    @Test
    fun introspectionReturnsTheStoredContributedClaimsToTheOwningClient() =
        runTest {
            val storage = InMemoryTokenStorageImpl(InMemoryOAuth2BackingStorageImpl())
            val additional =
                buildMap<String, Any> {
                    putContributedAccessTokenClaims(mapOf("department" to JsonPrimitive("sales-id")))
                    put("oidc.claims.userinfo", listOf("email"))
                }
            storage.storeAccessToken("at-1", accessToken("at-1", scope = "openid").copy(additionalData = additional))
            val command =
                AuthServerIntrospectTokenCommandImpl(
                    execution = ctx.execution,
                    tokenStorage = storage,
                    configProvider =
                        TestOAuth2ServersConfigProvider(
                            OAuth2ServersConfig(
                                servers =
                                    mapOf(
                                        "default" to
                                            OAuth2ServerInstanceConfig(
                                                issuer = "https://auth.example.com",
                                                introspection = FeaturePolicy.SUPPORTED,
                                            ),
                                    ),
                            ),
                        ),
                    internalClientAuthorizer = InternalIntrospectionClientAuthorizer { Ok(false) },
                )

            val response = command.execute(IntrospectTokenArgs(token = "at-1", clientId = "client-1")).value
            assertTrue(response.active)
            assertEquals(JsonPrimitive("sales-id"), response.additionalClaims["department"])
            assertNull(response.additionalClaims["oidc.claims.userinfo"], "internal metadata stays out for an ordinary client")
            assertNull(response.additionalClaims[TokenClaimContributions.CONTRIBUTED_ACCESS_TOKEN_CLAIMS_KEY])
        }

    @Test
    fun scopeMapperAndDiscoveryListContributedScopesAndClaims() =
        runTest {
            val contributors = setOf<TokenClaimsContributor>(departmentContributor())
            val mapper = OidcScopeClaimsMapperImpl(contributors)
            assertEquals(setOf("department"), mapper.contributedScopes())
            assertEquals(setOf("department"), mapper.claimsForScopes(setOf("department")))
            assertTrue("department" in mapper.allStandardClaimKeys())

            val config =
                OAuth2ServerInstanceConfig(
                    issuer = "https://op.example.com",
                    oidc = FeaturePolicy.SUPPORTED,
                    par = FeaturePolicy.DISABLED,
                    dpop = FeaturePolicy.DISABLED,
                    attestation = FeaturePolicy.DISABLED,
                    iae = FeaturePolicy.DISABLED,
                    logout = FeaturePolicy.DISABLED,
                    pkce = FeaturePolicy.REQUIRED,
                    pkceMethodsSupported = setOf("S256"),
                    responseTypesSupported = setOf("code"),
                    subjectTypesSupported = listOf("public"),
                    idTokenSigningAlgValuesSupported = setOf("ES256"),
                    tokenEndpointAuthMethodsSupported = setOf("client_secret_basic", "client_secret_post"),
                    introspectionEndpointAuthMethodsSupported = setOf("client_secret_basic"),
                    revocationEndpointAuthMethodsSupported = setOf("client_secret_basic", "client_secret_post"),
                    scopesSupported = listOf("openid", "profile"),
                )
            val command =
                BuildServerMetadataCommandImpl(
                    execution = ctx.execution,
                    configProvider = TestOAuth2ServersConfigProvider(OAuth2ServersConfig(servers = mapOf("default" to config))),
                    asInstanceIdProvider = fixedAsInstanceIdProvider(),
                    signingIdentifierResolver =
                        fixedSigningIdentifierResolver(
                            ManagedOptsKeyInfo(
                                identifier = KeyInfo<KeyType>(alias = "claims-es256", kid = "claims-es256", signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA256),
                            ),
                        ),
                    grantHandlers = emptyMap(),
                    kmsProviderRegistry = ctx.kmsProviderRegistry,
                    metadataContributors = emptySet(),
                    buildSignedMetadata = StubBuildSignedAuthorizationServerMetadataCommand(ctx.execution),
                    scopeClaimsMapper = mapper,
                )
            val metadata = command.execute(BuildServerMetadataArgs()).value
            assertEquals(listOf("openid", "profile", "department"), metadata.scopesSupported)
            val claimsSupported = assertNotNull(metadata.claimsSupported)
            assertTrue("department" in claimsSupported)
            assertTrue("email" in claimsSupported)
        }

    private fun accessToken(
        token: String,
        scope: String,
    ): AccessTokenData {
        val now = Clock.System.now()
        return AccessTokenData(
            accessToken = token,
            tokenType = "Bearer",
            clientId = "client-1",
            subject = "user-1",
            scope = scope,
            issuer = "https://auth.example.com",
            issuedAt = now,
            expiresAt = now + 10.minutes,
        )
    }

    private fun refreshVerifier(): VerifyRefreshTokenGrantCommand =
        object : VerifyRefreshTokenGrantCommand {
            override val inputTypeToken = typeToken<VerifyRefreshTokenGrantArgs>()
            override val outputTypeToken = typeToken<VerifiedRefreshTokenGrant>()
            override val isEnabled = true

            override suspend fun execute(args: VerifyRefreshTokenGrantArgs): IdkResult<VerifiedRefreshTokenGrant, IdkError> =
                Ok(
                    VerifiedRefreshTokenGrant(
                        subject = "user-1",
                        clientId = "client-1",
                        scope = "openid department",
                        defaultAccessTokenAudience = "resource-server",
                        refreshTokenId = "refresh-1",
                    ),
                )
        }

    private fun capturingAccessTokenCommand(captured: MutableList<CreateAccessTokenArgs>): CreateAccessTokenCommand =
        object : CreateAccessTokenCommand {
            override val inputTypeToken = typeToken<CreateAccessTokenArgs>()
            override val outputTypeToken = typeToken<StringResult>()
            override val isEnabled = true

            override suspend fun execute(args: CreateAccessTokenArgs): IdkResult<StringResult, IdkError> {
                captured += args
                return Ok(StringResult(value = "AT-${captured.size}"))
            }
        }

    private fun unusedRefreshTokenCommand(): CreateRefreshTokenCommand =
        object : CreateRefreshTokenCommand {
            override val inputTypeToken = typeToken<CreateRefreshTokenArgs>()
            override val outputTypeToken = typeToken<StringResult>()
            override val isEnabled = true

            override suspend fun execute(args: CreateRefreshTokenArgs): IdkResult<StringResult, IdkError> = Ok(StringResult(value = "RT"))
        }

    private fun idTokenCommand(): CreateIdTokenCommand =
        object : CreateIdTokenCommand {
            override val inputTypeToken = typeToken<CreateIdTokenArgs>()
            override val outputTypeToken = typeToken<StringResult>()
            override val isEnabled = true

            override suspend fun execute(args: CreateIdTokenArgs): IdkResult<StringResult, IdkError> = Ok(StringResult(value = "IDT"))
        }

    private fun tokenResponseCommand(): CreateTokenResponseCommand =
        object : CreateTokenResponseCommand {
            override val inputTypeToken = typeToken<CreateTokenResponseArgs>()
            override val outputTypeToken = typeToken<TokenResponse>()
            override val isEnabled = true

            override suspend fun execute(args: CreateTokenResponseArgs): IdkResult<TokenResponse, IdkError> =
                Ok(TokenResponse(accessToken = args.accessToken, tokenType = args.tokenType, refreshToken = args.refreshToken, scope = args.scope))
        }

    private fun refreshGrantContext(): GrantContext {
        val tokenRequest =
            TokenRequestData(
                grantType = GrantType.REFRESH_TOKEN,
                clientId = "client-1",
                clientAuthentication = ClientAuthenticationConfig.None(clientId = "client-1"),
                grantParameters = GrantParameters.RefreshToken(refreshToken = "refresh-1"),
                httpUrl = "https://as.example.com/token",
            )
        return GrantContext(
            tokenRequest = tokenRequest,
            tenantId = "tenant-test",
            resolvedClientId = "client-1",
            proofJkt = null,
            certThumbprintS256 = null,
            applied =
                HandleTokenRequestArgs(
                    requestBody = mapOf("grant_type" to listOf("refresh_token"), "refresh_token" to listOf("refresh-1")),
                    requestHeaders = emptyMap(),
                    httpUrl = "https://as.example.com/token",
                ),
            serverConfig = OAuth2ServerInstanceConfig(issuer = "https://as.example.com", refreshTokenRotation = false),
        )
    }
}
