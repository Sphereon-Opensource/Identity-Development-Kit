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

package com.sphereon.identity.idv.oidc

import com.sphereon.attribute.flow.AttributeBag
import com.sphereon.attribute.flow.AttributeBinding
import com.sphereon.attribute.flow.AttributePath
import com.sphereon.attribute.flow.AttributeTarget
import com.sphereon.attribute.flow.ContextAttribute
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.core.api.session.asCoreApiServiceGraph
import com.sphereon.core.defaults.app.DefaultRootScopeProvider
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.jose.JwkSet
import com.sphereon.crypto.core.kms.KeyManagerService
import com.sphereon.crypto.core.kms.asKeyManagerServiceGraph
import com.sphereon.crypto.jose.jws.JwtService
import com.sphereon.crypto.jose.jws.JwtServiceImpl
import com.sphereon.crypto.jose.jws.command.CreateJwsArgs
import com.sphereon.crypto.kms.provider.software.SoftwareKmsProviderConfig
import com.sphereon.crypto.kms.provider.software.SoftwareKmsProviderFactoryImpl
import com.sphereon.crypto.resolution.IdentifierContext
import com.sphereon.crypto.resolution.managed.ManagedOptsKeyInfo
import com.sphereon.data.store.party.model.IdentifierType
import com.sphereon.di.app.AbstractAppGraph
import com.sphereon.di.app.RootScopeProvider
import com.sphereon.di.context.PrincipalType
import com.sphereon.di.context.SecuredTenantContextDetails
import com.sphereon.di.context.TenantContextData
import com.sphereon.di.context.UserContext
import com.sphereon.di.session.SessionContext
import com.sphereon.identity.idv.model.AttributeMapping
import com.sphereon.identity.idv.model.AuthAssuranceLevel
import com.sphereon.identity.idv.model.AuthMethodReference
import com.sphereon.identity.idv.model.CallbackComplete
import com.sphereon.identity.idv.model.CallbackFailed
import com.sphereon.identity.idv.model.CallbackWork
import com.sphereon.identity.idv.model.DispatchWork
import com.sphereon.identity.idv.model.EidasAssuranceLevel
import com.sphereon.identity.idv.model.IdvAssuranceProfile
import com.sphereon.identity.idv.model.IdvDisplay
import com.sphereon.identity.idv.model.IdvExecutionId
import com.sphereon.identity.idv.model.IdvMethodId
import com.sphereon.identity.idv.model.IdvNodeId
import com.sphereon.identity.idv.model.IdvOutputProfile
import com.sphereon.identity.idv.model.OidcMethodDefinition
import com.sphereon.identity.idv.model.PendingDispatch
import com.sphereon.identity.idv.model.RedirectAction
import com.sphereon.oauth2.client.command.CreatePkceArgs
import com.sphereon.oauth2.client.command.CreatePkceCommand
import com.sphereon.oauth2.client.command.ExchangeTokenArgs
import com.sphereon.oauth2.client.command.ExchangeTokenCommand
import com.sphereon.oauth2.client.command.FetchAuthorizationServerMetadataCommand
import com.sphereon.oauth2.client.command.FetchServerMetadataArgs
import com.sphereon.oauth2.client.command.FetchUserInfoArgs
import com.sphereon.oauth2.client.command.FetchUserInfoCommand
import com.sphereon.oauth2.client.command.FetchUserInfoResult
import com.sphereon.oauth2.client.metadata.IssuerJwksResolver
import com.sphereon.oauth2.client.model.PkceData
import com.sphereon.oauth2.common.command.ValidateIdTokenCommandImpl
import com.sphereon.oauth2.common.error.Oauth2Error
import com.sphereon.oauth2.common.model.AuthorizationServerMetadata
import com.sphereon.oauth2.common.model.TokenResponse
import dev.whyoleg.cryptography.CryptographyProvider
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.DependencyGraph
import dev.zacsweers.metro.Named
import dev.zacsweers.metro.Provides
import dev.zacsweers.metro.createGraphFactory
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Clock

@DependencyGraph(AppScope::class)
abstract class OidcDriverTestAppGraph : AbstractAppGraph() {
    @DependencyGraph.Factory
    fun interface Factory {
        fun create(
            @Provides application: Any,
            @Provides @Named("appId") appId: String,
            @Provides @Named("profile") profile: String,
            @Provides @Named("version") version: String,
            @Provides rootScopeProvider: RootScopeProvider,
        ): OidcDriverTestAppGraph
    }
}

/**
 * The OIDC driver against the real ID token validator with tokens signed by a software KMS key. The
 * provider's network endpoints (discovery, token, JWKS, userinfo) are replaced by local fakes.
 */
class OidcMethodDriverTest {
    private val app =
        createGraphFactory<OidcDriverTestAppGraph.Factory>()
            .create(this, "oidc-driver-test", "test", "test", DefaultRootScopeProvider())
            .also { it.initRootScopeProvider() }
    private val session =
        app.userContextManager
            .getAnonymous()
            .sessionContextManager
            .createOrGetFromId("oidc-driver-test", principalType = PrincipalType.USER)
    private val execution: SessionExecution = session.asCoreApiServiceGraph().serviceExecution
    private lateinit var keyManager: KeyManagerService
    private lateinit var jwtService: JwtService
    private lateinit var signer: ManagedOptsKeyInfo
    private lateinit var jwks: JwkSet

    private val metadata =
        AuthorizationServerMetadata(
            issuer = ISSUER,
            tokenEndpoint = "$ISSUER/token",
            authorizationEndpoint = "$ISSUER/authorize",
            jwksUri = "$ISSUER/jwks",
        )

    private val definition =
        OidcMethodDefinition(
            id = IdvMethodId("oidc-acme"),
            tenantId = TENANT,
            display = IdvDisplay(name = "Acme ID"),
            assurance = IdvAssuranceProfile(maxAssurance = EidasAssuranceLevel.SUBSTANTIAL, maxAal = AuthAssuranceLevel.AAL2, amrCapabilities = emptySet()),
            output = IdvOutputProfile(emptySet(), emptySet()),
            discoveryUrl = "$ISSUER/.well-known/openid-configuration",
            clientId = CLIENT_ID,
            clientSecretId = "sec_0123456789abcdefghij",
            attributeMappings =
                listOf(
                    AttributeMapping(AttributePath("email"), AttributePath("email"), identifierType = IdentifierType("email"), required = true),
                    AttributeMapping(AttributePath("given_name"), AttributePath("person.given_name")),
                ),
            subjectBinding = AttributeBinding(source = ContextAttribute(AttributePath("sub")), target = AttributeTarget(AttributePath("oidc.subject"))),
        )

    private var idToken: String = ""
    private val stateStore = InMemoryOidcDriverStateStore()

    @BeforeTest
    fun setUp() {
        val provider =
            (app as SoftwareKmsProviderFactoryImpl.Graph)
                .softwareKmsProvider
                .create(SoftwareKmsProviderConfig(id = "oidc-driver-test-kms", cryptographyProvider = CryptographyProvider.Default.name), execution)
        keyManager = session.graph.asKeyManagerServiceGraph().keyManagerService
        keyManager.registerProvider(provider, makeDefaultKms = true)
        jwtService = (session.graph as JwtServiceImpl.Graph).jwtService
    }

    private suspend fun prepareKeys() {
        val pair = keyManager.generateKeyAsync(alg = SignatureAlgorithm.ECDSA_SHA256)
        signer = ManagedOptsKeyInfo(identifier = pair.joseToManagedKeyInfo(KeyVisibility.PRIVATE), context = IdentifierContext(clientId = ISSUER))
        jwks = JwkSet(keys = arrayOf(pair.jose.publicJwk))
    }

    private suspend fun sign(payload: JsonObject): String {
        val signed = jwtService.createJwsCompact(CreateJwsArgs(issuer = signer, payload = payload))
        check(signed.isOk) { "signing failed" }
        return signed.value.jwt
    }

    private fun claims(
        nonce: String,
        audience: String = CLIENT_ID,
        expiresIn: Long = 600,
        amr: List<String>? = listOf("pwd", "otp"),
    ): JsonObject {
        val now = Clock.System.now().epochSeconds
        return buildJsonObject {
            put("iss", ISSUER)
            put("sub", "person-1")
            put("aud", JsonArray(listOf(JsonPrimitive(audience))))
            put("exp", now + expiresIn)
            put("iat", now - 5)
            put("nonce", nonce)
            put("email", "anna@example.com")
            put("given_name", "Anna")
            put("acr", "substantial")
            amr?.let { put("amr", JsonArray(it.map(::JsonPrimitive))) }
        }
    }

    private fun driver(tenant: String = TENANT) =
        OidcMethodDriver(
            sessionContext = sessionFor(tenant),
            opaqueSecretResolver = { Ok("client-secret") },
            createPkceCommand = FakePkce(execution),
            fetchMetadataCommand = FakeMetadata(execution, metadata),
            exchangeTokenCommand = FakeExchange(execution) { idToken },
            fetchUserInfoCommand = FakeUserInfo(execution),
            issuerJwksResolver = FakeJwks { jwks },
            validateIdTokenCommand = ValidateIdTokenCommandImpl(execution, jwtService),
            stateStore = stateStore,
        )

    /** Dispatches and returns the state and nonce the authorization request carried. */
    private suspend fun dispatch(): Pair<String, String> {
        val outcome = driver().dispatch(DispatchWork(EXECUTION, NODE, definition, AttributeBag(), "https://tenant.example/idv/callback"))
        assertTrue(outcome.isOk, "dispatch failed: $outcome")
        val url = assertIs<RedirectAction>(assertIs<PendingDispatch>(outcome.value).action).url
        val query = url.substringAfter('?').split('&').associate { it.substringBefore('=') to it.substringAfter('=') }
        assertEquals(CLIENT_ID, query["client_id"])
        assertEquals("S256", query["code_challenge_method"])
        return query.getValue("state") to query.getValue("nonce")
    }

    private fun callback(data: Map<String, String>) = CallbackWork(EXECUTION, NODE, definition, data)

    @Test
    fun aValidIdTokenCompletesWithTheProviderAmr() =
        runTest {
            prepareKeys()
            val (state, nonce) = dispatch()
            idToken = sign(claims(nonce))

            val outcome = driver().callback(callback(mapOf("state" to state, "code" to "auth-code")))

            val result = assertIs<CallbackComplete>(outcome.value).result
            assertEquals(setOf(AuthMethodReference("pwd"), AuthMethodReference("otp")), result.amr)
            assertEquals(EidasAssuranceLevel.SUBSTANTIAL, result.assurance)
            assertEquals(AuthAssuranceLevel.AAL2, result.aal)
            assertEquals(JsonPrimitive("person-1"), result.attributes[AttributePath("oidc.subject")])
            assertEquals("anna@example.com", result.identifiers.single().value)
            assertEquals(JsonPrimitive("substantial"), result.evidence.metadata["acr"])
        }

    @Test
    fun noAmrFromTheProviderMeansNoAmr() =
        runTest {
            prepareKeys()
            val (state, nonce) = dispatch()
            idToken = sign(claims(nonce, amr = null))

            val result = assertIs<CallbackComplete>(driver().callback(callback(mapOf("state" to state, "code" to "c"))).value).result

            assertTrue(result.amr.isEmpty(), "the driver must not invent amr values: ${result.amr}")
        }

    @Test
    fun aTokenSignedByAnotherKeyFails() =
        runTest {
            prepareKeys()
            val (state, nonce) = dispatch()
            val trusted = jwks
            prepareKeys() // sign with a key the provider's JWKS does not hold
            idToken = sign(claims(nonce))
            jwks = trusted

            assertIs<CallbackFailed>(driver().callback(callback(mapOf("state" to state, "code" to "c"))).value)
        }

    @Test
    fun aWrongNonceFails() =
        runTest {
            prepareKeys()
            val (state, _) = dispatch()
            idToken = sign(claims("another-nonce"))

            assertIs<CallbackFailed>(driver().callback(callback(mapOf("state" to state, "code" to "c"))).value)
        }

    @Test
    fun aWrongAudienceFails() =
        runTest {
            prepareKeys()
            val (state, nonce) = dispatch()
            idToken = sign(claims(nonce, audience = "someone-else"))

            assertIs<CallbackFailed>(driver().callback(callback(mapOf("state" to state, "code" to "c"))).value)
        }

    @Test
    fun anExpiredTokenFails() =
        runTest {
            prepareKeys()
            val (state, nonce) = dispatch()
            idToken = sign(claims(nonce, expiresIn = -3600))

            assertIs<CallbackFailed>(driver().callback(callback(mapOf("state" to state, "code" to "c"))).value)
        }

    @Test
    fun aMissingOrWrongStateFailsAndTheRequestIsUsedOnce() =
        runTest {
            prepareKeys()
            val (state, nonce) = dispatch()
            idToken = sign(claims(nonce))

            assertIs<CallbackFailed>(driver().callback(callback(mapOf("code" to "c"))).value)
            assertIs<CallbackFailed>(driver().callback(callback(mapOf("state" to "forged", "code" to "c"))).value)
            assertIs<CallbackComplete>(driver().callback(callback(mapOf("state" to state, "code" to "c"))).value)
            assertIs<CallbackFailed>(driver().callback(callback(mapOf("state" to state, "code" to "c"))).value)
        }

    @Test
    fun anotherTenantCannotCompleteTheRequest() =
        runTest {
            prepareKeys()
            val (state, nonce) = dispatch()
            idToken = sign(claims(nonce))

            assertIs<CallbackFailed>(driver("other").callback(callback(mapOf("state" to state, "code" to "c"))).value)
        }

    @Test
    fun theIssuerIsTheDiscoveryUrlWithoutTheWellKnownSuffix() {
        assertEquals(ISSUER, OidcMethodDriver.issuerOf("$ISSUER/.well-known/openid-configuration"))
        assertEquals(ISSUER, OidcMethodDriver.issuerOf("$ISSUER/"))
    }

    private class FakePkce(
        execution: SessionExecution,
    ) : TypedServiceCommandAdapter<CreatePkceArgs, PkceData, IdkError>(CreatePkceCommand.COMMAND_ID, execution, typeToken(), typeToken()),
        CreatePkceCommand {
        override suspend fun doExecute(
            args: CreatePkceArgs,
            applyDuring: (CreatePkceArgs) -> CreatePkceArgs,
        ): IdkResult<PkceData, IdkError> = Ok(PkceData(codeVerifier = "v".repeat(43), codeChallenge = "challenge"))
    }

    private class FakeMetadata(
        execution: SessionExecution,
        private val metadata: AuthorizationServerMetadata,
    ) : TypedServiceCommandAdapter<FetchServerMetadataArgs, AuthorizationServerMetadata, IdkError>(
            FetchAuthorizationServerMetadataCommand.COMMAND_ID,
            execution,
            typeToken(),
            typeToken(),
        ),
        FetchAuthorizationServerMetadataCommand {
        override suspend fun doExecute(
            args: FetchServerMetadataArgs,
            applyDuring: (FetchServerMetadataArgs) -> FetchServerMetadataArgs,
        ): IdkResult<AuthorizationServerMetadata, IdkError> = Ok(metadata)
    }

    private class FakeExchange(
        execution: SessionExecution,
        private val idToken: () -> String,
    ) : TypedServiceCommandAdapter<ExchangeTokenArgs, TokenResponse, IdkError>(ExchangeTokenCommand.COMMAND_ID, execution, typeToken(), typeToken()),
        ExchangeTokenCommand {
        override suspend fun doExecute(
            args: ExchangeTokenArgs,
            applyDuring: (ExchangeTokenArgs) -> ExchangeTokenArgs,
        ): IdkResult<TokenResponse, IdkError> {
            check(args.request.clientSecret == "client-secret" && args.request.codeVerifier != null)
            return Ok(TokenResponse(accessToken = "access-token", tokenType = "Bearer", idToken = idToken()))
        }
    }

    private class FakeUserInfo(
        execution: SessionExecution,
    ) : TypedServiceCommandAdapter<FetchUserInfoArgs, FetchUserInfoResult, IdkError>(FetchUserInfoCommand.COMMAND_ID, execution, typeToken(), typeToken()),
        FetchUserInfoCommand {
        override suspend fun doExecute(
            args: FetchUserInfoArgs,
            applyDuring: (FetchUserInfoArgs) -> FetchUserInfoArgs,
        ): IdkResult<FetchUserInfoResult, IdkError> = error("userinfo is not enabled in these tests")
    }

    private class FakeJwks(
        private val keys: () -> JwkSet,
    ) : IssuerJwksResolver {
        override suspend fun resolve(issuer: String): IdkResult<JwkSet, Oauth2Error> = Ok(keys())

        override suspend fun resolve(metadata: AuthorizationServerMetadata): IdkResult<JwkSet, Oauth2Error> = Ok(keys())

        override suspend fun invalidate(issuer: String) {}
    }

    companion object {
        const val TENANT = "acme"
        const val ISSUER = "https://login.example.com"
        const val CLIENT_ID = "acme-client"
        val EXECUTION = IdvExecutionId("exec-1")
        val NODE = IdvNodeId("oidc")

        fun sessionFor(tenantId: String): SessionContext =
            object : SessionContext {
                override val sessionId = "test-session"
                override val context =
                    object : UserContext {
                        override val id = "anonymous:$tenantId"
                        override val tenant = object : TenantContextData { override val tenantId = tenantId }
                        override val principal: Any = "anonymous"
                        override val principalType = PrincipalType.ANONYMOUS
                        override val secureDetails: SecuredTenantContextDetails? = null
                    }
            }
    }
}
