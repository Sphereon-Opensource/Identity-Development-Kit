/*
 * Copyright 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0.
 */

package com.sphereon.oauth2.server.authorization.impl.http.command.federation

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.core.api.http.GenericHttpResponse
import com.sphereon.core.defaults.context.DefaultResolvedTenantIdProvider
import com.sphereon.core.defaults.http.NoOpRoutableSlugLookup
import com.sphereon.core.defaults.random.defaultSecureRandom
import com.sphereon.oauth2.common.config.DefaultOAuth2ServerInstanceIdProvider
import com.sphereon.oauth2.common.config.DefaultOAuth2ServerInstanceResolver
import com.sphereon.oauth2.common.config.OAuth2ServerInstanceConfig
import com.sphereon.oauth2.common.config.OAuth2ServersConfig
import com.sphereon.oauth2.common.jarm.CreateJarmResponseArgs
import com.sphereon.oauth2.common.jarm.CreateJarmResponseCommand
import com.sphereon.oauth2.common.jarm.CreateJarmResponseResult
import com.sphereon.oauth2.common.model.OAuth2ResponseMode
import com.sphereon.oauth2.server.authorization.command.federation.AuthorizationUrl
import com.sphereon.oauth2.server.authorization.command.federation.InitiateProviderAuthenticationArgs
import com.sphereon.oauth2.server.authorization.command.federation.InitiateProviderAuthenticationCommand
import com.sphereon.oauth2.server.authorization.impl.command.authorization.CreateAuthorizationErrorResponseCommandImpl
import com.sphereon.oauth2.server.authorization.impl.http.OAuth2FederationHttpAdapter
import com.sphereon.oauth2.server.authorization.impl.http.TestHttpAdapterRoute
import com.sphereon.oauth2.server.authorization.impl.http.TestHttpEndpointCommandRegistry
import com.sphereon.oauth2.server.authorization.impl.http.command.TestOAuth2ServersConfigProvider
import com.sphereon.oauth2.server.authorization.impl.http.command.TestSessionExecution
import com.sphereon.oauth2.server.authorization.impl.http.dispatchForTest
import com.sphereon.oauth2.server.authorization.impl.storage.memory.InMemoryClientRegistryImpl
import com.sphereon.oauth2.server.authorization.impl.storage.memory.InMemoryOAuth2BackingStorageImpl
import com.sphereon.oauth2.server.authorization.model.AuthorizationSession
import com.sphereon.oauth2.server.authorization.provider.AuthenticationError
import com.sphereon.oauth2.server.authorization.routing.AuthenticationRoute
import com.sphereon.oauth2.server.authorization.routing.AuthenticationRouteBinding
import com.sphereon.oauth2.server.authorization.routing.AuthenticationRouteDecision
import com.sphereon.oauth2.server.authorization.routing.AuthenticationRoutePlanner
import com.sphereon.oauth2.server.authorization.routing.AuthenticationRouteRequest
import com.sphereon.oauth2.server.authorization.signing.AsServerSigningIdentifierResolver
import com.sphereon.oauth2.server.authorization.signing.AsSigningRequirement
import com.sphereon.oauth2.server.authorization.signing.AsSigningSelection
import com.sphereon.oauth2.server.authorization.signing.CapturedAsServerConfig
import com.sphereon.oauth2.server.authorization.storage.PendingAuthorizationSessionStore
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes

/**
 * Drives `GET /federation/authorize` and `GET /reconciliation/authorize` through the federation HTTP adapter, with the
 * real authorization error response command, when the upstream sign-in cannot be started. The authorization must end
 * at the client's registered redirect URI with `error`, `error_description` and the client's `state`
 * (RFC 6749 section 4.1.2.1), never at the identity provider and never as a bare JSON error.
 */
class FederatedAuthorizeErrorRedirectTest {
    @Test
    fun federationAuthorizeRedirectsAnUnmetAssuranceDemandToTheClient() =
        runTest {
            val response =
                dispatchForTest(
                    listOf(federationRoute(FailingInitiateCommand(unmetAssurance()))),
                    federationAuthorize(),
                )

            assertClientErrorRedirect(response, "unmet_authentication_requirements")
            assertEquals(UNMET_DESCRIPTION, queryParameters(response.location())["error_description"])
        }

    @Test
    fun federationAuthorizeRedirectsAnyOtherSignInFailureAsServerError() =
        runTest {
            val response =
                dispatchForTest(
                    listOf(federationRoute(FailingInitiateCommand(AuthenticationError.Generic(description = "upstream metadata fetch failed")))),
                    federationAuthorize(),
                )

            assertClientErrorRedirect(response, "server_error")
            val description = queryParameters(response.location())["error_description"]
            assertNotNull(description)
            assertFalse(description.contains("metadata"), "The client must not see internal failure detail: $description")
        }

    @Test
    fun reconciliationAuthorizeRedirectsAnUnmetAssuranceDemandToTheClient() =
        runTest {
            val response =
                dispatchForTest(
                    listOf(federationRoute(FailingInitiateCommand(unmetAssurance()))),
                    GenericHttpRequest(
                        method = "GET",
                        path = "/reconciliation/authorize",
                        headers = REQUEST_HEADERS,
                        queryParameters =
                            mapOf(
                                "provider" to BINDING_ID,
                                "session_id" to PENDING_SESSION_ID,
                                "oid4vp_session" to "oid4vp-session-1",
                            ),
                    ),
                )

            assertClientErrorRedirect(response, "unmet_authentication_requirements")
        }

    @Test
    fun theTransactionAssuranceDemandReachesTheUpstreamSignIn() =
        runTest {
            val initiate = FailingInitiateCommand(unmetAssurance())
            dispatchForTest(listOf(federationRoute(initiate)), federationAuthorize())

            assertEquals(TRANSACTION_ACR_VALUES, initiate.lastArgs?.acrValues)
        }

    private fun assertClientErrorRedirect(
        response: GenericHttpResponse,
        expectedError: String,
    ) {
        assertEquals(302, response.statusCode, "Expected a redirect, got ${response.statusCode}: ${response.body}")
        val location = response.location()
        assertTrue(location.startsWith("$CLIENT_REDIRECT_URI?"), "The error must go to the client's redirect URI: $location")
        val parameters = queryParameters(location)
        assertEquals(expectedError, parameters["error"])
        assertEquals(CLIENT_STATE, parameters["state"])
        assertEquals("no-store", response.headers["Cache-Control"])
    }

    private fun federationAuthorize(): GenericHttpRequest =
        GenericHttpRequest(
            method = "GET",
            path = "/federation/authorize",
            headers = REQUEST_HEADERS,
            queryParameters = mapOf("provider" to BINDING_ID, "session_id" to PENDING_SESSION_ID),
        )

    private fun federationRoute(initiate: InitiateProviderAuthenticationCommand): TestHttpAdapterRoute {
        val execution = TestSessionExecution()
        val configProvider =
            TestOAuth2ServersConfigProvider(
                OAuth2ServersConfig(servers = mapOf("default" to OAuth2ServerInstanceConfig(issuer = ISSUER))),
            )
        // The adapter publishes the resolved server id here; the error response command reads it back
        val asInstanceIdProvider = DefaultOAuth2ServerInstanceIdProvider()
        val errorResponse =
            CreateAuthorizationErrorResponseCommandImpl(
                execution = execution,
                configProvider = configProvider,
                asInstanceIdProvider = asInstanceIdProvider,
                clientRegistry = InMemoryClientRegistryImpl(InMemoryOAuth2BackingStorageImpl()),
                createJarmResponse = UnusedJarmResponseCommand,
                signingIdentifierResolver = UnusedSigningIdentifierResolver,
            )
        val registry =
            TestHttpEndpointCommandRegistry(
                FederationAuthorizeHttpEndpointCommandImpl(
                    execution = execution,
                    initiateProviderAuthenticationCommand = initiate,
                    configProvider = configProvider,
                    baseUrlResolver = DefaultFederationBaseUrlResolver(),
                    pendingAuthorizationSessionStore = PendingStore,
                    authenticationRoutePlanner = AllowingAuthenticationRoutePlanner,
                    createAuthorizationErrorResponseCommand = errorResponse,
                ),
                ReconciliationAuthorizeHttpEndpointCommandImpl(
                    execution = execution,
                    initiateProviderAuthenticationCommand = initiate,
                    secureRandom = defaultSecureRandom(),
                    configProvider = configProvider,
                    baseUrlResolver = DefaultFederationBaseUrlResolver(),
                    pendingAuthorizationSessionStore = PendingStore,
                    authenticationRoutePlanner = AllowingAuthenticationRoutePlanner,
                    createAuthorizationErrorResponseCommand = errorResponse,
                ),
            )
        val adapter =
            OAuth2FederationHttpAdapter(
                execution = execution,
                endpointCommandRegistry = registry,
                asInstanceResolver = DefaultOAuth2ServerInstanceResolver(configProvider),
                asInstanceIdProvider = asInstanceIdProvider,
                slugLookup = NoOpRoutableSlugLookup(),
                tenantIdProvider = DefaultResolvedTenantIdProvider(),
            )
        return TestHttpAdapterRoute(adapter, registry)
    }

    private fun unmetAssurance(): AuthenticationError =
        AuthenticationError.UnmetAuthenticationRequirements(
            requestedAcrValues = TRANSACTION_ACR_VALUES,
            description = UNMET_DESCRIPTION,
        )

    private fun GenericHttpResponse.location(): String = assertNotNull(headers["Location"], "Redirect has no Location header")

    private fun queryParameters(location: String): Map<String, String> =
        location
            .substringAfter('?', "")
            .substringBefore('#')
            .split('&')
            .filter(String::isNotEmpty)
            .associate { pair -> percentDecode(pair.substringBefore('=')) to percentDecode(pair.substringAfter('=', "")) }

    private fun percentDecode(value: String): String {
        val bytes = mutableListOf<Byte>()
        var i = 0
        while (i < value.length) {
            val ch = value[i]
            when {
                ch == '%' && i + 2 < value.length -> {
                    bytes.add(value.substring(i + 1, i + 3).toInt(16).toByte())
                    i += 3
                }
                ch == '+' -> {
                    bytes.add(' '.code.toByte())
                    i++
                }
                else -> {
                    ch.toString().encodeToByteArray().forEach(bytes::add)
                    i++
                }
            }
        }
        return bytes.toByteArray().decodeToString()
    }

    private class FailingInitiateCommand(
        private val failure: AuthenticationError,
    ) : InitiateProviderAuthenticationCommand {
        var lastArgs: InitiateProviderAuthenticationArgs? = null
        override val commandId: String get() = InitiateProviderAuthenticationCommand.COMMAND_ID
        override val inputTypeToken get() = typeToken<InitiateProviderAuthenticationArgs>()
        override val outputTypeToken get() = typeToken<AuthorizationUrl>()
        override val isEnabled: Boolean = true

        override suspend fun supports(args: Any): Boolean = args is InitiateProviderAuthenticationArgs

        override suspend fun execute(args: InitiateProviderAuthenticationArgs): IdkResult<AuthorizationUrl, AuthenticationError> {
            lastArgs = args
            return Err(failure)
        }
    }

    private object UnusedJarmResponseCommand : CreateJarmResponseCommand {
        override val inputTypeToken get() = typeToken<CreateJarmResponseArgs>()
        override val outputTypeToken get() = typeToken<CreateJarmResponseResult>()
        override val isEnabled: Boolean = true

        override suspend fun supports(args: Any): Boolean = args is CreateJarmResponseArgs

        override suspend fun execute(args: CreateJarmResponseArgs): IdkResult<CreateJarmResponseResult, IdkError> =
            error("A query mode error response must not be packaged as JARM")
    }

    private object UnusedSigningIdentifierResolver : AsServerSigningIdentifierResolver {
        override suspend fun selectSigning(
            captured: CapturedAsServerConfig,
            requirement: AsSigningRequirement,
            requestedAlgorithm: String?,
        ): AsSigningSelection = error("A query mode error response is not signed")
    }

    private object PendingStore : PendingAuthorizationSessionStore {
        override suspend fun create(session: AuthorizationSession): IdkResult<AuthorizationSession, IdkError> = Ok(session)

        override suspend fun findById(sessionId: String): IdkResult<AuthorizationSession?, IdkError> =
            Ok(
                if (sessionId == PENDING_SESSION_ID) {
                    AuthorizationSession(
                        sessionId = sessionId,
                        clientId = CLIENT_ID,
                        applicationId = APPLICATION_ID,
                        responseType = "code",
                        redirectUri = CLIENT_REDIRECT_URI,
                        state = CLIENT_STATE,
                        responseMode = OAuth2ResponseMode.QUERY,
                        acrValues = TRANSACTION_ACR_VALUES,
                        createdAt = Clock.System.now(),
                        expiresAt = Clock.System.now() + 10.minutes,
                        authenticationRoute =
                            AuthenticationRouteDecision(
                                route = AuthenticationRoute.CHOOSER,
                                hostedAuthorizationServerId = HOSTED_AS_ID,
                                hostedAuthorizationServerRevision = 1,
                                localLoginAllowed = true,
                                eligibleBindings =
                                    listOf(
                                        AuthenticationRouteBinding(
                                            bindingId = BINDING_ID,
                                            upstreamResourceId = UPSTREAM_RESOURCE_ID,
                                            displayName = "Federated fixture",
                                            upstreamIssuer = "https://idp.example",
                                            bindingRevision = 1,
                                            upstreamResourceRevision = 1,
                                            claimsMapping = emptyMap(),
                                        ),
                                    ),
                            ),
                    )
                } else {
                    null
                },
            )

        override suspend fun remove(sessionId: String): IdkResult<Unit, IdkError> = Ok(Unit)
    }

    private object AllowingAuthenticationRoutePlanner : AuthenticationRoutePlanner {
        override suspend fun decide(request: AuthenticationRouteRequest): IdkResult<AuthenticationRouteDecision, IdkError> =
            error("Route planning is not used by the federation HTTP endpoints")

        override suspend fun revalidate(
            decision: AuthenticationRouteDecision,
            selectedBindingId: String,
        ): IdkResult<Unit, IdkError> = Ok(Unit)
    }

    companion object {
        private const val ISSUER = "https://sts.example"
        private val REQUEST_HEADERS = mapOf("host" to "sts.example", "x-forwarded-proto" to "https")
        private const val CLIENT_ID = "rp-client"
        private const val CLIENT_REDIRECT_URI = "https://rp.example/callback"
        private const val CLIENT_STATE = "client-state-42"
        private const val PENDING_SESSION_ID = "pending-123"
        private const val UNMET_DESCRIPTION = "The identity provider cannot be asked for the requested authentication"
        private val TRANSACTION_ACR_VALUES = listOf("urn:example:acr:high")
        private const val HOSTED_AS_ID = "00000000-0000-4000-8000-000000000001"
        private const val BINDING_ID = "00000000-0000-4000-8000-000000000002"
        private const val UPSTREAM_RESOURCE_ID = "00000000-0000-4000-8000-000000000003"
        private const val APPLICATION_ID = "00000000-0000-4000-8000-000000000004"
    }
}
