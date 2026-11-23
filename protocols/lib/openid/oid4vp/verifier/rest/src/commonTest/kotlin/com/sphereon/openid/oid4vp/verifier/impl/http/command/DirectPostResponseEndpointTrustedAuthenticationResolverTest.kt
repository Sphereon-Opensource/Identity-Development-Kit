/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.openid.oid4vp.verifier.impl.http.command

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.TypeToken
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.conf.AppConfigService
import com.sphereon.core.api.conf.ConfigLevel
import com.sphereon.core.api.conf.ConfigService
import com.sphereon.core.api.conf.PrincipalConfigService
import com.sphereon.core.api.conf.TenantConfigService
import com.sphereon.core.api.context.ContextConfig
import com.sphereon.core.api.context.IdkScope
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.error.IdkErrorType
import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.core.api.log.AsyncLogService
import com.sphereon.core.api.log.LogMessage
import com.sphereon.core.api.log.LogService
import com.sphereon.core.api.log.LoggerConfig
import com.sphereon.core.api.log.SessionLogManager
import com.sphereon.core.api.log.SessionLogService
import com.sphereon.core.api.session.CommandLifecycleInterceptorChain
import com.sphereon.core.api.session.EmptyInterceptorChain
import com.sphereon.di.context.NoOpSessionContext
import com.sphereon.di.session.SessionContext
import com.sphereon.di.session.SessionContextManager
import com.sphereon.oauth2.common.model.AuthorizationRequest
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import com.sphereon.openid.oid4vp.verifier.DirectPostHandledResponse
import com.sphereon.openid.oid4vp.verifier.HandleDirectPostResponseArgs
import com.sphereon.openid.oid4vp.verifier.HandleDirectPostResponseCommand
import com.sphereon.openid.oid4vp.verifier.TrustedAuthenticationResolution
import com.sphereon.openid.oid4vp.verifier.TrustedAuthenticationPurpose
import com.sphereon.openid.oid4vp.verifier.config.ResponseEncryptionKeyConfig
import com.sphereon.openid.oid4vp.verifier.impl.http.command.DirectPostResponseEndpointCommandImpl
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSession
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSessionCreateArgs
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSessionError
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSessionStatus
import com.sphereon.openid.oid4vp.verifier.spi.VerifierTrustedAuthenticationRequest
import com.sphereon.openid.oid4vp.verifier.spi.VerifierTrustedAuthenticationResolver
import com.sphereon.openid.oid4vp.verifier.store.AuthorizationSessionStore
import com.sphereon.openid.oid4vp.verifier.ParsedAuthorizationResponse
import com.sphereon.openid.oid4vp.verifier.ValidationResult
import com.sphereon.openid.oid4vp.common.store.StoreMetadata
import com.sphereon.openid.oid4vp.common.store.StoredEntry
import com.sphereon.openid.oid4vp.dcql.DcqlQuery
import dev.zacsweers.metro.Provider
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Contract tests for the direct_post trust-resolution seam.
 *
 * The endpoint must obtain trust only from the resolver's authoritative execution/session
 * context, pass the resolved entries unchanged to the service command, and stop before calling
 * that command when the resolver cannot produce a trusted configuration.
 */
class DirectPostResponseEndpointTrustedAuthenticationResolverTest {
    @Test
    fun `resolver receives authoritative tenant and persisted session context and list is forwarded`() =
        runTest {
            val fixture = fixture()
            val received = mutableListOf<VerifierTrustedAuthenticationRequest>()
            val trustedHolder = trustedAuthentication("https://holder.example", TrustedAuthenticationPurpose.HOLDER)
            val trustedIssuer = trustedAuthentication("https://issuer.example", TrustedAuthenticationPurpose.CREDENTIAL_ISSUER)
            val resolver =
                object : VerifierTrustedAuthenticationResolver {
                    override suspend fun resolveTrustedAuthentications(
                        request: VerifierTrustedAuthenticationRequest,
                    ): IdkResult<List<TrustedAuthenticationResolution>, IdkError> {
                        received += request
                        return Ok(listOf(trustedHolder))
                    }

                    override suspend fun resolveTrustedCredentialIssuerAuthentications(
                        request: VerifierTrustedAuthenticationRequest,
                    ): IdkResult<List<TrustedAuthenticationResolution>, IdkError> {
                        received += request
                        return Ok(listOf(trustedIssuer))
                    }
                }

            val result = fixture.endpoint(resolver).execute(request())

            assertTrueOk(result)
            val receivedRequest = received.first()
            assertEquals("tenant-from-session-execution", receivedRequest.tenantId)
            assertEquals("verifier-instance-persisted", receivedRequest.verifierInstanceId)
            assertEquals("verifier-business-id", receivedRequest.verifierId)
            assertEquals("dcql-query-id", receivedRequest.dcqlQueryId)
            assertEquals("template-id", receivedRequest.templateId)
            assertEquals(fixture.session.authorizationRequest, receivedRequest.originalRequest)
            assertEquals(fixture.session.dcqlQuery, receivedRequest.dcqlQuery)
            assertEquals(listOf(receivedRequest, receivedRequest), received)

            assertEquals(1, fixture.handle.invocations)
            assertEquals(listOf(trustedHolder, trustedIssuer), fixture.handle.lastArgs!!.trustedAuthentications)
            // Request transport data cannot override the authenticated execution tenant.
            assertEquals("attacker-supplied-tenant", request().resolvedTenantId)
        }

    @Test
    fun `resolver error fails closed and handler is not called`() =
        runTest {
            val fixture = fixture()
            val resolverError = IdkError.fromString("trusted verifier configuration unavailable", code = "TRUST_CONFIG_UNAVAILABLE")
            val resolver =
                object : VerifierTrustedAuthenticationResolver {
                    override suspend fun resolveTrustedAuthentications(
                        request: VerifierTrustedAuthenticationRequest,
                    ): IdkResult<List<TrustedAuthenticationResolution>, IdkError> =
                        IdkResult.err(resolverError)
                }

            val result = fixture.endpoint(resolver).execute(request())

            assertFalse(result.isOk)
            assertEquals("TRUST_CONFIG_UNAVAILABLE", result.error.code)
            assertEquals(0, fixture.handle.invocations)
        }

    @Test
    fun `holder resolver cannot label its source as credential issuer authentication`() = runTest {
        val fixture = fixture()
        val mislabeled = trustedAuthentication("https://issuer.example", TrustedAuthenticationPurpose.CREDENTIAL_ISSUER)
        val resolver = object : VerifierTrustedAuthenticationResolver {
            override suspend fun resolveTrustedAuthentications(
                request: VerifierTrustedAuthenticationRequest,
            ): IdkResult<List<TrustedAuthenticationResolution>, IdkError> = Ok(listOf(mislabeled))
        }

        val result = fixture.endpoint(resolver).execute(request())

        assertFalse(result.isOk)
        assertEquals("TRUST_AUTHENTICATION_PURPOSE_MISMATCH", result.error.code)
        assertEquals(0, fixture.handle.invocations)
    }

    @Test
    fun `legacy resolver sources are not reused for credential issuer authentication`() = runTest {
        val fixture = fixture()
        val holder = trustedAuthentication("https://shared.example", TrustedAuthenticationPurpose.HOLDER)
        val legacyResolver = object : VerifierTrustedAuthenticationResolver {
            override suspend fun resolveTrustedAuthentications(
                request: VerifierTrustedAuthenticationRequest,
            ): IdkResult<List<TrustedAuthenticationResolution>, IdkError> = Ok(listOf(holder))
        }

        val result = fixture.endpoint(legacyResolver).execute(request())

        assertTrueOk(result)
        assertEquals(listOf(holder), fixture.handle.lastArgs!!.trustedAuthentications)
        assertTrue(fixture.handle.lastArgs!!.trustedAuthentications.none {
            it.purpose == TrustedAuthenticationPurpose.CREDENTIAL_ISSUER
        })
    }

    @Test
    fun `all dcql credentials opting out skips holder resolution and still forwards issuer material`() = runTest {
        val fixture = fixture(session = testSession(requireHolderBinding = false))
        val calls = mutableListOf<String>()
        val trustedIssuer = trustedAuthentication("https://issuer.example", TrustedAuthenticationPurpose.CREDENTIAL_ISSUER)
        val resolver = object : VerifierTrustedAuthenticationResolver {
            override suspend fun resolveTrustedAuthentications(
                request: VerifierTrustedAuthenticationRequest,
            ): IdkResult<List<TrustedAuthenticationResolution>, IdkError> {
                calls += "holder"
                return IdkResult.err(IdkError.fromString("holder trust unavailable", code = "HOLDER_TRUST_UNAVAILABLE"))
            }

            override suspend fun resolveTrustedCredentialIssuerAuthentications(
                request: VerifierTrustedAuthenticationRequest,
            ): IdkResult<List<TrustedAuthenticationResolution>, IdkError> {
                calls += "issuer"
                return Ok(listOf(trustedIssuer))
            }
        }

        val result = fixture.endpoint(resolver).execute(request())

        assertTrueOk(result)
        assertEquals(listOf("issuer"), calls)
        assertEquals(listOf(trustedIssuer), fixture.handle.lastArgs!!.trustedAuthentications)
    }

    @Test
    fun `any credential requiring holder binding keeps holder resolution fail closed`() = runTest {
        val fixture = fixture(session = testSession(requireHolderBinding = true))
        var issuerResolverCalled = false
        val resolverError = IdkError.fromString("holder trust unavailable", code = "HOLDER_TRUST_UNAVAILABLE")
        val resolver = object : VerifierTrustedAuthenticationResolver {
            override suspend fun resolveTrustedAuthentications(
                request: VerifierTrustedAuthenticationRequest,
            ): IdkResult<List<TrustedAuthenticationResolution>, IdkError> = IdkResult.err(resolverError)

            override suspend fun resolveTrustedCredentialIssuerAuthentications(
                request: VerifierTrustedAuthenticationRequest,
            ): IdkResult<List<TrustedAuthenticationResolution>, IdkError> {
                issuerResolverCalled = true
                return Ok(emptyList())
            }
        }

        val result = fixture.endpoint(resolver).execute(request())

        assertFalse(result.isOk)
        assertEquals("HOLDER_TRUST_UNAVAILABLE", result.error.code)
        assertFalse(issuerResolverCalled)
        assertEquals(0, fixture.handle.invocations)
    }

    @Test
    fun `key bound sd-jwt and mdoc credentials do not resolve holder material and still forward issuer material`() = runTest {
        listOf(
            "dc+sd-jwt" to """{"vct_values":["https://credentials.example/identity"]}""",
            "vc+sd-jwt" to """{"vct_values":["https://credentials.example/identity"]}""",
            "mso_mdoc" to """{"doctype_value":"org.iso.18013.5.1.mDL"}""",
        ).forEach { (format, meta) ->
            val fixture = fixture(session = testSession(format = format, meta = meta, requireHolderBinding = true))
            val calls = mutableListOf<String>()
            val trustedIssuer = trustedAuthentication("https://issuer.example", TrustedAuthenticationPurpose.CREDENTIAL_ISSUER)
            val resolver = object : VerifierTrustedAuthenticationResolver {
                override suspend fun resolveTrustedAuthentications(
                    request: VerifierTrustedAuthenticationRequest,
                ): IdkResult<List<TrustedAuthenticationResolution>, IdkError> {
                    calls += "holder"
                    return IdkResult.err(IdkError.fromString("no holder attachment", code = "HOLDER_TRUST_NOT_FOUND"))
                }

                override suspend fun resolveTrustedCredentialIssuerAuthentications(
                    request: VerifierTrustedAuthenticationRequest,
                ): IdkResult<List<TrustedAuthenticationResolution>, IdkError> {
                    calls += "issuer"
                    return Ok(listOf(trustedIssuer))
                }
            }

            val result = fixture.endpoint(resolver).execute(request())

            assertTrueOk(result)
            assertEquals(listOf("issuer"), calls, "format $format")
            assertEquals(listOf(trustedIssuer), fixture.handle.lastArgs!!.trustedAuthentications, "format $format")
        }
    }

    @Test
    fun `a jwt presentation alongside a key bound sd-jwt credential still requires holder material`() = runTest {
        val fixture = fixture(session = testSession(withSdJwtCredential = true))
        val resolver = object : VerifierTrustedAuthenticationResolver {
            override suspend fun resolveTrustedAuthentications(
                request: VerifierTrustedAuthenticationRequest,
            ): IdkResult<List<TrustedAuthenticationResolution>, IdkError> =
                IdkResult.err(IdkError.fromString("no holder attachment", code = "HOLDER_TRUST_NOT_FOUND"))
        }

        val result = fixture.endpoint(resolver).execute(request())

        assertFalse(result.isOk)
        assertEquals("HOLDER_TRUST_NOT_FOUND", result.error.code)
        assertEquals(0, fixture.handle.invocations)
    }

    @Test
    fun `unrecognised credential format keeps holder resolution fail closed`() = runTest {
        val fixture = fixture(session = testSession(format = "x_custom_format", meta = "{}"))
        val resolver = object : VerifierTrustedAuthenticationResolver {
            override suspend fun resolveTrustedAuthentications(
                request: VerifierTrustedAuthenticationRequest,
            ): IdkResult<List<TrustedAuthenticationResolution>, IdkError> =
                IdkResult.err(IdkError.fromString("no holder attachment", code = "HOLDER_TRUST_NOT_FOUND"))
        }

        val result = fixture.endpoint(resolver).execute(request())

        assertFalse(result.isOk)
        assertEquals("HOLDER_TRUST_NOT_FOUND", result.error.code)
        assertEquals(0, fixture.handle.invocations)
    }

    @Test
    fun refusalDiagnosticPreservesOriginalErrorAndNeverLogsItsSensitiveMessage() = runTest {
        val messages = mutableListOf<String>()
        val fixture = fixture(messages = messages)
        val failure = IdkError.fromString("private-vp-token-private-jwk-private-anchor", code = "TRUST_MATERIAL_REFUSED")
        val resolver = object : VerifierTrustedAuthenticationResolver {
            override suspend fun resolveTrustedAuthentications(request: VerifierTrustedAuthenticationRequest): IdkResult<List<TrustedAuthenticationResolution>, IdkError> =
                IdkResult.err(failure)
        }
        val result = fixture.endpoint(resolver).execute(request())
        kotlin.test.assertSame(failure, result.error)
        assertEquals(0, fixture.handle.invocations)
        val diagnostic = messages.single { it.startsWith("OID4VP_DIRECT_POST_REFUSED") }
        assertEquals("OID4VP_DIRECT_POST_REFUSED stage=endpoint code=TRUST_MATERIAL_REFUSED", diagnostic)
        assertFalse(messages.any { "private-" in it })
    }

    @Test
    fun cancellationRemainsCancellationAndEmitsNoRefusalDiagnostic() = runTest {
        val messages = mutableListOf<String>()
        val fixture = fixture(messages = messages)
        val resolver = object : VerifierTrustedAuthenticationResolver {
            override suspend fun resolveTrustedAuthentications(request: VerifierTrustedAuthenticationRequest): IdkResult<List<TrustedAuthenticationResolution>, IdkError> =
                throw kotlinx.coroutines.CancellationException("cancelled")
        }
        kotlin.test.assertFailsWith<kotlinx.coroutines.CancellationException> { fixture.endpoint(resolver).execute(request()) }
        assertEquals(0, fixture.handle.invocations)
        assertFalse(messages.any { it.startsWith("OID4VP_DIRECT_POST_REFUSED") })
    }

    @Test
    fun walletErrorResponseSkipsTrustResolutionAndAnswersSuccessWithTheSessionRedirect() = runTest {
        val fixture = fixture(session = testSession().copy(directPostResponseRedirectUri = "https://verifier.example/callback"))

        val result = fixture.endpoint(untouchedResolver()).execute(errorRequest(state = REQUEST_STATE))

        assertTrueOk(result)
        assertEquals(200, result.value.statusCode)
        val body = Json.parseToJsonElement(result.value.body.orEmpty()) as JsonObject
        assertEquals("https://verifier.example/callback", (body["redirect_uri"] as kotlinx.serialization.json.JsonPrimitive).content)
        assertEquals(1, fixture.handle.invocations)
        val forwarded = fixture.handle.lastArgs!!
        assertEquals("access_denied", forwarded.responseParams["error"])
        assertEquals(REQUEST_STATE, forwarded.responseParams["state"])
        assertEquals("session-correlation", forwarded.sessionCorrelationId)
        assertEquals(fixture.session.authorizationRequest, forwarded.originalRequest)
        assertTrue(forwarded.trustedAuthentications.isEmpty())
        assertEquals(null, forwarded.jarmDecryptionKey)
    }

    @Test
    fun walletErrorResponseWithoutConfiguredRedirectAnswersAnEmptySuccessBody() = runTest {
        val fixture = fixture()
        val result = fixture.endpoint(untouchedResolver()).execute(errorRequest(state = REQUEST_STATE))

        assertTrueOk(result)
        assertEquals(200, result.value.statusCode)
        assertEquals("{}", result.value.body)
    }

    @Test
    fun aResponseWithTheRequestsStateIsMatchedToItsSession() = runTest {
        val fixture = fixture()
        val result = fixture.endpoint(untouchedResolver()).execute(errorRequest(state = REQUEST_STATE))

        assertTrueOk(result)
        assertEquals(1, fixture.handle.invocations)
        assertEquals("session-correlation", fixture.handle.lastArgs?.sessionCorrelationId)
    }

    @Test
    fun aResponseThatNamesTheCorrelationIdAsStateIsRefused() = runTest {
        // The correlation id travels in the request link; holding the link must not let anyone answer for the wallet.
        for (request in listOf(errorRequest(state = "session-correlation"), request(state = "session-correlation"))) {
            val fixture = fixture()
            val result = fixture.endpoint(untouchedResolver()).execute(request)

            assertFalse(result.isOk)
            assertEquals(IdkError.NOT_FOUND_ERROR(message = "probe").code, result.error.code)
            assertEquals(0, fixture.handle.invocations, "no response is handled for a state the request never carried")
        }
    }

    @Test
    fun walletErrorResponseForAnUnknownStateIsRefusedAsNotFound() = runTest {
        val messages = mutableListOf<String>()
        val fixture = fixture(messages = messages)
        val result = fixture.endpoint(untouchedResolver()).execute(errorRequest(state = "unknown-state"))

        assertFalse(result.isOk)
        assertEquals(IdkError.NOT_FOUND_ERROR(message = "probe").code, result.error.code)
        assertEquals(0, fixture.handle.invocations)
        assertTrue(messages.any { it.startsWith("OID4VP_DIRECT_POST_REFUSED") })
    }

    /** A resolver an error response must never consult: it presents nothing and needs no trust material. */
    private fun untouchedResolver(): VerifierTrustedAuthenticationResolver =
        object : VerifierTrustedAuthenticationResolver {
            override suspend fun resolveTrustedAuthentications(request: VerifierTrustedAuthenticationRequest): IdkResult<List<TrustedAuthenticationResolution>, IdkError> =
                error("holder trust resolved for an error response")

            override suspend fun resolveTrustedCredentialIssuerAuthentications(request: VerifierTrustedAuthenticationRequest): IdkResult<List<TrustedAuthenticationResolution>, IdkError> =
                error("issuer trust resolved for an error response")
        }

    private companion object {
        /** The request's own random state, which differs from the session's correlation id. */
        const val REQUEST_STATE: String = "q7Vb3mXcR0pKzT9wYhN2sLdA6fJ8uEiG1oWnBvCxZkM"
    }

    private fun errorRequest(state: String): GenericHttpRequest =
        GenericHttpRequest.withTextBody(
            method = "POST",
            path = "/auth/response",
            body = "error=access_denied&error_description=The+holder+declined&state=$state",
            headers = mapOf("Content-Type" to "application/x-www-form-urlencoded"),
        )

    private fun fixture(session: AuthorizationSession = testSession(), messages: MutableList<String>? = null): Fixture {
        return Fixture(
            session = session,
            execution = TestSessionExecution(messages),
            handle = CapturingHandleDirectPostResponseCommand(),
            store = SingleSessionStore(session),
        )
    }

    private fun request(state: String = REQUEST_STATE): GenericHttpRequest =
        GenericHttpRequest.withTextBody(
            method = "POST",
            path = "/auth/response",
            body = "state=$state&vp_token=opaque-vp-token",
            headers = mapOf("Content-Type" to "application/x-www-form-urlencoded"),
        ).copy(resolvedTenantId = "attacker-supplied-tenant")

    private fun trustedAuthentication(controller: String, purpose: TrustedAuthenticationPurpose): TrustedAuthenticationResolution =
        TrustedAuthenticationResolution(
            controller = controller,
            trustedJwks =
                Json.parseToJsonElement(
                    """{"keys":[{"kty":"EC","crv":"P-256","x":"WbbFpp0eS8_rJlvpuX_qEyU1J2PNmXYnqPCBJTqqiBA","y":"F8kbfVPRQc5M9kJA1fy3c_0Q6vCqHy1X7CZQC6XQy9I","kid":"holder-key"}]}""",
                ) as JsonObject,
            purpose = purpose,
        )

    private fun testSession(
        requireHolderBinding: Boolean = true,
        format: String = "jwt_vc_json",
        meta: String = """{"type_values":[["VerifiableCredential"]]}""",
        withSdJwtCredential: Boolean = false,
    ): AuthorizationSession {
        val credentials =
            buildList {
                add(
                    DcqlCredentialQuery(
                        id = "credential-query",
                        format = format,
                        meta = Json.parseToJsonElement(meta) as JsonObject,
                        require_cryptographic_holder_binding = requireHolderBinding,
                    ),
                )
                if (withSdJwtCredential) {
                    add(
                        DcqlCredentialQuery(
                            id = "sd-jwt-credential-query",
                            format = "dc+sd-jwt",
                            meta = Json.parseToJsonElement("""{"vct_values":["https://credentials.example/identity"]}""") as JsonObject,
                        ),
                    )
                }
            }
        val dcql = DcqlQuery(credentials = credentials)
        return AuthorizationSession(
            instanceId = "verifier-instance-persisted",
            sessionId = "session-id",
            correlationId = "session-correlation",
            queryId = "dcql-query-id",
            dcqlQuery = dcql,
            dcqlQueryId = "dcql-query-id",
            verifierId = "verifier-business-id",
            templateId = "template-id",
            authorizationRequest =
                AuthorizationRequest(
                    clientId = "https://verifier.example",
                    redirectUri = "https://verifier.example/callback",
                    state = REQUEST_STATE,
                    nonce = "request-nonce",
                ),
            status = AuthorizationSessionStatus.AUTHORIZATION_REQUEST_CREATED,
            createdAt = 1L,
            updatedAt = 1L,
            expiresAt = Long.MAX_VALUE,
        )
    }

    private class Fixture(
        val session: AuthorizationSession,
        val execution: SessionExecution,
        val handle: CapturingHandleDirectPostResponseCommand,
        val store: AuthorizationSessionStore,
    ) {
        fun endpoint(resolver: VerifierTrustedAuthenticationResolver): DirectPostResponseEndpointCommandImpl =
            DirectPostResponseEndpointCommandImpl(
                execution = execution,
                handleDirectPostCommand = handle,
                authorizationSessionStore = store,
                responseEncryptionKeyConfig = object : ResponseEncryptionKeyConfig {
                    override suspend fun resolveEncryptionKeyName(verifierInstanceId: String): String? = null
                },
                trustedAuthenticationResolver = Provider { resolver },
            )
    }

    private class CapturingHandleDirectPostResponseCommand : HandleDirectPostResponseCommand {
        override val isEnabled: Boolean = true
        override val inputTypeToken: TypeToken<HandleDirectPostResponseArgs> = typeToken<HandleDirectPostResponseArgs>()
        override val outputTypeToken: TypeToken<DirectPostHandledResponse> = typeToken<DirectPostHandledResponse>()

        var invocations: Int = 0
        var lastArgs: HandleDirectPostResponseArgs? = null

        override suspend fun execute(args: HandleDirectPostResponseArgs): IdkResult<DirectPostHandledResponse, IdkError> {
            invocations++
            lastArgs = args
            return Ok(DirectPostHandledResponse("https://verifier.example/callback", "response-code", 2L))
        }
    }

    private class SingleSessionStore(
        private val session: AuthorizationSession,
    ) : AuthorizationSessionStore {
        override suspend fun getByCorrelationId(correlationId: String): IdkResult<AuthorizationSession?, IdkError> =
            Ok(session.takeIf { it.correlationId == correlationId })

        override suspend fun getByState(state: String): IdkResult<AuthorizationSession?, IdkError> =
            Ok(session.takeIf { it.authorizationRequest.state == state })

        override suspend fun createSession(
            correlationId: String?,
            args: AuthorizationSessionCreateArgs,
            ttlSeconds: Long,
        ): IdkResult<AuthorizationSession, IdkError> = unused()

        override suspend fun updateStatus(
            correlationId: String,
            status: AuthorizationSessionStatus,
            error: AuthorizationSessionError?,
        ): IdkResult<AuthorizationSession, IdkError> = unused()

        override suspend fun updateStatusIf(
            correlationId: String,
            expectedStatuses: Set<AuthorizationSessionStatus>,
            status: AuthorizationSessionStatus,
            error: AuthorizationSessionError?,
        ): IdkResult<AuthorizationSession?, IdkError> = unused()

        override suspend fun storeResponse(
            correlationId: String,
            parsedResponse: ParsedAuthorizationResponse,
        ): IdkResult<AuthorizationSession, IdkError> = unused()

        override suspend fun storeValidationResult(
            correlationId: String,
            validationResult: ValidationResult,
        ): IdkResult<AuthorizationSession, IdkError> = unused()

        override suspend fun getForRequestUri(
            correlationId: String,
            markRetrieved: Boolean,
        ): IdkResult<AuthorizationSession?, IdkError> = unused()

        override suspend fun put(
            key: String,
            value: AuthorizationSession,
            ttlSeconds: Long,
        ): IdkResult<StoreMetadata, IdkError> = unused()

        override suspend fun get(key: String): IdkResult<AuthorizationSession?, IdkError> = unused()

        override suspend fun getEntry(key: String): IdkResult<StoredEntry<AuthorizationSession>?, IdkError> = unused()

        override suspend fun delete(key: String): IdkResult<Boolean, IdkError> = unused()

        override suspend fun exists(key: String): IdkResult<Boolean, IdkError> = unused()

        override suspend fun touch(key: String, ttlSeconds: Long): IdkResult<Boolean, IdkError> = unused()

        override suspend fun cleanupExpired(): IdkResult<Int, IdkError> = unused()

        private fun <T> unused(): T = error("not used by direct_post resolver tests")
    }

    private class TestSessionExecution(messages: MutableList<String>? = null) : SessionExecution {
        override val tenantId: String = "tenant-from-session-execution"
        override val principalId: String = "verifier-principal"
        override val correlationId: String = "endpoint-correlation"
        override val sessionContextManager: SessionContextManager get() = error("not used")
        override val sessionContext: SessionContext = NoOpSessionContext
        override val log: SessionLogService = NoOpSessionLogService(sessionContext, messages)
        override val conf: ContextConfig = NoOpContextConfig
        override val interceptorChain: CommandLifecycleInterceptorChain = EmptyInterceptorChain
    }

    private object NoOpContextConfig : ContextConfig {
        override val app: AppConfigService get() = error("not used")
        override val tenant: TenantConfigService get() = error("not used")
        override val principal: PrincipalConfigService get() = error("not used")
        override fun conf(level: ConfigLevel): ConfigService = error("not used")
    }

    private class NoOpSessionLogService(
        override val sessionContext: SessionContext,
        private val messages: MutableList<String>? = null,
    ) : SessionLogService {
        override val id: String = "direct-post-resolver-test-log"
        override val isEnabled: Boolean = messages != null
        override val scope: IdkScope = IdkScope.SESSION
        override val logManager: SessionLogManager get() = throw IllegalStateException("not used")
        override suspend fun setConfig(config: LoggerConfig): LogService = this
        override fun executeAsync(message: LogMessage): IdkResult<Unit, IdkErrorType> { messages?.add(message.message); return Ok(Unit) }
        override fun toAsync(): AsyncLogService = throw IllegalStateException("not used")
    }

    private fun <T> assertTrueOk(result: IdkResult<T, IdkError>) {
        assertEquals(true, result.isOk, "expected successful endpoint result: $result")
    }
}
