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

package com.sphereon.openid.oid4vp.verifier.impl

import com.sphereon.core.api.IdkResult
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSession
import com.sphereon.openid.oid4vp.verifier.store.AuthorizationSessionStore
import com.sphereon.core.api.Err
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vp.common.ClientIdScheme
import com.sphereon.openid.oid4vp.common.ResponseMode
import com.sphereon.openid.oid4vp.common.dcqlQuery
import com.sphereon.openid.oid4vp.dcql.ClaimsPathPointer
import com.sphereon.openid.oid4vp.dcql.DcqlClaimQuery
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import com.sphereon.openid.oid4vp.dcql.DcqlQuery
import com.sphereon.openid.oid4vp.dcql.mdocMeta
import com.sphereon.openid.oid4vp.dcql.sdJwtVcMeta
import com.sphereon.openid.oid4vp.verifier.CreateAuthorizationRequestArgs
import com.sphereon.openid.oid4vp.verifier.impl.testutil.Oid4vpVerifierTestContext
import com.sphereon.openid.oid4vp.universal.AuthorizationRequestCreatedContext
import com.sphereon.openid.oid4vp.universal.AuthorizationRequestCreationContext
import com.sphereon.openid.oid4vp.universal.AuthorizationRequestCreationHook
import com.sphereon.openid.oid4vp.universal.AuthorizationRequestCreationResult
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Unit tests for CreateAuthorizationRequestCommandImpl
 */
class CreateAuthorizationRequestCommandImplTest {
    private val testContext = Oid4vpVerifierTestContext("create-auth-req-test", this)
    private val sessionStore = TestAuthorizationSessionStore()
    private val command = createTestCommand(sessionStore)
    private val BASE64URL = Regex("^[A-Za-z0-9_-]+$")

    @Test
    fun directInvitationRunsCreationStagesWithThePersistedBinding() = runTest {
        val stages = mutableListOf<String>()
        val invitation = JsonObject(mapOf("id" to JsonPrimitive("invitation")))
        val hook = object : AuthorizationRequestCreationHook {
            override suspend fun beforeCreate(context: AuthorizationRequestCreationContext): IdkResult<AuthorizationRequestCreationResult, IdkError> {
                stages += "start"
                assertEquals(invitation, context.fields["invitation"])
                assertNull(sessionStore.getByCorrelationId(context.correlationId).getOrThrow())
                return Ok(AuthorizationRequestCreationResult(mapOf("stage" to JsonPrimitive("start"))))
            }

            override suspend fun afterNonce(
                context: AuthorizationRequestCreationContext,
                nonce: String,
                fields: Map<String, kotlinx.serialization.json.JsonElement>,
            ): IdkResult<AuthorizationRequestCreationResult, IdkError> {
                stages += "nonce"
                assertEquals("invitationNonce", nonce)
                assertEquals(JsonPrimitive("start"), fields["stage"])
                return Ok(AuthorizationRequestCreationResult(mapOf("stage" to JsonPrimitive("nonce"))))
            }

            override suspend fun afterCreate(context: AuthorizationRequestCreatedContext): IdkResult<AuthorizationRequestCreationResult, IdkError> {
                stages += "created"
                val stored = assertNotNull(sessionStore.getByCorrelationId(context.creation.correlationId).getOrThrow())
                assertEquals("bound-token", stored.boundInvitationToken)
                assertEquals(listOf("hook.redeem"), stored.postPresentationHookAllowList)
                assertEquals(stored.sessionId, context.sessionId)
                assertEquals(JsonPrimitive("nonce"), context.fields["stage"])
                assertEquals("https://verifier.example.com/t/acme/oid4vp/request-uri/correlation", context.requestUri)
                return Ok(AuthorizationRequestCreationResult(mapOf("stage" to JsonPrimitive("created"))))
            }
        }
        val result = createTestCommand(sessionStore, hook).createAuthorizationRequest(
            CreateAuthorizationRequestArgs(
                instanceId = "verifier-invitation",
                dcqlQuery = DcqlQuery(credentials = listOf(DcqlCredentialQuery(
                    id = "identity", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:identity"),
                ))),
                clientId = "https://verifier.example.com",
                responseUri = "https://verifier.example.com/t/acme/oid4vp/response",
                nonce = "invitationNonce",
                correlationId = "correlation",
                boundInvitationToken = "bound-token",
                postPresentationHookAllowList = listOf("hook.redeem"),
                creationFields = mapOf("invitation" to invitation),
                creationStageRequestUriBase = "https://verifier.example.com/t/acme",
            ),
        ).getOrThrow()
        assertEquals(listOf("start", "nonce", "created"), stages)
        assertEquals("correlation", result.sessionId)
        assertEquals(JsonPrimitive("created"), sessionStore.getByCorrelationId("correlation").getOrThrow()?.creationFields?.get("stage"))
    }

    @Test
    fun claimedReplayReturnsPersistedCorrelationAndOriginalRequest() = runTest {
        val legacy = AuthorizationSessionStore.LEGACY_CLAIMED_CORRELATION_PREFIX + "operation"
        val urlSafe = AuthorizationSessionStore.CLAIMED_CORRELATION_PREFIX + "operation"
        val replayStore = object : AuthorizationSessionStore by sessionStore {
            override suspend fun createClaimedSession(
                session: AuthorizationSession,
                fingerprint: String,
                ttlSeconds: Long,
            ): IdkResult<AuthorizationSession, IdkError> {
                assertEquals(urlSafe, session.correlationId)
                assertNotEquals(urlSafe, session.authorizationRequest.state, "the state is never the correlation id")
                return Ok(session.copy(correlationId = legacy,
                    authorizationRequest = session.authorizationRequest.copy(state = legacy, nonce = "originalNonce123")))
            }
        }
        val result = createTestCommand(replayStore).createAuthorizationRequest(CreateAuthorizationRequestArgs(
            instanceId = "verifier-claimed-replay",
            dcqlQuery = DcqlQuery(credentials = listOf(DcqlCredentialQuery(
                id = "identity", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:identity"),
            ))),
            clientId = "https://verifier.example.com",
            responseUri = "https://verifier.example.com/response",
            responseMode = ResponseMode.DIRECT_POST,
            nonce = "replacementNonce123",
            correlationId = urlSafe,
            operationFingerprint = "fingerprint",
        ))
        assertIs<Ok<*>>(result)
        assertEquals(legacy, result.value.sessionId)
        assertEquals(legacy, result.value.request.state)
        assertEquals("originalNonce123", result.value.request.nonce)
    }

    @Test
    fun digitalCredentialsSignedRequestKeepsCorrelationOffTheWire() = runTest {
        val result = command.createAuthorizationRequest(
            CreateAuthorizationRequestArgs(
                instanceId = "dc-api-verifier",
                dcqlQuery = DcqlQuery(
                    credentials = listOf(DcqlCredentialQuery(id = "identity", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:identity"))),
                ),
                clientId = "x509_hash:verifier-key",
                responseMode = ResponseMode.DC_API_JWT,
                expectedOrigins = listOf("https://verifier.example.com"),
                nonce = "nonce12345678",
                correlationId = "private-correlation-id",
            ),
        )

        assertIs<Ok<*>>(result)
        val request = result.value.request
        assertEquals("dc_api.jwt", request.responseMode)
        assertNull(request.state)
        assertNull(request.redirectUri)
        assertNull(request.additionalParameters["response_uri"])
        assertEquals("[\"https://verifier.example.com\"]", request.additionalParameters["expected_origins"].toString())
        assertEquals("origin:https://verifier.example.com", holderBindingClientId(request))
        assertEquals(
            "origin:https://verifier.example.com",
            holderBindingClientId(request.copy(responseMode = ResponseMode.DC_API.value)),
        )
        assertNull(
            holderBindingClientId(
                request.copy(
                    responseMode = ResponseMode.DC_API.value,
                    additionalParameters = request.additionalParameters - "expected_origins",
                ),
            ),
        )
        assertEquals("private-correlation-id", result.value.sessionId)
        assertNotNull(sessionStore.get("private-correlation-id").getOrNull())
    }

    @Test
    fun `test create basic authorization request`() =
        runTest {
            // Given: Basic DCQL query requesting identity credential
            val dcqlQuery =
                DcqlQuery(
                    credentials =
                        listOf(
                            DcqlCredentialQuery(
                                id = "identity_credential",
                                format = "dc+sd-jwt",
                                meta = sdJwtVcMeta("urn:test:identity"),
                                claims =
                                    listOf(
                                        DcqlClaimQuery(path = ClaimsPathPointer(listOf(JsonPrimitive("first_name")))),
                                        DcqlClaimQuery(path = ClaimsPathPointer(listOf(JsonPrimitive("last_name")))),
                                    ),
                            ),
                        ),
                )

            val args =
                CreateAuthorizationRequestArgs(
                    instanceId = "verifier-instance-basic-authorization-request",
                    dcqlQuery = dcqlQuery,
                    clientId = "https://verifier.example.com",
                    responseUri = "https://verifier.example.com/response",
                    responseMode = ResponseMode.DIRECT_POST,
                    nonce = "nonce12345678",
                    correlationId = "state123",
                )

            // When: Creating the authorization request
            val result = command.createAuthorizationRequest(args)

            // Then: Request should be created successfully
            assertIs<Ok<*>>(result)
            val createdRequest = result.value

            assertEquals("https://verifier.example.com", createdRequest.request.clientId)
            assertEquals("vp_token", createdRequest.request.responseType)
            assertEquals("nonce12345678", createdRequest.request.nonce)
            assertEquals("direct_post", createdRequest.request.responseMode)
            assertNotEquals("state123", createdRequest.request.state, "the caller's key is the correlation id, never the state")
            val createdSessionId = assertNotNull(createdRequest.sessionId)
            assertEquals("state123", createdSessionId)
            assertNotNull(createdRequest.request.dcqlQuery)

            val storedSession = sessionStore.get(createdSessionId)
            assertIs<Ok<*>>(storedSession)
            assertEquals(args.instanceId, storedSession.value?.instanceId)
        }

    @Test
    fun `test create authorization request persists templateId onto the session`() =
        runTest {
            val dcqlQuery =
                DcqlQuery(
                    credentials = listOf(DcqlCredentialQuery(id = "identity_credential", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:identity"))),
                )

            val args =
                CreateAuthorizationRequestArgs(
                    instanceId = "verifier-instance-template-id-request",
                    dcqlQuery = dcqlQuery,
                    clientId = "https://verifier.example.com",
                    responseUri = "https://verifier.example.com/response",
                    responseMode = ResponseMode.DIRECT_POST,
                    nonce = "nonce12345678",
                    correlationId = "state-template-a",
                    verifierId = "verifier-a",
                    templateId = "template-a",
                )

            val result = command.createAuthorizationRequest(args)

            assertIs<Ok<*>>(result)
            val createdSessionId = assertNotNull(result.value.sessionId)
            val storedSession = sessionStore.get(createdSessionId)
            assertIs<Ok<*>>(storedSession)
            assertEquals("template-a", storedSession.value?.templateId)
        }

    @Test
    fun `test create authorization request without templateId leaves session templateId null`() =
        runTest {
            val dcqlQuery =
                DcqlQuery(
                    credentials = listOf(DcqlCredentialQuery(id = "identity_credential", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:identity"))),
                )

            val args =
                CreateAuthorizationRequestArgs(
                    instanceId = "verifier-instance-no-template-id-request",
                    dcqlQuery = dcqlQuery,
                    clientId = "https://verifier.example.com",
                    responseUri = "https://verifier.example.com/response",
                    responseMode = ResponseMode.DIRECT_POST,
                    nonce = "nonce12345678",
                    correlationId = "state-no-template",
                )

            val result = command.createAuthorizationRequest(args)

            assertIs<Ok<*>>(result)
            val createdSessionId = assertNotNull(result.value.sessionId)
            val storedSession = sessionStore.get(createdSessionId)
            assertIs<Ok<*>>(storedSession)
            assertNull(storedSession.value?.templateId)
        }

    @Test
    fun `test create authorization request with client metadata`() =
        runTest {
            val dcqlQuery =
                DcqlQuery(
                    credentials =
                        listOf(
                            DcqlCredentialQuery(
                                id = "mdoc_credential",
                                format = "mso_mdoc",
                                meta = mdocMeta("org.iso.18013.5.1.mDL"),
                            ),
                        ),
                )

            val args =
                CreateAuthorizationRequestArgs(
                    instanceId = "verifier-instance-client-metadata-request",
                    dcqlQuery = dcqlQuery,
                    clientId = "https://verifier.example.com",
                    responseUri = "https://verifier.example.com/response",
                    responseMode = ResponseMode.DIRECT_POST,
                    nonce = "nonce12345678",
                    clientIdScheme = ClientIdScheme.REDIRECT_URI,
                )

            val result = command.createAuthorizationRequest(args)

            assertIs<Ok<*>>(result)
            val request = result.value.request
            assertEquals("redirect_uri", request.additionalParameters["client_id_scheme"]?.toString()?.replace("\"", ""))
        }

    @Test
    fun `test validation fails without nonce`() =
        runTest {
            val dcqlQuery =
                DcqlQuery(
                    credentials = listOf(DcqlCredentialQuery(id = "test", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:credential"))),
                )

            val args =
                CreateAuthorizationRequestArgs(
                    instanceId = "verifier-instance-empty-nonce-validation",
                    dcqlQuery = dcqlQuery,
                    clientId = "https://verifier.example.com",
                    responseUri = "https://verifier.example.com/response",
                    responseMode = ResponseMode.DIRECT_POST,
                    nonce = "", // Empty nonce
                )

            val result = command.createAuthorizationRequest(args)

            assertIs<Err<*>>(result)
            assertTrue(
                result.error.message.defaultMessage
                    .contains("nonce"),
            )
        }

    @Test
    fun `test validation fails with short nonce`() =
        runTest {
            val dcqlQuery =
                DcqlQuery(
                    credentials = listOf(DcqlCredentialQuery(id = "test", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:credential"))),
                )

            val args =
                CreateAuthorizationRequestArgs(
                    instanceId = "verifier-instance-short-nonce-validation",
                    dcqlQuery = dcqlQuery,
                    clientId = "https://verifier.example.com",
                    responseUri = "https://verifier.example.com/response",
                    responseMode = ResponseMode.DIRECT_POST,
                    nonce = "short", // Too short (< 8 chars)
                )

            val result = command.createAuthorizationRequest(args)

            assertIs<Err<*>>(result)
            assertTrue(
                result.error.message.defaultMessage
                    .contains("8 characters"),
            )
        }

    @Test
    fun `test validation fails without response_uri for direct_post`() =
        runTest {
            val dcqlQuery =
                DcqlQuery(
                    credentials = listOf(DcqlCredentialQuery(id = "test", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:credential"))),
                )

            val args =
                CreateAuthorizationRequestArgs(
                    instanceId = "verifier-instance-missing-response-uri-validation",
                    dcqlQuery = dcqlQuery,
                    clientId = "https://verifier.example.com",
                    responseUri = null, // Missing response_uri
                    responseMode = ResponseMode.DIRECT_POST,
                    nonce = "nonce12345678",
                )

            val result = command.createAuthorizationRequest(args)

            assertIs<Err<*>>(result)
            assertTrue(
                result.error.message.defaultMessage
                    .contains("response_uri"),
            )
        }

    @Test
    fun `test fragment response mode`() =
        runTest {
            val dcqlQuery =
                DcqlQuery(
                    credentials = listOf(DcqlCredentialQuery(id = "test", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:credential"))),
                )

            val args =
                CreateAuthorizationRequestArgs(
                    instanceId = "verifier-instance-fragment-response-request",
                    dcqlQuery = dcqlQuery,
                    clientId = "https://verifier.example.com",
                    redirectUri = "https://verifier.example.com/callback",
                    responseMode = ResponseMode.FRAGMENT,
                    nonce = "nonce12345678",
                )

            val result = command.createAuthorizationRequest(args)

            assertIs<Ok<*>>(result)
            val request = result.value.request
            assertEquals("fragment", request.responseMode)
        }

    @Test
    fun `test empty DCQL query is rejected by the model`() {
        val exception =
            assertFailsWith<IllegalArgumentException> {
                DcqlQuery(
                    credentials = emptyList(),
                    credential_sets = null,
                )
            }
        assertTrue(exception.message.orEmpty().contains("credential"))
    }

    @Test
    fun `JAR signing DID binding rewrites client_id to decentralized_identifier prefix`() =
        runTest {
            // Per OID4VP §5.9.3: when signing under did:jwk the outer client_id MUST be
            // `decentralized_identifier:<did>` — the prefix is part of the value.
            val bindingConfig =
                StubSigningConfig(
                    enabled = true,
                    binding =
                        com.sphereon.openid.oid4vp.verifier.requesturi.VerifierSignerBinding.Did(
                            did = "did:jwk:eyJhbGciOiJFUzI1NiJ9",
                            verificationMethodId = "did:jwk:eyJhbGciOiJFUzI1NiJ9#0",
                        ),
                )
            val command =
                CreateAuthorizationRequestCommandImpl(
                    parseTransactionDataCommand = com.sphereon.openid.oid4vp.common.impl.ParseTransactionDataCommandImpl(testContext.execution),
                    execution = testContext.execution,
                    authorizationSessionStore = TestAuthorizationSessionStore(),
                    requestObjectSigningConfig = bindingConfig,
                )

            val result =
                command.createAuthorizationRequest(
                    CreateAuthorizationRequestArgs(
                        instanceId = "verifier-instance-did-signer-binding",
                        dcqlQuery = DcqlQuery(credentials = listOf(DcqlCredentialQuery(id = "c", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:credential")))),
                        clientId = "https://verifier.example.com",
                        responseUri = "https://verifier.example.com/response",
                        responseMode = ResponseMode.DIRECT_POST,
                        nonce = "nonce12345678",
                    ),
                )

            assertIs<Ok<*>>(result)
            assertEquals(
                "decentralized_identifier:did:jwk:eyJhbGciOiJFUzI1NiJ9",
                result.value.request.clientId,
            )
            // OID4VP 1.0 §5.9.1 carries the scheme inside the client_id prefix; we do not
            // emit the legacy `client_id_scheme` parameter (it would break credo-ts whose
            // legacy enum doesn't include `decentralized_identifier`).
            assertEquals(
                ClientIdScheme.PRE_REGISTERED,
                result.value.request.clientIdScheme(),
            )
        }

    @Test
    fun `JAR signing x509_san_dns binding rewrites client_id to x509_san_dns prefix`() =
        runTest {
            val bindingConfig =
                StubSigningConfig(
                    enabled = true,
                    binding =
                        com.sphereon.openid.oid4vp.verifier.requesturi.VerifierSignerBinding.X509SanDns(
                            dnsName = "verifier.example.com",
                            certificateChain = listOf("MIIBdTCCARugAw...=="),
                        ),
                )
            val command =
                CreateAuthorizationRequestCommandImpl(
                    parseTransactionDataCommand = com.sphereon.openid.oid4vp.common.impl.ParseTransactionDataCommandImpl(testContext.execution),
                    execution = testContext.execution,
                    authorizationSessionStore = TestAuthorizationSessionStore(),
                    requestObjectSigningConfig = bindingConfig,
                )

            val result =
                command.createAuthorizationRequest(
                    CreateAuthorizationRequestArgs(
                        instanceId = "verifier-instance-x509-signer-binding",
                        dcqlQuery = DcqlQuery(credentials = listOf(DcqlCredentialQuery(id = "c", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:credential")))),
                        clientId = "https://verifier.example.com",
                        responseUri = "https://verifier.example.com/response",
                        responseMode = ResponseMode.DIRECT_POST,
                        nonce = "nonce12345678",
                    ),
                )

            assertIs<Ok<*>>(result)
            assertEquals("x509_san_dns:verifier.example.com", result.value.request.clientId)
        }

    @Test
    fun `JAR signing enabled but binding resolution returns null surfaces Err`() =
        runTest {
            // No fallback to the HTTPS client_id when signing is configured but incomplete.
            val bindingConfig = StubSigningConfig(enabled = true, binding = null)
            val command =
                CreateAuthorizationRequestCommandImpl(
                    parseTransactionDataCommand = com.sphereon.openid.oid4vp.common.impl.ParseTransactionDataCommandImpl(testContext.execution),
                    execution = testContext.execution,
                    authorizationSessionStore = TestAuthorizationSessionStore(),
                    requestObjectSigningConfig = bindingConfig,
                )

            val result =
                command.createAuthorizationRequest(
                    CreateAuthorizationRequestArgs(
                        instanceId = "verifier-instance-missing-signer-binding",
                        dcqlQuery = DcqlQuery(credentials = listOf(DcqlCredentialQuery(id = "c", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:credential")))),
                        clientId = "https://verifier.example.com",
                        responseUri = "https://verifier.example.com/response",
                        responseMode = ResponseMode.DIRECT_POST,
                        nonce = "nonce12345678",
                    ),
                )

            assertIs<Err<*>>(result)
            assertTrue(
                result.error.message.defaultMessage
                    .contains("signing", ignoreCase = true) &&
                    result.error.message.defaultMessage
                        .contains("signer binding", ignoreCase = true),
                "Expected error about request-object signing / signer binding, got: ${result.error.message.defaultMessage}",
            )
        }

    @Test
    fun `caller-provided prefixed client_id is left untouched`() =
        runTest {
            // When the caller already supplies a §5.9.3 prefixed client_id (e.g. because
            // they manage x5c out-of-band), the command must not substitute a different
            // binding — the caller has spoken.
            val bindingConfig =
                StubSigningConfig(
                    enabled = true,
                    binding =
                        com.sphereon.openid.oid4vp.verifier.requesturi.VerifierSignerBinding.Did(
                            did = "did:jwk:SHOULD_NOT_BE_USED",
                            verificationMethodId = "did:jwk:SHOULD_NOT_BE_USED#0",
                        ),
                )
            val command =
                CreateAuthorizationRequestCommandImpl(
                    parseTransactionDataCommand = com.sphereon.openid.oid4vp.common.impl.ParseTransactionDataCommandImpl(testContext.execution),
                    execution = testContext.execution,
                    authorizationSessionStore = TestAuthorizationSessionStore(),
                    requestObjectSigningConfig = bindingConfig,
                )

            val result =
                command.createAuthorizationRequest(
                    CreateAuthorizationRequestArgs(
                        instanceId = "verifier-instance-caller-supplied-binding",
                        dcqlQuery = DcqlQuery(credentials = listOf(DcqlCredentialQuery(id = "c", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:credential")))),
                        clientId = "x509_san_dns:caller.example.com",
                        clientIdScheme = ClientIdScheme.X509_SAN_DNS,
                        responseUri = "https://verifier.example.com/response",
                        responseMode = ResponseMode.DIRECT_POST,
                        nonce = "nonce12345678",
                    ),
                )

            assertIs<Ok<*>>(result)
            assertEquals("x509_san_dns:caller.example.com", result.value.request.clientId)
        }

    /**
     * The direct_post post-completion destination is pinned on the session, not on the request:
     * `redirect_uri` and `response_uri` are mutually exclusive on the wire, so the request object
     * must stay free of it while the value still has to survive to response time.
     */
    @Test
    fun directPostResponseRedirectUriIsPinnedOnTheSessionAndKeptOutOfTheRequest() =
        runTest {
            val store = TestAuthorizationSessionStore()
            val command =
                CreateAuthorizationRequestCommandImpl(
                    parseTransactionDataCommand = com.sphereon.openid.oid4vp.common.impl.ParseTransactionDataCommandImpl(testContext.execution),
                    execution = testContext.execution,
                    authorizationSessionStore = store,
                    requestObjectSigningConfig =
                        com.sphereon.openid.oid4vp.verifier.requesturi.RequestObjectSigningConfig
                            .disabled(),
                )

            val result =
                command.createAuthorizationRequest(
                    CreateAuthorizationRequestArgs(
                        instanceId = "verifier-instance-direct-post-redirect",
                        dcqlQuery =
                            DcqlQuery(
                                credentials = listOf(DcqlCredentialQuery(id = "c", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:credential"))),
                            ),
                        clientId = "https://verifier.example.com",
                        responseUri = "https://verifier.example.com/response",
                        responseMode = ResponseMode.DIRECT_POST,
                        nonce = "nonce12345678",
                        directPostResponseRedirectUri = "https://app.example.com/done",
                    ),
                )

            assertIs<Ok<*>>(result)
            assertEquals(null, result.value.request.redirectUri)
            val session = store.get(result.value.sessionId!!).getOrNull()
            assertNotNull(session)
            assertEquals("https://app.example.com/done", session.directPostResponseRedirectUri)
        }

    /** A caller TTL decides the session lifetime; without one the store default applies. */
    @Test
    fun callerTtlDrivesTheStoredSessionExpiry() =
        runTest {
            val store = TestAuthorizationSessionStore()
            val command =
                CreateAuthorizationRequestCommandImpl(
                    parseTransactionDataCommand = com.sphereon.openid.oid4vp.common.impl.ParseTransactionDataCommandImpl(testContext.execution),
                    execution = testContext.execution,
                    authorizationSessionStore = store,
                    requestObjectSigningConfig =
                        com.sphereon.openid.oid4vp.verifier.requesturi.RequestObjectSigningConfig
                            .disabled(),
                )

            val result =
                command.createAuthorizationRequest(
                    CreateAuthorizationRequestArgs(
                        instanceId = "verifier-instance-caller-ttl",
                        dcqlQuery =
                            DcqlQuery(
                                credentials = listOf(DcqlCredentialQuery(id = "c", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:credential"))),
                            ),
                        clientId = "https://verifier.example.com",
                        responseUri = "https://verifier.example.com/response",
                        responseMode = ResponseMode.DIRECT_POST,
                        nonce = "nonce12345678",
                        ttlSeconds = 42,
                    ),
                )

            assertIs<Ok<*>>(result)
            val entry = store.getEntry(result.value.sessionId!!).getOrNull()
            assertNotNull(entry)
            // The store TTL and the session's own expiresAt must agree — both derived from the
            // caller value, so a TTL no longer depends on whether a callback was configured.
            assertEquals(42_000L, entry.expiresAt - entry.createdAt)
            assertEquals(42_000L, entry.value.expiresAt - entry.value.createdAt)
        }

    @Test
    fun invalidCallerTtlsAreRejectedBeforePersistence() =
        runTest {
            listOf(0L, -1L, Long.MAX_VALUE).forEachIndexed { index, ttlSeconds ->
                val store = TestAuthorizationSessionStore()
                val command = createTestCommand(store)
                val result =
                    command.createAuthorizationRequest(
                        CreateAuthorizationRequestArgs(
                            instanceId = "verifier-instance-invalid-ttl-$index",
                            dcqlQuery =
                                DcqlQuery(
                                    credentials = listOf(DcqlCredentialQuery(id = "c", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:credential"))),
                                ),
                            clientId = "https://verifier.example.com",
                            responseUri = "https://verifier.example.com/response",
                            responseMode = ResponseMode.DIRECT_POST,
                            nonce = "nonce12345678",
                            correlationId = "invalid-ttl-$index",
                            ttlSeconds = ttlSeconds,
                        ),
                    )

                assertEquals("ILLEGAL_ARGUMENT_ERROR", assertIs<Err<IdkError>>(result).error.code)
                assertEquals(false, store.exists("invalid-ttl-$index").getOrNull())
            }
        }

    @Test
    fun duplicateCallerStateCannotOverwriteAnExistingSession() =
        runTest {
            val store = TestAuthorizationSessionStore()
            val command = createTestCommand(store)
            val firstArgs =
                CreateAuthorizationRequestArgs(
                    instanceId = "verifier-instance-duplicate-state",
                    dcqlQuery =
                        DcqlQuery(
                            credentials = listOf(DcqlCredentialQuery(id = "first", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:first"))),
                        ),
                    clientId = "https://verifier.example.com",
                    responseUri = "https://verifier.example.com/response",
                    responseMode = ResponseMode.DIRECT_POST,
                    nonce = "firstNonce123",
                    correlationId = "shared-business-key",
                )

            assertIs<Ok<*>>(command.createAuthorizationRequest(firstArgs))
            val duplicate =
                command.createAuthorizationRequest(
                    firstArgs.copy(
                        dcqlQuery =
                            DcqlQuery(
                                credentials = listOf(DcqlCredentialQuery(id = "second", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:second"))),
                            ),
                        nonce = "secondNonce123",
                    ),
                )

            assertEquals("ALREADY_EXISTS_ERROR", assertIs<Err<IdkError>>(duplicate).error.code)
            val persisted = store.get("shared-business-key").getOrNull()
            assertNotNull(persisted)
            assertEquals("firstNonce123", persisted.authorizationRequest.nonce)
            assertEquals(
                "first",
                persisted.dcqlQuery.credentials
                    .single()
                    .id,
            )
        }

    @Test
    fun theStateIsAFreshRandomValueIndependentOfTheCorrelationId() =
        runTest {
            val store = TestAuthorizationSessionStore()
            val command = createTestCommand(store)
            val args =
                CreateAuthorizationRequestArgs(
                    instanceId = "verifier-instance-random-state",
                    dcqlQuery = DcqlQuery(credentials = listOf(DcqlCredentialQuery(id = "c", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:credential")))),
                    clientId = "https://verifier.example.com",
                    responseUri = "https://verifier.example.com/response",
                    responseMode = ResponseMode.DIRECT_POST,
                    nonce = "nonce12345678",
                )

            val namedResult = command.createAuthorizationRequest(args.copy(correlationId = "zorgshop-query-1"))
            assertIs<Ok<*>>(namedResult)
            val named = namedResult.value
            val generatedResult = command.createAuthorizationRequest(args)
            assertIs<Ok<*>>(generatedResult)
            val generated = generatedResult.value

            for (created in listOf(named, generated)) {
                val state = assertNotNull(created.request.state)
                assertNotEquals(created.sessionId, state, "the state is never the correlation id")
                assertTrue(state.matches(BASE64URL), "the state is base64url: $state")
                assertTrue(state.length * 6 >= 128, "the state carries at least 128 bits")
                assertEquals(created.sessionId, store.getByState(state).getOrNull()?.correlationId, "the session is found by its state")
            }
            assertEquals("zorgshop-query-1", named.sessionId)
            assertNotEquals(named.request.state, generated.request.state, "every request draws its own state")
            assertNull(store.getByState("zorgshop-query-1").getOrNull(), "the correlation id does not name a session as a state")
        }

    /** Helper: read client_id_scheme back out of the serialised request, because the
     *  AuthorizationRequest data class doesn't expose the enum directly. */
    private fun com.sphereon.oauth2.common.model.AuthorizationRequest.clientIdScheme(): ClientIdScheme {
        val scheme =
            additionalParameters["client_id_scheme"]?.let {
                (it as? kotlinx.serialization.json.JsonPrimitive)?.content
            } ?: return ClientIdScheme.PRE_REGISTERED
        return ClientIdScheme.entries.first { it.prefix == scheme }
    }

    private fun createTestCommand(
        sessionStore: AuthorizationSessionStore,
        creationHook: AuthorizationRequestCreationHook? = null,
    ): CreateAuthorizationRequestCommandImpl =
        CreateAuthorizationRequestCommandImpl(
            parseTransactionDataCommand = com.sphereon.openid.oid4vp.common.impl.ParseTransactionDataCommandImpl(testContext.execution),
            execution = testContext.execution,
            authorizationSessionStore = sessionStore,
            creationHook = creationHook,
            requestObjectSigningConfig =
                com.sphereon.openid.oid4vp.verifier.requesturi.RequestObjectSigningConfig
                    .disabled(),
        )

    /** Stub config that returns a preset binding without touching KMS or DID providers. */
    private class StubSigningConfig(
        override val enabled: Boolean,
        private val binding: com.sphereon.openid.oid4vp.verifier.requesturi.VerifierSignerBinding?,
    ) : com.sphereon.openid.oid4vp.verifier.requesturi.RequestObjectSigningConfig {
        override val audience: String = "https://wallet.example.com"
        override val expirationSeconds: Long = 60

        override suspend fun resolveSigningKey(): com.sphereon.crypto.core.KeyInfoType<*> =
            com.sphereon.crypto.core
                .KeyInfo<Nothing>(alias = "stub")

        override suspend fun resolveSignerBinding(scheme: com.sphereon.openid.oid4vp.common.ClientIdScheme?) = binding
    }
}
