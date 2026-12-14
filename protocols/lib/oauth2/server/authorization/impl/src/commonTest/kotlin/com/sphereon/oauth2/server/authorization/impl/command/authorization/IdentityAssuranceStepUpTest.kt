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

package com.sphereon.oauth2.server.authorization.impl.command.authorization

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.StringResult
import com.sphereon.oauth2.common.config.OAuth2ServerInstanceConfig
import com.sphereon.oauth2.common.config.OAuth2ServersConfig
import com.sphereon.oauth2.common.model.GrantType
import com.sphereon.oauth2.common.model.OAuth2ResponseMode
import com.sphereon.oauth2.server.authorization.command.AuthorizationErrorResponseData
import com.sphereon.oauth2.server.authorization.command.AuthorizationRequestData
import com.sphereon.oauth2.server.authorization.command.AuthorizationRequestOutcome
import com.sphereon.oauth2.server.authorization.command.AuthorizationResponseData
import com.sphereon.oauth2.server.authorization.command.CreateAuthorizationCodeArgs
import com.sphereon.oauth2.server.authorization.command.CreateAuthorizationCodeCommand
import com.sphereon.oauth2.server.authorization.command.CreateAuthorizationErrorResponseArgs
import com.sphereon.oauth2.server.authorization.command.CreateAuthorizationErrorResponseCommand
import com.sphereon.oauth2.server.authorization.command.CreateAuthorizationResponseArgs
import com.sphereon.oauth2.server.authorization.command.CreateAuthorizationResponseCommand
import com.sphereon.oauth2.server.authorization.command.CreateAuthorizationSessionCommand
import com.sphereon.oauth2.server.authorization.command.ParseAuthorizationRequestArgs
import com.sphereon.oauth2.server.authorization.command.ParseAuthorizationRequestCommand
import com.sphereon.oauth2.server.authorization.command.VerifiedAuthorizationRequest
import com.sphereon.oauth2.server.authorization.command.VerifyAuthorizationRequestCommand
import com.sphereon.oauth2.server.authorization.command.authorization.HandleAuthorizeCallbackArgs
import com.sphereon.oauth2.server.authorization.command.authorization.HandleAuthorizeRequestArgs
import com.sphereon.oauth2.server.authorization.error.AuthorizationServerError
import com.sphereon.oauth2.server.authorization.impl.command.jar.StubVerifyRequestObjectCommand
import com.sphereon.oauth2.server.authorization.impl.command.orchestration.StubAuthorizationServerService
import com.sphereon.oauth2.server.authorization.impl.provider.NoCredentialIssuerAudienceResolver
import com.sphereon.oauth2.server.authorization.impl.storage.DefaultOidcLoginSessionIdProvider
import com.sphereon.oauth2.server.authorization.impl.storage.memory.InMemoryOidcLoginSessionStore
import com.sphereon.oauth2.server.authorization.impl.testutil.OAuth2ServerTestContext
import com.sphereon.oauth2.server.authorization.impl.testutil.StubAuthenticationRoutePlanner
import com.sphereon.oauth2.server.authorization.impl.testutil.TestOAuth2ServersConfigProvider
import com.sphereon.oauth2.server.authorization.model.AuthorizationSession
import com.sphereon.oauth2.server.authorization.model.ClientRegistration
import com.sphereon.oauth2.server.authorization.provider.AuthenticatedUser
import com.sphereon.oauth2.server.authorization.provider.AuthenticationContext
import com.sphereon.oauth2.server.authorization.provider.AuthenticationError
import com.sphereon.oauth2.server.authorization.provider.AuthenticationHint
import com.sphereon.oauth2.server.authorization.provider.AuthenticationMethod
import com.sphereon.oauth2.server.authorization.provider.UserAuthenticationProvider
import com.sphereon.oauth2.server.authorization.provider.UserCredentials
import com.sphereon.oauth2.server.authorization.provider.UserInfo
import com.sphereon.oauth2.server.authorization.routing.AuthenticationRoute
import com.sphereon.oauth2.server.authorization.routing.AuthenticationRouteDecision
import com.sphereon.oauth2.server.authorization.service.AuthorizationServerService
import com.sphereon.oauth2.server.authorization.stepup.IdentityAssuranceEvaluation
import com.sphereon.oauth2.server.authorization.stepup.IdentityAssuranceStepUpEvaluator
import com.sphereon.oauth2.server.authorization.storage.ClientRegistry
import com.sphereon.oauth2.server.authorization.storage.OidcLoginSession
import com.sphereon.oauth2.server.authorization.storage.OidcLoginSessionIdProvider
import com.sphereon.oauth2.server.authorization.storage.OidcLoginSessionStore
import com.sphereon.oauth2.server.authorization.storage.OidcLoginSessionStoreError
import com.sphereon.oauth2.server.authorization.storage.PendingAuthorizationSessionStore
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

/**
 * Unit tests for inline IDV step-up (`required_identity_assurance` and `idv_purpose`) across
 * `/authorize` parsing, pending-session persistence, `/login` redirect URL propagation, active
 * session evaluation, and `/authorize/callback` post-authentication enforcement.
 */
class IdentityAssuranceStepUpTest {
    private val ctx = OAuth2ServerTestContext("identity-assurance-step-up-test", this)
    private val now = Instant.fromEpochSeconds(1_700_000_000)
    private val issuer = "https://as.example.com"
    private val clientId = "admin-console"
    private val redirectUri = "https://console.example/callback"

    @Test
    fun parseAcceptsValidRequiredIdentityAssuranceAndIdvPurpose() {
        val result =
            parseAuthorizationParameters(
                mapOf(
                    "client_id" to clientId,
                    "response_type" to "code",
                    "redirect_uri" to redirectUri,
                    "required_identity_assurance" to "SUBSTANTIAL",
                    "idv_purpose" to "authz.high-risk:v1",
                ),
            )
        assertTrue(result.isOk, "Expected valid parameters to parse: $result")
        assertEquals("SUBSTANTIAL", result.value.requiredIdentityAssurance)
        assertEquals("authz.high-risk:v1", result.value.idvPurpose)
    }

    @Test
    fun parseRejectsInvalidOrControlCharacterStepUpParameters() {
        val badValues =
            listOf(
                "",
                "   ",
                "HIGH\r\nX-Injected: 1",
                "HIGH\nfoo",
                "LOW\u0000bar",
                "HIGH space",
                "bad/slash",
                "bad&param=1",
                "a".repeat(65),
            )
        for (bad in badValues) {
            val resAssurance =
                parseAuthorizationParameters(
                    mapOf(
                        "client_id" to clientId,
                        "response_type" to "code",
                        "required_identity_assurance" to bad,
                    ),
                )
            assertTrue(resAssurance.isErr, "Expected invalid required_identity_assurance '$bad' to fail")
            assertEquals("invalid_request", resAssurance.error.code)

            val resPurpose =
                parseAuthorizationParameters(
                    mapOf(
                        "client_id" to clientId,
                        "response_type" to "code",
                        "idv_purpose" to bad,
                    ),
                )
            assertTrue(resPurpose.isErr, "Expected invalid idv_purpose '$bad' to fail")
            assertEquals("invalid_request", resPurpose.error.code)
        }
    }

    @Test
    fun plainAal2DoesNotSatisfyPhishingResistantRequests() = runTest {
        for (requested in listOf("phr", "phrh")) {
            val outcome = runAuthorize(
                queryParameters = mapOf(
                    "client_id" to clientId,
                    "response_type" to "code",
                    "redirect_uri" to redirectUri,
                    "acr_values" to requested,
                ),
                activeSession = loginSession().copy(acr = "urn:nist:sp:800-63:aal2"),
                evaluator = null,
            )
            assertEquals(false, assertIs<AuthorizationRequestOutcome.NeedsLogin>(outcome).forceReauth)
        }
    }

    @Test
    fun activeSessionWithoutRequiredAssuranceRedirectsToLoginWithPropagatedParams() =
        runTest {
            val storedSessions = mutableListOf<AuthorizationSession>()
            val evaluator =
                IdentityAssuranceStepUpEvaluator { _, _, required, _, _ ->
                    Ok(IdentityAssuranceEvaluation.Unsatisfied(reason = "no active assurance for $required"))
                }
            val outcome =
                runAuthorize(
                    queryParameters =
                        mapOf(
                            "client_id" to clientId,
                            "response_type" to "code",
                            "redirect_uri" to redirectUri,
                            "acr_values" to "https://sphereon.com/assurance/aal/2",
                            "max_age" to "300",
                            "required_identity_assurance" to "HIGH",
                            "idv_purpose" to "authz.admin.grant",
                        ),
                    activeSession = loginSession(),
                    evaluator = evaluator,
                    onPendingStored = { storedSessions += it },
                )

            val needsLogin = assertIs<AuthorizationRequestOutcome.NeedsLogin>(outcome)
            assertEquals(false, needsLogin.forceReauth)
            assertTrue(needsLogin.loginUrl.contains("required_identity_assurance=HIGH"), needsLogin.loginUrl)
            assertTrue(needsLogin.loginUrl.contains("idv_purpose=authz.admin.grant"), needsLogin.loginUrl)
            assertTrue(needsLogin.loginUrl.contains("acr_values="), needsLogin.loginUrl)
            assertTrue(needsLogin.loginUrl.contains("max_age=300"), needsLogin.loginUrl)

            val persisted = storedSessions.single()
            assertEquals("HIGH", persisted.requiredIdentityAssurance)
            assertEquals("authz.admin.grant", persisted.idvPurpose)
        }

    @Test
    fun activeSessionFailsClosedToInteractiveStepUpWhenNoEvaluatorIsWired() =
        runTest {
            val outcome =
                runAuthorize(
                    queryParameters =
                        mapOf(
                            "client_id" to clientId,
                            "response_type" to "code",
                            "redirect_uri" to redirectUri,
                            "required_identity_assurance" to "SUBSTANTIAL",
                        ),
                    activeSession = loginSession(),
                    evaluator = null,
                )
            val needsLogin = assertIs<AuthorizationRequestOutcome.NeedsLogin>(outcome)
            assertEquals(false, needsLogin.forceReauth)
            assertTrue(needsLogin.loginUrl.contains("required_identity_assurance=SUBSTANTIAL"), needsLogin.loginUrl)
        }

    @Test
    fun activeSessionFailsClosedToInteractiveStepUpWhenEvaluatorErrors() =
        runTest {
            val evaluator =
                IdentityAssuranceStepUpEvaluator { _, _, _, _, _ ->
                    Err(IdkError.SERVICE_UNAVAILABLE_ERROR(message = "store unavailable"))
                }
            val outcome =
                runAuthorize(
                    queryParameters =
                        mapOf(
                            "client_id" to clientId,
                            "response_type" to "code",
                            "redirect_uri" to redirectUri,
                            "required_identity_assurance" to "SUBSTANTIAL",
                        ),
                    activeSession = loginSession(),
                    evaluator = evaluator,
                )
            assertIs<AuthorizationRequestOutcome.NeedsLogin>(outcome)
        }

    @Test
    fun activeSessionSatisfyingRequiredAssuranceIssuesCodeInline() =
        runTest {
            val evaluator =
                IdentityAssuranceStepUpEvaluator { _, subject, required, purpose, _ ->
                    assertEquals("alice", subject)
                    assertEquals("SUBSTANTIAL", required)
                    assertEquals("authz.admin", purpose)
                    Ok(IdentityAssuranceEvaluation.Satisfied(achievedLevel = "high", achievedAt = now))
                }
            val outcome =
                runAuthorize(
                    queryParameters =
                        mapOf(
                            "client_id" to clientId,
                            "response_type" to "code",
                            "redirect_uri" to redirectUri,
                            "required_identity_assurance" to "SUBSTANTIAL",
                            "idv_purpose" to "authz.admin",
                        ),
                    activeSession = loginSession(),
                    evaluator = evaluator,
                )
            assertIs<AuthorizationRequestOutcome.WalletCompleted>(outcome)
        }

    @Test
    fun promptNoneWithUnsatisfiedRequiredAssuranceFailsLoginRequired() =
        runTest {
            val evaluator =
                IdentityAssuranceStepUpEvaluator { _, _, _, _, _ ->
                    Ok(IdentityAssuranceEvaluation.Unsatisfied(reason = "insufficient level", achievedLevel = "low"))
                }
            val outcome =
                runAuthorize(
                    queryParameters =
                        mapOf(
                            "client_id" to clientId,
                            "response_type" to "code",
                            "redirect_uri" to redirectUri,
                            "prompt" to "none",
                            "required_identity_assurance" to "HIGH",
                        ),
                    activeSession = loginSession(),
                    evaluator = evaluator,
                )
            val err = assertIs<AuthorizationRequestOutcome.PostRedirectError>(outcome)
            assertEquals("login_required", err.error)
        }

    @Test
    fun callbackRejectsWithAccessDeniedWhenRequiredAssuranceStillUnsatisfied() =
        runTest {
            var codeIssued = false
            val pending =
                pendingSession(
                    sessionId = "pending-idv-unsatisfied",
                    requiredIdentityAssurance = "HIGH",
                    idvPurpose = "authz.admin",
                )
            val command =
                callbackCommand(
                    pending = pending,
                    evaluator =
                        IdentityAssuranceStepUpEvaluator { _, _, _, _, _ ->
                            Ok(IdentityAssuranceEvaluation.Unsatisfied(reason = "IDV skipped", achievedLevel = "low"))
                        },
                    onCreateCode = { codeIssued = true },
                )

            val result = command.execute(HandleAuthorizeCallbackArgs(sessionId = pending.sessionId))

            assertTrue(result.isErr)
            assertEquals("access_denied", result.error.code)
            assertEquals(false, codeIssued, "Authorization code must not be issued when required identity assurance is unsatisfied")
        }

    @Test
    fun callbackRejectsWithAccessDeniedWhenEvaluatorErrors() =
        runTest {
            var codeIssued = false
            val pending =
                pendingSession(
                    sessionId = "pending-idv-error",
                    requiredIdentityAssurance = "SUBSTANTIAL",
                )
            val command =
                callbackCommand(
                    pending = pending,
                    evaluator =
                        IdentityAssuranceStepUpEvaluator { _, _, _, _, _ ->
                            Err(IdkError.SERVICE_UNAVAILABLE_ERROR(message = "account store down"))
                        },
                    onCreateCode = { codeIssued = true },
                )

            val result = command.execute(HandleAuthorizeCallbackArgs(sessionId = pending.sessionId))

            assertTrue(result.isErr)
            assertEquals("access_denied", result.error.code)
            assertEquals(false, codeIssued)
        }

    @Test
    fun callbackIssuesCodeOnceRequiredAssuranceIsSatisfied() =
        runTest {
            var codeIssued = false
            val pending =
                pendingSession(
                    sessionId = "pending-idv-ok",
                    requiredIdentityAssurance = "SUBSTANTIAL",
                    idvPurpose = "authz.admin",
                )
            val command =
                callbackCommand(
                    pending = pending,
                    evaluator =
                        IdentityAssuranceStepUpEvaluator { _, subject, required, purpose, _ ->
                            assertEquals("alice", subject)
                            assertEquals("SUBSTANTIAL", required)
                            assertEquals("authz.admin", purpose)
                            Ok(IdentityAssuranceEvaluation.Satisfied(achievedLevel = "substantial", achievedAt = now))
                        },
                    onCreateCode = { codeIssued = true },
                )

            val result = command.execute(HandleAuthorizeCallbackArgs(sessionId = pending.sessionId))

            assertTrue(result.isOk, "Expected Ok once required identity assurance is satisfied: $result")
            assertEquals(true, codeIssued)
            assertEquals("AC-stepup", result.value.code)
        }

    private fun loginSession(): OidcLoginSession =
        OidcLoginSession(
            sessionId = "oidc-sid-1",
            sub = "alice",
            authTime = now - 1.minutes,
            authMethod = AuthenticationMethod.PASSWORD,
            acr = "https://sphereon.com/assurance/aal/2",
            createdAt = now - 1.minutes,
            absoluteExpiresAt = now + 60.minutes,
            idleExpiresAt = now + 30.minutes,
        )

    private fun pendingSession(
        sessionId: String,
        requiredIdentityAssurance: String?,
        idvPurpose: String? = null,
    ): AuthorizationSession =
        AuthorizationSession(
            sessionId = sessionId,
            clientId = clientId,
            state = "state-1",
            responseType = "code",
            responseMode = OAuth2ResponseMode.QUERY,
            redirectUri = redirectUri,
            createdAt = now,
            expiresAt = now + 10.minutes,
            requiredIdentityAssurance = requiredIdentityAssurance,
            idvPurpose = idvPurpose,
        )

    private suspend fun runAuthorize(
        queryParameters: Map<String, String>,
        activeSession: OidcLoginSession?,
        evaluator: IdentityAssuranceStepUpEvaluator?,
        onPendingStored: (AuthorizationSession) -> Unit = {},
    ): AuthorizationRequestOutcome {
        val realParser = ParseAuthorizationRequestCommandImpl(ctx.execution)
        val service =
            object : StubAuthorizationServerService() {
                override val commands: AuthorizationServerService.Commands =
                    object : BaseStubCommands() {
                        override val parseAuthorizationRequest: ParseAuthorizationRequestCommand = realParser
                        override val verifyAuthorizationRequest: VerifyAuthorizationRequestCommand =
                            object : VerifyAuthorizationRequestCommand {
                                override val inputTypeToken = typeToken<AuthorizationRequestData>()
                                override val outputTypeToken = typeToken<VerifiedAuthorizationRequest>()
                                override val isEnabled = true

                                override suspend fun execute(args: AuthorizationRequestData) =
                                    Ok(
                                        VerifiedAuthorizationRequest(
                                            request = args,
                                            clientId = args.clientId,
                                            redirectUri = args.redirectUri ?: redirectUri,
                                            grantedScopes = emptyList(),
                                            pkceRequired = false,
                                            parRequired = false,
                                            responseMode = OAuth2ResponseMode.QUERY,
                                        ),
                                    )
                            }
                        override val createAuthorizationSession: CreateAuthorizationSessionCommand =
                            object : CreateAuthorizationSessionCommand {
                                override val inputTypeToken = typeToken<VerifiedAuthorizationRequest>()
                                override val outputTypeToken = typeToken<AuthorizationSession>()
                                override val isEnabled = true

                                override suspend fun execute(args: VerifiedAuthorizationRequest) =
                                    Ok(
                                        AuthorizationSession(
                                            sessionId = "authz-stepup-1",
                                            clientId = args.clientId,
                                            state = args.request.state,
                                            responseType = "code",
                                            responseMode = args.responseMode,
                                            redirectUri = args.redirectUri,
                                            acrValues = args.request.acrValues,
                                            maxAge = args.request.maxAge?.toLong(),
                                            createdAt = now,
                                            expiresAt = now + 15.minutes,
                                            requiredIdentityAssurance = args.request.requiredIdentityAssurance,
                                            idvPurpose = args.request.idvPurpose,
                                        ),
                                    )
                            }
                        override val createAuthorizationCode: CreateAuthorizationCodeCommand =
                            object : CreateAuthorizationCodeCommand {
                                override val inputTypeToken = typeToken<CreateAuthorizationCodeArgs>()
                                override val outputTypeToken = typeToken<StringResult>()
                                override val isEnabled = true

                                override suspend fun execute(args: CreateAuthorizationCodeArgs) = Ok(StringResult("AC-inline"))
                            }
                        override val createAuthorizationResponse: CreateAuthorizationResponseCommand =
                            object : CreateAuthorizationResponseCommand {
                                override val inputTypeToken = typeToken<CreateAuthorizationResponseArgs>()
                                override val outputTypeToken = typeToken<AuthorizationResponseData>()
                                override val isEnabled = true

                                override suspend fun execute(args: CreateAuthorizationResponseArgs) =
                                    Ok(
                                        AuthorizationResponseData(
                                            code = args.code,
                                            state = args.state,
                                            redirectUri = "${args.redirectUri}?code=${args.code}",
                                            responseMode = args.responseMode,
                                        ),
                                    )
                            }
                    }
            }
        val loginStore =
            object : OidcLoginSessionStore {
                override suspend fun create(session: OidcLoginSession): IdkResult<OidcLoginSession, OidcLoginSessionStoreError> = Ok(session)

                override suspend fun findById(sessionId: String): IdkResult<OidcLoginSession?, OidcLoginSessionStoreError> = Ok(activeSession)

                override suspend fun touch(
                    sessionId: String,
                    now: Instant,
                    idleTtlSeconds: Int,
                ): IdkResult<OidcLoginSession?, OidcLoginSessionStoreError> = Ok(activeSession)

                override suspend fun recordRpParticipation(
                    sessionId: String,
                    clientId: String,
                    sid: String,
                ): IdkResult<OidcLoginSession?, OidcLoginSessionStoreError> = Ok(null)

                override suspend fun revoke(sessionId: String) = Ok(Unit)

                override suspend fun revokeAllForUser(sub: String) = Ok(Unit)
            }
        val loginIdProvider =
            object : OidcLoginSessionIdProvider {
                override fun currentLoginSessionId(): String? = activeSession?.sessionId
            }
        val pendingStore =
            object : PendingAuthorizationSessionStore {
                override suspend fun create(session: AuthorizationSession): IdkResult<AuthorizationSession, IdkError> {
                    onPendingStored(session)
                    return Ok(session)
                }

                override suspend fun findById(sessionId: String): IdkResult<AuthorizationSession?, IdkError> = Ok(null)

                override suspend fun remove(sessionId: String): IdkResult<Unit, IdkError> = Ok(Unit)
            }
        val command =
            StandardAuthorizeRequestCommandImpl(
                execution = ctx.execution,
                authorizationServerService = service,
                clientRegistry = StubClientRegistry(redirectUri),
                serversConfigProvider =
                    TestOAuth2ServersConfigProvider(
                        OAuth2ServersConfig(
                            servers = mapOf("default" to OAuth2ServerInstanceConfig(issuer = issuer)),
                        ),
                    ),
                userAuthProvider = StubUserAuthProvider(null),
                pendingAuthorizationSessionStore = pendingStore,
                loginSessionStore = loginStore,
                loginSessionIdProvider = loginIdProvider,
                authenticationRoutePlanner =
                    StubAuthenticationRoutePlanner {
                        AuthenticationRouteDecision(
                            route = AuthenticationRoute.LOCAL_LOGIN,
                            hostedAuthorizationServerId = "11111111-1111-4111-8111-111111111111",
                            hostedAuthorizationServerRevision = 1,
                            localLoginAllowed = true,
                        )
                    },
                verifyRequestObjectCommand = StubVerifyRequestObjectCommand(ctx.execution),
                clock = FixedClock(now),
                credentialIssuerAudienceResolver = NoCredentialIssuerAudienceResolver(),
                unregisteredClientAdmissionRule = Oid4vciUnregisteredWalletAdmissionRule(),
                identityAssuranceStepUpEvaluator = evaluator,
            )
        val result =
            command.execute(
                HandleAuthorizeRequestArgs(
                    queryParameters = queryParameters,
                    returnUrl = "$issuer/authorize/callback",
                ),
            )
        assertTrue(result.isOk)
        return result.value
    }

    private fun callbackCommand(
        pending: AuthorizationSession,
        evaluator: IdentityAssuranceStepUpEvaluator?,
        onCreateCode: () -> Unit,
    ): HandleAuthorizeCallbackCommandImpl {
        val map = mutableMapOf(pending.sessionId to pending)
        val store =
            object : PendingAuthorizationSessionStore {
                override suspend fun create(session: AuthorizationSession) = Ok(session).also { map[session.sessionId] = session }

                override suspend fun findById(sessionId: String) = Ok(map[sessionId])

                override suspend fun consume(sessionId: String) = Ok(map.remove(sessionId))

                override suspend fun remove(sessionId: String) = Ok(Unit).also { map.remove(sessionId) }
            }
        val service =
            object : StubAuthorizationServerService() {
                override val commands: AuthorizationServerService.Commands =
                    object : BaseStubCommands() {
                        override val createAuthorizationCode: CreateAuthorizationCodeCommand =
                            object : CreateAuthorizationCodeCommand {
                                override val inputTypeToken = typeToken<CreateAuthorizationCodeArgs>()
                                override val outputTypeToken = typeToken<StringResult>()
                                override val isEnabled = true

                                override suspend fun execute(args: CreateAuthorizationCodeArgs): IdkResult<StringResult, IdkError> {
                                    onCreateCode()
                                    return Ok(StringResult("AC-stepup"))
                                }
                            }
                        override val createAuthorizationResponse: CreateAuthorizationResponseCommand =
                            object : CreateAuthorizationResponseCommand {
                                override val inputTypeToken = typeToken<CreateAuthorizationResponseArgs>()
                                override val outputTypeToken = typeToken<AuthorizationResponseData>()
                                override val isEnabled = true

                                override suspend fun execute(args: CreateAuthorizationResponseArgs) =
                                    Ok(
                                        AuthorizationResponseData(
                                            code = args.code,
                                            state = args.state,
                                            redirectUri = "${args.redirectUri}?code=${args.code}",
                                            responseMode = args.responseMode,
                                        ),
                                    )
                            }
                    }
            }
        val authUser =
            AuthenticatedUser(
                userId = "alice",
                authenticatedAt = now,
                authenticationMethod = AuthenticationMethod.PASSWORD,
            )
        return HandleAuthorizeCallbackCommandImpl(
            execution = ctx.execution,
            authorizationServerService = service,
            pendingAuthorizationSessionStore = store,
            userAuthProvider = StubUserAuthProvider(authUser),
            loginSessionIdProvider = DefaultOidcLoginSessionIdProvider(),
            loginSessionStore = InMemoryOidcLoginSessionStore(FixedClock(now)),
            identityAssuranceStepUpEvaluator = evaluator,
        ).also { it.clock = FixedClock(now) }
    }

    private open class BaseStubCommands : AuthorizationServerService.Commands {
        override val parseTokenRequest get() = throw NotImplementedError()
        override val verifyAuthorizationCodeGrant get() = throw NotImplementedError()
        override val verifyRefreshTokenGrant get() = throw NotImplementedError()
        override val verifyClientCredentialsGrant get() = throw NotImplementedError()
        override val verifyPreAuthorizedCodeGrant get() = throw NotImplementedError()
        override val createAccessToken get() = throw NotImplementedError()
        override val createRefreshToken get() = throw NotImplementedError()
        override val createTokenResponse get() = throw NotImplementedError()
        override val parseAuthorizationRequest: ParseAuthorizationRequestCommand get() = throw NotImplementedError()
        override val verifyAuthorizationRequest: VerifyAuthorizationRequestCommand get() = throw NotImplementedError()
        override val createAuthorizationSession: CreateAuthorizationSessionCommand get() = throw NotImplementedError()
        override val createAuthorizationCode: CreateAuthorizationCodeCommand get() = throw NotImplementedError()
        override val createAuthorizationResponse: CreateAuthorizationResponseCommand get() = throw NotImplementedError()
        override val createAuthorizationErrorResponse: CreateAuthorizationErrorResponseCommand
            get() =
                object : CreateAuthorizationErrorResponseCommand {
                    override val inputTypeToken = typeToken<CreateAuthorizationErrorResponseArgs>()
                    override val outputTypeToken = typeToken<AuthorizationErrorResponseData>()
                    override val isEnabled = true

                    override suspend fun execute(args: CreateAuthorizationErrorResponseArgs) =
                        Ok(
                            AuthorizationErrorResponseData(
                                error = args.error,
                                errorDescription = args.errorDescription,
                                state = args.state,
                                redirectUri = args.redirectUri,
                                responseMode = args.responseMode,
                            ),
                        )
                }
        override val parsePushedAuthorizationRequest get() = throw NotImplementedError()
        override val verifyPushedAuthorizationRequest get() = throw NotImplementedError()
        override val createRequestUri get() = throw NotImplementedError()
        override val createPushedAuthorizationResponse get() = throw NotImplementedError()
        override val retrieveAuthorizationRequestByUri get() = throw NotImplementedError()
        override val parseIntrospectionRequest get() = throw NotImplementedError()
        override val introspectToken get() = throw NotImplementedError()
        override val parseRevocationRequest get() = throw NotImplementedError()
        override val revokeToken get() = throw NotImplementedError()
        override val buildServerMetadata get() = throw NotImplementedError()
        override val verifyClientAuthentication get() = throw NotImplementedError()
        override val createAttestationChallenge get() = throw NotImplementedError()
        override val createIdToken get() = throw NotImplementedError()
        override val getUserInfo get() = throw NotImplementedError()
        override val getJwks get() = throw NotImplementedError()
    }

    private class StubClientRegistry(
        private val redirectUri: String,
    ) : ClientRegistry {
        override suspend fun getClient(clientId: String) =
            Ok(
                ClientRegistration(
                    clientId = clientId,
                    grantTypes = listOf(GrantType.AUTHORIZATION_CODE),
                    redirectUris = listOf(redirectUri),
                ),
            )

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

        override suspend fun clientExists(clientId: String) = Ok(true)

        override suspend fun verifyClientCredentials(
            clientId: String,
            clientSecret: String,
        ) = Ok(false)
    }

    private class StubUserAuthProvider(
        private val user: AuthenticatedUser?,
    ) : UserAuthenticationProvider {
        override suspend fun getAuthenticatedUser(sessionId: String): IdkResult<AuthenticatedUser?, AuthenticationError> = Ok(user)

        override suspend fun initiateAuthentication(
            sessionId: String,
            returnUrl: String,
            hint: AuthenticationHint?,
            context: AuthenticationContext?,
        ): IdkResult<String, AuthenticationError> = Ok("https://idp.example/login")

        override suspend fun authenticateWithCredentials(
            credentials: UserCredentials,
            context: AuthenticationContext?,
        ) = Ok(null)

        override suspend fun logout(userId: String) = Ok(Unit)

        override suspend fun getUserInfo(userId: String): IdkResult<UserInfo, AuthenticationError> = Ok(UserInfo(userId = userId))

        override suspend fun isAuthenticationMethodAvailable(method: AuthenticationMethod) = Ok(false)
    }

    private class FixedClock(
        private val instant: Instant,
    ) : Clock {
        override fun now(): Instant = instant
    }
}
