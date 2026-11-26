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

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.TypeToken
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.conf.ConfigService
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.data.store.kv.KvNamespace
import com.sphereon.data.store.kv.KvPutResult
import com.sphereon.data.store.kv.KvStore
import com.sphereon.data.store.kv.KvStoreConfigBase
import com.sphereon.data.store.kv.impl.KvStoreManager
import com.sphereon.openid.oid4vp.common.vpTokenOf
import com.sphereon.openid.oid4vp.verifier.ParsedAuthorizationResponse
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSessionError
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSessionErrorSource
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.yield
import kotlin.time.Duration
import com.sphereon.core.api.error.sourceAs
import com.sphereon.oauth2.common.jarm.JarmMode
import com.sphereon.oauth2.common.jarm.JarmResponsePayload
import com.sphereon.oauth2.common.jarm.JarmVerificationResult
import com.sphereon.oauth2.common.jarm.VerifyJarmResponseArgs
import com.sphereon.oauth2.common.jarm.VerifyJarmResponseCommand
import com.sphereon.oauth2.common.model.AuthorizationRequest
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import com.sphereon.openid.oid4vp.dcql.DcqlQuery
import com.sphereon.openid.oid4vp.dcql.sdJwtVcMeta
import com.sphereon.openid.oid4vp.universal.GetAuthorizationRequestStatusOutput
import com.sphereon.openid.oid4vp.verifier.HandleDirectPostResponseArgs
import com.sphereon.openid.oid4vp.verifier.ParseAuthorizationResponseArgs
import com.sphereon.openid.oid4vp.verifier.ValidateAuthorizationResponseArgs
import com.sphereon.openid.oid4vp.verifier.ValidateAuthorizationResponseCommand
import com.sphereon.openid.oid4vp.verifier.ValidationResult
import com.sphereon.openid.oid4vp.verifier.WalletAuthorizationError
import com.sphereon.openid.oid4vp.verifier.callback.AuthorizationSessionCallbackDispatcher
import com.sphereon.openid.oid4vp.verifier.hook.AuthorizationExchangeHook
import com.sphereon.openid.oid4vp.verifier.hook.CallerSessionPostPresentationHookExecutor
import com.sphereon.openid.oid4vp.verifier.hook.PresentationFailureContext
import com.sphereon.openid.oid4vp.verifier.hook.PresentationFailureReason
import com.sphereon.openid.oid4vp.verifier.impl.testutil.Oid4vpVerifierTestContext
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSession
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSessionCallbackConfig
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSessionStatus
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock

/**
 * An Authorization Error Response (OpenID4VP 1.0 §8.5), such as a holder declining, is a processed answer: the
 * direct_post handler records the wallet's code on the session as a soft decline, issues no response_code, stores no
 * presentation and runs no validation. A later presentation still replaces the decline; a verifier error stays
 * terminal; transitions of one session are serialised. Normal responses keep every check.
 */
class WalletAuthorizationErrorResponseTest {
    private val clientId = "https://verifier.example.com"
    private val callbackUrl = "https://receiver.example.com/cb"

    private class Rig(
        val handle: HandleDirectPostResponseCommandImpl,
        val sessions: KvAuthorizationSessionStore,
        val validate: CountingValidateCommand,
        val callbacks: MutableList<GetAuthorizationRequestStatusOutput>,
    )

    private fun rig(
        jarm: VerifyJarmResponseCommand = UnusedJarmCommand(),
        kvStoreManager: KvStoreManager = KvStoreTestKvStoreManager(Clock.System),
        validate: CountingValidateCommand = CountingValidateCommand(),
        exchangeHook: AuthorizationExchangeHook? = null,
    ): Rig {
        val execution = Oid4vpVerifierTestContext("wallet-error-response-test", this).execution
        val callbacks = mutableListOf<GetAuthorizationRequestStatusOutput>()
        val sessions =
            KvAuthorizationSessionStore(
                kvStoreManager = kvStoreManager,
                kvStoreService = KvStoreTestNoOpKvStoreService(),
                dcqlQueryConfigurationStore = KvStoreTestNoOpDcqlQueryConfigurationStore(),
                callbackDispatcher =
                    object : AuthorizationSessionCallbackDispatcher {
                        override suspend fun dispatch(
                            url: String,
                            status: GetAuthorizationRequestStatusOutput,
                        ): IdkResult<Unit, IdkError> {
                            callbacks += status
                            return Ok(Unit)
                        }
                    },
                statusResponseMapper = AuthorizationSessionStatusResponseMapperImpl(),
                appLogManager = KvStoreTestAppLogManager(),
                execution = execution,
                clock = Clock.System,
            )
        val handle =
            HandleDirectPostResponseCommandImpl(
                execution = execution,
                parseAuthorizationResponseCommand = ParseAuthorizationResponseCommandImpl(execution, jarm),
                validateAuthorizationResponseCommand = validate,
                authorizationSessionStore = sessions,
                responseCodeStore =
                    KvResponseCodeStore(
                        kvStoreManager = KvStoreTestKvStoreManager(Clock.System),
                        kvStoreService = KvStoreTestNoOpKvStoreService(),
                        execution = execution,
                        clock = Clock.System,
                    ),
                postPresentationHookExecutor = CallerSessionPostPresentationHookExecutor(),
                exchangeHook = exchangeHook,
            )
        return Rig(handle, sessions, validate, callbacks)
    }

    private class FailureRecorder : AuthorizationExchangeHook {
        val failures = mutableListOf<PresentationFailureContext>()

        override suspend fun onPresentationFailed(context: PresentationFailureContext) {
            failures += context
        }
    }

    @Test
    fun aWalletErrorIsReportedOnceAsAFailedPresentationWithTheWalletsCode() =
        runTest {
            val recorder = FailureRecorder()
            val rig = rig(exchangeHook = recorder)
            rig.liveSession("reported-state")
            val decline = args("reported-state", mapOf("error" to "access_denied", "error_description" to "The holder declined", "state" to "reported-state"))

            rig.handle.handleDirectPostResponse(decline).getOrThrow()
            // A repeated decline keeps the first one and is not reported again.
            rig.handle.handleDirectPostResponse(decline).getOrThrow()

            val failure = recorder.failures.single()
            assertEquals(PresentationFailureReason.WALLET_ERROR, failure.reason)
            assertEquals("access_denied", failure.error)
            assertEquals("The holder declined", failure.errorDescription)
            assertEquals("reported-state", failure.session.correlationId)
        }

    @Test
    fun anErrorForAFinishedSessionIsNotReportedAsAFailure() =
        runTest {
            val recorder = FailureRecorder()
            val rig = rig(exchangeHook = recorder)
            rig.liveSession("finished-reported", status = AuthorizationSessionStatus.AUTHORIZATION_RESPONSE_VERIFIED)

            val result = rig.handle.handleDirectPostResponse(args("finished-reported", mapOf("error" to "access_denied", "state" to "finished-reported")))

            assertTrue(result.isErr)
            assertTrue(recorder.failures.isEmpty())
        }

    private fun request(state: String) = AuthorizationRequest(clientId = clientId, redirectUri = "$clientId/response", state = state)

    private val dcql = DcqlQuery(credentials = listOf(DcqlCredentialQuery(id = "diploma", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:diploma"))))

    private suspend fun Rig.liveSession(
        state: String,
        status: AuthorizationSessionStatus = AuthorizationSessionStatus.AUTHORIZATION_REQUEST_RETRIEVED,
        responseMode: String? = null,
    ) {
        val now = Clock.System.now().toEpochMilliseconds()
        val session =
            AuthorizationSession(
                instanceId = "verifier-instance-wallet-error",
                sessionId = "session-$state",
                correlationId = state,
                dcqlQuery = dcql,
                authorizationRequest = request(state).copy(responseMode = responseMode),
                status = status,
                callback = AuthorizationSessionCallbackConfig(url = callbackUrl),
                createdAt = now,
                updatedAt = now,
                expiresAt = now + 600_000,
            )
        assertTrue(sessions.put(state, session, 600).isOk)
        callbacks.clear()
    }

    private fun args(
        state: String,
        params: Map<String, String>,
        redirectUri: String = "https://verifier.example.com/done",
    ) = HandleDirectPostResponseArgs(
        responseParams = params,
        originalRequest = request(state),
        dcqlQuery = dcql,
        redirectUri = redirectUri,
    )

    @Test
    fun accessDeniedForALiveSessionSucceedsAndEndsTheSessionInErrorWithThatCode() =
        runTest {
            val rig = rig()
            rig.liveSession("declined-state")

            val handled =
                rig.handle
                    .handleDirectPostResponse(
                        args("declined-state", mapOf("error" to "access_denied", "error_description" to "The holder declined", "state" to "declined-state")),
                    ).getOrThrow()

            assertEquals("access_denied", handled.error)
            assertNull(handled.responseCode)
            assertNull(handled.expiresAt)
            assertEquals("https://verifier.example.com/done", handled.redirectUri)

            val session = assertNotNull(rig.sessions.getByCorrelationId("declined-state").getOrThrow())
            assertEquals(AuthorizationSessionStatus.ERROR, session.status)
            assertEquals("access_denied", session.error?.code)
            assertEquals(AuthorizationSessionErrorSource.WALLET, session.error?.source)
            // The wallet's own text stays on the session record only; status reads and callbacks carry verifier text.
            assertEquals("The holder declined", session.error?.walletDescription)
            assertEquals("The wallet answered the request with access_denied", session.error?.message)
            // The wallet presented nothing, so nothing is stored or validated as a presentation.
            assertNull(session.parsedResponse)
            assertNull(session.validationResult)
            assertEquals(0, rig.validate.invocations)

            // A status read and the session's callback both report the decline.
            val status = AuthorizationSessionStatusResponseMapperImpl().build(session, emptyList())
            assertEquals(AuthorizationSessionStatus.ERROR, status.status)
            assertEquals("access_denied", status.error?.code)
            val delivered = rig.callbacks.single()
            assertEquals(AuthorizationSessionStatus.ERROR, delivered.status)
            assertEquals("access_denied", delivered.error?.code)
            assertFalse(delivered.error!!.message.contains("holder declined"))
            assertFalse(status.error!!.message.contains("holder declined"))
        }

    @Test
    fun anErrorWithoutDescriptionRecordsAReadableMessage() =
        runTest {
            val rig = rig()
            rig.liveSession("plain-decline", status = AuthorizationSessionStatus.AUTHORIZATION_REQUEST_CREATED)

            rig.handle.handleDirectPostResponse(args("plain-decline", mapOf("error" to "access_denied", "state" to "plain-decline"))).getOrThrow()

            val session = assertNotNull(rig.sessions.getByCorrelationId("plain-decline").getOrThrow())
            assertEquals("access_denied", session.error?.code)
            assertTrue(session.error!!.message.contains("access_denied"))
        }

    @Test
    fun anEncryptedErrorResponseIsRecordedLikeAPlainOne() =
        runTest {
            val rig =
                rig(
                    jarm =
                        FixedJarmCommand(
                            JarmVerificationResult(
                                payload =
                                    JarmResponsePayload(
                                        state = "encrypted-decline",
                                        responseParameters = JsonObject(mapOf("error" to JsonPrimitive("access_denied"))),
                                    ),
                                mode = JarmMode.ENCRYPTED,
                                decrypted = true,
                            ),
                        ),
                )
            rig.liveSession("encrypted-decline")

            val handled = rig.handle.handleDirectPostResponse(args("encrypted-decline", mapOf("response" to "header.key.iv.ciphertext.tag"))).getOrThrow()

            assertEquals("access_denied", handled.error)
            val session = assertNotNull(rig.sessions.getByCorrelationId("encrypted-decline").getOrThrow())
            assertEquals(AuthorizationSessionStatus.ERROR, session.status)
            assertEquals("access_denied", session.error?.code)
            assertNull(session.parsedResponse)
            assertEquals(0, rig.validate.invocations)
        }

    @Test
    fun anErrorForAFinishedSessionIsRefusedAndLeavesItUnchanged() =
        runTest {
            val rig = rig()
            rig.liveSession("finished-state", status = AuthorizationSessionStatus.AUTHORIZATION_RESPONSE_VERIFIED)

            val result = rig.handle.handleDirectPostResponse(args("finished-state", mapOf("error" to "access_denied", "state" to "finished-state")))

            assertFalse(result.isOk)
            assertEquals(IdkError.INVALID_STATE(message = "probe").code, result.error.code)
            val session = assertNotNull(rig.sessions.getByCorrelationId("finished-state").getOrThrow())
            assertEquals(AuthorizationSessionStatus.AUTHORIZATION_RESPONSE_VERIFIED, session.status)
            assertNull(session.error)
            assertTrue(rig.callbacks.isEmpty())
        }

    @Test
    fun anErrorForAnUnknownSessionIsRefusedAsNotFound() =
        runTest {
            val rig = rig()

            val result = rig.handle.handleDirectPostResponse(args("unknown-state", mapOf("error" to "access_denied", "state" to "unknown-state")))

            assertFalse(result.isOk)
            assertEquals(IdkError.NOT_FOUND_ERROR(message = "probe").code, result.error.code)
        }

    @Test
    fun anErrorWhoseStateDoesNotMatchTheSessionIsRefused() =
        runTest {
            val rig = rig()
            rig.liveSession("expected-state")

            val result = rig.handle.handleDirectPostResponse(args("expected-state", mapOf("error" to "access_denied", "state" to "other-state")))

            assertFalse(result.isOk)
            assertTrue(result.error.message.defaultMessage.contains("State mismatch"))
            assertEquals(
                AuthorizationSessionStatus.AUTHORIZATION_REQUEST_RETRIEVED,
                rig.sessions.getByCorrelationId("expected-state").getOrThrow()?.status,
            )
        }

    @Test
    fun anErrorMixedWithAPresentationOrAMalformedCodeIsRefused() =
        runTest {
            val rig = rig()
            rig.liveSession("mixed-state")

            val mixed =
                rig.handle.handleDirectPostResponse(
                    args("mixed-state", mapOf("error" to "access_denied", "vp_token" to """{"diploma":["a.b.c"]}""", "state" to "mixed-state")),
                )
            val malformed = rig.handle.handleDirectPostResponse(args("mixed-state", mapOf("error" to "access denied\"", "state" to "mixed-state")))

            assertFalse(mixed.isOk)
            assertFalse(malformed.isOk)
            assertNull(mixed.error.sourceAs<WalletAuthorizationError>())
            assertEquals(
                AuthorizationSessionStatus.AUTHORIZATION_REQUEST_RETRIEVED,
                rig.sessions.getByCorrelationId("mixed-state").getOrThrow()?.status,
            )
            assertEquals(0, rig.validate.invocations)
        }

    @Test
    fun theParserReportsTheWalletErrorAsItsTypedSource() =
        runTest {
            val parse = ParseAuthorizationResponseCommandImpl(Oid4vpVerifierTestContext("wallet-error-parse-test", this@WalletAuthorizationErrorResponseTest).execution, UnusedJarmCommand())

            val result =
                parse.parseAuthorizationResponse(
                    ParseAuthorizationResponseArgs(
                        responseParams = mapOf("error" to "access_denied", "error_description" to "declined", "state" to "s-1"),
                        originalRequest = request("s-1"),
                    ),
                )

            assertTrue(result is Err)
            assertEquals("access_denied", result.error.code)
            val source = assertNotNull(result.error.sourceAs<WalletAuthorizationError>())
            assertEquals(WalletAuthorizationError(error = "access_denied", errorDescription = "declined", state = "s-1"), source)
        }

    @Test
    fun aNormalResponseIsStillParsedValidatedAndGivenAResponseCode() =
        runTest {
            val rig = rig()
            rig.liveSession("presented-state")

            val handled =
                rig.handle
                    .handleDirectPostResponse(
                        args("presented-state", mapOf("vp_token" to """{"diploma":["eyJhbGciOiJFUzI1NiJ9.payload.sig"]}""", "state" to "presented-state")),
                    ).getOrThrow()

            assertEquals(1, rig.validate.invocations)
            assertNull(handled.error)
            assertTrue(assertNotNull(handled.responseCode).isNotEmpty())
            assertTrue(handled.redirectUri.startsWith("https://verifier.example.com/done?response_code="))
            val session = assertNotNull(rig.sessions.getByCorrelationId("presented-state").getOrThrow())
            assertNotNull(session.parsedResponse)
            assertNull(session.error)
        }

    @Test
    fun aForgedPlainDeclineOnADirectPostJwtSessionIsASoftDeclineThatAPresentationStillReplaces() =
        runTest {
            val rig = rig()
            // The request asked for direct_post.jwt; anyone who fetched the request object knows its state.
            rig.liveSession("jwt-session", responseMode = "direct_post.jwt")

            // A plain-form decline is what OpenID4VP 1.0 §8.3.1 allows a wallet that cannot encrypt to send.
            val declined = rig.handle.handleDirectPostResponse(args("jwt-session", mapOf("error" to "access_denied", "state" to "jwt-session"))).getOrThrow()
            assertEquals("access_denied", declined.error)
            assertEquals(AuthorizationSessionErrorSource.WALLET, rig.sessions.getByCorrelationId("jwt-session").getOrThrow()?.error?.source)

            // The holder's real presentation still arrives within the session lifetime and replaces the decline.
            val presented =
                rig.handle
                    .handleDirectPostResponse(args("jwt-session", mapOf("vp_token" to """{"diploma":["eyJhbGciOiJFUzI1NiJ9.payload.sig"]}""", "state" to "jwt-session")))
                    .getOrThrow()
            assertNull(presented.error)
            assertNotNull(presented.responseCode)
            val received = assertNotNull(rig.sessions.getByCorrelationId("jwt-session").getOrThrow())
            assertEquals(AuthorizationSessionStatus.AUTHORIZATION_RESPONSE_RECEIVED, received.status)
            assertNull(received.error)
            assertEquals(1, rig.validate.invocations)

            // Its validation result then completes the session.
            val verified = rig.sessions.storeValidationResult("jwt-session", ValidationResult(valid = true)).getOrThrow()
            assertEquals(AuthorizationSessionStatus.AUTHORIZATION_RESPONSE_VERIFIED, verified.status)
            assertEquals(
                listOf(AuthorizationSessionStatus.ERROR, AuthorizationSessionStatus.AUTHORIZATION_RESPONSE_RECEIVED, AuthorizationSessionStatus.AUTHORIZATION_RESPONSE_VERIFIED),
                rig.callbacks.map { it.status },
            )
        }

    @Test
    fun aRepeatedDeclineAnswersSuccessAndKeepsTheFirstDecline() =
        runTest {
            val rig = rig()
            rig.liveSession("repeated-decline")

            rig.handle.handleDirectPostResponse(args("repeated-decline", mapOf("error" to "access_denied", "state" to "repeated-decline"))).getOrThrow()
            val second = rig.handle.handleDirectPostResponse(args("repeated-decline", mapOf("error" to "invalid_request", "state" to "repeated-decline")))

            assertTrue(second.isOk)
            assertEquals("access_denied", rig.sessions.getByCorrelationId("repeated-decline").getOrThrow()?.error?.code)
            assertEquals(1, rig.callbacks.size)
        }

    @Test
    fun aVerifierErrorStaysTerminalForBothADeclineAndAPresentation() =
        runTest {
            val rig = rig()
            rig.liveSession("failed-state", status = AuthorizationSessionStatus.AUTHORIZATION_RESPONSE_RECEIVED)
            rig.sessions.storeValidationResult("failed-state", ValidationResult(valid = false, errors = listOf("bad signature"))).getOrThrow()
            rig.callbacks.clear()

            val decline = rig.handle.handleDirectPostResponse(args("failed-state", mapOf("error" to "access_denied", "state" to "failed-state")))
            val presentation =
                rig.handle.handleDirectPostResponse(
                    args("failed-state", mapOf("vp_token" to """{"diploma":["eyJhbGciOiJFUzI1NiJ9.payload.sig"]}""", "state" to "failed-state")),
                )

            assertFalse(decline.isOk)
            assertFalse(presentation.isOk)
            val session = assertNotNull(rig.sessions.getByCorrelationId("failed-state").getOrThrow())
            assertEquals("validation_failed", session.error?.code)
            assertEquals(AuthorizationSessionErrorSource.VERIFIER, session.error?.source)
            assertTrue(rig.callbacks.isEmpty())
        }

    @Test
    fun anOversizedDescriptionIsCutAndOneWithControlCharactersIsDropped() =
        runTest {
            val rig = rig()
            rig.liveSession("long-text")
            rig.liveSession("control-text")

            rig.handle
                .handleDirectPostResponse(
                    args("long-text", mapOf("error" to "access_denied", "error_description" to "x".repeat(5_000), "error_uri" to "https://evil.example/x", "state" to "long-text")),
                ).getOrThrow()
            rig.handle
                .handleDirectPostResponse(
                    args("control-text", mapOf("error" to "access_denied", "error_description" to "declined\r\nINJECTED log line\u0007", "state" to "control-text")),
                ).getOrThrow()

            val long = assertNotNull(rig.sessions.getByCorrelationId("long-text").getOrThrow()?.error)
            assertEquals(WalletAuthorizationError.MAX_DESCRIPTION_LENGTH, long.walletDescription?.length)
            assertFalse(long.message.contains("evil.example"))
            assertFalse(long.walletDescription!!.contains("evil.example"))
            val control = assertNotNull(rig.sessions.getByCorrelationId("control-text").getOrThrow()?.error)
            assertEquals("access_denied", control.code)
            assertNull(control.walletDescription)
            assertFalse(control.message.contains("INJECTED"))

            assertNull(WalletAuthorizationError.sanitizeDescription("tab\there"))
            assertNull(WalletAuthorizationError.sanitizeDescription("non-ASCII ë"))
            assertEquals("kept", WalletAuthorizationError.sanitizeDescription("  kept  "))
        }

    @Test
    fun aDeclineArrivingWhileAPresentationIsValidatedIsRefusedAndThePresentationStands() =
        runTest {
            val entered = CompletableDeferred<Unit>()
            val release = CompletableDeferred<Unit>()
            val rig = rig(validate = CountingValidateCommand(entered, release))
            rig.liveSession("racing-state")

            val presentation =
                async {
                    rig.handle.handleDirectPostResponse(
                        args("racing-state", mapOf("vp_token" to """{"diploma":["eyJhbGciOiJFUzI1NiJ9.payload.sig"]}""", "state" to "racing-state")),
                    )
                }
            entered.await()
            val decline = rig.handle.handleDirectPostResponse(args("racing-state", mapOf("error" to "access_denied", "state" to "racing-state")))
            release.complete(Unit)

            assertFalse(decline.isOk)
            assertEquals(IdkError.INVALID_STATE(message = "probe").code, decline.error.code)
            val handled = presentation.await().getOrThrow()
            assertNotNull(handled.responseCode)
            val session = assertNotNull(rig.sessions.getByCorrelationId("racing-state").getOrThrow())
            assertEquals(AuthorizationSessionStatus.AUTHORIZATION_RESPONSE_RECEIVED, session.status)
            assertNull(session.error)
        }

    @Test
    fun interleavedDeclineAndVerifiedPresentationAlwaysEndVerified() =
        runTest {
            listOf(true, false).forEach { declineFirst ->
                val rig = rig(kvStoreManager = YieldingKvStoreManager())
                val state = "interleaved-$declineFirst"
                rig.liveSession(state)
                val parsed =
                    ParsedAuthorizationResponse(
                        vpToken = vpTokenOf("diploma", "eyJhbGciOiJFUzI1NiJ9.payload.sig"),
                        rawVpToken = """{"diploma":["eyJhbGciOiJFUzI1NiJ9.payload.sig"]}""",
                        state = state,
                    )
                val decline: suspend () -> Unit = {
                    rig.sessions.updateStatusIf(
                        correlationId = state,
                        expectedStatuses = setOf(AuthorizationSessionStatus.AUTHORIZATION_REQUEST_CREATED, AuthorizationSessionStatus.AUTHORIZATION_REQUEST_RETRIEVED),
                        status = AuthorizationSessionStatus.ERROR,
                        error = AuthorizationSessionError("access_denied", "declined", AuthorizationSessionErrorSource.WALLET),
                    ).getOrThrow()
                }
                val present: suspend () -> Unit = {
                    rig.sessions.storeResponse(state, parsed).getOrThrow()
                    rig.sessions.storeValidationResult(state, ValidationResult(valid = true)).getOrThrow()
                }
                coroutineScope {
                    if (declineFirst) {
                        launch { decline() }
                        launch { present() }
                    } else {
                        launch { present() }
                        launch { decline() }
                    }
                }

                val session = assertNotNull(rig.sessions.getByCorrelationId(state).getOrThrow())
                assertEquals(AuthorizationSessionStatus.AUTHORIZATION_RESPONSE_VERIFIED, session.status, "declineFirst=$declineFirst")
                assertNull(session.error, "declineFirst=$declineFirst")
                assertNotNull(session.parsedResponse)
            }
        }

    @Test
    fun theCompareAndSetLeavesANonMatchingSessionUntouched() =
        runTest {
            val rig = rig()
            rig.liveSession("cas-state", status = AuthorizationSessionStatus.AUTHORIZATION_RESPONSE_RECEIVED)

            val result =
                rig.sessions.updateStatusIf(
                    correlationId = "cas-state",
                    expectedStatuses = setOf(AuthorizationSessionStatus.AUTHORIZATION_REQUEST_RETRIEVED),
                    status = AuthorizationSessionStatus.ERROR,
                    error = AuthorizationSessionError("access_denied", "declined", AuthorizationSessionErrorSource.WALLET),
                ).getOrThrow()

            assertNull(result)
            val session = assertNotNull(rig.sessions.getByCorrelationId("cas-state").getOrThrow())
            assertEquals(AuthorizationSessionStatus.AUTHORIZATION_RESPONSE_RECEIVED, session.status)
            assertNull(session.error)
            assertTrue(rig.callbacks.isEmpty())
            assertFalse(rig.sessions.updateStatusIf("missing-state", emptySet(), AuthorizationSessionStatus.ERROR).isOk)
        }

    /** Answers valid; with [release] it first signals [entered] and waits, so a test can act while validation runs. */
    private class CountingValidateCommand(
        private val entered: CompletableDeferred<Unit>? = null,
        private val release: CompletableDeferred<Unit>? = null,
    ) : ValidateAuthorizationResponseCommand {
        override val isEnabled: Boolean = true
        override val inputTypeToken: TypeToken<ValidateAuthorizationResponseArgs> = typeToken<ValidateAuthorizationResponseArgs>()
        override val outputTypeToken: TypeToken<ValidationResult> = typeToken<ValidationResult>()
        var invocations = 0

        override suspend fun execute(args: ValidateAuthorizationResponseArgs): IdkResult<ValidationResult, IdkError> {
            invocations++
            entered?.complete(Unit)
            release?.await()
            return Ok(ValidationResult(valid = true, matchedCredentials = emptyList(), errors = emptyList()))
        }
    }

    /** Suspends at every read and write, so concurrent transitions of one session interleave unless serialised. */
    private class YieldingKvStore(
        private val delegate: KvStore,
    ) : KvStore by delegate {
        override suspend fun <V : Any> get(
            namespace: KvNamespace<V>,
            key: String,
        ): IdkResult<V?, IdkError> {
            yield()
            return delegate.get(namespace, key).also { yield() }
        }

        override suspend fun <V : Any> put(
            namespace: KvNamespace<V>,
            key: String,
            value: V,
            ttl: Duration,
        ): IdkResult<KvPutResult, IdkError> {
            yield()
            return delegate.put(namespace, key, value, ttl)
        }
    }

    private class YieldingKvStoreManager : KvStoreManager {
        private val store = YieldingKvStore(KvStoreTestKvStore(Clock.System))

        override fun createFromKvStoreConfig(config: KvStoreConfigBase): KvStore = store

        override fun createFromKvStoreConfig(
            config: KvStoreConfigBase,
            execution: SessionExecution?,
        ): KvStore = store

        override fun createFromProperties(
            configService: ConfigService,
            execution: SessionExecution?,
        ): Set<KvStore> = setOf(store)
    }

    private class UnusedJarmCommand : VerifyJarmResponseCommand {
        override val isEnabled: Boolean = true
        override val inputTypeToken: TypeToken<VerifyJarmResponseArgs> = typeToken<VerifyJarmResponseArgs>()
        override val outputTypeToken: TypeToken<JarmVerificationResult> = typeToken<JarmVerificationResult>()

        override suspend fun execute(args: VerifyJarmResponseArgs): IdkResult<JarmVerificationResult, IdkError> =
            Err(IdkError.fromString("JARM is not used by this test"))
    }

    private class FixedJarmCommand(
        private val result: JarmVerificationResult,
    ) : VerifyJarmResponseCommand {
        override val isEnabled: Boolean = true
        override val inputTypeToken: TypeToken<VerifyJarmResponseArgs> = typeToken<VerifyJarmResponseArgs>()
        override val outputTypeToken: TypeToken<JarmVerificationResult> = typeToken<JarmVerificationResult>()

        override suspend fun execute(args: VerifyJarmResponseArgs): IdkResult<JarmVerificationResult, IdkError> = Ok(result)
    }
}
