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
import com.sphereon.core.api.error.IdkError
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
import com.sphereon.openid.oid4vp.verifier.hook.CallerSessionPostPresentationHookExecutor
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
 * direct_post handler records the wallet's code on the session in the terminal error state, issues no response_code,
 * stores no presentation and runs no validation. Normal responses keep every check.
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

    private fun rig(jarm: VerifyJarmResponseCommand = UnusedJarmCommand()): Rig {
        val execution = Oid4vpVerifierTestContext("wallet-error-response-test", this).execution
        val callbacks = mutableListOf<GetAuthorizationRequestStatusOutput>()
        val sessions =
            KvAuthorizationSessionStore(
                kvStoreManager = KvStoreTestKvStoreManager(Clock.System),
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
        val validate = CountingValidateCommand()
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
            )
        return Rig(handle, sessions, validate, callbacks)
    }

    private fun request(state: String) = AuthorizationRequest(clientId = clientId, redirectUri = "$clientId/response", state = state)

    private val dcql = DcqlQuery(credentials = listOf(DcqlCredentialQuery(id = "diploma", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:diploma"))))

    private suspend fun Rig.liveSession(
        state: String,
        status: AuthorizationSessionStatus = AuthorizationSessionStatus.AUTHORIZATION_REQUEST_RETRIEVED,
    ) {
        val now = Clock.System.now().toEpochMilliseconds()
        val session =
            AuthorizationSession(
                instanceId = "verifier-instance-wallet-error",
                sessionId = "session-$state",
                correlationId = state,
                dcqlQuery = dcql,
                authorizationRequest = request(state),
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
            assertEquals("The holder declined", session.error?.message)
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

    private class CountingValidateCommand : ValidateAuthorizationResponseCommand {
        override val isEnabled: Boolean = true
        override val inputTypeToken: TypeToken<ValidateAuthorizationResponseArgs> = typeToken<ValidateAuthorizationResponseArgs>()
        override val outputTypeToken: TypeToken<ValidationResult> = typeToken<ValidationResult>()
        var invocations = 0

        override suspend fun execute(args: ValidateAuthorizationResponseArgs): IdkResult<ValidationResult, IdkError> {
            invocations++
            return Ok(ValidationResult(valid = true, matchedCredentials = emptyList(), errors = emptyList()))
        }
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
