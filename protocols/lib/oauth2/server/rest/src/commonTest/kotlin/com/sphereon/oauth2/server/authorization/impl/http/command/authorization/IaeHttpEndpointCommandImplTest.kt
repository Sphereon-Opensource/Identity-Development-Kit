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

package com.sphereon.oauth2.server.authorization.impl.http.command.authorization

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.oauth2.server.authorization.command.HandleIaeFollowUpArgs
import com.sphereon.oauth2.server.authorization.command.HandleIaeFollowUpCommand
import com.sphereon.oauth2.server.authorization.command.HandleIaeInitialRequestArgs
import com.sphereon.oauth2.server.authorization.command.HandleIaeInitialRequestCommand
import com.sphereon.oauth2.server.authorization.command.IaeResult
import com.sphereon.oauth2.server.authorization.impl.http.command.TestSessionExecution
import com.sphereon.oauth2.server.authorization.impl.http.DefaultOAuth2ServerBaseUrlResolver
import com.sphereon.oauth2.server.authorization.impl.http.command.TestOAuth2ServersConfigProvider
import com.sphereon.oauth2.server.authorization.model.IaeAuthorizationCodeResponse
import com.sphereon.oauth2.server.authorization.model.IaeErrorResponse
import com.sphereon.oauth2.server.authorization.model.IaeInteractionRequiredResponse
import com.sphereon.oauth2.server.authorization.model.IaeInteractionTypes
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class IaeHttpEndpointCommandImplTest {
    private class FakeIaeInitialCommand(
        private val handler: suspend (HandleIaeInitialRequestArgs) -> IdkResult<IaeResult, IdkError>,
    ) : HandleIaeInitialRequestCommand {
        override val commandId: String get() = HandleIaeInitialRequestCommand.COMMAND_ID
        override val inputTypeToken get() = typeToken<HandleIaeInitialRequestArgs>()
        override val outputTypeToken get() = typeToken<IaeResult>()
        override val isEnabled: Boolean = true

        override suspend fun supports(args: Any): Boolean = args is HandleIaeInitialRequestArgs

        override suspend fun execute(args: HandleIaeInitialRequestArgs): IdkResult<IaeResult, IdkError> = handler(args)
    }

    private class FakeIaeFollowUpCommand(
        private val handler: suspend (HandleIaeFollowUpArgs) -> IdkResult<IaeResult, IdkError>,
    ) : HandleIaeFollowUpCommand {
        override val commandId: String get() = HandleIaeFollowUpCommand.COMMAND_ID
        override val inputTypeToken get() = typeToken<HandleIaeFollowUpArgs>()
        override val outputTypeToken get() = typeToken<IaeResult>()
        override val isEnabled: Boolean = true

        override suspend fun supports(args: Any): Boolean = args is HandleIaeFollowUpArgs

        override suspend fun execute(args: HandleIaeFollowUpArgs): IdkResult<IaeResult, IdkError> = handler(args)
    }

    @Test
    fun missingAuthSession_dispatchesToInitial() =
        runTest {
            var capturedInitial: HandleIaeInitialRequestArgs? = null
            val command =
                IaeHttpEndpointCommandImpl(
                    execution = TestSessionExecution(),
                    configProvider = TestOAuth2ServersConfigProvider(),
                    baseUrlResolver = DefaultOAuth2ServerBaseUrlResolver(),
                    handleIaeInitialRequestCommand =
                        FakeIaeInitialCommand { args ->
                            capturedInitial = args
                            Ok(IaeResult.AuthorizationCode(IaeAuthorizationCodeResponse(authorizationCode = "abc")))
                        },
                    handleIaeFollowUpCommand = FakeIaeFollowUpCommand { error("Should not be called") },
                )

            val request =
                GenericHttpRequest.withTextBody(
                    method = "POST",
                    path = "/iae",
                    body = "client_id=demo&redirect_uri=https%3A%2F%2Fc.example%2Fcb",
                )
            val result = command.execute(request)

            assertTrue(result.isOk)
            assertEquals(200, result.value.statusCode)
            // FiPA-04 Section 5.2.1: HTTP 200 with exactly `authorization_code`.
            assertEquals(Json.parseToJsonElement("""{"authorization_code":"abc"}"""), Json.parseToJsonElement(result.value.body!!))
            assertEquals("demo", capturedInitial!!.clientId)
            assertEquals("https://c.example/cb", capturedInitial!!.redirectUri)
        }

    @Test
    fun dpopHeaderAndChallengeEndpointReachBothSteps() =
        runTest {
            var capturedInitial: HandleIaeInitialRequestArgs? = null
            var capturedFollowUp: HandleIaeFollowUpArgs? = null
            val command =
                IaeHttpEndpointCommandImpl(
                    execution = TestSessionExecution(),
                    configProvider = TestOAuth2ServersConfigProvider(),
                    baseUrlResolver = DefaultOAuth2ServerBaseUrlResolver(),
                    handleIaeInitialRequestCommand =
                        FakeIaeInitialCommand { args ->
                            capturedInitial = args
                            Ok(IaeResult.AuthorizationCode(IaeAuthorizationCodeResponse(authorizationCode = "abc")))
                        },
                    handleIaeFollowUpCommand =
                        FakeIaeFollowUpCommand { args ->
                            capturedFollowUp = args
                            Ok(IaeResult.AuthorizationCode(IaeAuthorizationCodeResponse(authorizationCode = "abc")))
                        },
                )
            val headers = mapOf("Host" to "as.example.com", "dpop" to "eyJ.proof.sig")

            command.execute(GenericHttpRequest.withTextBody(method = "POST", path = "/iae", body = "client_id=demo", headers = headers))
            command.execute(GenericHttpRequest.withTextBody(method = "POST", path = "/iae", body = "auth_session=s1", headers = headers))

            assertEquals("eyJ.proof.sig", capturedInitial!!.dpopProof)
            assertTrue(capturedInitial!!.challengeEndpoint!!.endsWith("as.example.com/iae"), capturedInitial!!.challengeEndpoint)
            assertEquals("eyJ.proof.sig", capturedFollowUp!!.dpopProof)
            assertEquals(capturedInitial!!.challengeEndpoint, capturedFollowUp!!.challengeEndpoint)
        }

    @Test
    fun missingRedirectUri_isOptionalForInitial() =
        runTest {
            var capturedInitial: HandleIaeInitialRequestArgs? = null
            val command =
                IaeHttpEndpointCommandImpl(
                    execution = TestSessionExecution(),
                    configProvider = TestOAuth2ServersConfigProvider(),
                    baseUrlResolver = DefaultOAuth2ServerBaseUrlResolver(),
                    handleIaeInitialRequestCommand =
                        FakeIaeInitialCommand { args ->
                            capturedInitial = args
                            Ok(IaeResult.AuthorizationCode(IaeAuthorizationCodeResponse(authorizationCode = "no-redirect")))
                        },
                    handleIaeFollowUpCommand = FakeIaeFollowUpCommand { error("Should not be called") },
                )

            val request =
                GenericHttpRequest.withTextBody(
                    method = "POST",
                    path = "/iae",
                    body = "client_id=demo&interaction_types_supported=urn%3Aopenid%3Adcp%3Aia%3Aopenid4vp_presentation",
                )
            val result = command.execute(request)

            assertTrue(result.isOk)
            assertEquals(200, result.value.statusCode)
            assertNull(capturedInitial!!.redirectUri, "redirect_uri is optional for the Authorization Challenge Endpoint")
        }

    @Test
    fun interactionRequired_returns403WithInsufficientAuthorization() =
        runTest {
            val command =
                IaeHttpEndpointCommandImpl(
                    execution = TestSessionExecution(),
                    configProvider = TestOAuth2ServersConfigProvider(),
                    baseUrlResolver = DefaultOAuth2ServerBaseUrlResolver(),
                    handleIaeInitialRequestCommand =
                        FakeIaeInitialCommand {
                            Ok(
                                IaeResult.InteractionRequired(
                                    IaeInteractionRequiredResponse(
                                        interactionTypeRequired = IaeInteractionTypes.OPENID4VP_PRESENTATION,
                                        authSession = "session-1",
                                        openid4vpRequest = JsonObject(mapOf("nonce" to JsonPrimitive("n-1"))),
                                    ),
                                ),
                            )
                        },
                    handleIaeFollowUpCommand = FakeIaeFollowUpCommand { error("Should not be called") },
                )

            val request =
                GenericHttpRequest.withTextBody(
                    method = "POST",
                    path = "/iae",
                    body = "client_id=demo&interaction_types_supported=urn%3Aopenid%3Adcp%3Aia%3Aopenid4vp_presentation",
                )
            val result = command.execute(request)

            assertTrue(result.isOk)
            // OID4VCI 1.1 Interaction Required Response: HTTP 403, error=insufficient_authorization.
            assertEquals(403, result.value.statusCode)
            val body = Json.parseToJsonElement(result.value.body!!).jsonObject
            assertEquals("insufficient_authorization", body["error"]?.jsonPrimitive?.content)
            assertEquals("urn:openid:dcp:ia:openid4vp_presentation", body["interaction_type_required"]?.jsonPrimitive?.content)
            assertEquals("session-1", body["auth_session"]?.jsonPrimitive?.content)
            assertEquals("n-1", body["openid4vp_request"]?.jsonObject?.get("nonce")?.jsonPrimitive?.content)
            assertNull(body["status"], "the pre-1.1 status member must not be emitted")
            assertNull(body["type"], "the pre-1.1 type member must not be emitted")
        }

    @Test
    fun authSessionPresent_dispatchesToFollowUp() =
        runTest {
            var capturedFollowUp: HandleIaeFollowUpArgs? = null
            val command =
                IaeHttpEndpointCommandImpl(
                    execution = TestSessionExecution(),
                    configProvider = TestOAuth2ServersConfigProvider(),
                    baseUrlResolver = DefaultOAuth2ServerBaseUrlResolver(),
                    handleIaeInitialRequestCommand = FakeIaeInitialCommand { error("Should not be called") },
                    handleIaeFollowUpCommand =
                        FakeIaeFollowUpCommand { args ->
                            capturedFollowUp = args
                            Ok(IaeResult.AuthorizationCode(IaeAuthorizationCodeResponse(authorizationCode = "follow-code")))
                        },
                )

            val request =
                GenericHttpRequest.withTextBody(
                    method = "POST",
                    path = "/iae",
                    body = "auth_session=abc-123",
                )
            val result = command.execute(request)

            assertTrue(result.isOk)
            assertEquals(200, result.value.statusCode)
            assertEquals(Json.parseToJsonElement("""{"authorization_code":"follow-code"}"""), Json.parseToJsonElement(result.value.body!!))
            assertEquals("abc-123", capturedFollowUp?.authSession)
            assertNull(capturedFollowUp?.openid4vpResponse)
        }

    @Test
    fun missingClientIdInitial_returns400() =
        runTest {
            val command =
                IaeHttpEndpointCommandImpl(
                    execution = TestSessionExecution(),
                    configProvider = TestOAuth2ServersConfigProvider(),
                    baseUrlResolver = DefaultOAuth2ServerBaseUrlResolver(),
                    handleIaeInitialRequestCommand = FakeIaeInitialCommand { error("Should not be called") },
                    handleIaeFollowUpCommand = FakeIaeFollowUpCommand { error("Should not be called") },
                )

            val request =
                GenericHttpRequest.withTextBody(
                    method = "POST",
                    path = "/iae",
                    body = "redirect_uri=https%3A%2F%2Fc.example%2Fcb",
                )
            val result = command.execute(request)

            assertTrue(result.isOk)
            assertEquals(400, result.value.statusCode)
            assertTrue(result.value.body!!.contains("client_id"))
        }

    @Test
    fun iaeError_returns400WithErrorBody() =
        runTest {
            val command =
                IaeHttpEndpointCommandImpl(
                    execution = TestSessionExecution(),
                    configProvider = TestOAuth2ServersConfigProvider(),
                    baseUrlResolver = DefaultOAuth2ServerBaseUrlResolver(),
                    handleIaeInitialRequestCommand =
                        FakeIaeInitialCommand {
                            Ok(IaeResult.Error(IaeErrorResponse(error = "invalid_request", errorDescription = "bad shape")))
                        },
                    handleIaeFollowUpCommand = FakeIaeFollowUpCommand { error("Should not be called") },
                )

            val request =
                GenericHttpRequest.withTextBody(
                    method = "POST",
                    path = "/iae",
                    body = "client_id=demo&redirect_uri=https%3A%2F%2Fc.example%2Fcb",
                )
            val result = command.execute(request)

            assertTrue(result.isOk)
            assertEquals(400, result.value.statusCode)
            assertTrue(result.value.body!!.contains("invalid_request"))
        }
}
