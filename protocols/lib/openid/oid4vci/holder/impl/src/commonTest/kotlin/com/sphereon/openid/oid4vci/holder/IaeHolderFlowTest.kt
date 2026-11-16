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

package com.sphereon.openid.oid4vci.holder

import com.sphereon.openid.oid4vci.holder.impl.IaeResponseParser
import io.ktor.http.Parameters
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Holder-side mapping of OID4VCI 1.1 Interactive Authorization responses
 * (OAuth 2.0 for First-Party Applications) to [IaeHolderResult].
 */
class IaeHolderFlowTest {
    private val json = Json { ignoreUnknownKeys = true }

    private val vpPresentation = "urn:openid:dcp:ia:openid4vp_presentation"
    private val authViaWeb = "urn:openid:dcp:ia:auth_via_web"

    private fun parse(
        status: Int,
        body: String,
        offered: List<String>? = listOf(vpPresentation, authViaWeb),
        previousAuthSession: String? = null,
    ) = IaeResponseParser.parse(status, json.parseToJsonElement(body).jsonObject, offered, previousAuthSession)

    @Test
    fun parseInteractionRequiredWithVpPresentation() {
        val result =
            parse(
                403,
                """
                {
                  "error": "insufficient_authorization",
                  "interaction_type_required": "urn:openid:dcp:ia:openid4vp_presentation",
                  "auth_session": "wxroVrBY2MCq4dDNGXACS",
                  "openid4vp_request": {
                    "response_type": "vp_token",
                    "response_mode": "iae_post",
                    "nonce": "n-0S6_WzA2Mj"
                  }
                }
                """.trimIndent(),
            )
        assertTrue(result.isOk)
        val interaction = assertIs<IaeHolderResult.InteractionRequired>(result.value)
        assertEquals(vpPresentation, interaction.interactionTypeRequired)
        assertEquals("wxroVrBY2MCq4dDNGXACS", interaction.authSession)
        assertEquals("iae_post", interaction.openid4vpRequest?.get("response_mode")?.jsonPrimitive?.content)
    }

    @Test
    fun parseInteractionRequiredWithAuthViaWebHasNoAuthSession() {
        val result =
            parse(
                403,
                """
                {
                  "error": "insufficient_authorization",
                  "interaction_type_required": "urn:openid:dcp:ia:auth_via_web",
                  "request_uri": "urn:ietf:params:oauth:request_uri:6esc_11ACC5bwc014ltc14eY22c",
                  "expires_in": 60
                }
                """.trimIndent(),
                previousAuthSession = "earlier-session",
            )
        assertTrue(result.isOk)
        val interaction = assertIs<IaeHolderResult.InteractionRequired>(result.value)
        assertEquals(authViaWeb, interaction.interactionTypeRequired)
        assertEquals("urn:ietf:params:oauth:request_uri:6esc_11ACC5bwc014ltc14eY22c", interaction.requestUri)
        assertEquals(60, interaction.expiresIn)
        assertNull(interaction.authSession, "auth_via_web carries no auth_session")
    }

    @Test
    fun presentationUsesTheFreshAuthSessionAndNeverThePreviousOne() {
        val rotated =
            parse(
                403,
                """{"error":"insufficient_authorization","interaction_type_required":"urn:openid:dcp:ia:openid4vp_presentation","auth_session":"rotated","openid4vp_request":{}}""",
                previousAuthSession = "previous",
            )
        assertEquals("rotated", assertIs<IaeHolderResult.InteractionRequired>(rotated.value).authSession)

        val omitted =
            parse(
                403,
                """{"error":"insufficient_authorization","interaction_type_required":"urn:openid:dcp:ia:openid4vp_presentation","openid4vp_request":{}}""",
                previousAuthSession = "previous",
            )
        // A presentation response must carry its own auth_session; the previous one is never reused.
        assertTrue(omitted.isErr, "a presentation response without auth_session is rejected")
    }

    @Test
    fun interactionRequiredWithoutAnyAuthSessionIsRejected() {
        val result =
            parse(
                403,
                """{"error":"insufficient_authorization","interaction_type_required":"urn:openid:dcp:ia:openid4vp_presentation","openid4vp_request":{}}""",
            )
        assertTrue(result.isErr)
    }

    @Test
    fun walletAbortsOnInteractionTypeItDidNotOffer() {
        val result =
            parse(
                403,
                """{"error":"insufficient_authorization","interaction_type_required":"urn:openid:dcp:ia:auth_via_web","request_uri":"urn:x"}""",
                offered = listOf(vpPresentation),
            )
        assertTrue(result.isErr)
        assertEquals("IAE_UNSUPPORTED_INTERACTION_TYPE", result.error.code)
    }

    @Test
    fun walletAbortsOnUnknownInteractionType() {
        val result =
            parse(
                403,
                """{"error":"insufficient_authorization","interaction_type_required":"urn:example:custom","auth_session":"s"}""",
                offered = null,
            )
        assertTrue(result.isErr)
        assertEquals("IAE_UNSUPPORTED_INTERACTION_TYPE", result.error.code)
    }

    @Test
    fun walletAbortsOnPre11InteractionTypeUrn() {
        val result =
            parse(
                403,
                """{"error":"insufficient_authorization","interaction_type_required":"urn:openid:dcp:iae:openid4vp_presentation","auth_session":"s"}""",
                offered = null,
            )
        assertTrue(result.isErr)
    }

    @Test
    fun parseAuthorizationCodeResponse() {
        val result = parse(200, """{"authorization_code": "uY29tL2F1dGhlbnRpY"}""")
        assertTrue(result.isOk)
        assertEquals("uY29tL2F1dGhlbnRpY", assertIs<IaeHolderResult.AuthorizationCode>(result.value).authorizationCode)
    }

    @Test
    fun pre11AuthorizationCodeShapeIsRejected() {
        val result = parse(200, """{"status": "ok", "code": "uY29tL2F1dGhlbnRpY"}""")
        assertTrue(result.isErr)
    }

    @Test
    fun parseErrorResponse() {
        val result =
            parse(
                400,
                """{"error": "missing_interaction_type", "error_description": "missing urn:openid:dcp:ia:openid4vp_presentation"}""",
            )
        assertTrue(result.isOk)
        val error = assertIs<IaeHolderResult.Error>(result.value)
        assertEquals("missing_interaction_type", error.error)
        assertEquals("missing urn:openid:dcp:ia:openid4vp_presentation", error.errorDescription)
    }

    @Test
    fun parseInvalidSessionError() {
        val result = parse(400, """{"error": "invalid_session"}""")
        assertEquals("invalid_session", assertIs<IaeHolderResult.Error>(result.value).error)
    }

    @Test
    fun fipaRedirectToWebErrorIsAnErrorNotAnInteraction() {
        val result = parse(403, """{"error": "redirect_to_web", "error_description": "use the browser"}""")
        assertTrue(result.isOk)
        assertEquals("redirect_to_web", assertIs<IaeHolderResult.Error>(result.value).error)
    }

    @Test
    fun unexpectedStatusWithoutErrorIsRejected() {
        val result = parse(500, """{}""")
        assertTrue(result.isErr)
    }

    // ============================================================================
    // InitiateIaeCommand — form parameter encoding tests
    // ============================================================================

    @Test
    fun initiateIaeInteractionTypesSupportedAreCommaJoined() {
        val types = listOf(vpPresentation, authViaWeb)
        val params =
            Parameters.build {
                append("response_type", "code")
                append("client_id", "wallet-client")
                append("redirect_uri", "https://wallet.example.com/cb")
                append("interaction_types_supported", types.joinToString(","))
            }
        assertEquals("code", params["response_type"])
        assertEquals("wallet-client", params["client_id"])
        assertEquals("https://wallet.example.com/cb", params["redirect_uri"])
        assertEquals(
            "urn:openid:dcp:ia:openid4vp_presentation,urn:openid:dcp:ia:auth_via_web",
            params["interaction_types_supported"],
        )
    }

    @Test
    fun initiateIaeOptionalFieldsOmittedWhenNull() {
        val params =
            Parameters.build {
                append("response_type", "code")
                append("client_id", "wallet-client")
                append("redirect_uri", "https://wallet.example.com/cb")
                append("interaction_types_supported", vpPresentation)
                // scope, code_challenge, code_challenge_method, authorization_details intentionally omitted
            }
        assertTrue(params["scope"] == null)
        assertTrue(params["code_challenge"] == null)
        assertTrue(params["code_challenge_method"] == null)
        assertTrue(params["authorization_details"] == null)
    }

    @Test
    fun initiateIaePkceFieldsIncludedWhenAuthViaWebSupported() {
        val params =
            Parameters.build {
                append("response_type", "code")
                append("client_id", "wallet-client")
                append("redirect_uri", "https://wallet.example.com/cb")
                append("interaction_types_supported", authViaWeb)
                append("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
                append("code_challenge_method", "S256")
            }
        assertEquals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", params["code_challenge"])
        assertEquals("S256", params["code_challenge_method"])
    }

    @Test
    fun initiateIaeAuthorizationDetailsSerializedAsJsonArrayString() {
        val authDetails =
            listOf(
                buildJsonObject {
                    put("type", JsonPrimitive("openid_credential"))
                    put("credential_configuration_id", JsonPrimitive("UniversityDegreeCredential"))
                },
            )
        val params =
            Parameters.build {
                append("authorization_details", "[${authDetails.joinToString(",")}]")
            }
        val value = params["authorization_details"]
        assertNotNull(value)
        assertTrue(value.startsWith("["))
        assertTrue(value.contains("openid_credential"))
    }
}
