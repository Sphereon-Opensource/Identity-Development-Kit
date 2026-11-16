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

package com.sphereon.oauth2.server.authorization.iae

import com.sphereon.oauth2.server.authorization.model.IaeAuthorizationCodeResponse
import com.sphereon.oauth2.server.authorization.model.IaeErrorResponse
import com.sphereon.oauth2.server.authorization.model.IaeErrors
import com.sphereon.oauth2.server.authorization.model.IaeInteractionRequiredResponse
import com.sphereon.oauth2.server.authorization.model.IaeInteractionTypes
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/**
 * Verifies the wire format for all Interactive Authorization response types.
 *
 * OID4VCI 1.1 Interactive Authorization builds on OAuth 2.0 for First-Party Applications
 * (draft-ietf-oauth-first-party-apps-04). These tests pin the exact JSON members so Kotlin
 * property names cannot drift from the wire names.
 */
class IaeModelSerializationTest {
    // Same configuration as the IAE HTTP endpoint, so the tests pin what goes on the wire.
    private val json =
        Json {
            prettyPrint = false
            ignoreUnknownKeys = true
        }

    // -------------------------------------------------------------------------
    // 1. IaeInteractionRequiredResponse — OpenID4VP presentation variant
    // -------------------------------------------------------------------------

    @Test
    fun serializeInteractionRequiredVpPresentation() {
        val vpRequest =
            JsonObject(
                mapOf(
                    "response_type" to JsonPrimitive("vp_token"),
                    "response_mode" to JsonPrimitive("ia_post"),
                    "nonce" to JsonPrimitive("test-nonce-abc"),
                ),
            )
        val response =
            IaeInteractionRequiredResponse(
                interactionTypeRequired = IaeInteractionTypes.OPENID4VP_PRESENTATION,
                authSession = "auth-session-token-xyz",
                openid4vpRequest = vpRequest,
            )

        val encoded = json.encodeToString(IaeInteractionRequiredResponse.serializer(), response)

        assertEquals(
            json.parseToJsonElement(
                """
                {
                  "error": "insufficient_authorization",
                  "interaction_type_required": "urn:openid:dcp:ia:openid4vp_presentation",
                  "auth_session": "auth-session-token-xyz",
                  "openid4vp_request": {
                    "response_type": "vp_token",
                    "response_mode": "ia_post",
                    "nonce": "test-nonce-abc"
                  }
                }
                """.trimIndent(),
            ),
            json.parseToJsonElement(encoded),
            "Interaction Required Response must carry exactly error, interaction_type_required, auth_session and openid4vp_request",
        )
    }

    // -------------------------------------------------------------------------
    // 2. IaeInteractionRequiredResponse — auth_via_web variant
    // -------------------------------------------------------------------------

    @Test
    fun serializeInteractionRequiredAuthViaWeb() {
        val response =
            IaeInteractionRequiredResponse(
                interactionTypeRequired = IaeInteractionTypes.AUTH_VIA_WEB,
                requestUri = "urn:ietf:params:oauth:request_uri:abc123",
                expiresIn = 60,
            )

        val encoded = json.encodeToString(IaeInteractionRequiredResponse.serializer(), response)
        val decoded = json.parseToJsonElement(encoded).jsonObject

        assertEquals(
            json.parseToJsonElement(
                """
                {
                  "error": "insufficient_authorization",
                  "interaction_type_required": "urn:openid:dcp:ia:auth_via_web",
                  "request_uri": "urn:ietf:params:oauth:request_uri:abc123",
                  "expires_in": 60
                }
                """.trimIndent(),
            ),
            decoded,
            "auth_via_web response must carry request_uri and expires_in",
        )
        assertNull(decoded["auth_session"], "auth_via_web response must not carry an auth_session")
        assertNull(decoded["openid4vp_request"], "auth_via_web response must not carry an openid4vp_request")
    }

    @Test
    fun deserializeInteractionRequiredResponse() {
        val decoded =
            json.decodeFromString(
                IaeInteractionRequiredResponse.serializer(),
                """{"error":"insufficient_authorization","interaction_type_required":"urn:openid:dcp:ia:openid4vp_presentation","auth_session":"s-1","openid4vp_request":{"nonce":"n"}}""",
            )
        assertEquals(IaeErrors.INSUFFICIENT_AUTHORIZATION, decoded.error)
        assertEquals(IaeInteractionTypes.OPENID4VP_PRESENTATION, decoded.interactionTypeRequired)
        assertEquals("s-1", decoded.authSession)
        assertNotNull(decoded.openid4vpRequest)
    }

    // -------------------------------------------------------------------------
    // 3. IaeAuthorizationCodeResponse
    // -------------------------------------------------------------------------

    @Test
    fun serializeAuthorizationCodeResponse() {
        val response = IaeAuthorizationCodeResponse(authorizationCode = "SplxlOBeZQQYbYS6WxSbIA")

        val encoded = json.encodeToString(IaeAuthorizationCodeResponse.serializer(), response)

        assertEquals(
            json.parseToJsonElement("""{"authorization_code":"SplxlOBeZQQYbYS6WxSbIA"}"""),
            json.parseToJsonElement(encoded),
            "Authorization Code Response must carry exactly authorization_code",
        )
    }

    // -------------------------------------------------------------------------
    // 4. IaeErrorResponse — missing_interaction_type
    // -------------------------------------------------------------------------

    @Test
    fun serializeErrorResponseMissingInteractionType() {
        val response =
            IaeErrorResponse(
                error = IaeErrors.MISSING_INTERACTION_TYPE,
                errorDescription = "interaction_types_supported must not be empty",
            )

        val encoded = json.encodeToString(IaeErrorResponse.serializer(), response)
        val decoded = json.parseToJsonElement(encoded).jsonObject

        assertEquals(
            IaeErrors.MISSING_INTERACTION_TYPE,
            decoded["error"]?.jsonPrimitive?.content,
            "error field must match MISSING_INTERACTION_TYPE constant",
        )
        assertEquals(
            "interaction_types_supported must not be empty",
            decoded["error_description"]?.jsonPrimitive?.content,
            "error_description must use snake_case wire name",
        )
    }

    // -------------------------------------------------------------------------
    // Round-trip: deserialize what we serialized
    // -------------------------------------------------------------------------

    @Test
    fun roundTripAuthorizationCodeResponse() {
        val original = IaeAuthorizationCodeResponse(authorizationCode = "round-trip-code-42")
        val encoded = json.encodeToString(IaeAuthorizationCodeResponse.serializer(), original)
        val decoded = json.decodeFromString(IaeAuthorizationCodeResponse.serializer(), encoded)
        assertEquals(original, decoded)
    }

    @Test
    fun roundTripErrorResponse() {
        val original =
            IaeErrorResponse(
                error = IaeErrors.ACCESS_DENIED,
                errorDescription = "Consent denied",
            )
        val encoded = json.encodeToString(IaeErrorResponse.serializer(), original)
        val decoded = json.decodeFromString(IaeErrorResponse.serializer(), encoded)
        assertEquals(original, decoded)
    }
}
