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

package com.sphereon.openid.oid4vci.holder.impl

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vci.common.model.Oid4vciInteractionTypes
import com.sphereon.openid.oid4vci.holder.IaeHolderResult
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull

/**
 * Maps an OID4VCI 1.1 Interactive Authorization response (OAuth 2.0 for First-Party Applications) to
 * [IaeHolderResult], using the HTTP status code and the JSON body:
 *
 * - HTTP 403 with `error=insufficient_authorization` and `interaction_type_required`: another interaction is
 *   required. The holder aborts when the AS asks for an interaction type it did not offer or does not implement.
 * - Any other response with an `error` member: an OAuth error, including the FiPA `redirect_to_web` error.
 * - HTTP 200 with `authorization_code`: the authorization code to exchange at the token endpoint.
 */
internal object IaeResponseParser {
    const val INSUFFICIENT_AUTHORIZATION = "insufficient_authorization"

    private val IMPLEMENTED_INTERACTION_TYPES =
        setOf(Oid4vciInteractionTypes.OPENID4VP_PRESENTATION, Oid4vciInteractionTypes.AUTH_VIA_WEB)

    /**
     * @param status The HTTP status code of the response.
     * @param body The parsed JSON response body.
     * @param offeredInteractionTypes The interaction types the wallet offered, or `null` to accept any implemented type.
     * @param previousAuthSession The auth_session the request was sent with, used only by interaction types that do not
     *   require a fresh one; a presentation response must always carry its own.
     */
    fun parse(
        status: Int,
        body: JsonObject,
        offeredInteractionTypes: List<String>?,
        previousAuthSession: String?,
    ): IdkResult<IaeHolderResult, IdkError> {
        val error = body.string("error")
        return when {
            status == HTTP_FORBIDDEN && error == INSUFFICIENT_AUTHORIZATION -> {
                parseInteractionRequired(body, offeredInteractionTypes, previousAuthSession)
            }

            error != null -> {
                Ok(IaeHolderResult.Error(error = error, errorDescription = body.string("error_description")))
            }

            status == HTTP_OK -> {
                body.string("authorization_code")?.let { Ok(IaeHolderResult.AuthorizationCode(authorizationCode = it)) }
                    ?: invalidResponse("IAE success response is missing 'authorization_code'")
            }

            else -> {
                Err(IdkError.fromString(message = "Unexpected IAE response with HTTP status $status", code = "IAE_UNEXPECTED_STATUS"))
            }
        }
    }

    private fun parseInteractionRequired(
        body: JsonObject,
        offeredInteractionTypes: List<String>?,
        previousAuthSession: String?,
    ): IdkResult<IaeHolderResult, IdkError> {
        val interactionType =
            body.string("interaction_type_required")
                ?: return invalidResponse("IAE interaction required response is missing 'interaction_type_required'")
        val supported =
            (offeredInteractionTypes == null || interactionType in offeredInteractionTypes) &&
                interactionType in IMPLEMENTED_INTERACTION_TYPES
        val requestUri = body.string("request_uri")
        val expiresIn = (body["expires_in"] as? JsonPrimitive)?.intOrNull
        return when {
            // The wallet MUST abort on an interaction type it did not offer or does not support.
            !supported -> {
                Err(
                    IdkError.fromString(
                        message = "IAE interaction type '$interactionType' is not supported by the wallet; aborting the interactive authorization",
                        code = "IAE_UNSUPPORTED_INTERACTION_TYPE",
                    ),
                )
            }

            // auth_via_web carries a request_uri (and optional expires_in) but no auth_session.
            interactionType == Oid4vciInteractionTypes.AUTH_VIA_WEB -> {
                requestUri
                    ?.let { Ok(IaeHolderResult.InteractionRequired(interactionTypeRequired = interactionType, requestUri = it, expiresIn = expiresIn)) }
                    ?: invalidResponse("IAE auth_via_web response is missing 'request_uri'")
            }

            // OID4VCI 1.1 "Require Presentation": the response MUST carry a fresh auth_session and the
            // OpenID4VP request. A stale auth_session is never reused for a presentation.
            interactionType == Oid4vciInteractionTypes.OPENID4VP_PRESENTATION -> {
                val authSession = body.string("auth_session")
                val openid4vpRequest = body["openid4vp_request"] as? JsonObject
                if (authSession == null || openid4vpRequest == null) {
                    invalidResponse("IAE presentation response must carry 'auth_session' and 'openid4vp_request'")
                } else {
                    Ok(
                        IaeHolderResult.InteractionRequired(
                            interactionTypeRequired = interactionType,
                            authSession = authSession,
                            openid4vpRequest = openid4vpRequest,
                        ),
                    )
                }
            }
            // Other implemented types continue with the most recent auth_session.
            else -> {
                (body.string("auth_session") ?: previousAuthSession)
                    ?.let { authSession ->
                        Ok(
                            IaeHolderResult.InteractionRequired(
                                interactionTypeRequired = interactionType,
                                authSession = authSession,
                                openid4vpRequest = body["openid4vp_request"] as? JsonObject,
                                requestUri = requestUri,
                                expiresIn = expiresIn,
                            ),
                        )
                    }
                    ?: invalidResponse("IAE interaction required response is missing 'auth_session'")
            }
        }
    }

    private fun invalidResponse(message: String): IdkResult<IaeHolderResult, IdkError> = Err(IdkError.fromString(message = message, code = "IAE_INVALID_RESPONSE"))

    private fun JsonObject.string(name: String): String? = (this[name] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull

    private const val HTTP_OK = 200
    private const val HTTP_FORBIDDEN = 403
}
