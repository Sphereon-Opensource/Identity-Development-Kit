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

import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.ServiceCommand
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

// ============================================================================
// InitiateIaeCommand arguments
// ============================================================================

/**
 * Arguments for submitting the initial IAE request to the AS IAE endpoint.
 *
 * OID4VCI 1.1 Section 6.1.1: Initial Request
 *
 * @property iaeEndpoint URL of the AS IAE endpoint (POST /iae).
 * @property clientId The client_id of the wallet/holder.
 * @property redirectUri The redirect_uri registered for the client.
 * @property interactionTypesSupported List of interaction type URNs the wallet supports.
 *   Sent as a comma-separated string per the spec.
 * @property authorizationDetails Optional authorization_details JSON array (RFC 9396).
 * @property scope Optional OAuth 2.0 scope string.
 * @property codeChallenge PKCE code_challenge, required when auth_via_web is supported.
 * @property codeChallengeMethod PKCE code_challenge_method (e.g. "S256").
 * @property issuerState The `issuer_state` of the authorization_code grant in the credential offer, when it has one
 *   (OID4VCI 1.0 section 5.1.3). The authorization server carries it into the token for the Credential Issuer.
 */
data class InitiateIaeArgs(
    val iaeEndpoint: String,
    val clientId: String,
    val redirectUri: String,
    val interactionTypesSupported: List<String>,
    val authorizationDetails: List<JsonElement>? = null,
    val scope: String? = null,
    val codeChallenge: String? = null,
    val codeChallengeMethod: String? = null,
    val issuerState: String? = null,
)

// ============================================================================
// FollowUpIaeCommand arguments
// ============================================================================

/**
 * Arguments for submitting an IAE follow-up request to the AS IAE endpoint.
 *
 * OID4VCI 1.1 Section 6.3: Follow-up Request
 *
 * @property iaeEndpoint URL of the AS IAE endpoint (POST /iae).
 * @property authSession The auth_session token returned by the most recent IAE response.
 * @property openid4vpResponse VP Token response object, present when responding to an
 *   openid4vp_presentation challenge.
 * @property codeVerifier PKCE code_verifier, if applicable.
 * @property interactionTypesSupported The interaction type URNs the wallet offered in the initial request.
 *   When set, a response requiring any other interaction type makes the holder abort. When `null`, the
 *   holder accepts only the interaction types it implements.
 */
data class FollowUpIaeArgs(
    val iaeEndpoint: String,
    val authSession: String,
    val openid4vpResponse: JsonObject? = null,
    val codeVerifier: String? = null,
    val interactionTypesSupported: List<String>? = null,
)

// ============================================================================
// IaeHolderResult — sealed result type for the client-side IAE follow-up
// ============================================================================

/**
 * Discriminated result type for client-side Interactive Authorization responses.
 *
 * OID4VCI 1.1 Interactive Authorization, built on OAuth 2.0 for First-Party Applications.
 */
@Serializable
sealed class IaeHolderResult {
    /**
     * HTTP 403 `insufficient_authorization`: the AS requires another interaction round-trip.
     *
     * @property interactionTypeRequired The `interaction_type_required` URN; always one the wallet offered.
     * @property authSession The most recent `auth_session` to send in the follow-up request. `null` for
     *   `urn:openid:dcp:ia:auth_via_web`, which carries no auth_session.
     * @property openid4vpRequest The OpenID4VP request for `urn:openid:dcp:ia:openid4vp_presentation`.
     * @property requestUri The web authorization URL for `urn:openid:dcp:ia:auth_via_web`.
     * @property expiresIn Lifetime of [requestUri] in seconds, when given.
     */
    @Serializable
    data class InteractionRequired(
        @SerialName("interaction_type_required") val interactionTypeRequired: String,
        @SerialName("auth_session") val authSession: String? = null,
        @SerialName("openid4vp_request") val openid4vpRequest: JsonObject? = null,
        @SerialName("request_uri") val requestUri: String? = null,
        @SerialName("expires_in") val expiresIn: Int? = null,
    ) : IaeHolderResult()

    /** HTTP 200: all interactions satisfied; the client exchanges the code at the token endpoint. */
    @Serializable
    data class AuthorizationCode(
        @SerialName("authorization_code") val authorizationCode: String,
    ) : IaeHolderResult()

    /** The AS answered with an OAuth error response. */
    @Serializable
    data class Error(
        val error: String,
        @SerialName("error_description") val errorDescription: String? = null,
    ) : IaeHolderResult()
}

// ============================================================================
// FollowUpIaeCommand interface
// ============================================================================

/**
 * Submits an IAE follow-up request to the AS IAE endpoint.
 *
 * OID4VCI 1.1 Section 6.3 — Follow-up Request
 *
 * POSTs form-encoded parameters (auth_session, openid4vp_response, code_verifier) to
 * the IAE endpoint and maps the JSON response to [IaeHolderResult].
 *
 * Command ID: `oid4vci.holder.iae-followup`
 */
interface FollowUpIaeCommand : ServiceCommand<FollowUpIaeArgs, IaeHolderResult, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "oid4vci.holder.iae-followup"
    }
}

// ============================================================================
// InitiateIaeCommand interface
// ============================================================================

/**
 * Submits the initial IAE request to the AS IAE endpoint.
 *
 * OID4VCI 1.1 Section 6.1.1 — Initial Request
 *
 * POSTs form-encoded parameters (response_type=code, client_id, redirect_uri,
 * interaction_types_supported, and optional fields) to the IAE endpoint and
 * maps the JSON response to [IaeHolderResult].
 *
 * Command ID: `oid4vci.holder.iae-initiate`
 */
interface InitiateIaeCommand : ServiceCommand<InitiateIaeArgs, IaeHolderResult, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "oid4vci.holder.iae-initiate"
    }
}
