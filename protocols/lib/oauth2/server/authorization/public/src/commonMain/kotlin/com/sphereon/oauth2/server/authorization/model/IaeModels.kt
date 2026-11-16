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

package com.sphereon.oauth2.server.authorization.model

import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

// ============================================================================
// IAE Session (server-side state)
// ============================================================================

/**
 * Status of an IAE session as it progresses through the multi-round-trip flow.
 *
 * OID4VCI 1.1 "Interactive Authorization" (Authorization Challenge Endpoint)
 */
@Serializable
enum class IaeSessionStatus {
    /** Session created, no interaction round-trip started yet. */
    INITIAL,

    /** Server has issued an interaction challenge; waiting for client response. */
    INTERACTION_REQUIRED,

    /** Client has submitted an interaction response; server is verifying. */
    INTERACTION_SUBMITTED,

    /** All required interactions passed; authorization code issued. */
    AUTHORIZED,

    /** Flow failed due to a client or server error. */
    FAILED,

    /** Session exceeded its lifetime before completion. */
    EXPIRED,
}

/**
 * Server-side state that tracks an IAE multi-round-trip flow.
 *
 * OID4VCI 1.1 "Interactive Authorization" (Authorization Challenge Endpoint)
 *
 * @property sessionId Stable, internal session identifier. Never exposed to the client.
 * @property authSession Short-lived token returned to the client in each response.
 *   Rotates on every server response to prevent replay. See [previousAuthSessions].
 * @property clientId OAuth2 client_id from the initial authorization request.
 * @property redirectUri redirect_uri from the initial request; absent when the Wallet sent none
 *   (draft-ietf-oauth-first-party-apps-04 Section 6).
 * @property responseType Value from the initial authorization request (always "code" for IAE).
 * @property scope Requested scope, if present.
 * @property authorizationDetails RFC 9396 authorization_details, if present.
 * @property codeChallenge PKCE code_challenge, preserved across all rounds.
 * @property codeChallengeMethod PKCE code_challenge_method, preserved across all rounds.
 * @property interactionTypesSupported Interaction type URNs from the initial request.
 * @property status Current phase of the IAE flow.
 * @property currentInteractionType URN of the interaction type currently being challenged.
 * @property vpNonce Presentation nonce associated with [authSession] (OID4VCI 1.1 "Preventing Session Fixation Attacks").
 * @property vpSessionId Correlation ID of the OID4VP verifier session created for this IAE round-trip.
 *   Used in the follow-up handler to retrieve the original [AuthorizationRequest] and DCQL query
 *   from the verifier's [com.sphereon.openid.oid4vp.verifier.store.AuthorizationSessionStore].
 * @property vpVerificationResult Result of the VP verification, kept for audit.
 * @property authorizationCode Issued after a successful interaction (status = AUTHORIZED).
 * @property createdAt Creation timestamp (epoch seconds).
 * @property expiresAt Expiry timestamp (epoch seconds).
 * @property previousAuthSessions Prior auth_session values; used for replay detection.
 */
/** Server-resolved verifier binding; persisted with the challenge, never from wallet input. */
@Serializable
data class IaeChallengePin(
    val authorizationServerId: String,
    val credentialConfigurationId: String,
    val verifierId: String,
    val queryId: String,
    val queryVersion: Int,
    val challengeEndpoint: String,
)
@Serializable
data class IaeSession(
    val sessionId: String,
    val authSession: String,
    val clientId: String,
    val redirectUri: String? = null,
    val responseType: String,
    val scope: String? = null,
    val authorizationDetails: List<JsonElement>? = null,
    val codeChallenge: String? = null,
    val codeChallengeMethod: String? = null,
    val interactionTypesSupported: List<String>,
    val status: IaeSessionStatus,
    val currentInteractionType: String? = null,
    val vpNonce: String? = null,
    val vpSessionId: String? = null,
    val vpVerificationResult: JsonElement? = null,
    val authorizationCode: String? = null,
    val createdAt: Long,
    val expiresAt: Long,
    val previousAuthSessions: List<String> = emptyList(),
    val challengePin: IaeChallengePin? = null,
    /**
     * RFC 7638 thumbprint of the DPoP key the initial request proved, when the wallet uses DPoP. OID4VCI 1.1 binds the
     * auth_session to it: every follow-up must prove the same key, and the authorization code carries it.
     */
    val dpopJkt: String? = null,
    /**
     * The `issuer_state` of the credential offer the wallet is redeeming (OID4VCI 1.0 section 5.1.3), carried into the
     * authorization code so the token ties the issuance to the Credential Issuer's offer session.
     */
    val issuerState: String? = null,
)

// ============================================================================
// Wire response models
// ============================================================================

/**
 * Interaction Required Response of the Authorization Challenge Endpoint.
 *
 * OID4VCI 1.1 "Interaction Required Response": HTTP 403 with `error` set to
 * `insufficient_authorization` (draft-ietf-oauth-first-party-apps-04 Section 5.2.2.1).
 *
 * @property error Always [IaeErrors.INSUFFICIENT_AUTHORIZATION].
 * @property interactionTypeRequired Interaction type URN (see [IaeInteractionTypes]); one the
 *   Wallet listed in `interaction_types_supported`.
 * @property authSession Opaque session value for the next request. Required for
 *   [IaeInteractionTypes.OPENID4VP_PRESENTATION]; omitted for [IaeInteractionTypes.AUTH_VIA_WEB],
 *   whose `request_uri` carries the association instead. Distinct in every response.
 * @property openid4vpRequest OpenID4VP Authorization Request, present for
 *   [IaeInteractionTypes.OPENID4VP_PRESENTATION].
 * @property requestUri RFC 9126 request URI, present for [IaeInteractionTypes.AUTH_VIA_WEB].
 * @property expiresIn Lifetime of [requestUri] in seconds (RFC 9126), optional.
 */
@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class IaeInteractionRequiredResponse(
    // Always on the wire, whatever the encoder's encodeDefaults setting.
    @EncodeDefault(EncodeDefault.Mode.ALWAYS)
    val error: String = IaeErrors.INSUFFICIENT_AUTHORIZATION,
    @SerialName("interaction_type_required") val interactionTypeRequired: String,
    @SerialName("auth_session") val authSession: String? = null,
    @SerialName("openid4vp_request") val openid4vpRequest: JsonObject? = null,
    @SerialName("request_uri") val requestUri: String? = null,
    @SerialName("expires_in") val expiresIn: Int? = null,
)

/**
 * Authorization Code Response of the Authorization Challenge Endpoint.
 *
 * draft-ietf-oauth-first-party-apps-04 Section 5.2.1: HTTP 200 with `authorization_code`.
 *
 * @property authorizationCode OAuth2 authorization code; the client exchanges it at the token endpoint.
 */
@Serializable
data class IaeAuthorizationCodeResponse(
    @SerialName("authorization_code") val authorizationCode: String,
)

/**
 * Wire format returned when the IAE flow encounters an error.
 *
 * draft-ietf-oauth-first-party-apps-04 Section 5.2.2 / RFC 6749 Section 4.1.2.1
 *
 * @property error Machine-readable error code (see [IaeErrors]).
 * @property errorDescription Human-readable description, OPTIONAL.
 */
@Serializable
data class IaeErrorResponse(
    val error: String,
    @SerialName("error_description") val errorDescription: String? = null,
)

// ============================================================================
// Constants
// ============================================================================

/**
 * Error code constants for IAE responses.
 *
 * OID4VCI 1.1 "Authorization Challenge Error Response", FiPA-04 Section 5.2.2.1 and RFC 6749 Section 4.1.2.1
 */
object IaeErrors {
    /** OID4VCI 1.1: `interaction_types_supported` lacks a type required to complete the authorization. */
    const val MISSING_INTERACTION_TYPE = "missing_interaction_type"

    /** The request is malformed or missing required parameters. */
    const val INVALID_REQUEST = "invalid_request"

    /** The resource owner or authorization server denied the request. */
    const val ACCESS_DENIED = "access_denied"

    /** FiPA-04 Section 5.2.2.1: further interaction is required; sent with HTTP 403. */
    const val INSUFFICIENT_AUTHORIZATION = "insufficient_authorization"

    /** FiPA-04 Section 5.2.2.1: the auth_session is invalid, expired, revoked or otherwise not acceptable. */
    const val INVALID_SESSION = "invalid_session"

    /** RFC 9449 Section 7.1: the DPoP proof is missing, invalid, or proves another key than the auth_session is bound to. */
    const val INVALID_DPOP_PROOF = "invalid_dpop_proof"
}

/**
 * Interaction type URN constants.
 *
 * OID4VCI 1.1 "Initial Request" (`interaction_types_supported`)
 */
object IaeInteractionTypes {
    /** OID4VCI 1.1 "Require Presentation": the Wallet presents a Credential via OpenID4VP. */
    const val OPENID4VP_PRESENTATION = "urn:openid:dcp:ia:openid4vp_presentation"

    /** OID4VCI 1.1 "Authorization via Web": the authorization continues in a browser via `request_uri`. */
    const val AUTH_VIA_WEB = "urn:openid:dcp:ia:auth_via_web"
}
