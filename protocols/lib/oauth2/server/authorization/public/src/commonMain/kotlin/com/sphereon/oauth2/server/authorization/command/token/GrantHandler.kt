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

package com.sphereon.oauth2.server.authorization.command.token

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.oauth2.common.config.OAuth2ServerInstanceConfig
import com.sphereon.oauth2.common.model.TokenResponse
import com.sphereon.oauth2.server.authorization.command.GrantParameters
import com.sphereon.oauth2.server.authorization.command.TokenRequestData
import com.sphereon.oauth2.server.authorization.wallet.WalletInstanceAttestationEvidence

/**
 * A grant-type-specific token handler. One handler per RFC 6749 / RFC 8693 / RFC 8628 / OID4VCI 1.1
 * grant: `authorization_code`, `refresh_token`, `client_credentials`,
 * `password`,
 * `urn:ietf:params:oauth:grant-type:token-exchange`,
 * `urn:ietf:params:oauth:grant-type:pre-authorized_code`,
 * `urn:ietf:params:oauth:grant-type:device_code`.
 *
 * The token-endpoint orchestrator parses the request, verifies the DPoP proof and client
 * authentication, builds a [GrantContext] carrying the cross-cutting state, then resolves exactly
 * one lazily contributed handler by its [grantType]. [supports] is a defensive assertion that the
 * selected handler accepts the parsed parameter variant.
 */
interface GrantHandler {
    /**
     * Wire string used in the request body's `grant_type` form parameter (RFC 6749 §4) and in
     * the discovery document's `grant_types_supported` (RFC 8414).
     */
    val grantType: String

    /**
     * Returns true when [params] is the [GrantParameters] variant this handler accepts.
     * The orchestrator resolves by [grantType] first and uses this as a fail-closed assertion that
     * the parsed parameter variant and keyed contribution agree.
     */
    fun supports(params: GrantParameters): Boolean

    /**
     * Mints the [TokenResponse] for [params]. [context] carries cross-cutting inputs that the
     * orchestrator pre-resolves (parsed request, verified client id, DPoP proof thumbprint, mTLS
     * cert thumbprint, server config, request-time clock). Grant-specific verifier, minting, and
     * storage dependencies are injected directly into the lazily selected handler.
     */
    suspend fun handle(
        params: GrantParameters,
        context: GrantContext,
    ): IdkResult<TokenResponse, IdkError>
}

/** Compile-time map keys shared by handler contributions, token dispatch, and discovery metadata. */
object GrantHandlerKeys {
    const val AUTHORIZATION_CODE = "authorization_code"
    const val REFRESH_TOKEN = "refresh_token"
    const val CLIENT_CREDENTIALS = "client_credentials"
    const val PASSWORD = "password"
    const val PRE_AUTHORIZED_CODE = "urn:ietf:params:oauth:grant-type:pre-authorized_code"
    const val TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
    const val DEVICE_CODE = "urn:ietf:params:oauth:grant-type:device_code"
}

/**
 * Cross-cutting state for a single token-endpoint invocation, shared by every [GrantHandler].
 *
 * @property tokenRequest the parsed `/token` request, including the `grant_type` enum and the
 *                        per-grant [GrantParameters].
 * @property tenantId the authoritative tenant resolved by the session execution that owns this
 *                    token request; handlers use it for durable audit attribution.
 * @property resolvedClientId the client id confirmed by client authentication; for grants that
 *                            authenticate via mTLS or attestation this is the resolved id, not
 *                            the raw `client_id` form parameter. `null` when an anonymous OID4VCI 1.0
 *                            §6.1 pre-authorized code request identified no client.
 * @property proofJkt JWK thumbprint from the verified DPoP proof (RFC 9449 §4) when the request
 *                    presented a proof; `null` otherwise. Handlers cross-check this against the
 *                    grant-specific binding (auth-code's `dpop_jkt` commitment, refresh-token
 *                    pinned key, subject-token `cnf.jkt`).
 * @property certThumbprintS256 base64url-encoded SHA-256 of the leaf TLS client certificate
 *                              (RFC 8705 §3) when the request arrived over mTLS AND the client or
 *                              server opted in to cert-bound tokens; `null` otherwise. Handlers
 *                              forward this to [com.sphereon.oauth2.server.authorization.command.CreateAccessTokenArgs].
 * @property applied the [HandleTokenRequestArgs] post-`applyDuring`, used so handlers can read
 *                   the per-request `baseUrlOverride` for issuer resolution behind a proxy.
 * @property serverConfig the resolved server instance config; pre-resolved here so each handler
 *                        does not re-read it from the [com.sphereon.oauth2.common.config.OAuth2ServersConfigProvider].
 * @property walletInstanceAttestation production Wallet Instance Attestation evidence accepted at
 *                                      token client authentication, when present.
 */
data class GrantContext(
    val tokenRequest: TokenRequestData,
    val tenantId: String,
    val resolvedClientId: String?,
    val clientInstanceKeyJkt: String? = null,
    val proofJkt: String?,
    val certThumbprintS256: String?,
    val applied: HandleTokenRequestArgs,
    val serverConfig: OAuth2ServerInstanceConfig,
    val walletInstanceAttestation: WalletInstanceAttestationEvidence? = null,
    val clientAuthorization: com.sphereon.oauth2.server.authorization.command.VerifiedClientAuthorization? = null,
    /**
     * How the token endpoint verified the client. [ClientAuthenticationMethod.NONE] for an anonymous request (for example a
     * pre-authorized code redeemed without client authentication): then [resolvedClientId] is only what the request
     * claimed, not an authenticated identity. `null` when the caller did not record it.
     */
    val clientAuthenticationMethod: com.sphereon.oauth2.common.model.ClientAuthenticationMethod? = null,
)
