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

package com.sphereon.oauth2.server.authorization.command

import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.ServiceCommand
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.oauth2.common.model.ClientAuthenticationConfig
import com.sphereon.oauth2.common.model.ClientAuthenticationMethod
import com.sphereon.oauth2.common.model.GrantType
import com.sphereon.oauth2.server.authorization.wallet.WalletInstanceAttestationEvidence
import kotlinx.serialization.Serializable

enum class ClientAuthenticationEndpoint {
    TOKEN,
    PAR,
    REVOCATION,
    INTROSPECTION,
    OTHER,
}

/**
 * Arguments for verifying client authentication.
 */
data class VerifyClientAuthenticationArgs(
    val clientAuthentication: ClientAuthenticationConfig,
    /**
     * The client the request identifies. `null` only with [ClientAuthenticationConfig.Anonymous]; every other
     * method without a client id is refused with `invalid_client`.
     */
    val clientId: String?,
    val tokenEndpointUrl: String,
    val endpoint: ClientAuthenticationEndpoint = ClientAuthenticationEndpoint.OTHER,
)

/**
 * Non-secret registration facts established during client authentication and safe to pass to
 * subsequent typed commands. This deliberately excludes client secrets, secret references,
 * private keys, JWKS, redirect URIs, and arbitrary registration metadata.
 */
@Serializable
data class VerifiedClientAuthorization(
    val clientId: String,
    val grantTypes: List<GrantType>,
    val allowedScopes: List<String>? = null,
    val defaultAccessTokenAudience: String? = null,
    val allowedAccessTokenAudiences: Set<String> = emptySet(),
    val principalRoles: List<String> = emptyList(),
    val requirePkce: Boolean = false,
    val tlsClientCertificateBoundAccessTokens: Boolean = false,
    val tenantId: String? = null,
    /** Registration-controlled token-exchange authority; interpreted only by the exchange profile. */
    val tokenExchangeAuthority: Map<String, String> = emptyMap(),
    /**
     * Registration fact: the registry verified, from key attestation or platform KMS custody, that
     * every registered key of this client is hardware held, and that verification still covers the
     * keys registered now. Never set from a claim the client or an operator makes.
     */
    val registeredKeysHardwareBound: Boolean = false,
    /**
     * How the client authenticated on this request. Set only by client authentication itself; a
     * registration looked up without authenticating leaves it `null`, and then no client
     * authentication fact is stated.
     */
    val authenticationMethod: ClientAuthenticationMethod? = null,
) {
    /**
     * RFC 8176 `amr` values for how this client proved itself at the token endpoint:
     * - `private_key_jwt` (RFC 7523), `tls_client_auth` and `self_signed_tls_client_auth`
     *   (RFC 8705) prove possession of a key: `pop`;
     * - `private_key_jwt` and `self_signed_tls_client_auth` prove a key from the registered JWKS,
     *   so they add `hwk` when [registeredKeysHardwareBound]. `tls_client_auth` proves a key from
     *   any certificate the CA issued for the subject, which no registration covers, so it never does;
     * - a shared secret (`client_secret_*`), `none`, attestation-based client authentication or an
     *   unknown method states nothing.
     */
    fun authenticationAmr(): List<String> =
        when (authenticationMethod) {
            ClientAuthenticationMethod.PRIVATE_KEY_JWT,
            ClientAuthenticationMethod.SELF_SIGNED_TLS_CLIENT_AUTH,
            -> if (registeredKeysHardwareBound) listOf(AMR_POP, AMR_HWK) else listOf(AMR_POP)

            ClientAuthenticationMethod.TLS_CLIENT_AUTH -> listOf(AMR_POP)

            else -> emptyList()
        }

    companion object {
        /** RFC 8176 section 2: proof of possession of a key. */
        const val AMR_POP: String = "pop"

        /** RFC 8176 section 2: proof of possession of a hardware-secured key. */
        const val AMR_HWK: String = "hwk"
    }
}

/**
 * Result of successful client authentication verification.
 */
data class VerifiedClientAuthentication(
    /** The verified client. `null` only for an anonymous request that identified no client. */
    val clientId: String?,
    val method: ClientAuthenticationMethod,
    val clientInstanceKey: Jwk? = null,
    val walletInstanceAttestation: WalletInstanceAttestationEvidence? = null,
    val clientAuthorization: VerifiedClientAuthorization? = null,
)

/**
 * Verify client authentication command.
 *
 * Dispatches by ClientAuthenticationConfig variant to verify the client's identity:
 * - Basic/Post: verify client_id + secret against ClientRegistry
 * - SecretJwt/PrivateKeyJwt: validate JWT assertion signature + claims
 * - AttestationJwt: full attestation-based client auth verification (draft-ietf-oauth-attestation-based-client-auth)
 * - None/Anonymous: pass through
 */
interface VerifyClientAuthenticationCommand : ServiceCommand<VerifyClientAuthenticationArgs, VerifiedClientAuthentication, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "oauth2.clientauth.verify"
    }
}
