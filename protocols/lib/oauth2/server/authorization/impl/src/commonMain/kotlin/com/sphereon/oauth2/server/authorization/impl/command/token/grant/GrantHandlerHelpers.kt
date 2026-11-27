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

package com.sphereon.oauth2.server.authorization.impl.command.token.grant

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.oauth2.server.authorization.command.VerifiedAuthorizationCodeGrant
import com.sphereon.oauth2.server.authorization.command.token.GrantContext
import com.sphereon.oauth2.server.authorization.provider.CredentialIssuerAudienceResolver
import com.sphereon.oauth2.server.authorization.error.AuthorizationServerError

// Shared helpers used by every GrantHandler implementation. Package-internal because the same
// shape recurs in each handler (DPoP-binding error shape, generic AS-error wrapping, token-type
// derivation): centralising keeps every handler uniform without forcing a deep base class.

/**
 * RFC 9449 §4: tokens bound to a DPoP proof advertise `token_type: DPoP`, otherwise `Bearer`.
 */
internal fun tokenTypeFor(boundJkt: String?): String = if (boundJkt != null) "DPoP" else "Bearer"

/** Keep the login cookie's credential out of access tokens and token exchanges. */
internal suspend fun loginSessionHash(loginSessionId: String?): String? =
    loginSessionId?.takeIf(String::isNotBlank)?.let { hash(it.encodeToByteArray(), DigestAlg.SHA256).encodeToBase64Url() }

/**
 * Wrap an [AuthorizationServerError] DTO as an [IdkError] in an [Err] for early-return convenience.
 */
internal fun errOf(dto: AuthorizationServerError): Err<IdkError> = Err(IdkError.fromDTO(dto))

/**
 * The request's `client_id` for a grant that is always bound to a client. Only the OID4VCI 1.0 §6.1 pre-authorized
 * code grant may be redeemed without one; for `authorization_code` (RFC 6749 §4.1.3), `refresh_token` (§6),
 * `client_credentials` (§4.4), `password` (§4.3) and `device_code` (RFC 8628 §3.4) a request that names no client
 * is refused with `invalid_client` (RFC 6749 §5.2) instead of continuing with an empty identifier.
 */
internal fun GrantContext.requireClientId(): IdkResult<String, IdkError> =
    tokenRequest.clientId?.takeIf(String::isNotBlank)?.let { Ok(it) }
        ?: errOf(
            AuthorizationServerError.InvalidClient(
                details = "The ${tokenRequest.grantType.value} grant requires client_id",
            ),
        )

/** Key under which an authorization code carries the OID4VCI credential configurations it authorizes. */
internal const val CREDENTIAL_CONFIGURATION_IDS_KEY = "credential_configuration_ids"

/**
 * The credential configurations a verified authorization code authorizes, whatever the request style.
 *
 * An `authorization_details` request already records its `credential_configuration_id` values. A scope request
 * (OID4VCI 1.0 section 5.1.2) is mapped through the bound credential issuers' `scope` to `credential_configuration_id`
 * table, so both styles mint the same `openid_credential` `authorization_details` (section 6.2) and an issuance token
 * is never classified by how it was requested. Scopes that name no credential configuration add nothing.
 */
internal suspend fun VerifiedAuthorizationCodeGrant.withScopeCredentialConfigurations(
    resolver: CredentialIssuerAudienceResolver,
): VerifiedAuthorizationCodeGrant {
    val recorded = (additionalData[CREDENTIAL_CONFIGURATION_IDS_KEY] as? List<*>)?.filterIsInstance<String>().orEmpty()
    if (recorded.isNotEmpty()) return this
    val requestedScopes = scope?.split(' ')?.map(String::trim)?.filter(String::isNotEmpty).orEmpty()
    if (requestedScopes.isEmpty()) return this
    val byScope = resolver.boundCredentialIssuers().map { it.credentialConfigurationIdsByScope }
    val mapped =
        requestedScopes
            .flatMap { requested -> byScope.flatMap { it[requested].orEmpty() } }
            .distinct()
    if (mapped.isEmpty()) return this
    return copy(additionalData = additionalData + (CREDENTIAL_CONFIGURATION_IDS_KEY to mapped))
}

/**
 * RFC 9449 §10.1: shorthand for the recurring `invalid_dpop_proof` rejection.
 */
internal fun invalidDpopProof(details: String): Err<IdkError> = errOf(AuthorizationServerError.InvalidDpopProof(details = details))
