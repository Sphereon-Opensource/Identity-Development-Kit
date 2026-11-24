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
import com.sphereon.core.api.error.IdkError
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.common.model.ClientAuthenticationMethod
import com.sphereon.oauth2.common.model.PreAuthorizedAnonymousAccess
import com.sphereon.oauth2.common.model.TokenResponse
import com.sphereon.oauth2.server.authorization.command.AuthorizationGrantEvent
import com.sphereon.oauth2.server.authorization.command.AuthorizationGrantLifecycleHook
import com.sphereon.oauth2.server.authorization.command.AuthorizationGrantStep
import com.sphereon.oauth2.server.authorization.impl.command.toTokenRefusal
import com.sphereon.oauth2.server.authorization.command.CreateAccessTokenArgs
import com.sphereon.oauth2.server.authorization.command.CreateAccessTokenCommand
import com.sphereon.oauth2.server.authorization.command.CreateTokenResponseArgs
import com.sphereon.oauth2.server.authorization.command.CreateTokenResponseCommand
import com.sphereon.oauth2.server.authorization.command.GrantParameters
import com.sphereon.oauth2.server.authorization.command.VerifiedPreAuthCodeGrant
import com.sphereon.oauth2.server.authorization.command.VerifyPreAuthCodeArgs
import com.sphereon.oauth2.server.authorization.command.VerifyPreAuthorizedCodeGrantCommand
import com.sphereon.oauth2.server.authorization.command.token.GrantContext
import com.sphereon.oauth2.server.authorization.command.token.GrantHandler
import com.sphereon.oauth2.server.authorization.command.token.GrantHandlerKeys
import com.sphereon.oauth2.server.authorization.provider.CredentialIssuerAudienceResolver
import com.sphereon.oauth2.server.authorization.wallet.accessTokenClaims
import dev.zacsweers.metro.ContributesIntoMap
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.StringKey
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.putJsonArray

/**
 * OID4VCI 1.1 §6 pre-authorized-code grant handler.
 *
 * Verifies the pre-authorized code (and optional `tx_code`), mints an access token bound to the
 * issuer audience, and emits the optional `authorization_details` array carrying
 * `credential_identifiers` so the wallet knows which credential identifier to send on the
 * subsequent `/credential` call.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoMap(SessionScope::class, binding = binding<GrantHandler>())
@StringKey(GrantHandlerKeys.PRE_AUTHORIZED_CODE)
class PreAuthorizedCodeGrantHandlerImpl(
    private val verifyPreAuthorizedCodeGrant: VerifyPreAuthorizedCodeGrantCommand,
    private val createAccessToken: CreateAccessTokenCommand,
    private val createTokenResponse: CreateTokenResponseCommand,
    private val credentialIssuerAudienceResolver: CredentialIssuerAudienceResolver,
    private val grantLifecycleHook: AuthorizationGrantLifecycleHook? = null,
) : GrantHandler {
    override val grantType: String = GrantHandlerKeys.PRE_AUTHORIZED_CODE

    override fun supports(params: GrantParameters): Boolean = params is GrantParameters.PreAuthorizedCode

    override suspend fun handle(
        params: GrantParameters,
        context: GrantContext,
    ): IdkResult<TokenResponse, IdkError> {
        val paParams = params as GrantParameters.PreAuthorizedCode
        val tokenRequest = context.tokenRequest
        val applied = context.applied
        val proofJkt = context.proofJkt
        val certThumbprint = context.certThumbprintS256

        val verified =
            verifyPreAuthorizedCodeGrant
                .execute(
                    VerifyPreAuthCodeArgs(
                        preAuthorizedCode = paParams.preAuthorizedCode,
                        txCode = paParams.txCode,
                        clientId = tokenRequest.clientId,
                    ),
                ).getOrElse { error -> return Err(error) }

        // RFC 9449 §10.1 (and OID4VCI 1.0 §6.1 wallet-attestation guidance): the
        // pre-authorized-code grant carries no upfront commitment in this build, so
        // the proof presented at /token establishes the binding for the access token.
        val authorizationDetails =
            if (verified.useCredentialIdentifiers && verified.credentialConfigurationIds.isNotEmpty()) {
                buildAuthorizationCodeCredentialAuthorizationDetails(
                    credentialConfigurationIds = verified.credentialConfigurationIds,
                    issuanceSessionId = verified.sessionId,
                )
            } else {
                null
            }

        // The deployment's grant lifecycle hook sees the redemption of the offer's code before a token exists.
        grantLifecycleHook?.let { hook ->
            val event =
                AuthorizationGrantEvent(
                    step = AuthorizationGrantStep.ACCESS_TOKEN,
                    clientId = tokenRequest.clientId,
                    subject = preAuthorizedSubject(verified),
                    issuerState = verified.sessionId,
                    credentialConfigurationIds = verified.credentialConfigurationIds,
                    grantType = grantType,
                )
            hook.onGrantStep(event).getOrElse { refusal -> return errOf(refusal.toTokenRefusal()) }
        }

        val accessTokenClaims =
            buildMap<String, Any> {
                putAll(context.walletInstanceAttestation?.accessTokenClaims().orEmpty())
                // Preserve exact offer/session correlation separately from the public
                // authorization_details that are returned to the wallet. This namespaced claim
                // is consumed through issuer-authenticated introspection.
                put(INTERNAL_OID4VCI_ISSUER_STATE_CLAIM, verified.sessionId)
                authorizationDetails?.let { put("authorization_details", it) }
                claimedAnonymousClientId(context)?.let { put(PreAuthorizedAnonymousAccess.CLAIMED_CLIENT_ID_CLAIM, it) }
            }
        val accessToken =
            createAccessToken
                .execute(
                    CreateAccessTokenArgs(
                        subject = preAuthorizedSubject(verified),
                        clientId = preAuthorizedClientId(context),
                        audience = listOfNotNull(
                            credentialIssuerAudienceResolver.preAuthorizedCodeAccessTokenAudience(verified.issuerIdentifier),
                        ),
                        dpopJkt = proofJkt,
                        certificateThumbprintS256 = certThumbprint,
                        additionalClaims = accessTokenClaims,
                        baseUrlOverride = applied.baseUrlOverride,
                    ),
                ).getOrElse { error -> return Err(error) }

        return createTokenResponse.execute(
            CreateTokenResponseArgs(
                accessToken = accessToken.value,
                tokenType = tokenTypeFor(proofJkt),
                authorizationDetails = authorizationDetails,
            ),
        )
    }

    internal companion object {
        const val INTERNAL_OID4VCI_ISSUER_STATE_CLAIM = "oid4vci.internal.issuer_state"

        /**
         * The `client_id` of a pre-authorized access token whose request carried no client authentication. RFC 9068 §2.2
         * makes `client_id` REQUIRED; OID4VCI 1.0 §6.1 lets an anonymous wallet redeem the code without identifying
         * itself, so the authorization server names the anonymous client with this fixed identifier. It is never a value
         * the request supplied: an unauthenticated `client_id` is not an identity the token may assert (RFC 9068 §5).
         */
        const val ANONYMOUS_PRE_AUTHORIZED_CLIENT_ID = PreAuthorizedAnonymousAccess.CLIENT_ID

        /** Prefix of the subject of a pre-authorized token whose offer binds no subject: `pre-authorized:<issuance session>`. */
        const val PRE_AUTHORIZED_SUBJECT_PREFIX = PreAuthorizedAnonymousAccess.SUBJECT_PREFIX

        /**
         * RFC 9068 §2.2 `sub` (REQUIRED). The offer's bound subject when there is one: the person the issuer prepared the
         * credential for. Otherwise the issuance itself, `pre-authorized:<session id>`: nobody was authenticated at the token
         * endpoint, and an issuance-scoped value cannot correlate one holder across issuances (RFC 9068 §6). It is never the
         * client id: a token whose `sub` equals its `client_id` is a client's own (client credentials) token.
         */
        fun preAuthorizedSubject(verified: VerifiedPreAuthCodeGrant): String =
            verified.subject?.takeIf { it.isNotBlank() } ?: "$PRE_AUTHORIZED_SUBJECT_PREFIX${verified.sessionId}"

        /**
         * RFC 9068 §2.2 `client_id` (REQUIRED). The client the token endpoint authenticated, for example the subject of a
         * verified wallet attestation; [ANONYMOUS_PRE_AUTHORIZED_CLIENT_ID] when the request was anonymous, whatever
         * `client_id` it claimed.
         */
        fun preAuthorizedClientId(context: GrantContext): String =
            context.resolvedClientId?.takeIf { isAuthenticated(context) && it.isNotBlank() } ?: ANONYMOUS_PRE_AUTHORIZED_CLIENT_ID

        /**
         * The `client_id` an anonymous request carried without authenticating it, kept apart from the token's `client_id`
         * in [PreAuthorizedAnonymousAccess.CLAIMED_CLIENT_ID_CLAIM] so the issuer can still match a proof `iss` that names
         * it (OID4VCI 1.0 appendix F.1). `null` for an authenticated request, whose client is the token's `client_id`.
         */
        fun claimedAnonymousClientId(context: GrantContext): String? =
            context.tokenRequest.clientId
                ?.takeIf { !isAuthenticated(context) && it.isNotBlank() && it != ANONYMOUS_PRE_AUTHORIZED_CLIENT_ID }

        private fun isAuthenticated(context: GrantContext): Boolean =
            context.clientAuthenticationMethod != null && context.clientAuthenticationMethod != ClientAuthenticationMethod.NONE
    }
}
