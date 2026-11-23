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

package com.sphereon.oauth2.server.authorization.impl.authzdetails

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.common.model.GrantType
import com.sphereon.oauth2.server.authorization.authzdetails.AuthorizationDetailOutcome
import com.sphereon.oauth2.server.authorization.authzdetails.AuthorizationDetailsGrantContext
import com.sphereon.oauth2.server.authorization.authzdetails.AuthorizationDetailsRequestContext
import com.sphereon.oauth2.server.authorization.authzdetails.AuthorizationDetailsTypeHandler
import dev.zacsweers.metro.ContributesIntoSet
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.putJsonArray
import kotlin.uuid.ExperimentalUuidApi
import kotlin.uuid.Uuid

/**
 * The OpenID for Verifiable Credential Issuance 1.0 `openid_credential` authorization details type (section 5.1.1).
 *
 * Request shape: `type`, the REQUIRED `credential_configuration_id`, and the optional `claims` (claims description
 * array) and RFC 9396 `locations` (credential issuer identifiers, needed when several issuers share the server).
 * `credential_identifiers` is a token-response field of this type; a wallet that repeats it is accepted and the field
 * is dropped, because identifiers are minted per access token. Any other field is refused (RFC 9396 section 5). A
 * client with a registered credential configuration allow-list may only ask for configurations on it.
 *
 * Per access token the detail gains fresh `credential_identifiers` (OID4VCI 1.0 section 6.2), so identifiers never
 * outlive or move between access tokens; a refresh mints new ones.
 *
 * The type is accepted only for the grants that OID4VCI defines for issuance: the authorization code grant (also
 * where the detail arrives at the authorization or pushed authorization endpoint) and the pre-authorized code grant.
 * Any other grant, the client credentials grant in particular, is refused with `invalid_authorization_details`: a
 * token whose subject is the client itself must never look like a credential issuance transaction. A refresh never
 * validates or authorizes details again; it can only narrow the grant stored with the refresh token, which came from
 * one of the two issuance grants.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoSet(SessionScope::class, binding = binding<AuthorizationDetailsTypeHandler>())
class OpenIdCredentialAuthorizationDetailsHandler : AuthorizationDetailsTypeHandler {
    override val type: String = TYPE

    override suspend fun validate(
        detail: JsonObject,
        context: AuthorizationDetailsRequestContext,
    ): IdkResult<AuthorizationDetailOutcome, IdkError> {
        grantRefusal(context.grantType)?.let { return Ok(it) }
        val unknown = detail.keys - ALLOWED_FIELDS
        if (unknown.isNotEmpty()) return Ok(AuthorizationDetailOutcome.reject("Unknown openid_credential fields: ${unknown.sorted()}"))
        val configurationId =
            (detail[CREDENTIAL_CONFIGURATION_ID] as? JsonPrimitive)?.takeIf { it.isString }?.content?.takeIf { it.isNotBlank() }
                ?: return Ok(AuthorizationDetailOutcome.reject("openid_credential requires a credential_configuration_id string"))
        detail[AuthorizationDetailsTypeHandler.LOCATIONS]?.let { locations ->
            val valid = locations is JsonArray && locations.isNotEmpty() && locations.all { (it as? JsonPrimitive)?.isString == true }
            if (!valid) return Ok(AuthorizationDetailOutcome.reject("openid_credential locations must be a non-empty array of strings"))
        }
        detail[CLAIMS]?.let { claims ->
            if (claims !is JsonArray || claims.any { it !is JsonObject }) {
                return Ok(AuthorizationDetailOutcome.reject("openid_credential claims must be an array of claims description objects"))
            }
        }
        detail[CREDENTIAL_IDENTIFIERS]?.let { identifiers ->
            if (identifiers !is JsonArray || identifiers.any { (it as? JsonPrimitive)?.isString != true }) {
                return Ok(AuthorizationDetailOutcome.reject("openid_credential credential_identifiers must be an array of strings"))
            }
        }
        val allowList = context.client.credentialConfigurationIds
        if (allowList != null && configurationId !in allowList) {
            return Ok(AuthorizationDetailOutcome.reject("Client is not authorized for credential_configuration_id '$configurationId'"))
        }
        // credential_identifiers belong to the token response; a wallet that repeats earlier ones gets fresh ones.
        return Ok(AuthorizationDetailOutcome.accept(JsonObject(detail.filterKeys { it != CREDENTIAL_IDENTIFIERS })))
    }

    /** Refuses the grant again when the subject is known, so no caller can skip [validate] and still be granted. */
    override suspend fun authorize(
        detail: JsonObject,
        context: AuthorizationDetailsGrantContext,
    ): IdkResult<AuthorizationDetailOutcome, IdkError> = Ok(grantRefusal(context.grantType) ?: AuthorizationDetailOutcome.accept(detail))

    /** The server-minted identifiers are never part of what a client asks for. */
    override val informationalFields: Set<String> = setOf(CREDENTIAL_IDENTIFIERS)

    override suspend fun issue(
        granted: JsonObject,
        context: AuthorizationDetailsGrantContext,
    ): IdkResult<JsonObject, IdkError> =
        Ok(
            buildJsonObject {
                granted.forEach { (key, value) -> if (key != CREDENTIAL_IDENTIFIERS) put(key, value) }
                putJsonArray(CREDENTIAL_IDENTIFIERS) {
                    add(JsonPrimitive(newCredentialIdentifier(context.attributes[ISSUER_STATE_ATTRIBUTE])))
                }
            },
        )

    companion object {
        const val TYPE: String = "openid_credential"
        const val CREDENTIAL_CONFIGURATION_ID: String = "credential_configuration_id"
        const val CREDENTIAL_IDENTIFIERS: String = "credential_identifiers"
        const val CLAIMS: String = "claims"

        /** Grant attribute carrying the OID4VCI issuer state that correlates the issuance session. */
        const val ISSUER_STATE_ATTRIBUTE: String = "issuer_state"

        /** The grants that may carry this type: authorization code and pre-authorized code. */
        val ISSUANCE_GRANT_TYPES: Set<String> = setOf(GrantType.AUTHORIZATION_CODE.value, GrantType.PRE_AUTHORIZED_CODE.value)

        /** A refusal when [grantType] is not an issuance grant; an unknown grant is refused too. */
        private fun grantRefusal(grantType: String?): AuthorizationDetailOutcome? =
            if (grantType in ISSUANCE_GRANT_TYPES) {
                null
            } else {
                AuthorizationDetailOutcome.reject(
                    "openid_credential is only allowed for the authorization code and pre-authorized code grants",
                )
            }

        private val ALLOWED_FIELDS =
            setOf(
                AuthorizationDetailsTypeHandler.TYPE,
                CREDENTIAL_CONFIGURATION_ID,
                CLAIMS,
                AuthorizationDetailsTypeHandler.LOCATIONS,
                CREDENTIAL_IDENTIFIERS,
            )

        /** A detail for a credential configuration that was authorized through a scope instead of a detail. */
        fun forConfiguration(configurationId: String): JsonObject =
            buildJsonObject {
                put(AuthorizationDetailsTypeHandler.TYPE, JsonPrimitive(TYPE))
                put(CREDENTIAL_CONFIGURATION_ID, JsonPrimitive(configurationId))
            }

        /** The `credential_configuration_id` of an `openid_credential` detail, or null for any other detail. */
        fun configurationIdOf(detail: JsonObject): String? =
            if ((detail[AuthorizationDetailsTypeHandler.TYPE] as? JsonPrimitive)?.content != TYPE) {
                null
            } else {
                (detail[CREDENTIAL_CONFIGURATION_ID] as? JsonPrimitive)?.content
            }

        /**
         * Adds an `openid_credential` detail for every authorized credential configuration that no granted detail
         * names yet (scope requests, OID4VCI 1.0 section 5.1.2, and interactive authorization codes), so issuance
         * never depends on how it was requested.
         */
        fun withConfigurations(
            granted: List<JsonObject>,
            configurationIds: List<String>,
        ): List<JsonObject> {
            val named = granted.mapNotNull(::configurationIdOf).toSet()
            return granted + configurationIds.distinct().filter { it !in named }.map(::forConfiguration)
        }

        /**
         * An opaque authorization handle for one credential dataset, never the configuration id or a scope value.
         * Carries the issuer state when there is one so the credential issuer can correlate the issuance session.
         */
        @OptIn(ExperimentalUuidApi::class)
        fun newCredentialIdentifier(issuerState: String?): String =
            buildString {
                append("urn:vdx:oid4vci:credential:")
                issuerState?.takeIf(String::isNotBlank)?.let {
                    append(it)
                    append(':')
                }
                append(Uuid.random())
            }
    }
}
