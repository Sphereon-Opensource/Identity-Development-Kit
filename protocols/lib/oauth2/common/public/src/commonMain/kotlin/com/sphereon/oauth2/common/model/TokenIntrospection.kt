/*
 * Copyright 2023-2026 Sphereon International B.V.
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

package com.sphereon.oauth2.common.model

import com.sphereon.core.compat.JsExportCompat
import com.sphereon.crypto.core.jose.Jwk
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonEncoder
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject

/**
 * JWT Confirmation (cnf) claim for proof-of-possession.
 * RFC 7800 Section 3.1 - Proof-of-Possession Key Semantics for JWTs
 *
 * Used in token introspection responses to indicate key binding.
 */
@JsExportCompat
@Serializable
data class JwtConfirmation(
    /**
     * JWK public key to which the access token is bound.
     * RFC 7800 Section 3.2
     */
    val jwk: Jwk? = null,
    /**
     * JWK thumbprint (SHA-256 hash) of the DPoP public key.
     * RFC 9449 Section 6 - DPoP Access Token Binding
     */
    val jkt: String? = null,
    /**
     * RFC 8705 §3.1: SHA-256 thumbprint (base64url) of the TLS client certificate this token
     * is bound to. Resource servers MUST require the bearer to present a matching cert at the
     * mTLS handshake.
     */
    @SerialName("x5t#S256")
    val certificateThumbprintS256: String? = null,
)

/**
 * Token introspection request as defined in RFC 7662 Section 2.1.
 *
 * The introspection endpoint is used to query the authorization server
 * about the active state and metadata of a token.
 *
 * @property token The token to introspect (REQUIRED).
 * @property tokenTypeHint Optional hint about the type of token being introspected
 *                         (e.g., "access_token", "refresh_token").
 * @property additionalParameters Additional parameters for extensions.
 */
@JsExportCompat
@Suppress("NON_EXPORTABLE_TYPE")
@Serializable
data class TokenIntrospectionRequest(
    val token: String,
    @SerialName("token_type_hint") val tokenTypeHint: String? = null,
    val additionalParameters: Map<String, String> = emptyMap(),
)

/**
 * Token introspection response as defined in RFC 7662 Section 2.2.
 *
 * The introspection endpoint returns information about the token,
 * including whether it is active and its associated metadata.
 *
 * @property active REQUIRED. Boolean indicator of whether the token is currently active.
 * @property scope OAuth 2.0 scope values for the token.
 * @property clientId Client identifier for the OAuth 2.0 client that requested the token.
 * @property username Human-readable identifier for the resource owner who authorized the token.
 * @property tokenType Type of the token (e.g., "Bearer", "DPoP").
 * @property exp Expiration timestamp (seconds since Unix epoch).
 * @property iat Issued-at timestamp (seconds since Unix epoch).
 * @property nbf Not-before timestamp (seconds since Unix epoch).
 * @property sub Subject of the token (usually a machine-readable identifier).
 * @property aud Audience(s) for the token (single string or array).
 * @property iss Issuer of the token.
 * @property jti JWT ID - unique identifier for the token.
 * @property cnf Confirmation claim for proof-of-possession (RFC 7800).
 * @property additionalClaims Extension members. RFC 7662 Section 2.2 puts them at the top level of the
 *                            response, next to the standard members, so they are written and read there.
 */
@JsExportCompat
@Suppress("NON_EXPORTABLE_TYPE")
@Serializable(with = TokenIntrospectionResponseSerializer::class)
data class TokenIntrospectionResponse(
    val active: Boolean,
    val scope: String? = null,
    @SerialName("client_id") val clientId: String? = null,
    val username: String? = null,
    @SerialName("token_type") val tokenType: String? = null,
    // Timestamps (seconds since Unix epoch)
    val exp: Long? = null,
    val iat: Long? = null,
    val nbf: Long? = null,
    // Standard JWT claims
    val sub: String? = null,
    @Serializable(with = AudienceSerializer::class)
    val aud: List<String>? = null, // Can be single string or array in JSON
    val iss: String? = null,
    val jti: String? = null,
    // Proof-of-possession confirmation
    val cnf: JwtConfirmation? = null,
    val additionalClaims: Map<String, JsonElement> = emptyMap(),
)

/** The standard members of [TokenIntrospectionResponse], in the shape the generated serializer handles. */
@Serializable
private data class TokenIntrospectionStandardMembers(
    val active: Boolean,
    val scope: String? = null,
    @SerialName("client_id") val clientId: String? = null,
    val username: String? = null,
    @SerialName("token_type") val tokenType: String? = null,
    val exp: Long? = null,
    val iat: Long? = null,
    val nbf: Long? = null,
    val sub: String? = null,
    @Serializable(with = AudienceSerializer::class)
    val aud: List<String>? = null,
    val iss: String? = null,
    val jti: String? = null,
    val cnf: JwtConfirmation? = null,
)

/**
 * Writes [TokenIntrospectionResponse.additionalClaims] as top-level members of the response and reads
 * every member that is not a standard one back into it (RFC 7662 Section 2.2). An extension member never
 * replaces a standard member. JSON only, like [AudienceSerializer].
 */
@OptIn(ExperimentalSerializationApi::class)
internal object TokenIntrospectionResponseSerializer : KSerializer<TokenIntrospectionResponse> {
    private val standard = TokenIntrospectionStandardMembers.serializer()

    private val standardMemberNames =
        setOf("active", "scope", "client_id", "username", "token_type", "exp", "iat", "nbf", "sub", "aud", "iss", "jti", "cnf")

    override val descriptor: SerialDescriptor =
        SerialDescriptor("com.sphereon.oauth2.common.model.TokenIntrospectionResponse", standard.descriptor)

    override fun serialize(
        encoder: Encoder,
        value: TokenIntrospectionResponse,
    ) {
        require(encoder is JsonEncoder) { "TokenIntrospectionResponseSerializer only works with JSON format" }
        val members =
            encoder.json.encodeToJsonElement(
                standard,
                TokenIntrospectionStandardMembers(
                    active = value.active,
                    scope = value.scope,
                    clientId = value.clientId,
                    username = value.username,
                    tokenType = value.tokenType,
                    exp = value.exp,
                    iat = value.iat,
                    nbf = value.nbf,
                    sub = value.sub,
                    aud = value.aud,
                    iss = value.iss,
                    jti = value.jti,
                    cnf = value.cnf,
                ),
            ).jsonObject
        encoder.encodeJsonElement(
            buildJsonObject {
                members.forEach { (name, member) -> put(name, member) }
                value.additionalClaims.forEach { (name, member) ->
                    if (name !in standardMemberNames) put(name, member)
                }
            },
        )
    }

    override fun deserialize(decoder: Decoder): TokenIntrospectionResponse {
        require(decoder is JsonDecoder) { "TokenIntrospectionResponseSerializer only works with JSON format" }
        val response = decoder.decodeJsonElement().jsonObject
        val members =
            decoder.json.decodeFromJsonElement(standard, JsonObject(response.filterKeys { it in standardMemberNames }))
        return TokenIntrospectionResponse(
            active = members.active,
            scope = members.scope,
            clientId = members.clientId,
            username = members.username,
            tokenType = members.tokenType,
            exp = members.exp,
            iat = members.iat,
            nbf = members.nbf,
            sub = members.sub,
            aud = members.aud,
            iss = members.iss,
            jti = members.jti,
            cnf = members.cnf,
            additionalClaims = response.filterKeys { it !in standardMemberNames },
        )
    }
}
