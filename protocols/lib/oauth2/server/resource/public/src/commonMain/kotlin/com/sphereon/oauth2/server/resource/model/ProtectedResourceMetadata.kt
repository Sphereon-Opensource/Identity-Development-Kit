/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.oauth2.server.resource.model

import com.sphereon.core.compat.JsExportCompat
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * OAuth 2.0 Protected Resource Metadata (RFC 9728 section 2).
 *
 * A client that receives a `401` with a `resource_metadata` challenge parameter reads this document to learn which
 * authorization servers issue tokens for the resource and how to present them. Only [resource] is required; a member
 * this server has no value for is left out of the JSON document.
 */
@JsExportCompat
@Serializable
data class ProtectedResourceMetadata(
    /** The resource identifier: the URL the metadata URL was formed from (RFC 9728 section 3.3). */
    val resource: String,
    /** Issuer identifiers of the authorization servers that issue tokens for this resource. */
    @SerialName("authorization_servers") val authorizationServers: List<String>? = null,
    /** URL of the JWK Set of the resource's own signing keys. */
    @SerialName("jwks_uri") val jwksUri: String? = null,
    /** Scope values a client can request to reach this resource. */
    @SerialName("scopes_supported") val scopesSupported: List<String>? = null,
    /** How a bearer token can be sent: `header`, `body` or `query` (RFC 6750). */
    @SerialName("bearer_methods_supported") val bearerMethodsSupported: List<String>? = null,
    /** JWS algorithms the resource signs its responses with. */
    @SerialName("resource_signing_alg_values_supported") val resourceSigningAlgValuesSupported: List<String>? = null,
    /** Human-readable name of the resource. */
    @SerialName("resource_name") val resourceName: String? = null,
    /** URL of developer documentation for the resource. */
    @SerialName("resource_documentation") val resourceDocumentation: String? = null,
    /** URL of the resource's data-use policy. */
    @SerialName("resource_policy_uri") val resourcePolicyUri: String? = null,
    /** URL of the resource's terms of service. */
    @SerialName("resource_tos_uri") val resourceTosUri: String? = null,
    /** True when the resource requires mutual-TLS certificate-bound tokens (RFC 8705). */
    @SerialName("tls_client_certificate_bound_access_tokens") val tlsClientCertificateBoundAccessTokens: Boolean? = null,
    /** Rich authorization request `type` values the resource accepts (RFC 9396). */
    @SerialName("authorization_details_types_supported") val authorizationDetailsTypesSupported: List<String>? = null,
    /** JWS algorithms the resource accepts for DPoP proofs (RFC 9449). */
    @SerialName("dpop_signing_alg_values_supported") val dpopSigningAlgValuesSupported: List<String>? = null,
    /** True when the resource accepts only DPoP-bound tokens (RFC 9449). */
    @SerialName("dpop_bound_access_tokens_required") val dpopBoundAccessTokensRequired: Boolean? = null,
) {
    companion object {
        /** RFC 6750 section 2.1: the token in the `Authorization` request header. */
        const val BEARER_METHOD_HEADER = "header"
    }
}
