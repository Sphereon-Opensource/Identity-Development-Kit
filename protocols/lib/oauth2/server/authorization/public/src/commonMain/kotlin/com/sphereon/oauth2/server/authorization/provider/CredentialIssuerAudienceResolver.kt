/*
 * Copyright 2023-2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.oauth2.server.authorization.provider

/**
 * Audiences an access token carries when a token request names no resource indicator and the
 * client registers no default audience.
 *
 * OpenID for Verifiable Credential Issuance only recommends the `resource` parameter, so a wallet
 * may complete the authorization code flow without it. The authorization server then answers for
 * the credential issuers it is bound to: their identifiers become the token audience. A deployment
 * without credential issuers contributes no audiences and the token request keeps failing closed.
 */
data class CredentialIssuerAudience(
    val audience: String,
    val credentialScopes: Set<String>,
    /**
     * The issuer's `credential_configurations_supported` entries by their `scope` (OID4VCI 1.0 section 5.1.2). The
     * authorization server uses it to give an issuance token obtained through a scope request the same
     * `openid_credential` `authorization_details` that an `authorization_details` request yields (section 6.2).
     */
    val credentialConfigurationIdsByScope: Map<String, Set<String>> = emptyMap(),
    /**
     * The issuer's credential configurations that require OID4VCI 1.1 Interactive Authorization, by
     * `credential_configuration_id`, each with the verifier and saved DCQL query the presentation is requested from.
     * This is the issuer's own configuration; the wallet never chooses the verifier or the query.
     */
    val interactiveAuthorizationByConfigurationId: Map<String, CredentialInteractiveAuthorization> = emptyMap(),
)

/**
 * A credential configuration's Interactive Authorization (OID4VCI 1.1). With [interactionType]
 * `urn:openid:dcp:ia:openid4vp_presentation`, the wallet presents a credential answering [dcqlQueryId] to the tenant's
 * verifier [verifierId] before the authorization server issues a code; the verifier's binding pins the query version.
 * With `urn:openid:dcp:ia:auth_via_web`, the authorization continues in the browser at this authorization server,
 * which authenticates the End-User as for an ordinary authorization request, and neither id is used.
 */
data class CredentialInteractiveAuthorization(
    val verifierId: String? = null,
    val dcqlQueryId: String? = null,
    val interactionType: String = "urn:openid:dcp:ia:openid4vp_presentation",
) {
    init {
        require(interactionType in setOf("urn:openid:dcp:ia:openid4vp_presentation", "urn:openid:dcp:ia:auth_via_web")) {
            "Unsupported Interactive Authorization interaction type"
        }
        require(interactionType != "urn:openid:dcp:ia:openid4vp_presentation" || (!verifierId.isNullOrBlank() && !dcqlQueryId.isNullOrBlank())) {
            "A presentation interaction requires a verifier and a DCQL query"
        }
    }
}

interface CredentialIssuerAudienceResolver {
    suspend fun boundCredentialIssuers(): List<CredentialIssuerAudience>

    /**
     * Access-token audience for a verified pre-authorized credential offer. Standalone issuers
     * use their issuer identifier; an assembly may map an issuer it owns to its resource-server
     * audience without changing the issuer identifier used for discovery and proof validation.
     */
    suspend fun preAuthorizedCodeAccessTokenAudience(issuerIdentifier: String?): String? = issuerIdentifier
}
