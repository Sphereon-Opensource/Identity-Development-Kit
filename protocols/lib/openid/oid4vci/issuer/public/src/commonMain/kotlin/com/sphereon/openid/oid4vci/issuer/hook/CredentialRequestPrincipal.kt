/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.openid.oid4vci.issuer.hook

import com.sphereon.core.compat.JsExportCompat
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationGrant
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationServerDeployment

/**
 * The signed-in user a credential request was made by, as the credential endpoint verified it.
 *
 * It is built only from the verified access-token context, the authorization-server decision pinned on the issuance
 * session, and the grant the issuance session used. A [PreSigningReservation] receives it so that it can refuse a user who
 * is not the recipient the usage token was issued for.
 *
 * @property authorizationServerId catalog identity of the authorization server that verified the token, or null when the token context named none
 * @property authorizationServerIssuer exact token issuer, or null when the token context named none
 * @property authorizationServerDeployment deployment of the authorization server pinned on the session, or null when the session pins none
 * @property subject the token's `sub`; blank when the token carries none, which an implementation treats as an unidentified user
 * @property grant the grant the issuance session used
 * @property upstreamIssuer issuer of the upstream identity provider of a hosted federated login, or null when the token context names none
 * @property upstreamSubject the `sub` the upstream identity provider released; only meaningful together with [upstreamIssuer]
 * @property identifiers the designated identifier claims the authorization server proved, as identifier type to value; personal
 * data, carried to the reservation only and never logged. A claim is absent when the token context does not carry it or does
 * not prove it (an unverified email is never carried)
 */
@JsExportCompat
data class CredentialRequestPrincipal(
    val authorizationServerId: String?,
    val authorizationServerIssuer: String?,
    val authorizationServerDeployment: Oid4vciAuthorizationServerDeployment?,
    val subject: String,
    val grant: Oid4vciAuthorizationGrant,
    val upstreamIssuer: String? = null,
    val upstreamSubject: String? = null,
    val identifiers: Map<String, String> = emptyMap(),
) {
    /** Names the principal without any identifier value: it says which identifier types are present and whether the subject and upstream subject are. */
    override fun toString(): String =
        "CredentialRequestPrincipal(authorizationServerId=$authorizationServerId, authorizationServerIssuer=$authorizationServerIssuer, " +
            "authorizationServerDeployment=$authorizationServerDeployment, subject=${if (subject.isBlank()) "blank" else "present"}, grant=$grant, " +
            "upstreamIssuer=$upstreamIssuer, upstreamSubject=${if (upstreamSubject == null) "absent" else "present"}, " +
            "identifiers=${identifiers.keys})"
}
