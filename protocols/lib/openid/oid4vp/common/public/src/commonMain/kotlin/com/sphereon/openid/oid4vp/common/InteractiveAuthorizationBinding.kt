/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.openid.oid4vp.common

/**
 * Holder-binding rules of an OpenID4VP presentation made inside OID4VCI 1.1 Interactive Authorization. The presentation
 * is bound to the Interactive Authorization (challenge) endpoint the wallet posts to, not to the verifier `client_id`,
 * so the wallet and the verifier must derive the same audience from that endpoint. `mso_mdoc` binds through the
 * `OpenID4VCIIAEHandover` session transcript instead, built from the same endpoint.
 */
object InteractiveAuthorizationBinding {
    /** The `ia:` prefix of an Interactive Authorization audience. */
    const val AUDIENCE_PREFIX: String = "ia:"

    /** Whether [responseMode] is one of the Interactive Authorization response modes (`ia_post`, `ia_post.jwt`). */
    fun isInteractiveAuthorizationResponseMode(responseMode: String?): Boolean =
        responseMode == ResponseMode.IAE_POST.value || responseMode == ResponseMode.IAE_POST_JWT.value

    /**
     * The holder-binding audience of a [format] presentation for [challengeEndpoint]: `ia:` plus the endpoint for
     * `ldp_vc` (`domain`), `jwt_vc_json` and `jwt_vc_json-ld` (`aud`) and `mso_mdoc`; `ia:` plus the endpoint origin for
     * `dc+sd-jwt` (Key Binding JWT `aud`). Null for a format without an Interactive Authorization binding, or an
     * endpoint without an unambiguous https origin.
     */
    fun holderBindingAudience(format: String, challengeEndpoint: String): String? {
        val origin = challengeOrigin(challengeEndpoint) ?: return null
        return when (format) {
            CredentialFormat.LDP_VC.value,
            CredentialFormat.JWT_VC_JSON.value,
            CredentialFormat.JWT_VC_JSON_LD.value,
            CredentialFormat.MSO_MDOC.value,
            -> AUDIENCE_PREFIX + challengeEndpoint
            CredentialFormat.SD_JWT_VC.value -> AUDIENCE_PREFIX + origin
            else -> null
        }
    }

    /** The https origin of [endpoint], or null for any form without an unambiguous browser origin. */
    fun challengeOrigin(endpoint: String): String? {
        val match = ENDPOINT.matchEntire(endpoint) ?: return null
        val host = match.groupValues[1]
        if (".." in host) return null
        val port = match.groupValues[2]
        val portNumber = port.toIntOrNull()
        if (port.isNotEmpty() && (portNumber == null || portNumber !in 1..65535 || (port.length > 1 && port.startsWith('0')))) return null
        return "https://$host" + if (port.isEmpty() || port == "443") "" else ":$port"
    }

    private val ENDPOINT = Regex("^https://([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)(?::([0-9]{1,5}))?(/[^?#\\s]*)(?:\\?[^#\\s]*)?$")
}
