/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.openid.oid4vp.holder

import com.sphereon.openid.oid4vp.common.InteractiveAuthorizationBinding
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive

/**
 * The audience a [format] presentation answering this request is bound to: the verifier `client_id`, or inside OID4VCI
 * 1.1 Interactive Authorization the `ia:` audience of [ResolvedOid4vpRequest.interactiveAuthorizationEndpoint]. Null
 * when the request has no usable audience for [format].
 */
fun ResolvedOid4vpRequest.presentationAudience(format: String): String? {
    val endpoint = interactiveAuthorizationEndpoint ?: return verifierInfo.clientId.takeIf(String::isNotBlank)
    return InteractiveAuthorizationBinding.holderBindingAudience(format, endpoint)
}

/**
 * Why this request cannot be answered inside Interactive Authorization, or null when it can or is an ordinary OpenID4VP
 * request. Inside Interactive Authorization the request must use `ia_post` or `ia_post.jwt` and list the endpoint origin
 * in `expected_origins`; an Interactive Authorization response mode outside it has no endpoint to bind to.
 */
fun ResolvedOid4vpRequest.interactiveAuthorizationViolation(): String? {
    val responseMode = request.responseMode
    val endpoint = interactiveAuthorizationEndpoint
        ?: return if (InteractiveAuthorizationBinding.isInteractiveAuthorizationResponseMode(responseMode)) {
            "response mode '$responseMode' is only valid inside Interactive Authorization"
        } else {
            null
        }
    if (!InteractiveAuthorizationBinding.isInteractiveAuthorizationResponseMode(responseMode)) {
        return "Interactive Authorization requires response mode ia_post or ia_post.jwt"
    }
    val origin = InteractiveAuthorizationBinding.challengeOrigin(endpoint)
        ?: return "the Interactive Authorization endpoint has no https origin"
    val expectedOrigins = (request.additionalParameters["expected_origins"] as? JsonArray)
        ?.mapNotNull { (it as? JsonPrimitive)?.takeIf(JsonPrimitive::isString)?.content }
        .orEmpty()
    if (origin !in expectedOrigins) {
        return "expected_origins does not list the Interactive Authorization endpoint origin"
    }
    return null
}
