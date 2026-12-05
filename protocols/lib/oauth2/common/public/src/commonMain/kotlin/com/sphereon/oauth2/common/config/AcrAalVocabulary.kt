/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.oauth2.common.config

import com.sphereon.core.api.service.AuthAssuranceLevel
import com.sphereon.core.api.service.AcrAalVocabulary
import com.sphereon.core.api.service.HttpsAcrAalVocabulary

val OAuth2ServerInstanceConfig.acrVocabulary: AcrAalVocabulary
    get() = HttpsAcrAalVocabulary(acrAalBaseUri)

/** Translate the RP request into the internal assurance identifiers expected by the sign-in providers. */
fun AcrAalVocabulary.signInValues(requested: List<String>): List<String> =
    requested.mapNotNull { acr ->
        when {
            AuthAssuranceLevel.entries.any { it.acr == acr || it.serializedValue == acr } -> null
            else -> requestedLevel(acr)?.acr ?: acr
        }
    }


/** Translate an internal authenticated-session AAL at a token minting boundary. */
fun AcrAalVocabulary.tokenAcr(acr: String): String =
    AuthAssuranceLevel.entries.firstOrNull { it.acr == acr }?.let(::acrFor) ?: acr
