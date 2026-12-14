/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.oauth2.server.authorization.impl.command.federation

import com.sphereon.core.api.service.AcrTable
import com.sphereon.core.api.service.AuthAssuranceLevel
import com.sphereon.core.api.service.HttpsAcrAalVocabulary
import com.sphereon.oauth2.server.authorization.impl.stepup.DefaultOAuth2AcrEnforcer
import com.sphereon.oauth2.server.authorization.stepup.OAuth2AcrEnforcementResult
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

/**
 * A federated sign-in never claims the provider's acr as ours: the unmapped session carries none, and a session acr
 * that is not a value a sign-in records (such as this server's own token URI) proves nothing.
 */
class FederatedSessionAssuranceTest {
    private val vocabulary = HttpsAcrAalVocabulary("https://tenant.example/acr")

    private fun enforce(demand: String, sessionAcr: String?, level: AuthAssuranceLevel) =
        DefaultOAuth2AcrEnforcer().enforce(
            requestedAcrValues = listOf(demand),
            currentAcr = sessionAcr,
            currentAal = level,
            currentAmr = emptySet(),
            authTimeEpochSeconds = 10L,
            maxAge = null,
            nowEpochSeconds = 10L,
            vocabulary = vocabulary,
        )

    @Test
    fun anUnmappedFederatedSessionNeverMeetsAPhishingResistantDemand() {
        // The unmapped federated session has no acr: phr and phrh demands stay unmet.
        assertIs<OAuth2AcrEnforcementResult.Insufficient>(enforce(AcrTable.PHRH, null, AuthAssuranceLevel.AAL1))
        assertIs<OAuth2AcrEnforcementResult.Insufficient>(enforce(AcrTable.PHR, null, AuthAssuranceLevel.AAL1))
    }

    @Test
    fun theServersOwnTokenUriInASessionProvesNothing() {
        // A provider that sent this server's own aal3 URI cannot plant phishing resistance or hardware binding.
        val ownAal3 = vocabulary.acrFor(AuthAssuranceLevel.AAL3)
        assertIs<OAuth2AcrEnforcementResult.Insufficient>(enforce(ownAal3, ownAal3, AuthAssuranceLevel.AAL3))
        assertIs<OAuth2AcrEnforcementResult.Insufficient>(enforce(AcrTable.PHRH, ownAal3, AuthAssuranceLevel.AAL3))
    }

    @Test
    fun onlyRegisteredAmrIsCarried() {
        assertEquals(listOf("pwd", "otp"), federatedSessionAmr(listOf("pwd", "totp", "otp", "fed", "webauthn", "pwd")))
        assertEquals(emptyList(), federatedSessionAmr(null))
    }
}
