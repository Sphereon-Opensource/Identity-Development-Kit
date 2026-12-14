/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.core.api.service

import com.sphereon.core.api.error.ErrorCategory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull

class StepUpChallengeTest {
    private val table = AcrTable.standard("https://tenant.example/acr")

    @Test
    fun headerCarriesOnlyRegisteredParameters() {
        val challenge = StepUpChallenge.forAuthentication(
            table,
            aal = AuthAssuranceLevel.AAL2,
            phishingResistant = true,
            hardwareBound = true,
            maxAgeSeconds = 300,
            resourceMetadata = "https://api.example/.well-known/oauth-protected-resource/user",
            identityAssurance = "high",
            idvPurpose = "authz.admin",
        )
        assertEquals(
            "Bearer error=\"insufficient_user_authentication\", acr_values=\"phrh\", max_age=300, " +
                "resource_metadata=\"https://api.example/.well-known/oauth-protected-resource/user\"",
            challenge.wwwAuthenticate,
        )
        assertFalse("identity_assurance" in challenge.wwwAuthenticate)
        assertFalse("idv_purpose" in challenge.wwwAuthenticate)
    }

    @Test
    fun anAal3HardwareBoundDemandAsksForOneValue() {
        val challenge = StepUpChallenge.forAuthentication(table, aal = AuthAssuranceLevel.AAL3, phishingResistant = true, hardwareBound = true)
        assertEquals("https://tenant.example/acr/aal/3", challenge.toError().meta["acr_values"])
    }

    @Test
    fun errorCarriesTheBodyDetails() {
        val error = StepUpChallenge.forAuthentication(
            table, aal = AuthAssuranceLevel.AAL2, identityAssurance = "substantial", idvPurpose = "kms.key.admin",
        ).toError()
        assertEquals(ErrorCategory.UNAUTHORIZED, error.category)
        assertEquals("https://tenant.example/acr/aal/2", error.meta["acr_values"])
        assertEquals("substantial", error.meta["identity_assurance"])
        assertEquals("kms.key.admin", error.meta["idv_purpose"])
        assertEquals(true, error.meta["step_up"])
        assertEquals(AuthAssuranceLevel.AAL2.acr, error.meta["required_aal"])
    }

    @Test
    fun identityOnlyChallengeHasNoAcrValues() {
        val challenge = StepUpChallenge.forAuthentication(table, aal = null, identityAssurance = "high")
        assertEquals("Bearer error=\"insufficient_user_authentication\"", challenge.wwwAuthenticate)
        assertEquals("high", challenge.toError().meta["identity_assurance"])
    }

    @Test
    fun unsafeValuesAreDropped() {
        val challenge = StepUpChallenge.of(
            acrValues = "phr \"x",
            maxAgeSeconds = -1,
            resourceMetadata = "http://api.example/x",
            identityAssurance = "bad value",
            idvPurpose = "a\nb",
        )
        assertEquals("Bearer error=\"insufficient_user_authentication\"", challenge.wwwAuthenticate)
        assertNull(challenge.toError().meta["identity_assurance"])
        assertNull(challenge.toError().meta["idv_purpose"])
        assertEquals(listOf("phr", "phrh"), StepUpChallenge.safeAcrValues(" phr  phrh "))
        assertEquals(120L, StepUpChallenge.safeMaxAge("120"))
        assertNull(StepUpChallenge.safeMaxAge("none"))
    }

    @Test
    fun resourceMetadataUrlInsertsTheWellKnownSegment() {
        assertEquals("https://api.example/.well-known/oauth-protected-resource", StepUpChallenge.resourceMetadataUrl("https://api.example/"))
        assertEquals(
            "https://api.example/.well-known/oauth-protected-resource/api/user/v1",
            StepUpChallenge.resourceMetadataUrl("https://api.example/api/user/v1"),
        )
        assertNull(StepUpChallenge.resourceMetadataUrl("http://api.example"))
    }
}
