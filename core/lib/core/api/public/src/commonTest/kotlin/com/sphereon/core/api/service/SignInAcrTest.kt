/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.core.api.service

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SignInAcrTest {
    private val table = AcrTable.standard("https://acme.example/assurance")

    /** The acr a token carries for a recorded value: the tenant table's own value for a plain level. */
    private fun issued(recorded: String): String =
        AuthAssuranceLevel.entries.firstOrNull { it.acr == recorded }?.let { checkNotNull(table.authenticationAcr(it)) } ?: recorded

    @Test
    fun eachPathRecordsTheAcrOfWhatItProved() {
        // Password only.
        assertEquals(AuthAssuranceLevel.AAL1.acr, SignInAcr.of(AcrMeaning(aal = AuthAssuranceLevel.AAL1)))
        // Password and an authenticator app code.
        assertEquals(AuthAssuranceLevel.AAL2.acr, SignInAcr.of(AcrMeaning(aal = AuthAssuranceLevel.AAL2)))
        // Synced passkey with user verification.
        assertEquals(AcrTable.PHR, SignInAcr.of(AcrMeaning(aal = AuthAssuranceLevel.AAL2, phishingResistant = true)))
        // Hardware-bound attested passkey under a model policy, at AAL2: phrh.
        assertEquals(
            AcrTable.PHRH,
            SignInAcr.of(AcrMeaning(aal = AuthAssuranceLevel.AAL2, phishingResistant = true, hardwareBound = true)),
        )
        // Hardware-bound attested passkey under the AAL3 profile: the own aal3 value, which states both facts.
        assertEquals(
            AuthAssuranceLevel.AAL3.acr,
            SignInAcr.of(AcrMeaning(aal = AuthAssuranceLevel.AAL3, phishingResistant = true, hardwareBound = true)),
        )
    }

    @Test
    fun aPathNeverRecordsAValueThatStatesMoreThanItProved() {
        // AAL3 without proven hardware binding: aal3 would state it, so phr at AAL2.
        assertEquals(AcrTable.PHR, SignInAcr.of(AcrMeaning(aal = AuthAssuranceLevel.AAL3, phishingResistant = true)))
        // AAL3 proving neither: the plain AAL2 value.
        assertEquals(AuthAssuranceLevel.AAL2.acr, SignInAcr.of(AcrMeaning(aal = AuthAssuranceLevel.AAL3)))
        // Hardware bound without phishing resistance: phrh states both, so the plain level.
        assertEquals(AuthAssuranceLevel.AAL2.acr, SignInAcr.of(AcrMeaning(aal = AuthAssuranceLevel.AAL2, hardwareBound = true)))
        // Phishing resistant at AAL1: the plain level.
        assertEquals(AuthAssuranceLevel.AAL1.acr, SignInAcr.of(AcrMeaning(aal = AuthAssuranceLevel.AAL1, phishingResistant = true)))
        assertNull(SignInAcr.of(AcrMeaning()))
        assertNull(SignInAcr.of(AcrMeaning(identity = EidasAssuranceLevel.HIGH)))
    }

    @Test
    fun everyRecordedValueIsARowOfTheTenantTableAtTheTokenBoundary() {
        val paths = listOf(
            AcrMeaning(aal = AuthAssuranceLevel.AAL1),
            AcrMeaning(aal = AuthAssuranceLevel.AAL2),
            AcrMeaning(aal = AuthAssuranceLevel.AAL2, phishingResistant = true),
            AcrMeaning(aal = AuthAssuranceLevel.AAL2, phishingResistant = true, hardwareBound = true),
            AcrMeaning(aal = AuthAssuranceLevel.AAL3, phishingResistant = true, hardwareBound = true),
        )
        for (path in paths) {
            val token = issued(checkNotNull(SignInAcr.of(path)))
            val meaning = checkNotNull(table.meaningOf(token)) { "$token is not in the table" }
            assertEquals(path, meaning, "the token acr $token means exactly what the path proved")
        }
    }

    @Test
    fun readingBackIsFailClosed() {
        assertEquals(AcrMeaning(aal = AuthAssuranceLevel.AAL2), SignInAcr.meaningOf(AuthAssuranceLevel.AAL2.acr))
        // The own aal3 value states phishing resistance and hardware binding (NIST SP 800-63B-4 AAL3).
        assertEquals(AcrTable.ownMeaning(AuthAssuranceLevel.AAL3), SignInAcr.meaningOf("aal3"))
        assertEquals(AcrTable.ownMeaning(AuthAssuranceLevel.AAL3), SignInAcr.meaningOf(AuthAssuranceLevel.AAL3.acr))
        assertEquals(AuthAssuranceLevel.AAL2, SignInAcr.levelOf(AcrTable.PHR))
        // phrh has an AAL2 floor; hardware binding is its own fact.
        assertEquals(AuthAssuranceLevel.AAL2, SignInAcr.levelOf(AcrTable.PHRH_URI))
        assertTrue(SignInAcr.meaningOf(AcrTable.PHRH)!!.hardwareBound)
        assertNull(SignInAcr.meaningOf("https://evil.example/aal/3"))
        assertNull(SignInAcr.meaningOf(AcrTable.EIDAS_HIGH), "an identity level is no authentication level")
        assertNull(SignInAcr.meaningOf(""))
        assertNull(SignInAcr.meaningOf(null))
    }

    @Test
    fun onlyRegisteredAmrValuesExist() {
        assertTrue(Amr.REGISTERED.containsAll(listOf("pwd", "otp", "hwk", "swk", "pin", "mfa", "fpt", "face", "user", "pop", "sms", "sc")))
        for (unregistered in listOf("webauthn", "passkey", "totp", "fido2", "fido", "mlk", "email", "vp", "idv", "phr", "phrh")) {
            assertFalse(Amr.isRegistered(unregistered), unregistered)
        }
        // Every constant of the vocabulary is registered.
        assertEquals(21, Amr.REGISTERED.size)
    }

    @Test
    fun passkeyAmrFollowsTheProof() {
        assertEquals(listOf(Amr.SWK, Amr.USER, Amr.MFA), Amr.passkey(hardwareBound = false, userVerified = true))
        assertEquals(listOf(Amr.HWK, Amr.USER, Amr.MFA), Amr.passkey(hardwareBound = true, userVerified = true))
        assertEquals(listOf(Amr.SWK), Amr.passkey(hardwareBound = false, userVerified = false))
        assertFalse(Amr.HWK in Amr.passkey(hardwareBound = false, userVerified = true))
    }
}
