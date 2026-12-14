/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.core.api.service

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class AcrTableTest {
    private val table = AcrTable.standard("https://tenant.example/acr")

    @Test
    fun authenticationDemandsMapToTheWeakestValueThatMeetsThem() {
        assertEquals("https://tenant.example/acr/aal/1", table.authenticationAcr(null))
        assertEquals("https://tenant.example/acr/aal/2", table.authenticationAcr(AuthAssuranceLevel.AAL2))
        assertEquals("https://tenant.example/acr/aal/3", table.authenticationAcr(AuthAssuranceLevel.AAL3))
        assertEquals(AcrTable.PHR, table.authenticationAcr(null, phishingResistant = true))
        assertEquals(AcrTable.PHR, table.authenticationAcr(AuthAssuranceLevel.AAL2, phishingResistant = true))
        assertEquals(AcrTable.PHRH, table.authenticationAcr(null, hardwareBound = true))
        assertEquals(AcrTable.PHRH, table.authenticationAcr(AuthAssuranceLevel.AAL2, hardwareBound = true))
        assertEquals(AcrTable.PHRH, table.authenticationAcr(AuthAssuranceLevel.AAL2, phishingResistant = true, hardwareBound = true))
        // One value always covers the whole demand: aal3 with phishing resistance and hardware binding is our aal3.
        val aal3 = "https://tenant.example/acr/aal/3"
        assertEquals(aal3, table.authenticationAcr(AuthAssuranceLevel.AAL3, phishingResistant = true))
        assertEquals(aal3, table.authenticationAcr(AuthAssuranceLevel.AAL3, phishingResistant = true, hardwareBound = true))
    }

    @Test
    fun phrhHasAnAal2FloorAndNeverMeetsAal3() {
        val phrh = table.meaningOf(AcrTable.PHRH)!!
        assertEquals(AcrMeaning(AuthAssuranceLevel.AAL2, phishingResistant = true, hardwareBound = true), phrh)
        assertTrue(phrh.covers(AuthAssuranceLevel.AAL2, phishingResistant = true, hardwareBound = true))
        assertTrue(!phrh.covers(AuthAssuranceLevel.AAL3, phishingResistant = true, hardwareBound = true))
    }

    @Test
    fun ourAal3ValueStatesPhishingResistanceAndHardwareBinding() {
        val expected = AcrMeaning(AuthAssuranceLevel.AAL3, phishingResistant = true, hardwareBound = true)
        assertEquals(expected, table.meaningOf("https://tenant.example/acr/aal/3"))
        assertEquals(expected, AcrTable.ownMeaning(AuthAssuranceLevel.AAL3))
        assertEquals(AcrMeaning(aal = AuthAssuranceLevel.AAL2), AcrTable.ownMeaning(AuthAssuranceLevel.AAL2))
        // Only our own value: the registered table gives an unknown aal3 no meaning.
        assertNull(AcrTable.REGISTERED.meaningOf("https://other.example/acr/aal/3"))
        assertNull(AcrTable.REGISTERED.meaningOf(AuthAssuranceLevel.AAL3.acr))
    }

    @Test
    fun identityLevelsMapToTheEidasValues() {
        assertEquals("http://eidas.europa.eu/LoA/low", table.identityAcr(EidasAssuranceLevel.LOW))
        assertEquals("http://eidas.europa.eu/LoA/substantial", table.identityAcr(EidasAssuranceLevel.SUBSTANTIAL))
        assertEquals("http://eidas.europa.eu/LoA/high", table.identityAcr(EidasAssuranceLevel.HIGH))
        assertEquals(EidasAssuranceLevel.SUBSTANTIAL, table.identityLevelOf("http://eidas.europa.eu/LoA/substantial"))
        assertNull(table.meaningOf("http://eidas.europa.eu/LoA/high")?.aal)
    }

    @Test
    fun shortAndLongRegisteredFormsAreBothAccepted() {
        val phr = AcrMeaning(aal = AuthAssuranceLevel.AAL2, phishingResistant = true)
        val phrh = AcrMeaning(aal = AuthAssuranceLevel.AAL2, phishingResistant = true, hardwareBound = true)
        assertEquals(phr, table.meaningOf("phr"))
        assertEquals(phr, table.meaningOf(AcrTable.PHR_URI))
        assertEquals(phrh, table.meaningOf("phrh"))
        assertEquals(phrh, table.meaningOf(AcrTable.PHRH_URI))
        assertNull(table.meaningOf("https://other.example/acr/aal/2"))
    }

    @Test
    fun authenticationLevelsAreNotEidasLevels() {
        AuthAssuranceLevel.entries.forEach { level ->
            val acr = table.authenticationAcr(level)!!
            assertNull(table.identityLevelOf(acr), acr)
            assertTrue(!acr.startsWith("http://eidas.europa.eu/"), acr)
        }
    }

    @Test
    fun vocabularyReadsTheTable() {
        val vocabulary = HttpsAcrAalVocabulary("https://tenant.example/acr")
        assertEquals(AuthAssuranceLevel.AAL2, vocabulary.requestedLevel("phrh"))
        assertEquals(true, vocabulary.meaningOf("phrh")?.hardwareBound)
        assertEquals("https://tenant.example/acr/aal/3", vocabulary.acrFor(AuthAssuranceLevel.AAL3))
        assertEquals(AuthAssuranceLevel.AAL2, vocabulary.requestedLevel(AcrTable.PHR_URI))
        assertNull(vocabulary.requestedLevel("http://eidas.europa.eu/LoA/high"))
        assertEquals(EidasAssuranceLevel.HIGH, vocabulary.meaningOf("http://eidas.europa.eu/LoA/high")?.identity)
    }

    @Test
    fun aVocabularyWithoutItsOwnTableStillKnowsTheRegisteredValues() {
        val custom = object : AcrAalVocabulary {
            override fun requestedLevel(acr: String) = if (acr == "custom:2") AuthAssuranceLevel.AAL2 else null
            override fun acrFor(level: AuthAssuranceLevel) = "custom:${level.ordinal + 1}"
        }
        assertEquals(AcrMeaning(aal = AuthAssuranceLevel.AAL2), custom.meaningOf("custom:2"))
        assertEquals(true, custom.meaningOf("phrh")?.hardwareBound)
        assertNull(custom.meaningOf("unknown"))
    }
}
