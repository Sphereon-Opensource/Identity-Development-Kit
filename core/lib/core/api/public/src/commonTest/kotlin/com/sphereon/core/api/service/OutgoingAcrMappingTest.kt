/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.core.api.service

import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class OutgoingAcrMappingTest {
    private val table = AcrTable.standard("https://as.example/acr")

    @Test
    fun aDemandComesDownToTheSameRowTheTableWouldWrite() {
        for (entry in table.entries) {
            val row = AcrRow.forDemand(entry.meaning)
            val written = entry.meaning.identity?.let(table::identityAcr)
                ?: table.authenticationAcr(entry.meaning.aal, entry.meaning.phishingResistant, entry.meaning.hardwareBound)
            assertEquals(written, entry.value, "row ${row?.name}")
            assertEquals(entry.meaning, row?.meaning)
        }
    }

    @Test
    fun aPlainAal3DemandIsTheAal3Row() {
        assertEquals(AcrRow.AAL3, AcrRow.forDemand(AcrMeaning(aal = AuthAssuranceLevel.AAL3)))
        assertEquals(AcrRow.PHRH, AcrRow.forDemand(AcrMeaning(aal = AuthAssuranceLevel.AAL1, hardwareBound = true)))
    }

    @Test
    fun theFirstMappedAlternativeWinsAndUnmappedOnesFailClosed() {
        val mappings = listOf(OutgoingAcrMapping(AcrRow.AAL2, listOf("idp-mfa")))
        val meaningOf = table::meaningOf

        val sent = OutgoingAcrValues.resolve(listOf(AcrTable.PHRH, "https://as.example/acr/aal/2"), mappings, meaningOf)
        assertEquals(OutgoingAcrValues.Send(listOf("idp-mfa"), AcrRow.AAL2), sent)

        assertEquals(
            OutgoingAcrValues.Unreachable(OutgoingAcrRefusal.UNMAPPED_DEMAND),
            OutgoingAcrValues.resolve(listOf(AcrTable.PHRH), mappings, meaningOf),
        )
        assertEquals(
            OutgoingAcrValues.Unreachable(OutgoingAcrRefusal.UNKNOWN_DEMAND),
            OutgoingAcrValues.resolve(listOf("made-up"), mappings, meaningOf),
        )
        assertEquals(OutgoingAcrValues.Send(emptyList()), OutgoingAcrValues.resolve(listOf(" "), mappings, meaningOf))
    }

    @Test
    fun aRequiredIdentityLevelIsAddedOnlyWhenMapped() {
        val mappings = listOf(
            OutgoingAcrMapping(AcrRow.AAL2, listOf("idp-mfa")),
            OutgoingAcrMapping(AcrRow.EIDAS_HIGH, listOf("idp-loa-high")),
        )
        val aal2 = listOf("https://as.example/acr/aal/2")

        assertEquals(
            OutgoingAcrValues.Send(listOf("idp-mfa", "idp-loa-high"), AcrRow.AAL2),
            OutgoingAcrValues.resolve(aal2, mappings, table::meaningOf, EidasAssuranceLevel.HIGH),
        )
        assertEquals(
            OutgoingAcrValues.Send(listOf("idp-mfa"), AcrRow.AAL2),
            OutgoingAcrValues.resolve(aal2, mappings, table::meaningOf, EidasAssuranceLevel.SUBSTANTIAL),
        )
        assertEquals(OutgoingAcrValues.Send(emptyList()), OutgoingAcrValues.resolve(emptyList(), mappings, table::meaningOf, EidasAssuranceLevel.LOW))
        assertEquals(EidasAssuranceLevel.HIGH, OutgoingAcrValues.identityLevelOf("High"))
        assertEquals(EidasAssuranceLevel.SUBSTANTIAL, OutgoingAcrValues.identityLevelOf(AcrTable.EIDAS_SUBSTANTIAL))
        assertEquals(null, OutgoingAcrValues.identityLevelOf("loa-custom"))
    }

    @Test
    fun mappingsRejectEmptyOrBlankValues() {
        assertFailsWith<IllegalArgumentException> { OutgoingAcrMapping(AcrRow.AAL2, emptyList()) }
        assertFailsWith<IllegalArgumentException> { OutgoingAcrMapping(AcrRow.AAL2, listOf("two words")) }
        assertFailsWith<IllegalArgumentException> { OutgoingAcrMapping(AcrRow.AAL2, listOf("a", "a")) }
    }

    @Test
    fun rowsSerializeByTheirShortNames() {
        val json = Json.encodeToString(OutgoingAcrMapping.serializer(), OutgoingAcrMapping(AcrRow.EIDAS_HIGH, listOf("x")))
        assertEquals("""{"row":"eidas_high","acrValues":["x"]}""", json)
    }
}
