/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.credential

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class CredentialFormatTest {
    @Test
    fun vcdm11UsesTheOid4vciIdentifiersAndVcdm20UsesTheMediaTypeIdentifiers() {
        assertEquals(CredentialFormat.JWT_VC_JSON, CredentialFormat.fromValueLenient("jwt_vc_json"))
        assertEquals(CredentialFormat.JWT_VC_JSON_LD, CredentialFormat.fromValueLenient("jwt_vc_json-ld"))
        assertEquals(CredentialFormat.LDP_VC, CredentialFormat.fromValueLenient("ldp_vc"))
        assertEquals(CredentialFormat.VC, CredentialFormat.fromValueLenient("vc"))
        assertEquals(CredentialFormat.VC_JWT, CredentialFormat.fromValueLenient("vc+jwt"))
        assertEquals(CredentialFormat.VC_COSE, CredentialFormat.fromValueLenient("vc+cose"))
        assertEquals(CredentialFormat.W3C_VC_SD_JWT, CredentialFormat.fromValueLenient("vc+sd-jwt"))
        assertEquals(CredentialFormat.SD_JWT_VC, CredentialFormat.fromValueLenient("dc+sd-jwt"))
        listOf(CredentialFormat.JWT_VC_JSON, CredentialFormat.JWT_VC_JSON_LD, CredentialFormat.LDP_VC).forEach { assertEquals("1.1", it.vcdmVersion) }
        listOf(CredentialFormat.VC, CredentialFormat.VC_JWT, CredentialFormat.VC_COSE, CredentialFormat.W3C_VC_SD_JWT).forEach { assertEquals("2.0", it.vcdmVersion) }
        assertNull(CredentialFormat.SD_JWT_VC.vcdmVersion)
    }

    @Test
    fun theDisplayForALanguagePrefersTheExactTagThenTheLanguageThenTheUnmarkedEntry() {
        val english = CredentialDisplayProperties(name = "Data analysis", locale = "en-US")
        val dutch = CredentialDisplayProperties(name = "Data-analyse", locale = "nl")
        val flemish = CredentialDisplayProperties(name = "Gegevensanalyse", locale = "nl-BE")
        val unmarked = CredentialDisplayProperties(name = "Analysis")

        assertEquals(flemish, listOf(english, dutch, flemish).displayForLanguage("nl_BE"))
        assertEquals(dutch, listOf(english, dutch, flemish).displayForLanguage("nl-NL"))
        assertEquals(unmarked, listOf(english, unmarked).displayForLanguage("nl-NL"))
        assertEquals(english, listOf(english, flemish).displayForLanguage("fr"))
        assertEquals(english, listOf(english, dutch).displayForLanguage(null))
        assertNull(emptyList<CredentialDisplayProperties>().displayForLanguage("nl"))
    }

    @Test
    fun noLegacyOrFragmentAliasesAreAccepted() {
        assertNull(CredentialFormat.fromValueLenient("vc+ld+json+jwt"))
        assertNull(CredentialFormat.fromValueLenient("ldp_vp"))
        assertNull(CredentialFormat.fromValueLenient("vc+ld+json+jwt-extra"))
        assertNull(CredentialFormat.fromValueLenient("application/vc+ld+json+jwt"))
        // the old loose fragment matching: "mdoc" and "jwt_vc" no longer resolve to a format
        assertNull(CredentialFormat.fromValueLenient("mdoc"))
        assertNull(CredentialFormat.fromValueLenient("jwt_vc"))
        assertNull(CredentialFormat.fromValueLenient("x-jwt_vc_something"))
    }
}
