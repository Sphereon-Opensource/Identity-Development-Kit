/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.core.api.service

import com.sphereon.core.api.conf.DefaultPropertySources
import com.sphereon.core.api.conf.MutableMapPropertySource
import com.sphereon.core.api.conf.PropertySourcesPropertyResolver
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class AcrAalVocabularyTest {
    private fun resolver(vararg properties: Pair<String, Any>): PropertySourcesPropertyResolver {
        val source = MutableMapPropertySource("test")
        properties.forEach { (key, value) -> source.addProperty(key, value) }
        return PropertySourcesPropertyResolver(DefaultPropertySources().apply { add(source) })
    }

    @Test
    fun configuredVocabularyUsesTheDefaultBaseWithoutConfiguration() {
        assertEquals("https://sphereon.com/assurance/aal/2", HttpsAcrAalVocabulary.configured(null).acrFor(AuthAssuranceLevel.AAL2))
        assertEquals("https://sphereon.com/assurance/aal/3", HttpsAcrAalVocabulary.configured(resolver()).acrFor(AuthAssuranceLevel.AAL3))
    }

    @Test
    fun configuredVocabularyUsesTheBaseTheAuthorizationServerReads() {
        val vocabulary = HttpsAcrAalVocabulary.configured(resolver(HttpsAcrAalVocabulary.TENANT_CONFIG_KEY to "https://tenant.example/acr/"))

        assertEquals("https://tenant.example/acr/aal/2", vocabulary.acrFor(AuthAssuranceLevel.AAL2))
        assertEquals(AuthAssuranceLevel.AAL3, vocabulary.requestedLevel("https://tenant.example/acr/aal/3"))
        assertNull(vocabulary.requestedLevel("https://sphereon.com/assurance/aal/3"))
    }

    @Test
    fun assuranceLevelOfAcceptsTheVocabularyAndTheNistNames() {
        val vocabulary = HttpsAcrAalVocabulary("https://tenant.example/acr")

        assertEquals(AuthAssuranceLevel.AAL2, vocabulary.assuranceLevelOf("https://tenant.example/acr/aal/2"))
        assertEquals(AuthAssuranceLevel.AAL2, vocabulary.assuranceLevelOf("urn:nist:sp:800-63:aal2"))
        assertNull(vocabulary.assuranceLevelOf("https://sphereon.com/assurance/aal/2"))
        assertNull(vocabulary.assuranceLevelOf("aal2"))
    }

    @Test
    fun onlyAnAbsoluteHttpsBaseIsAccepted() {
        for (base in listOf("https://tenant.example", "https://tenant.example:8443/acr", "https://a-b.example/x.y/z_1")) {
            assertEquals("$base/aal/1", HttpsAcrAalVocabulary(base).acrFor(AuthAssuranceLevel.AAL1), base)
        }
        for (base in listOf(
            "http://tenant.example", "https://a..b", "https://-", "https://-tenant.example", "https://tenant.example:70000",
            "https://tenant.example:0", "https://tenant.example/./acr", "https://tenant.example/../acr", "https://tenant.example/a b",
        )) {
            assertFailsWith<IllegalArgumentException>(base) { HttpsAcrAalVocabulary(base) }
        }
    }
}
