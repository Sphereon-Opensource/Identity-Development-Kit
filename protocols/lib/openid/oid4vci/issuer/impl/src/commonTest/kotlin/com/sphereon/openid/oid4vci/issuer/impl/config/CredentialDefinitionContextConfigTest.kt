/*
 * © 2026 Sphereon International B.V.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.sphereon.openid.oid4vci.issuer.impl.config

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/** The configured `credential_definition.@context` reaches the issuer metadata, in order. */
class CredentialDefinitionContextConfigTest {
    private val baseProperties =
        mapOf<String, Any>(
            "oid4vci.issuer.identifier" to "https://issuer.example.com",
            "oid4vci.issuer.credentialConfigurationIds" to "Achievement,Pid",
            "oid4vci.issuer.credentials.[Achievement].format" to "ldp_vc",
            "oid4vci.issuer.credentials.[Achievement].credentialDefinition.types" to "VerifiableCredential,AchievementCredential",
            "oid4vci.issuer.credentials.[Pid].format" to "dc+sd-jwt",
        )

    private fun provider(properties: Map<String, Any>) =
        ConfigDrivenOid4vciIssuerConfigProvider(TestSessionExecution(TestPrincipalConfigService(properties)))

    @Test
    fun configuredContextsAreEmittedInOrderWithTheTypes() {
        val contexts = listOf("https://www.w3.org/ns/credentials/v2", "https://example.org/contexts/achievement-v1.json")
        val provider =
            provider(
                baseProperties +
                    mapOf("oid4vci.issuer.credentials.[Achievement].credentialDefinition.context" to contexts.joinToString(",")),
            )

        val definition = provider.credentialConfigurations.getValue("Achievement").credentialDefinition
        assertEquals(contexts, definition?.context)
        assertEquals(listOf("VerifiableCredential", "AchievementCredential"), definition?.type)
    }

    @Test
    fun withoutConfiguredContextsTheDefinitionCarriesNone() {
        val provider = provider(baseProperties)

        assertNull(provider.credentialConfigurations.getValue("Achievement").credentialDefinition?.context)
        assertNull(provider.credentialConfigurations.getValue("Pid").credentialDefinition)
    }
}
