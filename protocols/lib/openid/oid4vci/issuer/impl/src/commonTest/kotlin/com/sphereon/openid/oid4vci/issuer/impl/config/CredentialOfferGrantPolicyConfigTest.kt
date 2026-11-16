/*
 * © 2026 Sphereon International B.V.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.sphereon.openid.oid4vci.issuer.impl.config

import com.sphereon.openid.oid4vci.issuer.config.CredentialOfferGrantPolicy
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * The credential-offer grant policy is read from the keys the platform-config credential settings write
 * (`credentials.[<id>].grants.*`, falling back to `credentialDefaults.grants.*`), so the console's per-credential grant
 * switches decide which offers the issuer accepts.
 */
class CredentialOfferGrantPolicyConfigTest {
    private val base =
        mapOf<String, Any>(
            "oid4vci.issuer.identifier" to "https://issuer.example.com",
            "oid4vci.issuer.credentialConfigurationIds" to "EuPid,Diploma",
            "oid4vci.issuer.credentials.[EuPid].format" to "dc+sd-jwt",
            "oid4vci.issuer.credentials.[Diploma].format" to "dc+sd-jwt",
        )

    private fun provider(properties: Map<String, Any>) =
        ConfigDrivenOid4vciIssuerConfigProvider(TestSessionExecution(TestPrincipalConfigService(base + properties)))

    @Test
    fun theConfigurationsOwnGrantsWinOverTheIssuerDefaults() {
        val provider =
            provider(
                mapOf(
                    "oid4vci.issuer.credentialDefaults.grants.preAuthorizedCode.enabled" to "true",
                    "oid4vci.issuer.credentialDefaults.grants.authorizationCode.enabled" to "false",
                    "oid4vci.issuer.credentials.[EuPid].grants.preAuthorizedCode.enabled" to "false",
                    "oid4vci.issuer.credentials.[EuPid].grants.preAuthorizedCode.txCode.enabled" to "true",
                ),
            )

        assertEquals(CredentialOfferGrantPolicy(false, true, false), provider.credentialOfferGrantPolicy("EuPid"))
        assertEquals(CredentialOfferGrantPolicy(true, null, false), provider.credentialOfferGrantPolicy("Diploma"))
    }

    @Test
    fun unsetGrantsStayAllowedThroughThePolicyResolver() =
        runTest {
            val execution = TestSessionExecution(TestPrincipalConfigService(base))
            val policy = DefaultCredentialIssuancePolicyResolver(execution, ConfigDrivenOid4vciIssuerConfigProvider(execution)).resolve("EuPid")

            assertTrue(policy.preAuthorizedCodeAllowed)
            assertTrue(policy.authorizationCodeAllowed)
            assertFalse(policy.txCodeRequired)
        }

    @Test
    fun aSwitchedOffGrantIsRefusedThroughThePolicyResolver() =
        runTest {
            val execution =
                TestSessionExecution(
                    TestPrincipalConfigService(base + mapOf("oid4vci.issuer.credentials.[EuPid].grants.authorizationCode.enabled" to "false")),
                )
            val policy = DefaultCredentialIssuancePolicyResolver(execution, ConfigDrivenOid4vciIssuerConfigProvider(execution)).resolve("EuPid")

            assertFalse(policy.authorizationCodeAllowed)
            assertTrue(policy.preAuthorizedCodeAllowed)
        }

    @Test
    fun aRetiredGrantKeyFailsInsteadOfBeingIgnored() =
        runTest {
            val execution =
                TestSessionExecution(TestPrincipalConfigService(base + mapOf("oid4vci.issuer.credentials.[EuPid].grants.pre-authorized-code.allowed" to "false")))
            assertFailsWith<IllegalStateException> {
                DefaultCredentialIssuancePolicyResolver(execution, ConfigDrivenOid4vciIssuerConfigProvider(execution)).resolve("EuPid")
            }
        }

    @Test
    fun aNonBooleanGrantFailsInsteadOfDefaulting() {
        val provider = provider(mapOf("oid4vci.issuer.credentials.[EuPid].grants.preAuthorizedCode.enabled" to "maybe"))

        assertFailsWith<IllegalStateException> { provider.credentialOfferGrantPolicy("EuPid") }
    }
}
