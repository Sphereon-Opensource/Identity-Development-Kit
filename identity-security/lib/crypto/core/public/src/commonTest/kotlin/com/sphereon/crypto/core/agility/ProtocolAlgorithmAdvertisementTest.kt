/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.core.agility

import com.sphereon.crypto.core.cose.CoseAlgorithm
import com.sphereon.crypto.core.jose.JwaAlgorithm
import com.sphereon.crypto.core.kms.CompositeSignatureAlgorithm
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ProtocolAlgorithmAdvertisementTest {
    @Test
    fun `default options keep classical-only baseline without leaking PQ or draft composite algorithms`() {
        val policy = AlgorithmPolicy.permissive("tenant-1")
        val jose = ProtocolAlgorithmAdvertisement.resolveJoseSigningAlgorithms(policy)
        assertEquals(ProtocolAlgorithmAdvertisement.DEFAULT_CLASSICAL_JOSE, jose)
        assertFalse(jose.any { it.value.startsWith("ML-DSA") })

        val haip = ProtocolAlgorithmAdvertisement.resolveHaipSigningAlgorithms(policy)
        assertEquals(ProtocolAlgorithmAdvertisement.HAIP_CLASSICAL_JOSE, haip)

        val cose = ProtocolAlgorithmAdvertisement.resolveCoseSigningAlgorithms(policy)
        assertEquals(ProtocolAlgorithmAdvertisement.DEFAULT_CLASSICAL_COSE, cose)
    }

    @Test
    fun `explicit opt-in advertises IANA ML-DSA while respecting tenant FORBIDDEN policy rules`() {
        val policy =
            AlgorithmPolicy(
                tenantId = "tenant-pq",
                rules =
                    listOf(
                        AlgorithmPolicyRule(AlgorithmPurposes.SIGN, "ES256", AlgorithmPolicyStatus.FORBIDDEN),
                        AlgorithmPolicyRule(AlgorithmPurposes.SIGN, "ML-DSA-44", AlgorithmPolicyStatus.FORBIDDEN),
                    ),
            )
        val opts = ProtocolAlgorithmAdvertisementOptions(advertisePostQuantum = true)
        val jose = ProtocolAlgorithmAdvertisement.resolveJoseSigningAlgorithms(policy, options = opts)
        assertFalse(JwaAlgorithm.ES256 in jose)
        assertFalse(JwaAlgorithm.ML_DSA_44 in jose)
        assertTrue(JwaAlgorithm.ES384 in jose)
        assertTrue(JwaAlgorithm.ML_DSA_65 in jose)
        assertTrue(JwaAlgorithm.ML_DSA_87 in jose)

        val cose = ProtocolAlgorithmAdvertisement.resolveCoseSigningAlgorithms(policy, options = opts)
        assertFalse(CoseAlgorithm.ES256 in cose)
        assertFalse(CoseAlgorithm.ML_DSA_44 in cose)
        assertTrue(CoseAlgorithm.ML_DSA_65 in cose)
        assertTrue(CoseAlgorithm.ML_DSA_87 in cose)
    }

    @Test
    fun `explicit tenant ALLOWED rule for ML-DSA enables PQ metadata advertisement without global flag`() {
        val policy =
            AlgorithmPolicy(
                tenantId = "tenant-policy-driven",
                rules =
                    listOf(
                        AlgorithmPolicyRule(AlgorithmPurposes.SIGN, "ML-DSA-65", AlgorithmPolicyStatus.ALLOWED),
                    ),
            )
        val fedAlgs = ProtocolAlgorithmAdvertisement.resolveOpenIdFederationSigningAlgorithms(policy)
        assertTrue("ES256" in fedAlgs)
        assertTrue("ML-DSA-65" in fedAlgs)
        assertFalse(CompositeSignatureAlgorithm.ML_DSA_44_ES256.draftJoseAlg in fedAlgs)

        val withComposite =
            ProtocolAlgorithmAdvertisement.resolveOpenIdFederationSigningAlgorithms(
                policy,
                ProtocolAlgorithmAdvertisementOptions(advertisePostQuantum = true, advertiseDraftComposite = true),
            )
        assertTrue(CompositeSignatureAlgorithm.ML_DSA_44_ES256.draftJoseAlg in withComposite)
    }
}
