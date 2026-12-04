/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.crypto.core.agility

import com.sphereon.crypto.core.cose.CoseAlgorithm
import com.sphereon.crypto.core.generic.CryptoAlg
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.jose.JwaAlgorithm
import com.sphereon.crypto.core.kms.ContentEncryptionAlgorithm
import com.sphereon.crypto.core.kms.KeyAgreementAlgorithm
import com.sphereon.crypto.core.kms.KeyWrapAlgorithm
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class AlgorithmCatalogAndReadinessTest {
    @Test
    fun everyCryptoAlgMapsToCatalogDescriptor() {
        for (alg in CryptoAlg.entries) {
            assertNotNull(alg.descriptor, "CryptoAlg.$alg must map to an AlgorithmDescriptor")
            assertTrue(alg.descriptors.isNotEmpty(), "CryptoAlg.$alg must have at least one descriptor")
        }
    }

    @Test
    fun everyJwaAlgorithmMapsToCatalogDescriptor() {
        for (alg in JwaAlgorithm.entries) {
            assertNotNull(alg.descriptor, "JwaAlgorithm.$alg (${alg.value}) must map to an AlgorithmDescriptor")
        }
    }

    @Test
    fun everyCoseAlgorithmMapsToCatalogDescriptor() {
        for (alg in CoseAlgorithm.entries) {
            assertNotNull(alg.descriptor, "CoseAlgorithm.$alg (${alg.value}) must map to an AlgorithmDescriptor")
        }
    }

    @Test
    fun everySignatureDigestEncryptionWrapAndAgreementMapsToCatalogDescriptor() {
        for (alg in SignatureAlgorithm.asList) {
            assertNotNull(alg.descriptor, "SignatureAlgorithm.${alg.serialName} must map to an AlgorithmDescriptor")
        }
        for (alg in DigestAlg.entries) {
            if (alg == DigestAlg.NONE) {
                assertNull(alg.descriptor)
            } else {
                assertNotNull(alg.descriptor, "DigestAlg.$alg must map to an AlgorithmDescriptor")
            }
        }
        for (alg in ContentEncryptionAlgorithm.entries) {
            assertNotNull(alg.descriptor, "ContentEncryptionAlgorithm.$alg must map to an AlgorithmDescriptor")
        }
        for (alg in KeyWrapAlgorithm.entries) {
            assertNotNull(alg.descriptor, "KeyWrapAlgorithm.$alg must map to an AlgorithmDescriptor")
        }
        for (alg in KeyAgreementAlgorithm.entries) {
            assertNotNull(alg.descriptor, "KeyAgreementAlgorithm.$alg must map to an AlgorithmDescriptor")
        }
    }

    @Test
    fun quantumReadinessRulesetVerdictsMatchSpecification() {
        val ruleset = QuantumReadinessRuleset.CURRENT
        assertEquals(QuantumReadinessRuleset.CURRENT_VERSION, ruleset.version)

        // Post-quantum algorithms are READY
        for (id in listOf("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-256f", "LMS", "XMSS")) {
            val assessment = ruleset.evaluate(AlgorithmCatalog.byId(id))
            assertEquals(QuantumReadinessVerdict.READY, assessment.verdict, "$id should be READY")
        }

        // RSA and elliptic curve algorithms are NOT_READY at any key size
        assertEquals(QuantumReadinessVerdict.NOT_READY, ruleset.evaluate(AlgorithmCatalog.byId("RS256"), observedKeySizeBits = 2048).verdict)
        assertEquals(QuantumReadinessVerdict.NOT_READY, ruleset.evaluate(AlgorithmCatalog.byId("RS256"), observedKeySizeBits = 8192).verdict)
        assertEquals(QuantumReadinessVerdict.NOT_READY, ruleset.evaluate(AlgorithmCatalog.byId("ES256")).verdict)
        assertEquals(QuantumReadinessVerdict.NOT_READY, ruleset.evaluate(AlgorithmCatalog.byId("ES512")).verdict)
        assertEquals(QuantumReadinessVerdict.NOT_READY, ruleset.evaluate(AlgorithmCatalog.byId("Ed25519")).verdict)
        assertEquals(QuantumReadinessVerdict.NOT_READY, ruleset.evaluate(AlgorithmCatalog.byId("Ed448")).verdict)
        assertEquals(QuantumReadinessVerdict.NOT_READY, ruleset.evaluate(AlgorithmCatalog.byId("X25519")).verdict)
        assertEquals(QuantumReadinessVerdict.NOT_READY, ruleset.evaluate(AlgorithmCatalog.byId("ECDH-ES")).verdict)

        // AES needs 256 bits
        assertEquals(QuantumReadinessVerdict.NOT_READY, ruleset.evaluate(AlgorithmCatalog.byId("A128GCM")).verdict)
        assertEquals(QuantumReadinessVerdict.NOT_READY, ruleset.evaluate(AlgorithmCatalog.byId("A192GCM")).verdict)
        assertEquals(QuantumReadinessVerdict.READY, ruleset.evaluate(AlgorithmCatalog.byId("A256GCM")).verdict)
        assertEquals(QuantumReadinessVerdict.NOT_READY, ruleset.evaluate(AlgorithmCatalog.byId("A128KW")).verdict)
        assertEquals(QuantumReadinessVerdict.READY, ruleset.evaluate(AlgorithmCatalog.byId("A256KW")).verdict)

        // Hashes of 384 bits or more are READY
        assertEquals(QuantumReadinessVerdict.NOT_READY, ruleset.evaluate(AlgorithmCatalog.byId("SHA-256")).verdict)
        assertEquals(QuantumReadinessVerdict.NOT_READY, ruleset.evaluate(AlgorithmCatalog.byId("SHA3-256")).verdict)
        assertEquals(QuantumReadinessVerdict.READY, ruleset.evaluate(AlgorithmCatalog.byId("SHA-384")).verdict)
        assertEquals(QuantumReadinessVerdict.READY, ruleset.evaluate(AlgorithmCatalog.byId("SHA-512")).verdict)
        assertEquals(QuantumReadinessVerdict.READY, ruleset.evaluate(AlgorithmCatalog.byId("SHA3-384")).verdict)
        assertEquals(QuantumReadinessVerdict.READY, ruleset.evaluate(AlgorithmCatalog.byId("SHA3-512")).verdict)

        // Hybrid takes the verdict of its post-quantum component
        val hybridReady =
            AlgorithmDescriptor(
                id = "MLDSA65-ECDSA-P256",
                kind = AlgorithmKind.HYBRID_SIGNATURE,
                family = AlgorithmFamily.HYBRID,
                parameterSet = "ML-DSA-65 + ECDSA P-256",
                quantumSafe = true,
                standardReference = "Composite draft",
                postQuantumComponentId = "ML-DSA-65",
            )
        assertEquals(QuantumReadinessVerdict.READY, ruleset.evaluate(hybridReady).verdict)

        val hybridMissingPq =
            AlgorithmDescriptor(
                id = "BROKEN-HYBRID",
                kind = AlgorithmKind.HYBRID_SIGNATURE,
                family = AlgorithmFamily.HYBRID,
                parameterSet = "Unknown PQ",
                quantumSafe = false,
                standardReference = "Test",
                postQuantumComponentId = null,
            )
        assertEquals(QuantumReadinessVerdict.UNKNOWN, ruleset.evaluate(hybridMissingPq).verdict)

        // Direct and unknown
        assertEquals(QuantumReadinessVerdict.NOT_APPLICABLE, ruleset.evaluate(AlgorithmCatalog.byId("dir")).verdict)
        assertEquals(QuantumReadinessVerdict.UNKNOWN, ruleset.evaluate(null).verdict)
    }

    @Test
    fun policyEvaluatorEnforcesMinKeySizeDeprecationAndSeparateVerifyAcceptList() {
        val policy =
            AlgorithmPolicy(
                tenantId = "tenant-1",
                rules =
                    listOf(
                        AlgorithmPolicyRule(
                            purpose = AlgorithmPurposes.SIGN,
                            algorithmId = "RS256",
                            status = AlgorithmPolicyStatus.FORBIDDEN,
                            reason = "RSA signing disabled",
                        ),
                        AlgorithmPolicyRule(
                            purpose = AlgorithmPurposes.KEY_GENERATION,
                            algorithmId = "RSA",
                            status = AlgorithmPolicyStatus.ALLOWED,
                            minKeySizeBits = 3072,
                        ),
                        AlgorithmPolicyRule(
                            purpose = AlgorithmPurposes.SIGN,
                            algorithmId = "ES256",
                            status = AlgorithmPolicyStatus.DEPRECATED,
                            sunsetDate = "2028-12-31",
                            reason = "Migrate to ML-DSA-65",
                        ),
                    ),
                verificationAcceptList =
                    listOf(
                        AlgorithmPolicyRule(
                            purpose = AlgorithmPurposes.VERIFY,
                            algorithmId = "RS256",
                            status = AlgorithmPolicyStatus.ALLOWED,
                            minKeySizeBits = 2048,
                        ),
                        AlgorithmPolicyRule(
                            purpose = AlgorithmPurposes.VERIFY,
                            algorithmId = "ES256",
                            status = AlgorithmPolicyStatus.ALLOWED,
                        ),
                    ),
                enforceVerificationAcceptList = true,
            )

        // Signing with RS256 is FORBIDDEN
        val signRsa =
            AlgorithmPolicyEvaluator.evaluate(
                policy,
                AlgorithmPolicyEvaluationRequest(tenantId = "tenant-1", purpose = AlgorithmPurposes.SIGN, algorithmId = "RS256"),
            )
        assertEquals(AlgorithmPolicyStatus.FORBIDDEN, signRsa.status)
        assertEquals(AlgorithmPolicyErrorCodes.ALGORITHM_FORBIDDEN, signRsa.errorCode)

        // Verifying RS256 (2048-bit) stays ALLOWED via separate verification accept list
        val verifyRsa =
            AlgorithmPolicyEvaluator.evaluate(
                policy,
                AlgorithmPolicyEvaluationRequest(tenantId = "tenant-1", purpose = AlgorithmPurposes.VERIFY, algorithmId = "RS256", keySizeBits = 2048),
            )
        assertEquals(AlgorithmPolicyStatus.ALLOWED, verifyRsa.status)

        // Verifying an unlisted algorithm (PS512) is refused when enforceVerificationAcceptList is true
        val verifyUnlisted =
            AlgorithmPolicyEvaluator.evaluate(
                policy,
                AlgorithmPolicyEvaluationRequest(tenantId = "tenant-1", purpose = AlgorithmPurposes.VERIFY, algorithmId = "PS512"),
            )
        assertEquals(AlgorithmPolicyStatus.FORBIDDEN, verifyUnlisted.status)
        assertEquals(AlgorithmPolicyErrorCodes.VERIFICATION_ALGORITHM_NOT_ACCEPTED, verifyUnlisted.errorCode)

        // Key size below minimum fails with KEY_SIZE_BELOW_MINIMUM
        val rsa2048Gen =
            AlgorithmPolicyEvaluator.evaluate(
                policy,
                AlgorithmPolicyEvaluationRequest(tenantId = "tenant-1", purpose = AlgorithmPurposes.KEY_GENERATION, algorithmId = "RS256", keySizeBits = 2048),
            )
        assertEquals(AlgorithmPolicyStatus.FORBIDDEN, rsa2048Gen.status)
        assertEquals(AlgorithmPolicyErrorCodes.KEY_SIZE_BELOW_MINIMUM, rsa2048Gen.errorCode)

        val rsa4096Gen =
            AlgorithmPolicyEvaluator.evaluate(
                policy,
                AlgorithmPolicyEvaluationRequest(tenantId = "tenant-1", purpose = AlgorithmPurposes.KEY_GENERATION, algorithmId = "RS256", keySizeBits = 4096),
            )
        assertEquals(AlgorithmPolicyStatus.ALLOWED, rsa4096Gen.status)

        // Deprecated carries sunset date
        val signEs256 =
            AlgorithmPolicyEvaluator.evaluate(
                policy,
                AlgorithmPolicyEvaluationRequest(tenantId = "tenant-1", purpose = AlgorithmPurposes.SIGN, algorithmId = "ES256"),
            )
        assertEquals(AlgorithmPolicyStatus.DEPRECATED, signEs256.status)
        assertEquals("2028-12-31", signEs256.sunsetDate)

        // Validation catches bad sunsetDate and negative minKeySizeBits
        assertNotNull(
            AlgorithmPolicyEvaluator.validatePolicy(
                policy.copy(rules = listOf(AlgorithmPolicyRule("sign", "ES256", AlgorithmPolicyStatus.DEPRECATED, sunsetDate = "not-a-date"))),
            ),
        )
        assertFalse(
            AlgorithmPolicyEvaluator.validatePolicy(policy) != null,
        )
    }
}
