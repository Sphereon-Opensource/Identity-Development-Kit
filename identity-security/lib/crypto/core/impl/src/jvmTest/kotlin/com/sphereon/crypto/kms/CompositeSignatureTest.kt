/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.kms

import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.crypto.core.agility.AlgorithmCatalog
import com.sphereon.crypto.core.agility.AlgorithmKind
import com.sphereon.crypto.core.agility.CryptoAssetInspector
import com.sphereon.crypto.core.agility.QuantumReadinessRuleset
import com.sphereon.crypto.core.agility.QuantumReadinessVerdict
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.kms.CompositeSignatureAlgorithm
import com.sphereon.crypto.core.kms.KemAlgorithm
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Verifies PQ/T composite signatures (`draft-ietf-jose-pq-composite-sigs-07`, aligned with
 * OpenWallet Foundation Multipaz, ETSI TS 119 312 v2.1.1 §6.4, and EUDI ARF Issue #771):
 * - All 5 composite parameter sets generate valid wire keys, sign, and verify
 * - Tampering EITHER the ML-DSA half OR the classical ECDSA/Ed25519 half causes verification to fail
 * - Draft JOSE/COSE identifiers stay explicitly opt-in (not placed in registered IANA catalog fields)
 * - Crypto agility catalog & inventory inspector classify all 5 composite signatures and all 3
 *   PQ/T hybrid KEMs as quantum-ready (`READY`) by inheriting their PQC component's verdict
 */
class CompositeSignatureTest {
    @Test
    fun `all 5 Multipaz and EUDI ARF composite signature algorithms sign verify and reject tampering in either component`() {
        val expectedPrivSizes =
            mapOf(
                CompositeSignatureAlgorithm.ML_DSA_44_ES256 to 83,
                CompositeSignatureAlgorithm.ML_DSA_65_ES256 to 83,
                CompositeSignatureAlgorithm.ML_DSA_65_ES384 to 96,
                CompositeSignatureAlgorithm.ML_DSA_87_ES384 to 96,
                CompositeSignatureAlgorithm.ML_DSA_44_ED25519 to 64,
            )

        assertEquals(CompositeSignatureAlgorithm.entries.toSet(), CompositeSignatureEngine.supportedAlgorithms().toSet())

        val message = "EUDI Wallet composite PQ/T credential payload".encodeToByteArray()

        for (alg in CompositeSignatureAlgorithm.entries) {
            val pair = CompositeSignatureEngine.generateKeyPair(alg)
            assertEquals(alg.totalPublicKeyBytes, pair.publicKeyBytes.size, "Public key size mismatch for $alg")
            assertEquals(expectedPrivSizes[alg], pair.privateKeyBytes.size, "Private key size mismatch for $alg")

            // Public key derived from private wire encoding matches generated public key byte-for-byte
            assertContentEquals(
                pair.publicKeyBytes,
                CompositeSignatureEngine.derivePublicKey(alg, pair.privateKeyBytes),
                "Derived public key mismatch for $alg",
            )

            // Sign and verify valid message
            val signature = CompositeSignatureEngine.sign(alg, pair.privateKeyBytes, message)
            assertTrue(signature.size > alg.pqSignatureBytes, "Composite signature must include both PQ and classical parts")
            assertTrue(
                CompositeSignatureEngine.verify(alg, pair.publicKeyBytes, message, signature),
                "Valid composite signature must verify for $alg",
            )

            // 1. Tamper with ML-DSA half (first byte) -> MUST fail even though classical half is intact
            val tamperedPq = signature.copyOf().also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
            assertFalse(
                CompositeSignatureEngine.verify(alg, pair.publicKeyBytes, message, tamperedPq),
                "Tampered ML-DSA component must fail verification for $alg",
            )

            // 2. Tamper with classical ECDSA/Ed25519 half (last byte) -> MUST fail even though ML-DSA half is intact
            val tamperedTrad = signature.copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0xFF).toByte() }
            assertFalse(
                CompositeSignatureEngine.verify(alg, pair.publicKeyBytes, message, tamperedTrad),
                "Tampered classical component must fail verification for $alg",
            )

            // 3. Wrong message -> MUST fail
            assertFalse(
                CompositeSignatureEngine.verify(alg, pair.publicKeyBytes, "wrong-message".encodeToByteArray(), signature),
                "Different message must fail verification for $alg",
            )

            // 4. Different key pair -> MUST fail
            val otherPair = CompositeSignatureEngine.generateKeyPair(alg)
            assertFalse(
                CompositeSignatureEngine.verify(alg, otherPair.publicKeyBytes, message, signature),
                "Wrong public key must fail verification for $alg",
            )
        }
    }

    @Test
    fun `catalog and inventory classify all 5 composite signatures and 3 hybrid KEMs as READY while keeping draft JOSE COSE opt-in`() {
        for (alg in CompositeSignatureAlgorithm.entries) {
            val descriptor = assertNotNull(AlgorithmCatalog.byId(alg.identifier), "Missing descriptor for ${alg.identifier}")
            assertEquals(AlgorithmKind.HYBRID_SIGNATURE, descriptor.kind)
            assertTrue(descriptor.quantumSafe)
            // Draft JOSE/COSE IDs are NOT registered with IANA yet -> must remain null on registered catalog fields
            assertNull(descriptor.joseIdentifier, "Draft JOSE alg must not be registered as IANA joseIdentifier for ${alg.identifier}")
            assertNull(descriptor.coseIdentifier, "Draft COSE alg must not be registered as IANA coseIdentifier for ${alg.identifier}")

            val readiness = QuantumReadinessRuleset.CURRENT.evaluate(descriptor)
            assertEquals(QuantumReadinessVerdict.READY, readiness.verdict, "${alg.identifier} must be READY via PQC component")

            val pair = CompositeSignatureEngine.generateKeyPair(alg)
            val jwk =
                Jwk.Builder()
                    .withGenerateKid(false)
                    .withKty(JwaKeyType.AKP)
                    .withUse("sig")
                    .withPub(pair.publicKeyBytes.encodeToBase64Url())
                    .build()
            val inspected = CryptoAssetInspector.inspectJwk(jwk)
            assertEquals(alg.identifier, inspected.algorithmId)
            assertEquals(QuantumReadinessVerdict.READY, QuantumReadinessRuleset.CURRENT.evaluate(inspected.descriptor).verdict)
        }

        for (hybridKem in listOf(KemAlgorithm.MLKEM768_P256, KemAlgorithm.MLKEM1024_P384, KemAlgorithm.MLKEM768_X25519)) {
            val descriptor = assertNotNull(AlgorithmCatalog.byId(hybridKem.identifier), "Missing descriptor for ${hybridKem.identifier}")
            assertEquals(AlgorithmKind.HYBRID_KEM, descriptor.kind)
            assertTrue(descriptor.quantumSafe)
            assertEquals(QuantumReadinessVerdict.READY, QuantumReadinessRuleset.CURRENT.evaluate(descriptor).verdict)

            val jwk =
                Jwk.Builder()
                    .withGenerateKid(false)
                    .withKty(JwaKeyType.AKP)
                    .withUse("enc")
                    .withPub(ByteArray(hybridKem.publicKeyBytes) { 0x01 }.encodeToBase64Url())
                    .build()
            val inspected = CryptoAssetInspector.inspectJwk(jwk)
            assertEquals(hybridKem.identifier, inspected.algorithmId)
            assertEquals(QuantumReadinessVerdict.READY, QuantumReadinessRuleset.CURRENT.evaluate(inspected.descriptor).verdict)
        }
    }
}
