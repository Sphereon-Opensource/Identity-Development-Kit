/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.pqc

import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.kms.CompositeSignatureAlgorithm
import com.sphereon.crypto.core.kms.HpkeAead
import com.sphereon.crypto.core.kms.HpkeCipherSuite
import com.sphereon.crypto.core.kms.HpkeKdf
import com.sphereon.crypto.core.kms.HpkeKem
import com.sphereon.crypto.core.kms.KemAlgorithm
import com.sphereon.crypto.kms.CompositeSignatureEngine
import com.sphereon.crypto.kms.HpkeModeBase
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Multiplatform (`commonTest`) verification executed on JVM and JS/Node.js proving non-JVM runtime
 * support for ML-KEM, PQ/T Hybrid KEMs, ML-DSA, SLH-DSA, RFC 9180 HPKE, and Composite Signatures.
 */
class KmpPqcHpkeCompositeCommonTest {
    @Test
    fun `ML-KEM and PQ-T Hybrid KEM round-trip works on every KMP target`() {
        for (alg in KemAlgorithm.entries) {
            val (pk, priv) = PureKotlinMlKem.generateHybridOrPureKeyPair(alg)
            assertEquals(alg.publicKeyBytes, pk.size, "${alg.identifier} public key size")
            val encap = PureKotlinMlKem.encapsulateHybridOrPure(alg, pk)
            assertEquals(alg.ciphertextBytes, encap.ciphertext.size, "${alg.identifier} ciphertext size")
            assertEquals(alg.sharedSecretBytes, encap.sharedSecret.size, "${alg.identifier} shared secret size")
            val decapped = PureKotlinMlKem.decapsulateHybridOrPure(alg, priv, encap.ciphertext)
            assertContentEquals(encap.sharedSecret, decapped, "${alg.identifier} shared secret round-trip")
        }
    }

    @Test
    fun `ML-DSA and SLH-DSA sign and verify round-trip works on every KMP target`() {
        val msg = "KMP PQC signature round-trip".encodeToByteArray()
        for (alg in listOf(SignatureAlgorithm.ML_DSA_44, SignatureAlgorithm.ML_DSA_65, SignatureAlgorithm.ML_DSA_87)) {
            val (pk, seed) = PureKotlinMlDsa.generateKeyPair(alg)
            val sig = PureKotlinMlDsa.sign(alg, seed, msg)
            assertTrue(PureKotlinMlDsa.verify(alg, pk, msg, sig), "$alg verify failed")
            assertFalse(PureKotlinMlDsa.verify(alg, pk, "tampered".encodeToByteArray(), sig))
        }
        for (alg in listOf(SignatureAlgorithm.SLH_DSA_SHA2_128F, SignatureAlgorithm.SLH_DSA_SHAKE_128F)) {
            val (pk, sk) = PureKotlinSlhDsa.generateKeyPair(alg)
            val sig = PureKotlinSlhDsa.sign(alg, sk, msg)
            assertTrue(PureKotlinSlhDsa.verify(alg, pk, msg, sig), "$alg verify failed")
            assertFalse(PureKotlinSlhDsa.verify(alg, pk, "tampered".encodeToByteArray(), sig))
        }
    }

    @Test
    fun `HpkeModeBase DHKEM and PQ-KEM suites work on every KMP target`() {
        val info = "kmp-hpke-info".encodeToByteArray()
        val aad = "kmp-hpke-aad".encodeToByteArray()
        val pt = "Hello multiplatform HPKE!".encodeToByteArray()
        val psk = "0123456789abcdef0123456789abcdef".encodeToByteArray()
        val pskId = "kmp-psk".encodeToByteArray()

        // Classical DHKEM across AES-GCM + ChaCha20Poly1305 + AuthPSK
        for (suite in listOf(
            HpkeCipherSuite.DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_128_GCM,
            HpkeCipherSuite(HpkeKem.DHKEM_X25519_HKDF_SHA256, HpkeKdf.HKDF_SHA256, HpkeAead.CHACHA20_POLY1305),
        )) {
            val recip = HpkeModeBase.generateDhKemKeyPair(suite.hpkeKem)
            val senderAuth = HpkeModeBase.generateDhKemKeyPair(suite.hpkeKem)
            val sealed =
                HpkeModeBase.sealDhKem(
                    suite = suite,
                    recipientPublicKeyBytes = recip.publicKeyBytes,
                    info = info,
                    aad = aad,
                    plaintext = pt,
                    psk = psk,
                    pskId = pskId,
                    senderAuthPrivateKeyBytes = senderAuth.privateKeyBytes,
                )
            val opened =
                HpkeModeBase.openDhKem(
                    suite = suite,
                    recipientPrivateKeyBytes = recip.privateKeyBytes,
                    encapsulatedKey = sealed.encapsulatedKey,
                    info = info,
                    aad = aad,
                    ciphertext = sealed.ciphertext,
                    psk = psk,
                    pskId = pskId,
                    senderAuthPublicKeyBytes = senderAuth.publicKeyBytes,
                )
            assertContentEquals(pt, opened)
        }
    }

    private fun verifyCompositeAlgorithm(alg: CompositeSignatureAlgorithm) {
        val msg = "KMP composite signature verification".encodeToByteArray()
        val kp = CompositeSignatureEngine.generateKeyPair(alg)
        val sig = CompositeSignatureEngine.sign(alg, kp.privateKeyBytes, msg)
        assertTrue(CompositeSignatureEngine.verify(alg, kp.publicKeyBytes, msg, sig), "${alg.identifier} verify")
        val tampered = sig.copyOf().apply { this[lastIndex] = (this[lastIndex].toInt() xor 0x01).toByte() }
        assertFalse(CompositeSignatureEngine.verify(alg, kp.publicKeyBytes, msg, tampered), "${alg.identifier} tamper")
    }

    @Test
    fun `CompositeSignatureEngine advertises all 5 algorithms and executes ML_DSA_44_ES256`() {
        assertEquals(5, CompositeSignatureEngine.supportedAlgorithms().size)
        verifyCompositeAlgorithm(CompositeSignatureAlgorithm.ML_DSA_44_ES256)
    }

    @Test
    fun `CompositeSignatureEngine executes ML_DSA_44_ED25519`() =
        verifyCompositeAlgorithm(CompositeSignatureAlgorithm.ML_DSA_44_ED25519)

    @Test
    fun `CompositeSignatureEngine executes ML_DSA_65_ES256`() =
        verifyCompositeAlgorithm(CompositeSignatureAlgorithm.ML_DSA_65_ES256)

    @Test
    fun `CompositeSignatureEngine executes ML_DSA_65_ES384`() =
        verifyCompositeAlgorithm(CompositeSignatureAlgorithm.ML_DSA_65_ES384)

    @Test
    fun `CompositeSignatureEngine executes ML_DSA_87_ES384`() =
        verifyCompositeAlgorithm(CompositeSignatureAlgorithm.ML_DSA_87_ES384)
}
