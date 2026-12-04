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
import com.sphereon.crypto.core.kms.HpkeMode
import com.sphereon.crypto.kms.CompositeSignatureEngine
import com.sphereon.crypto.kms.HpkeModeBase
import com.sphereon.crypto.core.kms.KemAlgorithm
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner
import java.security.SecureRandom
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Cross-verifies the pure Kotlin Multiplatform non-JVM implementations ([PureKotlinMlKem],
 * [PureKotlinMlDsa], [PureKotlinSlhDsa], [PureKotlinHpkeEngine], [PureKotlinCompositeSignatureEngine])
 * byte-for-byte against Bouncy Castle 1.85+ on JVM.
 */
class PureKotlinPqcCrossVerifyTest {
    @Test
    fun `PureKotlinMlKem matches Bouncy Castle bit-for-bit across ML-KEM 512, 768, 1024`() {
        val random = SecureRandom()
        val cases =
            listOf(
                KemAlgorithm.ML_KEM_512 to MLKEMParameters.ml_kem_512,
                KemAlgorithm.ML_KEM_768 to MLKEMParameters.ml_kem_768,
                KemAlgorithm.ML_KEM_1024 to MLKEMParameters.ml_kem_1024,
            )
        for ((alg, bcParams) in cases) {
            val seed = ByteArray(64) { (it * 13 + 7).toByte() }
            val (pureEk, pureDk) = PureKotlinMlKem.keyGenInternal(alg, seed)
            val bcPriv = MLKEMPrivateKeyParameters(bcParams, seed)
            assertContentEquals(bcPriv.publicKey, pureEk, "${alg.identifier} ek mismatch vs BC")
            assertContentEquals(bcPriv.encoded, pureDk, "${alg.identifier} expanded dk mismatch vs BC")

            // Pure encaps -> BC decaps
            val pureEncap = PureKotlinMlKem.encapsulate(alg, pureEk)
            val bcShared = MLKEMExtractor(bcPriv).extractSecret(pureEncap.ciphertext)
            assertContentEquals(pureEncap.sharedSecret, bcShared, "${alg.identifier} pure->BC shared secret mismatch")

            // BC encaps -> Pure decaps (both seed and expanded dk)
            val bcEncap = MLKEMGenerator(random).generateEncapsulated(MLKEMPublicKeyParameters(bcParams, pureEk))
            assertContentEquals(bcEncap.secret, PureKotlinMlKem.decapsulate(alg, seed, bcEncap.encapsulation))
            assertContentEquals(bcEncap.secret, PureKotlinMlKem.decapsulate(alg, pureDk, bcEncap.encapsulation))

            // Implicit rejection parity: tampered ciphertext returns identical pseudorandom secret in both BC and Pure
            val tampered = bcEncap.encapsulation.copyOf().apply { this[0] = (this[0].toInt() xor 0xFF).toByte() }
            val bcRejected = MLKEMExtractor(bcPriv).extractSecret(tampered)
            val pureRejected = PureKotlinMlKem.decapsulate(alg, seed, tampered)
            assertContentEquals(bcRejected, pureRejected, "${alg.identifier} implicit rejection mismatch vs BC")
        }
    }

    @Test
    fun `PureKotlinMlDsa matches Bouncy Castle bit-for-bit across ML-DSA 44, 65, 87`() {
        val cases =
            listOf(
                SignatureAlgorithm.ML_DSA_44 to MLDSAParameters.ml_dsa_44,
                SignatureAlgorithm.ML_DSA_65 to MLDSAParameters.ml_dsa_65,
                SignatureAlgorithm.ML_DSA_87 to MLDSAParameters.ml_dsa_87,
            )
        val msg = "FIPS 204 cross-stack verification message".encodeToByteArray()
        for ((alg, bcParams) in cases) {
            val seed = ByteArray(32) { (it * 19 + 3).toByte() }
            val (purePk, pureSk) = PureKotlinMlDsa.keyGenInternal(alg, seed)
            val bcPriv = MLDSAPrivateKeyParameters(bcParams, seed)
            assertContentEquals(bcPriv.publicKeyParameters.encoded, purePk, "$alg pk mismatch vs BC")
            assertContentEquals(bcPriv.encoded, pureSk, "$alg sk mismatch vs BC")

            // Pure sign -> BC verify
            val pureSig = PureKotlinMlDsa.sign(alg, seed, msg, deterministic = true)
            val bcVerifier = MLDSASigner()
            bcVerifier.init(false, MLDSAPublicKeyParameters(bcParams, purePk))
            bcVerifier.update(msg, 0, msg.size)
            assertTrue(bcVerifier.verifySignature(pureSig), "$alg pure sig failed BC verify")

            // BC sign -> Pure verify
            val bcSigner = MLDSASigner()
            bcSigner.init(true, bcPriv)
            bcSigner.update(msg, 0, msg.size)
            val bcSig = bcSigner.generateSignature()
            assertTrue(PureKotlinMlDsa.verify(alg, purePk, msg, bcSig), "$alg BC sig failed pure verify")
            assertContentEquals(bcSig, pureSig, "$alg deterministic signature differs from BC")

            // Tampered signature rejected
            val badSig = pureSig.copyOf().apply { this[0] = (this[0].toInt() xor 0x01).toByte() }
            assertFalse(PureKotlinMlDsa.verify(alg, purePk, msg, badSig))
        }
    }

    @Test
    fun `PureKotlinSlhDsa matches Bouncy Castle bit-for-bit across SHA2 and SHAKE fast sets`() {
        val cases =
            listOf(
                SignatureAlgorithm.SLH_DSA_SHA2_128F to SLHDSAParameters.sha2_128f,
                SignatureAlgorithm.SLH_DSA_SHAKE_128F to SLHDSAParameters.shake_128f,
                SignatureAlgorithm.SLH_DSA_SHA2_192F to SLHDSAParameters.sha2_192f,
                SignatureAlgorithm.SLH_DSA_SHAKE_192F to SLHDSAParameters.shake_192f,
                SignatureAlgorithm.SLH_DSA_SHA2_256F to SLHDSAParameters.sha2_256f,
                SignatureAlgorithm.SLH_DSA_SHAKE_256F to SLHDSAParameters.shake_256f,
            )
        val msg = "FIPS 205 SLH-DSA cross-stack verification".encodeToByteArray()
        for ((alg, bcParams) in cases) {
            val n = PureKotlinSlhDsa.paramsOrNull(alg)!!.n
            val skSeed = ByteArray(n) { (it + 1).toByte() }
            val skPrf = ByteArray(n) { (it + 33).toByte() }
            val pkSeed = ByteArray(n) { (it + 65).toByte() }
            val (purePk, pureSk) = PureKotlinSlhDsa.keyGenInternal(alg, skSeed, skPrf, pkSeed)
            val bcPriv = SLHDSAPrivateKeyParameters(bcParams, pureSk)
            assertContentEquals(bcPriv.encodedPublicKey, purePk, "$alg pk mismatch vs BC")

            // Pure deterministic sign -> BC verify
            val pureSig = PureKotlinSlhDsa.sign(alg, pureSk, msg, deterministic = true)
            val bcVerifier = SLHDSASigner()
            bcVerifier.init(false, SLHDSAPublicKeyParameters(bcParams, purePk))
            assertTrue(bcVerifier.verifySignature(msg, pureSig), "$alg pure sig failed BC verify")

            // BC deterministic sign -> Pure verify (and bit-for-bit identical)
            val bcSigner = SLHDSASigner()
            bcSigner.init(true, bcPriv)
            val bcSig = bcSigner.generateSignature(msg)
            assertContentEquals(bcSig, pureSig, "$alg deterministic sig mismatch vs BC")
            assertTrue(PureKotlinSlhDsa.verify(alg, purePk, msg, bcSig), "$alg BC sig failed pure verify")
        }
    }

    @Test
    fun `PureKotlinHpkeEngine matches JVM HpkeModeBase bit-for-bit across DHKEMs, modes, AEADs, and PQ seed derivation`() {
        val ikmR = ByteArray(66) { (it + 0x10).toByte() }
        val ikmE = ByteArray(66) { (it + 0x50).toByte() }
        val ikmS = ByteArray(66) { (it + 0x90).toByte() }
        val info = "hpke-cross-verify".encodeToByteArray()
        val aad = "aad-data".encodeToByteArray()
        val pt = "RFC 9180 cross-platform plaintext payload".encodeToByteArray()
        val psk = "0123456789abcdef0123456789abcdef".encodeToByteArray()
        val pskId = "psk-id-1".encodeToByteArray()

        val suites =
            listOf(
                HpkeCipherSuite(HpkeKem.DHKEM_P256_HKDF_SHA256, HpkeKdf.HKDF_SHA256, HpkeAead.AES_128_GCM),
                HpkeCipherSuite(HpkeKem.DHKEM_P384_HKDF_SHA384, HpkeKdf.HKDF_SHA384, HpkeAead.AES_256_GCM),
                HpkeCipherSuite(HpkeKem.DHKEM_P521_HKDF_SHA512, HpkeKdf.HKDF_SHA512, HpkeAead.AES_256_GCM),
                HpkeCipherSuite(HpkeKem.DHKEM_X25519_HKDF_SHA256, HpkeKdf.HKDF_SHA256, HpkeAead.CHACHA20_POLY1305),
                HpkeCipherSuite(HpkeKem.DHKEM_X448_HKDF_SHA512, HpkeKdf.HKDF_SHA512, HpkeAead.AES_256_GCM),
            )
        for (suite in suites) {
            val kem = suite.hpkeKem
            val jvmR = HpkeModeBase.deriveDhKemKeyPair(kem, ikmR.copyOf(kem.nSk))
            val pureR = PureKotlinHpkeEngine.deriveDhKemKeyPair(kem, ikmR.copyOf(kem.nSk))
            assertContentEquals(jvmR.publicKeyBytes, pureR.publicKeyBytes, "${kem.identifier} DHKEM pk mismatch")
            assertContentEquals(jvmR.privateKeyBytes, pureR.privateKeyBytes, "${kem.identifier} DHKEM sk mismatch")

            val jvmE = HpkeModeBase.deriveDhKemKeyPair(kem, ikmE.copyOf(kem.nSk))
            val jvmS = HpkeModeBase.deriveDhKemKeyPair(kem, ikmS.copyOf(kem.nSk))

            for (mode in HpkeMode.entries) {
                val useAuth = mode == HpkeMode.AUTH || mode == HpkeMode.AUTH_PSK
                val usePsk = mode == HpkeMode.PSK || mode == HpkeMode.AUTH_PSK
                val (jvmEnc, jvmSs) =
                    HpkeModeBase.dhKemEncapDerand(
                        kem,
                        jvmR.publicKeyBytes,
                        jvmE.privateKeyBytes,
                        if (useAuth) jvmS.privateKeyBytes else null,
                    )
                val (pureEnc, pureSs) =
                    PureKotlinHpkeEngine.dhKemEncap(
                        kem,
                        pureR.publicKeyBytes,
                        jvmE.privateKeyBytes,
                        if (useAuth) jvmS.privateKeyBytes else null,
                    )
                assertContentEquals(jvmEnc, pureEnc, "${kem.identifier} $mode enc mismatch")
                assertContentEquals(jvmSs, pureSs, "${kem.identifier} $mode ss mismatch")

                val pureDecapSs =
                    PureKotlinHpkeEngine.dhKemDecap(
                        kem,
                        pureR.privateKeyBytes,
                        pureEnc,
                        if (useAuth) jvmS.publicKeyBytes else null,
                    )
                assertContentEquals(jvmSs, pureDecapSs, "${kem.identifier} $mode decap mismatch")

                val jvmSender =
                    HpkeModeBase.createSenderContext(
                        suite,
                        mode,
                        jvmSs,
                        info,
                        if (usePsk) psk else null,
                        if (usePsk) pskId else null,
                    )
                val pureRecipient =
                    PureKotlinHpkeEngine.createContext(
                        suite,
                        mode,
                        pureDecapSs,
                        info,
                        if (usePsk) psk else null,
                        if (usePsk) pskId else null,
                        isSender = false,
                    )
                val ct = jvmSender.seal(aad, pt)
                assertContentEquals(pt, pureRecipient.open(aad, ct), "${kem.identifier} $mode AEAD mismatch")
                assertContentEquals(jvmSender.export("ctx".encodeToByteArray(), 32), pureRecipient.export("ctx".encodeToByteArray(), 32))
            }
        }

        // PQ & Hybrid DeriveKeyPair seed parity
        for (kem in HpkeKem.entries.filter { !it.isDhKem }) {
            val ikm = ByteArray(kem.nSk) { (it * 7 + 1).toByte() }
            assertContentEquals(
                HpkeModeBase.derivePqKemSeed(kem, ikm),
                PureKotlinHpkeEngine.derivePqKemSeed(kem, ikm),
                "${kem.identifier} derivePqKemSeed mismatch",
            )
        }
    }

    @Test
    fun `PureKotlinCompositeSignatureEngine interoperates cross-stack with JVM CompositeSignatureEngine`() {
        val msg = "Composite signature cross-stack test payload".encodeToByteArray()
        for (alg in CompositeSignatureAlgorithm.entries) {
            // Pure keygen + sign -> JVM verify
            val purePair = PureKotlinCompositeSignatureEngine.generateKeyPair(alg)
            assertContentEquals(
                purePair.publicKeyBytes,
                CompositeSignatureEngine.derivePublicKey(alg, purePair.privateKeyBytes),
                "${alg.identifier} derived pk mismatch vs JVM",
            )
            val pureSig = PureKotlinCompositeSignatureEngine.sign(alg, purePair.privateKeyBytes, msg)
            assertTrue(
                CompositeSignatureEngine.verify(alg, purePair.publicKeyBytes, msg, pureSig),
                "${alg.identifier} pure sig failed JVM verify",
            )

            // JVM keygen + sign -> Pure verify
            val jvmPair = CompositeSignatureEngine.generateKeyPair(alg)
            assertContentEquals(
                jvmPair.publicKeyBytes,
                PureKotlinCompositeSignatureEngine.derivePublicKey(alg, jvmPair.privateKeyBytes),
                "${alg.identifier} pure derived pk mismatch vs JVM",
            )
            val jvmSig = CompositeSignatureEngine.sign(alg, jvmPair.privateKeyBytes, msg)
            assertTrue(
                PureKotlinCompositeSignatureEngine.verify(alg, jvmPair.publicKeyBytes, msg, jvmSig),
                "${alg.identifier} JVM sig failed pure verify",
            )
        }
    }
}
