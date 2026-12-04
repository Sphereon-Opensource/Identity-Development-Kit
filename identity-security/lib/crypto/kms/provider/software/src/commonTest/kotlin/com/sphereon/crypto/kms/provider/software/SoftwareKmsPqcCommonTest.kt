/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.kms.provider.software

import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyType
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.kms.HpkeCipherSuite
import com.sphereon.crypto.core.kms.KemAlgorithm
import com.sphereon.crypto.kms.HpkeModeBase
import com.sphereon.crypto.kms.provider.software.testutil.SoftwareKmsTestContext
import dev.whyoleg.cryptography.CryptographyProvider
import kotlinx.coroutines.test.runTest
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Multiplatform (`commonTest`) end-to-end verification of [SoftwareKmsProvider] post-quantum
 * signatures (ML-DSA, SLH-DSA), KEMs (ML-KEM, PQ/T Hybrid KEMs), and RFC 9180 HPKE.
 */
class SoftwareKmsPqcCommonTest {
    private lateinit var ctx: SoftwareKmsTestContext
    private lateinit var provider: SoftwareKmsProvider

    @BeforeTest
    fun setUp() {
        ctx = SoftwareKmsTestContext("pqc-common-test", this)
        val config =
            SoftwareKmsProviderConfig(
                id = "sw-kmp-pqc",
                cryptographyProvider = CryptographyProvider.Default.name,
                persistKeysDuringGeneration = true,
                exposePrivateKeysDuringGeneration = true,
                autoCreateCertificate = false,
            )
        provider = ctx.softwareKmsProviderFactory.create(config, ctx.session.sessionExecution)
    }

    @AfterTest
    fun tearDown() {
        if (::ctx.isInitialized) ctx.destroy()
    }

    @Test
    fun `SoftwareKmsProvider advertises and executes ML-DSA, SLH-DSA, ML-KEM, Hybrid KEM, and HPKE across KMP targets`() =
        runTest {
            val caps = provider.getCapabilities()
            val sigAlgs = provider.supportedSignatureAlgorithms()
            assertTrue(SignatureAlgorithm.ML_DSA_65 in sigAlgs)
            assertTrue(SignatureAlgorithm.SLH_DSA_SHAKE_128F in sigAlgs)
            assertTrue(KemAlgorithm.ML_KEM_768 in caps.supportedKemAlgorithms)
            assertTrue(KemAlgorithm.MLKEM768_P256 in caps.supportedKemAlgorithms)
            assertTrue(KemAlgorithm.MLKEM768_X25519 in caps.supportedKemAlgorithms)

            // ML-DSA-44 / ML-DSA-65 / SLH-DSA-SHAKE-128f sign & verify
            val msg = "SoftwareKms KMP PQC message".encodeToByteArray()
            for ((idx, alg) in listOf(SignatureAlgorithm.ML_DSA_44, SignatureAlgorithm.ML_DSA_65, SignatureAlgorithm.SLH_DSA_SHAKE_128F).withIndex()) {
                val kp = provider.generateKeyAsync(alg = alg, alias = "sig-pqc-$idx")
                val keyInfo = KeyInfo<KeyType>(alias = kp.alias, providerId = "sw-kmp-pqc", signatureAlgorithm = alg)
                val sig = provider.createRawSignature(keyInfo, msg, requireX5Chain = false)
                assertTrue(provider.isValidRawSignature(keyInfo, msg, sig), "$alg verify failed")
                assertFalse(provider.isValidRawSignature(keyInfo, "other".encodeToByteArray(), sig))
            }

            // ML-KEM-768 + MLKEM768-P256 + MLKEM768-X25519 + RFC 9180 HPKE
            for (suite in listOf(
                HpkeCipherSuite.ML_KEM_768_HKDF_SHA256_AES_256_GCM,
                HpkeCipherSuite.MLKEM768_P256_HKDF_SHA256_AES_256_GCM,
                HpkeCipherSuite.MLKEM768_X25519_HKDF_SHA256_CHACHA20_POLY1305,
            )) {
                val kemAlg = suite.kemAlgorithm!!
                val kp = provider.generateKemKey(algorithm = kemAlg, alias = "kem-${kemAlg.name}")
                val keyInfo = KeyInfo<KeyType>(alias = kp.alias, providerId = "sw-kmp-pqc")
                val pt = "HPKE over SoftwareKms (${kemAlg.identifier})".encodeToByteArray()
                val sealed =
                    HpkeModeBase.sealBase(
                        provider,
                        keyInfo,
                        suite,
                        info = "info".encodeToByteArray(),
                        aad = "aad".encodeToByteArray(),
                        plaintext = pt,
                    )
                val opened =
                    HpkeModeBase.openBase(
                        provider,
                        keyInfo,
                        sealed.encapsulatedKey,
                        suite,
                        info = "info".encodeToByteArray(),
                        aad = "aad".encodeToByteArray(),
                        ciphertext = sealed.ciphertext,
                    )
                assertContentEquals(pt, opened, "${kemAlg.identifier} HPKE round-trip failed")
            }
        }
}
