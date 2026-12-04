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
import com.sphereon.crypto.core.CoseJoseKeyMappingService
import com.sphereon.crypto.core.hpke.HpkeSuite
import com.sphereon.crypto.core.hpke.Rfc9180HpkeProvider
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.JwkUse
import com.sphereon.crypto.core.kms.CompositeSignatureAlgorithm
import com.sphereon.crypto.core.kms.KemAlgorithm
import com.sphereon.crypto.pqc.PureKotlinMlKem
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class CompositeEnvelopeAndHpkeProviderTest {
    @Test
    fun `Rfc9180HpkeProvider supports PQ and Hybrid KEM suites alongside P-256 baseline`() =
        runTest {
            val provider = Rfc9180HpkeProvider()
            val cases =
                listOf(
                    KemAlgorithm.ML_KEM_768 to HpkeSuite.ML_KEM_768_HKDF_SHA256_AES_256_GCM,
                    KemAlgorithm.ML_KEM_1024 to HpkeSuite.ML_KEM_1024_HKDF_SHA384_AES_256_GCM,
                    KemAlgorithm.MLKEM768_P256 to HpkeSuite.MLKEM768_P256_HKDF_SHA256_AES_128_GCM,
                    KemAlgorithm.MLKEM1024_P384 to HpkeSuite.MLKEM1024_P384_HKDF_SHA384_AES_256_GCM,
                    KemAlgorithm.MLKEM768_X25519 to HpkeSuite.MLKEM768_X25519_HKDF_SHA256_CHACHA20_POLY1305,
                )
            val info = "iso-18013-7-pq-transcript".encodeToByteArray()
            val aad = "dc-api-aad".encodeToByteArray()
            val plaintext = "Encrypted DeviceResponse payload".encodeToByteArray()

            for ((alg, suite) in cases) {
                val (pub, priv) = PureKotlinMlKem.generateHybridOrPureKeyPair(alg)
                val pubJwk =
                    Jwk.Builder()
                        .withKty(JwaKeyType.AKP)
                        .withUse(JwkUse.enc.value)
                        .withPub(pub.encodeToBase64Url())
                        .build()
                val privJwk =
                    Jwk.Builder()
                        .withKty(JwaKeyType.AKP)
                        .withUse(JwkUse.enc.value)
                        .withPub(pub.encodeToBase64Url())
                        .withPriv(priv.encodeToBase64Url())
                        .build()
                val pubCose = CoseJoseKeyMappingService.toCoseKey(pubJwk)
                val privCose = CoseJoseKeyMappingService.toCoseKey(privJwk)

                assertTrue(provider.supports(suite, pubCose), "Expected provider to support ${alg.identifier}")
                val sealed = provider.seal(plaintext, pubCose, suite, info, aad).getOrThrow()
                val opened = provider.open(sealed, privCose, suite, info, aad, recipientPublicKey = pubCose).getOrThrow()
                assertContentEquals(plaintext, opened, "${alg.identifier} HPKE round-trip mismatch")
            }
        }

    @Test
    fun `CompositeEnvelopeCodec fails closed unless draft composite opt-in is enabled`() {
        val kp = CompositeSignatureEngine.generateKeyPair(CompositeSignatureAlgorithm.ML_DSA_44_ES256)
        assertFailsWith<IllegalArgumentException> {
            CompositeEnvelopeCodec.signJwsCompact(
                algorithm = CompositeSignatureAlgorithm.ML_DSA_44_ES256,
                privateKeyBytes = kp.privateKeyBytes,
                payload = "hello".encodeToByteArray(),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            CompositeEnvelopeCodec.signCoseSign1(
                algorithm = CompositeSignatureAlgorithm.ML_DSA_44_ES256,
                privateKeyBytes = kp.privateKeyBytes,
                payload = "hello".encodeToByteArray(),
            )
        }
    }

    private fun verifyCompositeEnvelopeRoundTrip(alg: CompositeSignatureAlgorithm) {
        val optIn = CompositeEnvelopeOptions(allowDraftCompositeAlgorithms = true)
        val payload = """{"sub":"did:example:123","scope":"pqc-composite"}""".encodeToByteArray()
        val aad = "external-aad".encodeToByteArray()

        val kp = CompositeSignatureEngine.generateKeyPair(alg)

        // JWS Compact
        val jws =
            CompositeEnvelopeCodec.signJwsCompact(
                algorithm = alg,
                privateKeyBytes = kp.privateKeyBytes,
                payload = payload,
                kid = "key-${alg.name}",
                typ = "JWT",
                options = optIn,
            )
        val verifiedJws = CompositeEnvelopeCodec.verifyJwsCompact(jws, kp.publicKeyBytes, alg, options = optIn)
        assertTrue(verifiedJws.valid, "${alg.identifier} JWS verification failed")
        assertEquals(alg, verifiedJws.algorithm)
        assertContentEquals(payload, verifiedJws.payload)

        // Tampered JWS fails verification (flip a non-padding character inside the signature segment)
        val jwsParts = jws.split('.')
        val sigChars = jwsParts[2].toCharArray()
        sigChars[10] = if (sigChars[10] == 'A') 'B' else 'A'
        val badJws = "${jwsParts[0]}.${jwsParts[1]}.${sigChars.concatToString()}"
        assertFalse(CompositeEnvelopeCodec.verifyJwsCompact(badJws, kp.publicKeyBytes, alg, options = optIn).valid)

        // COSE_Sign1 (tagged 18)
        val cose =
            CompositeEnvelopeCodec.signCoseSign1(
                algorithm = alg,
                privateKeyBytes = kp.privateKeyBytes,
                payload = payload,
                kid = "kid-1".encodeToByteArray(),
                externalAad = aad,
                tagged = true,
                options = optIn,
            )
        val verifiedCose = CompositeEnvelopeCodec.verifyCoseSign1(cose, kp.publicKeyBytes, aad, alg, options = optIn)
        assertTrue(verifiedCose.valid, "${alg.identifier} COSE_Sign1 verification failed")
        assertEquals(alg, verifiedCose.algorithm)
        assertContentEquals(payload, verifiedCose.payload)

        // Wrong external AAD fails verification
        assertFalse(
            CompositeEnvelopeCodec.verifyCoseSign1(cose, kp.publicKeyBytes, "wrong-aad".encodeToByteArray(), alg, options = optIn).valid,
        )
    }

    @Test
    fun `CompositeEnvelopeCodec JWS and COSE_Sign1 round-trip ML_DSA_44_ES256`() =
        verifyCompositeEnvelopeRoundTrip(CompositeSignatureAlgorithm.ML_DSA_44_ES256)

    @Test
    fun `CompositeEnvelopeCodec JWS and COSE_Sign1 round-trip ML_DSA_44_ED25519`() =
        verifyCompositeEnvelopeRoundTrip(CompositeSignatureAlgorithm.ML_DSA_44_ED25519)

    @Test
    fun `CompositeEnvelopeCodec JWS and COSE_Sign1 round-trip ML_DSA_65_ES256`() =
        verifyCompositeEnvelopeRoundTrip(CompositeSignatureAlgorithm.ML_DSA_65_ES256)

    @Test
    fun `CompositeEnvelopeCodec JWS and COSE_Sign1 round-trip ML_DSA_65_ES384`() =
        verifyCompositeEnvelopeRoundTrip(CompositeSignatureAlgorithm.ML_DSA_65_ES384)

    @Test
    fun `CompositeEnvelopeCodec JWS and COSE_Sign1 round-trip ML_DSA_87_ES384`() =
        verifyCompositeEnvelopeRoundTrip(CompositeSignatureAlgorithm.ML_DSA_87_ES384)
}
