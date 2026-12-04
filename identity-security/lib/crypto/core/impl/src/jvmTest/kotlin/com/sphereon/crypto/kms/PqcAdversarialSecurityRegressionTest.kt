/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.kms

import com.sphereon.cbor.Cbor
import com.sphereon.cbor.CborByteString
import com.sphereon.cbor.CborMap
import com.sphereon.cbor.CborNInt
import com.sphereon.cbor.CborUInt
import com.sphereon.cbor.NumberLabel
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.session.asCoreApiServiceGraph
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.cose.CoseAlgorithm
import com.sphereon.crypto.core.cose.CoseKey
import com.sphereon.crypto.core.cose.CoseKeyTypeEnum
import com.sphereon.crypto.core.cose.decodeCoseKey
import com.sphereon.crypto.core.cose.encodeCoseKey
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.jose.JwaAlgorithm
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.kms.CompositeSignatureAlgorithm
import com.sphereon.crypto.core.kms.KemAlgorithm
import com.sphereon.crypto.core.kms.KmsProvider
import com.sphereon.crypto.core.kms.PredefinedKmsProviderTypes
import com.sphereon.crypto.core.kms.asKeyManagerServiceGraph
import com.sphereon.crypto.core.kms.command.GenerateCompositeKeyArgs
import com.sphereon.crypto.core.kms.command.GenerateKemKeyArgs
import com.sphereon.crypto.core.kms.command.GenerateKeyArgs
import com.sphereon.crypto.core.testutil.createCryptoTestAppGraph
import com.sphereon.crypto.jose.jws.command.hasResolvedPublicJwkVerificationMaterial
import com.sphereon.crypto.jose.jws.command.verifyResolvedPublicJwkSignature
import com.sphereon.crypto.key.persistence.NoOpKeyReferenceStore
import com.sphereon.crypto.kms.command.GenerateCompositeKeyCommandImpl
import com.sphereon.crypto.kms.command.GenerateKemKeyCommandImpl
import com.sphereon.crypto.kms.command.GenerateKeyCommandImpl
import com.sphereon.crypto.kms.provider.software.SoftwareKmsProviderConfig
import com.sphereon.crypto.kms.provider.software.SoftwareKmsProviderFactoryImpl
import com.sphereon.crypto.pqc.KmpClassicalCurves
import com.sphereon.crypto.pqc.PureKotlinMlDsa
import com.sphereon.crypto.pqc.PureKotlinMlKem
import com.sphereon.di.context.PrincipalType
import dev.whyoleg.cryptography.CryptographyProvider
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PqcAdversarialSecurityRegressionTest {
    @Test
    fun `COSE_Key negative alg encodes as CBOR Major Type 1 NInt and round-trips`() {
        val akp =
            CoseKey(
                kty = CborUInt(CoseKeyTypeEnum.AKP.value.toLong()),
                alg = CborUInt(CoseAlgorithm.ML_DSA_65.value.toLong()), // -49
                pub = CborByteString(ByteArray(32) { 0x42 }),
            )
        val encoded = encodeCoseKey(akp)
        // CBOR Major Type 1 for -49 is 0x38 0x30 (nint(48) = -1 - 48 = -49)
        val decodedMap = Cbor.decode<CborMap<NumberLabel, com.sphereon.cbor.CborItem<*>>>(encoded)
        val algItem = decodedMap.value[CoseKey.ALG]
        assertTrue(algItem is CborNInt, "Negative COSE alg must serialize as CBOR Major Type 1 NInt, got $algItem")
        assertEquals(49L, algItem.value)

        val roundTripped = decodeCoseKey(decodedMap)
        assertEquals(-49L, roundTripped.alg?.value)
    }

    @Test
    fun `ResolvedPublicJwkSignatureVerifier verifies ML-DSA-65 AKP public JWK`() =
        runTest {
            val (pubKey, privSeed) = PureKotlinMlDsa.generateKeyPair(SignatureAlgorithm.ML_DSA_65)
            val input = "pqc-jws-signing-input".encodeToByteArray()
            val sig = PureKotlinMlDsa.sign(SignatureAlgorithm.ML_DSA_65, privSeed, input)
            val jwk =
                Jwk.Builder()
                    .withKty(JwaKeyType.AKP)
                    .withAlg(JwaAlgorithm.ML_DSA_65)
                    .withPub(pubKey.encodeToBase64Url())
                    .build()
            val keyInfo = KeyInfo(key = jwk, signatureAlgorithm = SignatureAlgorithm.ML_DSA_65)

            assertTrue(keyInfo.hasResolvedPublicJwkVerificationMaterial())
            assertTrue(verifyResolvedPublicJwkSignature(keyInfo, "ML-DSA-65", input, sig))

            val tampered = sig.copyOf().also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
            assertFalse(verifyResolvedPublicJwkSignature(keyInfo, "ML-DSA-65", input, tampered))
        }

    @Test
    fun `Ed25519 verification rejects small-order identity public key forgery`() {
        val identityPub = ByteArray(32).also { it[0] = 0x01 } // point (0, 1)
        val forgedSig = ByteArray(64).also { it[0] = 0x01 } // R = (0, 1), S = 0
        assertFalse(KmpClassicalCurves.ed25519Verify(identityPub, "any message".encodeToByteArray(), forgedSig))
    }

    @Test
    fun `ML-KEM decapsulation implicit rejection and expanded dk validation reject corrupted material`() {
        val d = ByteArray(32) { (it + 1).toByte() }
        val z = ByteArray(32) { (it + 33).toByte() }
        val seed64 = d + z
        val (ek, dk) = PureKotlinMlKem.keyGenInternal(KemAlgorithm.ML_KEM_768, seed64)
        val encap = PureKotlinMlKem.encapsulate(KemAlgorithm.ML_KEM_768, ek)
        val ssOk = PureKotlinMlKem.decapsulate(KemAlgorithm.ML_KEM_768, seed64, encap.ciphertext)
        assertTrue(ssOk.contentEquals(encap.sharedSecret))

        // Corrupted ciphertext must produce deterministic implicit-rejection secret != real sharedSecret
        val badCt = encap.ciphertext.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        val ssBad1 = PureKotlinMlKem.decapsulate(KemAlgorithm.ML_KEM_768, d + z, badCt)
        val ssBad2 = PureKotlinMlKem.decapsulate(KemAlgorithm.ML_KEM_768, d + z, badCt)
        assertTrue(ssBad1.contentEquals(ssBad2))
        assertFalse(ssBad1.contentEquals(encap.sharedSecret))

        // Expanded dk with corrupted H(ek) must be rejected on import
        val badDk = dk.copyOf().also { it[it.size - 40] = (it[it.size - 40].toInt() xor 0xFF).toByte() }
        assertFailsWith<IllegalArgumentException> {
            PureKotlinMlKem.normalizeImportedPrivateKey(KemAlgorithm.ML_KEM_768, badDk)
        }
    }

    @Test
    fun `CompositeEnvelopeCodec rejects reserved header overrides and unsupported crit`() {
        val kp = CompositeSignatureEngine.generateKeyPair(CompositeSignatureAlgorithm.ML_DSA_44_ED25519)
        assertFailsWith<IllegalArgumentException> {
            CompositeEnvelopeCodec.signJwsCompact(
                algorithm = CompositeSignatureAlgorithm.ML_DSA_44_ED25519,
                privateKeyBytes = kp.privateKeyBytes,
                payload = "hello".encodeToByteArray(),
                extraHeaderParams = mapOf("alg" to "none"),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            CompositeEnvelopeCodec.signJwsCompact(
                algorithm = CompositeSignatureAlgorithm.ML_DSA_44_ED25519,
                privateKeyBytes = kp.privateKeyBytes,
                payload = "hello".encodeToByteArray(),
                extraHeaderParams = mapOf("crit" to "exp"),
            )
        }
    }

    @Test
    fun `generateKey, generateKemKey, and generateCompositeKey expose private key for PRIVATE visibility only on software KMS`() =
        runTest {
            val app = createCryptoTestAppGraph(this)
            val session =
                app.userContextManager
                    .getAnonymous()
                    .sessionContextManager
                    .createOrGetFromId("priv-vis-session", principalType = PrincipalType.USER)
            val execution = session.asCoreApiServiceGraph().serviceExecution
            app as SoftwareKmsProviderFactoryImpl.Graph
            val softwareProvider =
                app.softwareKmsProvider.create(
                    SoftwareKmsProviderConfig(
                        id = "sw-private-opt-in",
                        cryptographyProvider = CryptographyProvider.Default.name,
                        persistKeysDuringGeneration = true,
                        exposePrivateKeysDuringGeneration = false,
                        autoCreateCertificate = false,
                    ),
                    execution,
                )
            val hsmProvider =
                object : KmsProvider by softwareProvider {
                    override val id: String = "aws-hsm-sim"
                    override val kmsProviderType: String = PredefinedKmsProviderTypes.AWS_KMS.kmsProviderType
                    override fun keyVisibility(): KeyVisibility = KeyVisibility.PUBLIC
                }
            val kms = session.graph.asKeyManagerServiceGraph().keyManagerService
            kms.registerProvider(softwareProvider, makeDefaultKms = true)
            kms.registerProvider(hsmProvider, makeDefaultKms = false)

            val genKeyCmd = GenerateKeyCommandImpl(execution, kms, NoOpKeyReferenceStore())
            val genKemCmd = GenerateKemKeyCommandImpl(execution, kms)
            val genCompCmd = GenerateCompositeKeyCommandImpl(execution, kms)

            // Software KMS with exposePrivateKeysDuringGeneration=false:
            // PUBLIC hides private key, PRIVATE returns private key.
            val swPub = genKeyCmd.execute(GenerateKeyArgs(providerId = softwareProvider.id, alias = "sw-pub-1", alg = SignatureAlgorithm.ML_DSA_44, keyVisibility = KeyVisibility.PUBLIC))
            assertTrue(swPub.isOk)
            assertNull(swPub.value.keyPair?.jose?.privateJwk)

            val swPriv = genKeyCmd.execute(GenerateKeyArgs(providerId = softwareProvider.id, alias = "sw-priv-1", alg = SignatureAlgorithm.ML_DSA_44, keyVisibility = KeyVisibility.PRIVATE))
            assertTrue(swPriv.isOk)
            assertNotNull(swPriv.value.keyPair?.jose?.privateJwk)
            assertNotNull(swPriv.value.keyPair?.cose?.privateCoseKey)

            val swKemPub = genKemCmd.execute(GenerateKemKeyArgs(providerId = softwareProvider.id, alias = "sw-kem-pub", algorithm = KemAlgorithm.ML_KEM_768, keyVisibility = KeyVisibility.PUBLIC))
            assertTrue(swKemPub.isOk)
            assertNull(swKemPub.value.managedKeyPair.jose.privateJwk)

            val swKemPriv = genKemCmd.execute(GenerateKemKeyArgs(providerId = softwareProvider.id, alias = "sw-kem-priv", algorithm = KemAlgorithm.ML_KEM_768, keyVisibility = KeyVisibility.PRIVATE))
            assertTrue(swKemPriv.isOk)
            assertNotNull(swKemPriv.value.managedKeyPair.jose.privateJwk)

            val swCompPub = genCompCmd.execute(GenerateCompositeKeyArgs(providerId = softwareProvider.id, alias = "sw-comp-pub", algorithm = CompositeSignatureAlgorithm.ML_DSA_44_ED25519, keyVisibility = KeyVisibility.PUBLIC))
            assertTrue(swCompPub.isOk)
            assertNull(swCompPub.value.privateKeyBytes)

            val swCompPriv = genCompCmd.execute(GenerateCompositeKeyArgs(providerId = softwareProvider.id, alias = "sw-comp-priv", algorithm = CompositeSignatureAlgorithm.ML_DSA_44_ED25519, keyVisibility = KeyVisibility.PRIVATE))
            assertTrue(swCompPriv.isOk)
            assertNotNull(swCompPriv.value.privateKeyBytes)

            // Non-software HSM MUST refuse KeyVisibility.PRIVATE on all generation paths.
            val hsmPrivKey = genKeyCmd.execute(GenerateKeyArgs(providerId = hsmProvider.id, alias = "hsm-priv-1", alg = SignatureAlgorithm.ECDSA_SHA256, keyVisibility = KeyVisibility.PRIVATE))
            assertTrue(hsmPrivKey.isErr, "HSM must reject keyVisibility=PRIVATE on generateKey")

            val hsmPrivKem = genKemCmd.execute(GenerateKemKeyArgs(providerId = hsmProvider.id, alias = "hsm-kem-priv", algorithm = KemAlgorithm.ML_KEM_768, keyVisibility = KeyVisibility.PRIVATE))
            assertTrue(hsmPrivKem.isErr, "HSM must reject keyVisibility=PRIVATE on generateKemKey")

            val hsmPrivComp = genCompCmd.execute(GenerateCompositeKeyArgs(providerId = hsmProvider.id, alias = "hsm-comp-priv", algorithm = CompositeSignatureAlgorithm.ML_DSA_44_ED25519, keyVisibility = KeyVisibility.PRIVATE))
            assertTrue(hsmPrivComp.isErr, "HSM must reject keyVisibility=PRIVATE on generateCompositeKey")
        }
}
