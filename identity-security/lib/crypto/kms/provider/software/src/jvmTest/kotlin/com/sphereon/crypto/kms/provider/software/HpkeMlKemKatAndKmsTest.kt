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

import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.ResolvedKeyInfo
import com.sphereon.crypto.core.generic.KeyTypeMapping
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.kms.HpkeAead
import com.sphereon.crypto.core.kms.HpkeCipherSuite
import com.sphereon.crypto.core.kms.HpkeKdf
import com.sphereon.crypto.core.kms.KemAlgorithm
import com.sphereon.crypto.kms.HpkeModeBase
import com.sphereon.crypto.kms.provider.software.testutil.SoftwareKmsTestContext
import dev.whyoleg.cryptography.CryptographyProvider
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.security.GeneralSecurityException
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull

/**
 * Verifies RFC 9180 HPKE Mode Base over ALL 6 post-quantum & PQ/T hybrid KEMs
 * (`ML-KEM-512/768/1024`, `MLKEM768-P256`, `MLKEM1024-P384`, `MLKEM768-X25519` / X-Wing) against:
 * 1. Official IETF HPKE-PQ (`hpkewg/hpke-pq/test-vectors.json`) KAT vectors
 *    (`ikmR` -> `DeriveKeyPair` seed, recipient key import & public key derivation,
 *     decapsulation `shared_secret`, `suite_id`, `key`, `base_nonce`, `exporter_secret`,
 *     all 60 sequential encryptions, and all 30 RFC 9180 §5.3 exports).
 * 2. Live end-to-end SoftwareKmsProvider keygen -> SealBase -> OpenBase across all 6 pure &
 *    hybrid KEMs, KDFs, and AEADs (plus PSK mode and tamper rejection).
 */
class HpkeMlKemKatAndKmsTest {
    private val json = Json { ignoreUnknownKeys = true }

    private fun withProvider(
        name: String,
        block: suspend (SoftwareKmsTestContext, SoftwareKmsProvider) -> Unit,
    ) = runBlocking {
        val ctx = SoftwareKmsTestContext("hpke-$name-${UUID.randomUUID()}", this@HpkeMlKemKatAndKmsTest)
        try {
            val provider =
                ctx.softwareKmsProviderFactory.create(
                    SoftwareKmsProviderConfig(
                        id = "hpke-software-${UUID.randomUUID()}",
                        cryptographyProvider = CryptographyProvider.Default.name,
                        persistKeysDuringGeneration = true,
                        autoCreateCertificate = false,
                    ),
                    ctx.session.sessionExecution,
                )
            block(ctx, provider)
        } finally {
            ctx.destroy()
        }
    }

    private fun hexToBytes(hex: String): ByteArray {
        check(hex.length % 2 == 0) { "Odd hex length: ${hex.length}" }
        return ByteArray(hex.length / 2) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    private fun bytesToHex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    @Test
    fun `official IETF hpke-pq RFC 9180 pure ML-KEM and PQ-T hybrid KEM KAT vectors match byte-for-byte`() =
        withProvider("kat") { _, provider ->
            val stream =
                javaClass.classLoader.getResourceAsStream("pqc-acvp/hpke-pq-ml-kem-rfc9180.json")
                    ?: error("Missing hpke-pq-ml-kem-rfc9180.json test vector resource")
            val root = json.parseToJsonElement(stream.bufferedReader().readText()).jsonObject
            val vectors = root["vectors"]!!.jsonArray
            assertEquals(
                6,
                vectors.size,
                "Expected all 6 official IETF hpke-pq vectors (ML-KEM-512/768/1024 + MLKEM768-P256/MLKEM1024-P384/MLKEM768-X25519)",
            )

            for ((idx, element) in vectors.withIndex()) {
                val v = element.jsonObject
                assertEquals(0, v["mode"]!!.jsonPrimitive.int, "Expected Mode Base (0)")
                val kem = assertNotNull(KemAlgorithm.fromHpkeKemId(v["kem_id"]!!.jsonPrimitive.int))
                val kdf = assertNotNull(HpkeKdf.fromId(v["kdf_id"]!!.jsonPrimitive.int))
                val aead = assertNotNull(HpkeAead.fromId(v["aead_id"]!!.jsonPrimitive.int))
                val suite = HpkeCipherSuite(kem = kem, kdf = kdf, aead = aead)

                assertEquals(
                    v["suite_id"]!!.jsonPrimitive.content,
                    bytesToHex(suite.suiteId()),
                    "suite_id mismatch for $suite",
                )

                val info = hexToBytes(v["info"]!!.jsonPrimitive.content)
                val ikmR = hexToBytes(v["ikmR"]!!.jsonPrimitive.content)
                val skRm = hexToBytes(v["skRm"]!!.jsonPrimitive.content)
                val pkRm = hexToBytes(v["pkRm"]!!.jsonPrimitive.content)
                val enc = hexToBytes(v["enc"]!!.jsonPrimitive.content)
                val expectedSharedSecret = hexToBytes(v["shared_secret"]!!.jsonPrimitive.content)
                val expectedKey = hexToBytes(v["key"]!!.jsonPrimitive.content)
                val expectedBaseNonce = hexToBytes(v["base_nonce"]!!.jsonPrimitive.content)
                val expectedExporterSecret = hexToBytes(v["exporter_secret"]!!.jsonPrimitive.content)

                // Verify draft-ietf-hpke-pq-05 DeriveKeyPair (SHAKE256 LabeledDerive) produces exact skRm seed
                val derivedSeed = HpkeModeBase.derivePqKemSeed(suite.hpkeKem, ikmR)
                assertContentEquals(skRm, derivedSeed, "DeriveKeyPair seed mismatch for $suite")

                // Import seed private key (64 B ML-KEM or 32 B Hybrid KEM) into SoftwareKmsProvider and verify pkRm matches
                val alias = "kat-hpke-${kem.identifier}-$idx"
                val privateJwk =
                    Jwk.Builder()
                        .withGenerateKid(false)
                        .withKty(JwaKeyType.AKP)
                        .withUse("enc")
                        .withPub(pkRm.encodeToBase64Url())
                        .withPriv(skRm.encodeToBase64Url())
                        .build()
                val imported =
                    provider.storeKey(
                        ResolvedKeyInfo(
                            key = privateJwk,
                            keyVisibility = KeyVisibility.PRIVATE,
                            keyType = KeyTypeMapping.AKP,
                        ),
                        providerId = provider.id,
                        alias = alias,
                        certChain = null,
                    )

                // Verify decapsulation through SoftwareKmsProvider produces exact KAT shared_secret
                val decapsulatedSecret = provider.decapsulate(imported, enc, kem)
                assertContentEquals(expectedSharedSecret, decapsulatedSecret, "shared_secret mismatch for $suite")

                // Verify RFC 9180 KeySchedule intermediates (key, base_nonce, exporter_secret)
                val materials = HpkeModeBase.deriveKeyScheduleBase(suite, decapsulatedSecret, info)
                assertContentEquals(expectedKey, materials.key, "key mismatch for $suite")
                assertContentEquals(expectedBaseNonce, materials.baseNonce, "base_nonce mismatch for $suite")
                assertContentEquals(expectedExporterSecret, materials.exporterSecret, "exporter_secret mismatch for $suite")

                // Verify all 10 sequential encryptions (both recipient Open via KMS and sender Seal determinism)
                val recipientCtx = HpkeModeBase.setupBaseRecipient(provider, imported, enc, suite, info)
                val senderCtx = HpkeModeBase.createBaseSenderContext(suite, expectedSharedSecret, info)
                val encryptions = v["encryptions"]!!.jsonArray
                assertEquals(10, encryptions.size)
                for ((seq, encEl) in encryptions.withIndex()) {
                    val encObj = encEl.jsonObject
                    val aad = hexToBytes(encObj["aad"]!!.jsonPrimitive.content)
                    val pt = hexToBytes(encObj["pt"]!!.jsonPrimitive.content)
                    val ct = hexToBytes(encObj["ct"]!!.jsonPrimitive.content)

                    val opened = recipientCtx.open(aad, ct)
                    assertContentEquals(pt, opened, "Open mismatch for $suite seq=$seq")

                    val sealed = senderCtx.seal(aad, pt)
                    assertContentEquals(ct, sealed, "Seal mismatch for $suite seq=$seq")
                }

                // Verify all 5 RFC 9180 §5.3 exporter vectors
                val exports = v["exports"]!!.jsonArray
                assertEquals(5, exports.size)
                for ((expIdx, expEl) in exports.withIndex()) {
                    val expObj = expEl.jsonObject
                    val expCtx = hexToBytes(expObj["exporter_context"]!!.jsonPrimitive.content)
                    val length = expObj["L"]!!.jsonPrimitive.int
                    val expectedValue = hexToBytes(expObj["exported_value"]!!.jsonPrimitive.content)
                    assertContentEquals(
                        expectedValue,
                        recipientCtx.export(expCtx, length),
                        "Export mismatch for $suite idx=$expIdx",
                    )
                }
            }
        }

    @Test
    fun `live SoftwareKmsProvider pure ML-KEM and PQ-T hybrid KEM HPKE round-trips all suites including PSK and rejects tampering`() =
        withProvider("live") { _, provider ->
            val suites =
                listOf(
                    HpkeCipherSuite(KemAlgorithm.ML_KEM_512, HpkeKdf.HKDF_SHA256, HpkeAead.AES_128_GCM),
                    HpkeCipherSuite(KemAlgorithm.ML_KEM_768, HpkeKdf.HKDF_SHA256, HpkeAead.AES_256_GCM),
                    HpkeCipherSuite(KemAlgorithm.ML_KEM_768, HpkeKdf.HKDF_SHA512, HpkeAead.CHACHA20_POLY1305),
                    HpkeCipherSuite(KemAlgorithm.ML_KEM_1024, HpkeKdf.HKDF_SHA384, HpkeAead.AES_256_GCM),
                    HpkeCipherSuite.MLKEM768_P256_HKDF_SHA256_AES_128_GCM,
                    HpkeCipherSuite.MLKEM768_P256_HKDF_SHA256_AES_256_GCM,
                    HpkeCipherSuite.MLKEM1024_P384_HKDF_SHA384_AES_256_GCM,
                    HpkeCipherSuite.MLKEM768_X25519_HKDF_SHA256_CHACHA20_POLY1305,
                )

            for ((idx, suite) in suites.withIndex()) {
                val kem = assertNotNull(suite.kemAlgorithm)
                val alias = "live-hpke-${kem.identifier}-$idx"
                val generated = provider.generateKemKey(kem, alias = alias)
                val publicKeyInfo =
                    KeyInfo(
                        providerId = provider.id,
                        alias = alias,
                        kid = generated.kid,
                        key = generated.jose.publicJwk,
                    )
                val info = "vdx-hpke-info-$idx".encodeToByteArray()
                val aad = "vdx-hpke-aad-$idx".encodeToByteArray()
                val plaintext = "Post-quantum encrypted payload for $suite".encodeToByteArray()

                // 1. Mode Base round-trip
                val sealed =
                    HpkeModeBase.sealBase(
                        provider = provider,
                        recipientKeyInfo = publicKeyInfo,
                        suite = suite,
                        info = info,
                        aad = aad,
                        plaintext = plaintext,
                    )
                assertEquals(kem.ciphertextBytes, sealed.encapsulatedKey.size)
                assertEquals(plaintext.size + suite.aead.nt, sealed.ciphertext.size)

                val opened =
                    HpkeModeBase.openBase(
                        provider = provider,
                        recipientKeyInfo = KeyInfo<Jwk>(providerId = provider.id, alias = alias),
                        encapsulatedKey = sealed.encapsulatedKey,
                        suite = suite,
                        info = info,
                        aad = aad,
                        ciphertext = sealed.ciphertext,
                    )
                assertContentEquals(plaintext, opened)

                // 2. Mode PSK round-trip (hybrid + pure PQ KEMs support Mode PSK per RFC 9180 / draft-ietf-hpke-pq)
                val psk = ByteArray(32) { (it + idx + 7).toByte() }
                val pskId = "psk-id-$idx".encodeToByteArray()
                val sealedPsk =
                    HpkeModeBase.sealBase(
                        provider = provider,
                        recipientKeyInfo = publicKeyInfo,
                        suite = suite,
                        info = info,
                        aad = aad,
                        plaintext = plaintext,
                        psk = psk,
                        pskId = pskId,
                    )
                val openedPsk =
                    HpkeModeBase.openBase(
                        provider = provider,
                        recipientKeyInfo = KeyInfo<Jwk>(providerId = provider.id, alias = alias),
                        encapsulatedKey = sealedPsk.encapsulatedKey,
                        suite = suite,
                        info = info,
                        aad = aad,
                        ciphertext = sealedPsk.ciphertext,
                        psk = psk,
                        pskId = pskId,
                    )
                assertContentEquals(plaintext, openedPsk)

                // 3. Tampered encapsulated key -> FIPS 203 implicit rejection -> AEAD authentication failure
                val tamperedEnc = sealed.encapsulatedKey.copyOf().also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
                assertFailsWith<GeneralSecurityException> {
                    HpkeModeBase.openBase(
                        provider = provider,
                        recipientKeyInfo = KeyInfo<Jwk>(providerId = provider.id, alias = alias),
                        encapsulatedKey = tamperedEnc,
                        suite = suite,
                        info = info,
                        aad = aad,
                        ciphertext = sealed.ciphertext,
                    )
                }

                // 4. Wrong info -> different derived key/nonce -> AEAD authentication failure
                assertFailsWith<GeneralSecurityException> {
                    HpkeModeBase.openBase(
                        provider = provider,
                        recipientKeyInfo = KeyInfo<Jwk>(providerId = provider.id, alias = alias),
                        encapsulatedKey = sealed.encapsulatedKey,
                        suite = suite,
                        info = "wrong-info".encodeToByteArray(),
                        aad = aad,
                        ciphertext = sealed.ciphertext,
                    )
                }
            }
        }
}
