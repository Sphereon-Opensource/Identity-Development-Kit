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

import com.sphereon.crypto.core.KeyInfoType
import com.sphereon.crypto.core.kms.EncryptionService
import com.sphereon.crypto.core.kms.HpkeAead
import com.sphereon.crypto.core.kms.HpkeBaseContext
import com.sphereon.crypto.core.kms.HpkeCipherSuite
import com.sphereon.crypto.core.kms.HpkeKem
import com.sphereon.crypto.core.kms.HpkeMode
import com.sphereon.crypto.core.kms.HpkeSealResult
import com.sphereon.crypto.core.kms.HpkeSenderSetupResult

/**
 * Intermediate RFC 9180 §5.1 KeySchedule outputs exposed for deterministic KAT verification.
 */
data class HpkeKeyScheduleMaterials(
    val suite: HpkeCipherSuite,
    val mode: HpkeMode = HpkeMode.BASE,
    val key: ByteArray,
    val baseNonce: ByteArray,
    val exporterSecret: ByteArray,
)

/**
 * Raw RFC 9180 §7.1 wire-encoded key pair for DHKEM operations (`SerializePublicKey` / `SerializePrivateKey`).
 */
data class HpkeRawKeyPair(
    val publicKeyBytes: ByteArray,
    val privateKeyBytes: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false
        other as HpkeRawKeyPair
        return publicKeyBytes.contentEquals(other.publicKeyBytes) &&
            privateKeyBytes.contentEquals(other.privateKeyBytes)
    }

    override fun hashCode(): Int = 31 * publicKeyBytes.contentHashCode() + privateKeyBytes.contentHashCode()
}

/**
 * Full RFC 9180 & `draft-ietf-hpke-pq-05` HPKE engine supporting:
 * - All 4 RFC 9180 modes: [HpkeMode.BASE], [HpkeMode.PSK], [HpkeMode.AUTH] (DHKEM), [HpkeMode.AUTH_PSK] (DHKEM)
 * - All 11 KEMs: 5 classical DHKEMs (`0x0010`..`0x0021`), 3 pure ML-KEMs (`0x0040`..`0x0042`),
 *   and 3 PQ/T Hybrid KEMs (`0x0050`, `0x0051`, `0x647A`)
 * - All 4 AEADs: `AES-128-GCM`, `AES-256-GCM`, `ChaCha20Poly1305`, and `EXPORT_ONLY` (`0xFFFF`)
 *
 * Supported across all Kotlin Multiplatform targets (JVM via JCA/Bouncy Castle; JS, WasmJs,
 * Apple Native, and Linux Native via [com.sphereon.crypto.pqc.PureKotlinHpkeEngine]).
 */
object HpkeModeBase {
    const val MODE_BASE: Byte = 0x00
    const val MODE_PSK: Byte = 0x01
    const val MODE_AUTH: Byte = 0x02
    const val MODE_AUTH_PSK: Byte = 0x03

    /**
     * Establishes an RFC 9180 §5.1.1 Mode Base or Mode PSK sender context for a PQC/Hybrid KEM
     * by calling [EncryptionService.encapsulate] on [provider] and running `KeySchedule`.
     */
    suspend fun setupBaseSender(
        provider: EncryptionService,
        recipientKeyInfo: KeyInfoType<*>,
        suite: HpkeCipherSuite,
        info: ByteArray = ByteArray(0),
        psk: ByteArray? = null,
        pskId: ByteArray? = null,
    ): HpkeSenderSetupResult {
        val kemAlg =
            requireNotNull(suite.kemAlgorithm) {
                "KMS provider KEM setup requires a PQC or hybrid KEM suite, got ${suite.hpkeKem.identifier}"
            }
        val mode = resolveMode(suite.hpkeKem, psk, pskId, authPresent = false)
        val encap = provider.encapsulate(recipientKeyInfo, kemAlg)
        val context = createSenderContext(suite, mode, encap.sharedSecret, info, psk, pskId)
        return HpkeSenderSetupResult(
            encapsulatedKey = encap.ciphertext,
            context = context,
        )
    }

    /**
     * Establishes an RFC 9180 §5.1.1 Mode Base or Mode PSK recipient context for a PQC/Hybrid KEM
     * by calling [EncryptionService.decapsulate] on [provider] and running `KeySchedule`.
     */
    suspend fun setupBaseRecipient(
        provider: EncryptionService,
        recipientKeyInfo: KeyInfoType<*>,
        encapsulatedKey: ByteArray,
        suite: HpkeCipherSuite,
        info: ByteArray = ByteArray(0),
        psk: ByteArray? = null,
        pskId: ByteArray? = null,
    ): HpkeBaseContext {
        val kemAlg =
            requireNotNull(suite.kemAlgorithm) {
                "KMS provider KEM setup requires a PQC or hybrid KEM suite, got ${suite.hpkeKem.identifier}"
            }
        val mode = resolveMode(suite.hpkeKem, psk, pskId, authPresent = false)
        val sharedSecret = provider.decapsulate(recipientKeyInfo, encapsulatedKey, kemAlg)
        return createRecipientContext(suite, mode, sharedSecret, info, psk, pskId)
    }

    /**
     * RFC 9180 §6.1 single-shot encryption (`SealBase` / `SealPSK`) for a PQC/Hybrid KEM backed by KMS.
     */
    suspend fun sealBase(
        provider: EncryptionService,
        recipientKeyInfo: KeyInfoType<*>,
        suite: HpkeCipherSuite,
        info: ByteArray = ByteArray(0),
        aad: ByteArray = ByteArray(0),
        plaintext: ByteArray,
        psk: ByteArray? = null,
        pskId: ByteArray? = null,
    ): HpkeSealResult {
        require(suite.aead != HpkeAead.EXPORT_ONLY) {
            "sealBase cannot be used with HpkeAead.EXPORT_ONLY (0xFFFF)"
        }
        val setup = setupBaseSender(provider, recipientKeyInfo, suite, info, psk, pskId)
        val ciphertext = setup.context.seal(aad, plaintext)
        return HpkeSealResult(
            encapsulatedKey = setup.encapsulatedKey,
            ciphertext = ciphertext,
        )
    }

    /**
     * RFC 9180 §6.1 single-shot decryption (`OpenBase` / `OpenPSK`) for a PQC/Hybrid KEM backed by KMS.
     */
    suspend fun openBase(
        provider: EncryptionService,
        recipientKeyInfo: KeyInfoType<*>,
        encapsulatedKey: ByteArray,
        suite: HpkeCipherSuite,
        info: ByteArray = ByteArray(0),
        aad: ByteArray = ByteArray(0),
        ciphertext: ByteArray,
        psk: ByteArray? = null,
        pskId: ByteArray? = null,
    ): ByteArray {
        require(suite.aead != HpkeAead.EXPORT_ONLY) {
            "openBase cannot be used with HpkeAead.EXPORT_ONLY (0xFFFF)"
        }
        val context = setupBaseRecipient(provider, recipientKeyInfo, encapsulatedKey, suite, info, psk, pskId)
        return context.open(aad, ciphertext)
    }

    /**
     * Establishes a classical DHKEM (`0x0010`..`0x0021`) sender context across all 4 RFC 9180 modes
     * (`BASE`, `PSK`, `AUTH`, `AUTH_PSK`).
     */
    fun setupDhKemSender(
        suite: HpkeCipherSuite,
        recipientPublicKeyBytes: ByteArray,
        info: ByteArray = ByteArray(0),
        psk: ByteArray? = null,
        pskId: ByteArray? = null,
        senderAuthPrivateKeyBytes: ByteArray? = null,
    ): HpkeSenderSetupResult {
        require(suite.hpkeKem.isDhKem) { "setupDhKemSender requires a DHKEM suite, got ${suite.hpkeKem.identifier}" }
        val mode = resolveMode(suite.hpkeKem, psk, pskId, authPresent = senderAuthPrivateKeyBytes != null)
        val (enc, sharedSecret) =
            platformDhKemEncap(
                kem = suite.hpkeKem,
                recipientPublicKeyBytes = recipientPublicKeyBytes,
                ephemeralPrivateKeyBytes = null,
                senderAuthPrivateKeyBytes = senderAuthPrivateKeyBytes,
            )
        val context = createSenderContext(suite, mode, sharedSecret, info, psk, pskId)
        return HpkeSenderSetupResult(encapsulatedKey = enc, context = context)
    }

    /**
     * Establishes a classical DHKEM (`0x0010`..`0x0021`) recipient context across all 4 RFC 9180 modes
     * (`BASE`, `PSK`, `AUTH`, `AUTH_PSK`).
     */
    fun setupDhKemRecipient(
        suite: HpkeCipherSuite,
        recipientPrivateKeyBytes: ByteArray,
        encapsulatedKey: ByteArray,
        info: ByteArray = ByteArray(0),
        psk: ByteArray? = null,
        pskId: ByteArray? = null,
        senderAuthPublicKeyBytes: ByteArray? = null,
    ): HpkeBaseContext {
        require(suite.hpkeKem.isDhKem) { "setupDhKemRecipient requires a DHKEM suite, got ${suite.hpkeKem.identifier}" }
        val mode = resolveMode(suite.hpkeKem, psk, pskId, authPresent = senderAuthPublicKeyBytes != null)
        val sharedSecret =
            platformDhKemDecap(
                kem = suite.hpkeKem,
                recipientPrivateKeyBytes = recipientPrivateKeyBytes,
                encapsulatedKey = encapsulatedKey,
                senderAuthPublicKeyBytes = senderAuthPublicKeyBytes,
            )
        return createRecipientContext(suite, mode, sharedSecret, info, psk, pskId)
    }

    /**
     * Single-shot classical DHKEM seal across `BASE`, `PSK`, `AUTH`, and `AUTH_PSK`.
     */
    fun sealDhKem(
        suite: HpkeCipherSuite,
        recipientPublicKeyBytes: ByteArray,
        info: ByteArray = ByteArray(0),
        aad: ByteArray = ByteArray(0),
        plaintext: ByteArray,
        psk: ByteArray? = null,
        pskId: ByteArray? = null,
        senderAuthPrivateKeyBytes: ByteArray? = null,
    ): HpkeSealResult {
        require(suite.aead != HpkeAead.EXPORT_ONLY) {
            "sealDhKem cannot be used with HpkeAead.EXPORT_ONLY (0xFFFF)"
        }
        val setup = setupDhKemSender(suite, recipientPublicKeyBytes, info, psk, pskId, senderAuthPrivateKeyBytes)
        return HpkeSealResult(
            encapsulatedKey = setup.encapsulatedKey,
            ciphertext = setup.context.seal(aad, plaintext),
        )
    }

    /**
     * Single-shot classical DHKEM open across `BASE`, `PSK`, `AUTH`, and `AUTH_PSK`.
     */
    fun openDhKem(
        suite: HpkeCipherSuite,
        recipientPrivateKeyBytes: ByteArray,
        encapsulatedKey: ByteArray,
        info: ByteArray = ByteArray(0),
        aad: ByteArray = ByteArray(0),
        ciphertext: ByteArray,
        psk: ByteArray? = null,
        pskId: ByteArray? = null,
        senderAuthPublicKeyBytes: ByteArray? = null,
    ): ByteArray {
        require(suite.aead != HpkeAead.EXPORT_ONLY) {
            "openDhKem cannot be used with HpkeAead.EXPORT_ONLY (0xFFFF)"
        }
        val context =
            setupDhKemRecipient(
                suite = suite,
                recipientPrivateKeyBytes = recipientPrivateKeyBytes,
                encapsulatedKey = encapsulatedKey,
                info = info,
                psk = psk,
                pskId = pskId,
                senderAuthPublicKeyBytes = senderAuthPublicKeyBytes,
            )
        return context.open(aad, ciphertext)
    }

    /** Generates a fresh RFC 9180 §7.1 raw DHKEM key pair (`P-256`, `P-384`, `P-521`, `X25519`, or `X448`). */
    fun generateDhKemKeyPair(kem: HpkeKem): HpkeRawKeyPair = platformGenerateDhKemKeyPair(kem)

    /** Deterministically derives a DHKEM key pair per RFC 9180 §7.1.3 `DeriveKeyPair(ikm)`. */
    fun deriveDhKemKeyPair(
        kem: HpkeKem,
        ikm: ByteArray,
    ): HpkeRawKeyPair = platformDeriveDhKemKeyPair(kem, ikm)

    /** Deterministic DHKEM `Encap` / `AuthEncap` for RFC 9180 Appendix A KAT verification. */
    fun dhKemEncapDerand(
        kem: HpkeKem,
        recipientPublicKeyBytes: ByteArray,
        ephemeralPrivateKeyBytes: ByteArray,
        senderAuthPrivateKeyBytes: ByteArray? = null,
    ): Pair<ByteArray, ByteArray> =
        platformDhKemEncap(kem, recipientPublicKeyBytes, ephemeralPrivateKeyBytes, senderAuthPrivateKeyBytes)

    /** DHKEM `Decap` / `AuthDecap` per RFC 9180 §4.1. */
    fun dhKemDecap(
        kem: HpkeKem,
        recipientPrivateKeyBytes: ByteArray,
        encapsulatedKey: ByteArray,
        senderAuthPublicKeyBytes: ByteArray? = null,
    ): ByteArray = platformDhKemDecap(kem, recipientPrivateKeyBytes, encapsulatedKey, senderAuthPublicKeyBytes)

    /**
     * Derives the raw KEM seed (64 bytes for ML-KEM, 32 bytes for PQ/T Hybrid KEMs) from `ikm`
     * per `draft-ietf-hpke-pq-05` `DeriveKeyPair` (`LabeledDerive` with `SHAKE256`).
     */
    fun derivePqKemSeed(
        kem: HpkeKem,
        ikm: ByteArray,
    ): ByteArray = platformDerivePqKemSeed(kem, ikm)

    fun deriveKeyScheduleBase(
        suite: HpkeCipherSuite,
        sharedSecret: ByteArray,
        info: ByteArray,
    ): HpkeKeyScheduleMaterials =
        platformDeriveKeySchedule(suite, HpkeMode.BASE, sharedSecret, info, psk = null, pskId = null)

    fun deriveKeySchedule(
        suite: HpkeCipherSuite,
        mode: HpkeMode,
        sharedSecret: ByteArray,
        info: ByteArray,
        psk: ByteArray? = null,
        pskId: ByteArray? = null,
    ): HpkeKeyScheduleMaterials = platformDeriveKeySchedule(suite, mode, sharedSecret, info, psk, pskId)

    fun createBaseSenderContext(
        suite: HpkeCipherSuite,
        sharedSecret: ByteArray,
        info: ByteArray = ByteArray(0),
    ): HpkeBaseContext =
        platformCreateContext(suite, HpkeMode.BASE, sharedSecret, info, psk = null, pskId = null, isSender = true)

    fun createBaseRecipientContext(
        suite: HpkeCipherSuite,
        sharedSecret: ByteArray,
        info: ByteArray = ByteArray(0),
    ): HpkeBaseContext =
        platformCreateContext(suite, HpkeMode.BASE, sharedSecret, info, psk = null, pskId = null, isSender = false)

    fun createSenderContext(
        suite: HpkeCipherSuite,
        mode: HpkeMode,
        sharedSecret: ByteArray,
        info: ByteArray = ByteArray(0),
        psk: ByteArray? = null,
        pskId: ByteArray? = null,
    ): HpkeBaseContext = platformCreateContext(suite, mode, sharedSecret, info, psk, pskId, isSender = true)

    fun createRecipientContext(
        suite: HpkeCipherSuite,
        mode: HpkeMode,
        sharedSecret: ByteArray,
        info: ByteArray = ByteArray(0),
        psk: ByteArray? = null,
        pskId: ByteArray? = null,
    ): HpkeBaseContext = platformCreateContext(suite, mode, sharedSecret, info, psk, pskId, isSender = false)

    internal fun resolveMode(
        kem: HpkeKem,
        psk: ByteArray?,
        pskId: ByteArray?,
        authPresent: Boolean,
    ): HpkeMode {
        require((psk == null) == (pskId == null)) {
            "Both psk and pskId must be provided together (or both omitted)"
        }
        if (psk != null && pskId != null) {
            require(psk.isNotEmpty() && pskId.isNotEmpty()) {
                "RFC 9180 §5.1 requires non-empty psk and pskId when using PSK modes"
            }
        }
        if (authPresent) {
            require(kem.supportsAuth) {
                "RFC 9180 Auth/AuthPSK mode is not supported for KEM ${kem.identifier}"
            }
            return if (psk != null) HpkeMode.AUTH_PSK else HpkeMode.AUTH
        }
        return if (psk != null) HpkeMode.PSK else HpkeMode.BASE
    }
}

internal expect fun platformDeriveKeySchedule(
    suite: HpkeCipherSuite,
    mode: HpkeMode,
    sharedSecret: ByteArray,
    info: ByteArray,
    psk: ByteArray?,
    pskId: ByteArray?,
): HpkeKeyScheduleMaterials

internal expect fun platformCreateContext(
    suite: HpkeCipherSuite,
    mode: HpkeMode,
    sharedSecret: ByteArray,
    info: ByteArray,
    psk: ByteArray?,
    pskId: ByteArray?,
    isSender: Boolean,
): HpkeBaseContext

internal expect fun platformGenerateDhKemKeyPair(kem: HpkeKem): HpkeRawKeyPair

internal expect fun platformDeriveDhKemKeyPair(
    kem: HpkeKem,
    ikm: ByteArray,
): HpkeRawKeyPair

internal expect fun platformDhKemEncap(
    kem: HpkeKem,
    recipientPublicKeyBytes: ByteArray,
    ephemeralPrivateKeyBytes: ByteArray?,
    senderAuthPrivateKeyBytes: ByteArray?,
): Pair<ByteArray, ByteArray>

internal expect fun platformDhKemDecap(
    kem: HpkeKem,
    recipientPrivateKeyBytes: ByteArray,
    encapsulatedKey: ByteArray,
    senderAuthPublicKeyBytes: ByteArray?,
): ByteArray

internal expect fun platformDerivePqKemSeed(
    kem: HpkeKem,
    ikm: ByteArray,
): ByteArray
