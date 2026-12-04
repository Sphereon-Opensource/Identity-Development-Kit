/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.core.kms

import com.sphereon.core.compat.JsExportCompat
import com.sphereon.crypto.core.agility.AlgorithmCatalog
import com.sphereon.crypto.core.agility.AlgorithmDescriptor
import kotlinx.serialization.Serializable
import kotlin.experimental.ExperimentalObjCName
import kotlin.js.JsName
import kotlin.js.JsStatic
import kotlin.jvm.JvmStatic
import kotlin.native.ObjCName

/**
 * RFC 9180 Table 1 HPKE Modes.
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("HpkeMode", exact = true)
@JsExportCompat
@Serializable
enum class HpkeMode(
    val value: Byte,
) {
    BASE(0x00),
    PSK(0x01),
    AUTH(0x02),
    AUTH_PSK(0x03),
}

/**
 * RFC 9180 Table 2 & `draft-ietf-hpke-pq-05` HPKE KEM Identifiers.
 *
 * Covers full Multipaz & ISO/IEC TS 18013-7 Annex C parity:
 * - Classical DHKEMs (`0x0010`..`0x0021`, supporting Auth/AuthPSK modes)
 * - Pure ML-KEM (`0x0040`..`0x0042`, FIPS 203)
 * - PQ/Traditional Hybrid KEMs (`0x0050`, `0x0051`, `0x647A`)
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("HpkeKem", exact = true)
@JsExportCompat
@Serializable
enum class HpkeKem(
    val id: Int,
    val identifier: String,
    val kemAlgorithm: KemAlgorithm?,
    val nSecret: Int,
    val nEnc: Int,
    val nPk: Int,
    val nSk: Int,
    val supportsAuth: Boolean,
    val catalogAlgorithmId: String,
) {
    DHKEM_P256_HKDF_SHA256(
        id = 0x0010,
        identifier = "DHKEM(P-256, HKDF-SHA256)",
        kemAlgorithm = null,
        nSecret = 32,
        nEnc = 65,
        nPk = 65,
        nSk = 32,
        supportsAuth = true,
        catalogAlgorithmId = "ECDH-ES",
    ),
    DHKEM_P384_HKDF_SHA384(
        id = 0x0011,
        identifier = "DHKEM(P-384, HKDF-SHA384)",
        kemAlgorithm = null,
        nSecret = 48,
        nEnc = 97,
        nPk = 97,
        nSk = 48,
        supportsAuth = true,
        catalogAlgorithmId = "ECDH-ES",
    ),
    DHKEM_P521_HKDF_SHA512(
        id = 0x0012,
        identifier = "DHKEM(P-521, HKDF-SHA512)",
        kemAlgorithm = null,
        nSecret = 64,
        nEnc = 133,
        nPk = 133,
        nSk = 66,
        supportsAuth = true,
        catalogAlgorithmId = "ECDH-ES",
    ),
    DHKEM_X25519_HKDF_SHA256(
        id = 0x0020,
        identifier = "DHKEM(X25519, HKDF-SHA256)",
        kemAlgorithm = null,
        nSecret = 32,
        nEnc = 32,
        nPk = 32,
        nSk = 32,
        supportsAuth = true,
        catalogAlgorithmId = "X25519",
    ),
    DHKEM_X448_HKDF_SHA512(
        id = 0x0021,
        identifier = "DHKEM(X448, HKDF-SHA512)",
        kemAlgorithm = null,
        nSecret = 64,
        nEnc = 56,
        nPk = 56,
        nSk = 56,
        supportsAuth = true,
        catalogAlgorithmId = "X448",
    ),
    ML_KEM_512(
        id = 0x0040,
        identifier = "ML-KEM-512",
        kemAlgorithm = KemAlgorithm.ML_KEM_512,
        nSecret = 32,
        nEnc = 768,
        nPk = 800,
        nSk = 64,
        supportsAuth = false,
        catalogAlgorithmId = "ML-KEM-512",
    ),
    ML_KEM_768(
        id = 0x0041,
        identifier = "ML-KEM-768",
        kemAlgorithm = KemAlgorithm.ML_KEM_768,
        nSecret = 32,
        nEnc = 1088,
        nPk = 1184,
        nSk = 64,
        supportsAuth = false,
        catalogAlgorithmId = "ML-KEM-768",
    ),
    ML_KEM_1024(
        id = 0x0042,
        identifier = "ML-KEM-1024",
        kemAlgorithm = KemAlgorithm.ML_KEM_1024,
        nSecret = 32,
        nEnc = 1568,
        nPk = 1568,
        nSk = 64,
        supportsAuth = false,
        catalogAlgorithmId = "ML-KEM-1024",
    ),
    MLKEM768_P256(
        id = 0x0050,
        identifier = "MLKEM768-P256",
        kemAlgorithm = KemAlgorithm.MLKEM768_P256,
        nSecret = 32,
        nEnc = 1153,
        nPk = 1249,
        nSk = 32,
        supportsAuth = false,
        catalogAlgorithmId = "MLKEM768-P256",
    ),
    MLKEM1024_P384(
        id = 0x0051,
        identifier = "MLKEM1024-P384",
        kemAlgorithm = KemAlgorithm.MLKEM1024_P384,
        nSecret = 32,
        nEnc = 1665,
        nPk = 1665,
        nSk = 32,
        supportsAuth = false,
        catalogAlgorithmId = "MLKEM1024-P384",
    ),
    MLKEM768_X25519(
        id = 0x647A,
        identifier = "MLKEM768-X25519",
        kemAlgorithm = KemAlgorithm.MLKEM768_X25519,
        nSecret = 32,
        nEnc = 1120,
        nPk = 1216,
        nSk = 32,
        supportsAuth = false,
        catalogAlgorithmId = "MLKEM768-X25519",
    ),
    ;

    val isDhKem: Boolean
        get() = kemAlgorithm == null

    val descriptor: AlgorithmDescriptor?
        get() = AlgorithmCatalog.byId(catalogAlgorithmId)

    /** 5-byte RFC 9180 §4.1 KEM suite ID (`"KEM" || I2OSP(kem_id, 2)`). */
    fun kemSuiteId(): ByteArray =
        byteArrayOf(
            'K'.code.toByte(),
            'E'.code.toByte(),
            'M'.code.toByte(),
            ((id ushr 8) and 0xFF).toByte(),
            (id and 0xFF).toByte(),
        )

    override fun toString(): String = identifier

    companion object {
        @JsStatic
        @JvmStatic
        fun fromId(id: Int): HpkeKem? = entries.firstOrNull { it.id == id }

        @JsStatic
        @JvmStatic
        fun fromKemAlgorithm(algorithm: KemAlgorithm): HpkeKem =
            entries.first { it.kemAlgorithm == algorithm }
    }
}

/**
 * RFC 9180 §7.2 IANA HPKE KDF Identifiers.
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("HpkeKdf", exact = true)
@JsExportCompat
@Serializable
enum class HpkeKdf(
    val id: Int,
    val identifier: String,
    val nh: Int,
    val hashAlgorithmId: String,
) {
    HKDF_SHA256(
        id = 0x0001,
        identifier = "HKDF-SHA256",
        nh = 32,
        hashAlgorithmId = "SHA-256",
    ),
    HKDF_SHA384(
        id = 0x0002,
        identifier = "HKDF-SHA384",
        nh = 48,
        hashAlgorithmId = "SHA-384",
    ),
    HKDF_SHA512(
        id = 0x0003,
        identifier = "HKDF-SHA512",
        nh = 64,
        hashAlgorithmId = "SHA-512",
    ),
    ;

    override fun toString(): String = identifier

    companion object {
        @JsStatic
        @JvmStatic
        fun fromId(id: Int): HpkeKdf? = entries.firstOrNull { it.id == id }

        @JsStatic
        @JvmStatic
        fun fromIdentifier(identifier: String): HpkeKdf? =
            entries.firstOrNull {
                it.identifier.equals(identifier, ignoreCase = true) ||
                    it.name.equals(identifier, ignoreCase = true)
            }
    }
}

/**
 * RFC 9180 §7.3 IANA HPKE AEAD Identifiers, including `EXPORT_ONLY` (`0xFFFF`).
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("HpkeAead", exact = true)
@JsExportCompat
@Serializable
enum class HpkeAead(
    val id: Int,
    val identifier: String,
    val nk: Int,
    val nn: Int,
    val nt: Int,
    val catalogAlgorithmId: String?,
) {
    AES_128_GCM(
        id = 0x0001,
        identifier = "AES-128-GCM",
        nk = 16,
        nn = 12,
        nt = 16,
        catalogAlgorithmId = "A128GCM",
    ),
    AES_256_GCM(
        id = 0x0002,
        identifier = "AES-256-GCM",
        nk = 32,
        nn = 12,
        nt = 16,
        catalogAlgorithmId = "A256GCM",
    ),
    CHACHA20_POLY1305(
        id = 0x0003,
        identifier = "ChaCha20Poly1305",
        nk = 32,
        nn = 12,
        nt = 16,
        catalogAlgorithmId = "ChaCha20/Poly1305",
    ),
    EXPORT_ONLY(
        id = 0xFFFF,
        identifier = "Export-only",
        nk = 0,
        nn = 0,
        nt = 0,
        catalogAlgorithmId = null,
    ),
    ;

    val descriptor: AlgorithmDescriptor?
        get() = catalogAlgorithmId?.let { AlgorithmCatalog.byId(it) }

    override fun toString(): String = identifier

    companion object {
        @JsStatic
        @JvmStatic
        fun fromId(id: Int): HpkeAead? = entries.firstOrNull { it.id == id }

        @JsStatic
        @JvmStatic
        fun fromIdentifier(identifier: String): HpkeAead? =
            entries.firstOrNull {
                it.identifier.equals(identifier, ignoreCase = true) ||
                    (it.catalogAlgorithmId != null && it.catalogAlgorithmId.equals(identifier, ignoreCase = true)) ||
                    it.name.equals(identifier, ignoreCase = true)
            }
    }
}

/**
 * RFC 9180 HPKE ciphersuite combining an IANA-registered KEM, KDF, and AEAD.
 *
 * Uses the standard 10-byte `suite_id` (`"HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2)`)
 * from RFC 9180 §5.1.
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("HpkeCipherSuite", exact = true)
@JsExportCompat
@Serializable
data class HpkeCipherSuite(
    val hpkeKem: HpkeKem,
    val kdf: HpkeKdf = HpkeKdf.HKDF_SHA256,
    val aead: HpkeAead = HpkeAead.AES_256_GCM,
) {
    /**
     * Convenience constructor accepting a PQC/hybrid [KemAlgorithm].
     */
    @JsName("fromKemAlgorithm")
    constructor(
        kem: KemAlgorithm,
        kdf: HpkeKdf = HpkeKdf.HKDF_SHA256,
        aead: HpkeAead = HpkeAead.AES_256_GCM,
    ) : this(HpkeKem.fromKemAlgorithm(kem), kdf, aead)

    /** Non-null when this ciphersuite uses a PQC or PQ/T hybrid [KemAlgorithm]. */
    val kemAlgorithm: KemAlgorithm?
        get() = hpkeKem.kemAlgorithm

    /**
     * Exact 10-byte RFC 9180 §5.1 `suite_id` for this ciphersuite.
     */
    fun suiteId(): ByteArray =
        byteArrayOf(
            'H'.code.toByte(),
            'P'.code.toByte(),
            'K'.code.toByte(),
            'E'.code.toByte(),
            ((hpkeKem.id ushr 8) and 0xFF).toByte(),
            (hpkeKem.id and 0xFF).toByte(),
            ((kdf.id ushr 8) and 0xFF).toByte(),
            (kdf.id and 0xFF).toByte(),
            ((aead.id ushr 8) and 0xFF).toByte(),
            (aead.id and 0xFF).toByte(),
        )

    companion object {
        /** Mandatory suite for ISO/IEC TS 18013-7 Annex C (`org-iso-mdoc` DC API). */
        @JsStatic
        @JvmStatic
        val DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_128_GCM =
            HpkeCipherSuite(
                hpkeKem = HpkeKem.DHKEM_P256_HKDF_SHA256,
                kdf = HpkeKdf.HKDF_SHA256,
                aead = HpkeAead.AES_128_GCM,
            )

        @JsStatic
        @JvmStatic
        val DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_128_GCM =
            HpkeCipherSuite(
                hpkeKem = HpkeKem.DHKEM_X25519_HKDF_SHA256,
                kdf = HpkeKdf.HKDF_SHA256,
                aead = HpkeAead.AES_128_GCM,
            )

        @JsStatic
        @JvmStatic
        val DHKEM_P521_HKDF_SHA512_HKDF_SHA512_AES_256_GCM =
            HpkeCipherSuite(
                hpkeKem = HpkeKem.DHKEM_P521_HKDF_SHA512,
                kdf = HpkeKdf.HKDF_SHA512,
                aead = HpkeAead.AES_256_GCM,
            )

        @JsStatic
        @JvmStatic
        val ML_KEM_768_HKDF_SHA256_AES_256_GCM =
            HpkeCipherSuite(
                hpkeKem = HpkeKem.ML_KEM_768,
                kdf = HpkeKdf.HKDF_SHA256,
                aead = HpkeAead.AES_256_GCM,
            )

        @JsStatic
        @JvmStatic
        val ML_KEM_1024_HKDF_SHA384_AES_256_GCM =
            HpkeCipherSuite(
                hpkeKem = HpkeKem.ML_KEM_1024,
                kdf = HpkeKdf.HKDF_SHA384,
                aead = HpkeAead.AES_256_GCM,
            )

        @JsStatic
        @JvmStatic
        val MLKEM768_P256_HKDF_SHA256_AES_128_GCM =
            HpkeCipherSuite(
                hpkeKem = HpkeKem.MLKEM768_P256,
                kdf = HpkeKdf.HKDF_SHA256,
                aead = HpkeAead.AES_128_GCM,
            )

        @JsStatic
        @JvmStatic
        val MLKEM768_P256_HKDF_SHA256_AES_256_GCM =
            HpkeCipherSuite(
                hpkeKem = HpkeKem.MLKEM768_P256,
                kdf = HpkeKdf.HKDF_SHA256,
                aead = HpkeAead.AES_256_GCM,
            )

        @JsStatic
        @JvmStatic
        val MLKEM1024_P384_HKDF_SHA384_AES_256_GCM =
            HpkeCipherSuite(
                hpkeKem = HpkeKem.MLKEM1024_P384,
                kdf = HpkeKdf.HKDF_SHA384,
                aead = HpkeAead.AES_256_GCM,
            )

        @JsStatic
        @JvmStatic
        val MLKEM768_X25519_HKDF_SHA256_CHACHA20_POLY1305 =
            HpkeCipherSuite(
                hpkeKem = HpkeKem.MLKEM768_X25519,
                kdf = HpkeKdf.HKDF_SHA256,
                aead = HpkeAead.CHACHA20_POLY1305,
            )
    }
}

/**
 * Output of an RFC 9180 §6.1 single-shot HPKE seal operation.
 *
 * @property encapsulatedKey Encapsulated KEM key (`enc`) sent to the recipient.
 * @property ciphertext AEAD ciphertext including the 16-byte authentication tag (`ct`).
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("HpkeSealResult", exact = true)
@JsExportCompat
@Serializable
data class HpkeSealResult(
    val encapsulatedKey: ByteArray,
    val ciphertext: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false
        other as HpkeSealResult
        return encapsulatedKey.contentEquals(other.encapsulatedKey) &&
            ciphertext.contentEquals(other.ciphertext)
    }

    override fun hashCode(): Int {
        var result = encapsulatedKey.contentHashCode()
        result = 31 * result + ciphertext.contentHashCode()
        return result
    }
}

/**
 * Stateful RFC 9180 §5.2 HPKE encryption/decryption context for multi-message sessions
 * and RFC 9180 §5.3 secret export.
 */
@JsExportCompat
interface HpkeBaseContext {
    val suite: HpkeCipherSuite
    val mode: HpkeMode
    val sequenceNumber: Long

    /** Encrypts and authenticates a message (sender context only; disallowed for [HpkeAead.EXPORT_ONLY]). */
    fun seal(
        aad: ByteArray,
        plaintext: ByteArray,
    ): ByteArray

    /** Decrypts and verifies a message (recipient context only; disallowed for [HpkeAead.EXPORT_ONLY]). */
    fun open(
        aad: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray

    /** Exports a secret of [length] bytes per RFC 9180 §5.3. */
    fun export(
        exporterContext: ByteArray,
        length: Int,
    ): ByteArray
}

/**
 * Result of setting up an RFC 9180 sender context.
 */
@JsExportCompat
data class HpkeSenderSetupResult(
    val encapsulatedKey: ByteArray,
    val context: HpkeBaseContext,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false
        other as HpkeSenderSetupResult
        return encapsulatedKey.contentEquals(other.encapsulatedKey) && context == other.context
    }

    override fun hashCode(): Int = 31 * encapsulatedKey.contentHashCode() + context.hashCode()
}
