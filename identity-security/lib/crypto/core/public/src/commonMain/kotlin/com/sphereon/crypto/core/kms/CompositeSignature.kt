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
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import kotlinx.serialization.Serializable
import kotlin.experimental.ExperimentalObjCName
import kotlin.js.JsStatic
import kotlin.jvm.JvmStatic
import kotlin.native.ObjCName

/**
 * PQ/Traditional composite signature algorithms per `draft-ietf-jose-pq-composite-sigs-07`,
 * ETSI TS 119 312 v2.1.1 §6.4, EUDI ARF Issue #771, and OpenWallet Foundation Multipaz.
 *
 * Verification succeeds ONLY if BOTH the ML-DSA signature and the classical ECDSA/Ed25519
 * signature verify over `M' = "CompositeAlgorithmSignatures2025" || label || 0x00 || PreHash(M)`.
 *
 * Standards status: COSE code points (`-54`..`-58`) and JOSE `alg` names are draft values from
 * `draft-ietf-jose-pq-composite-sigs-07` (not yet IANA-assigned) and are exposed explicitly as
 * opt-in `draft*` properties rather than registered IANA identifiers.
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("CompositeSignatureAlgorithm", exact = true)
@JsExportCompat
@Serializable
enum class CompositeSignatureAlgorithm(
    val identifier: String,
    val label: String,
    val pqAlgorithm: SignatureAlgorithm,
    val pqPublicKeyBytes: Int,
    val pqSignatureBytes: Int,
    val traditionalCurve: String,
    val traditionalPublicKeyBytes: Int,
    val preHashAlgorithm: String,
    val draftJoseAlg: String,
    val draftCoseAlg: Int,
) {
    ML_DSA_44_ES256(
        identifier = "ML-DSA-44-ES256",
        label = "COMPSIG-MLDSA44-ECDSA-P256-SHA256",
        pqAlgorithm = SignatureAlgorithm.ML_DSA_44,
        pqPublicKeyBytes = 1312,
        pqSignatureBytes = 2420,
        traditionalCurve = "P-256",
        traditionalPublicKeyBytes = 65,
        preHashAlgorithm = "SHA-256",
        draftJoseAlg = "ML-DSA-44-ES256",
        draftCoseAlg = -54,
    ),
    ML_DSA_65_ES256(
        identifier = "ML-DSA-65-ES256",
        label = "COMPSIG-MLDSA65-ECDSA-P256-SHA512",
        pqAlgorithm = SignatureAlgorithm.ML_DSA_65,
        pqPublicKeyBytes = 1952,
        pqSignatureBytes = 3309,
        traditionalCurve = "P-256",
        traditionalPublicKeyBytes = 65,
        preHashAlgorithm = "SHA-512",
        draftJoseAlg = "ML-DSA-65-ES256",
        draftCoseAlg = -55,
    ),
    ML_DSA_65_ES384(
        identifier = "ML-DSA-65-ES384",
        label = "COMPSIG-MLDSA65-ECDSA-P384-SHA512",
        pqAlgorithm = SignatureAlgorithm.ML_DSA_65,
        pqPublicKeyBytes = 1952,
        pqSignatureBytes = 3309,
        traditionalCurve = "P-384",
        traditionalPublicKeyBytes = 97,
        preHashAlgorithm = "SHA-512",
        draftJoseAlg = "ML-DSA-65-ES384",
        draftCoseAlg = -56,
    ),
    ML_DSA_87_ES384(
        identifier = "ML-DSA-87-ES384",
        label = "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
        pqAlgorithm = SignatureAlgorithm.ML_DSA_87,
        pqPublicKeyBytes = 2592,
        pqSignatureBytes = 4627,
        traditionalCurve = "P-384",
        traditionalPublicKeyBytes = 97,
        preHashAlgorithm = "SHA-512",
        draftJoseAlg = "ML-DSA-87-ES384",
        draftCoseAlg = -57,
    ),
    ML_DSA_44_ED25519(
        identifier = "ML-DSA-44-Ed25519",
        label = "COMPSIG-MLDSA44-Ed25519-SHA512",
        pqAlgorithm = SignatureAlgorithm.ML_DSA_44,
        pqPublicKeyBytes = 1312,
        pqSignatureBytes = 2420,
        traditionalCurve = "Ed25519",
        traditionalPublicKeyBytes = 32,
        preHashAlgorithm = "SHA-512",
        draftJoseAlg = "ML-DSA-44-Ed25519",
        draftCoseAlg = -58,
    ),
    ;

    val totalPublicKeyBytes: Int
        get() = pqPublicKeyBytes + traditionalPublicKeyBytes

    val descriptor: AlgorithmDescriptor?
        get() = AlgorithmCatalog.byId(identifier)

    override fun toString(): String = identifier

    companion object {
        @JsStatic
        @JvmStatic
        fun fromIdentifier(identifier: String): CompositeSignatureAlgorithm? =
            entries.firstOrNull {
                it.identifier.equals(identifier, ignoreCase = true) ||
                    it.name.equals(identifier, ignoreCase = true) ||
                    it.label.equals(identifier, ignoreCase = true)
            }

        @JsStatic
        @JvmStatic
        fun fromPublicKeyBytes(size: Int): CompositeSignatureAlgorithm? =
            entries.firstOrNull { it.totalPublicKeyBytes == size }
    }
}

/**
 * Generated PQ/T composite key pair in `draft-ietf-jose-pq-composite-sigs-07` wire encoding:
 * - `publicKeyBytes` = `pk_ml_dsa || pk_traditional` (uncompressed X9.62 point or 32-byte Ed25519)
 * - `privateKeyBytes` = `seed_ml_dsa (32 B) || sk_traditional` (Table 3 ECPrivateKey DER or 32-byte Ed25519 seed)
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("CompositeKeyPair", exact = true)
@JsExportCompat
data class CompositeKeyPair(
    val algorithm: CompositeSignatureAlgorithm,
    val publicKeyBytes: ByteArray,
    val privateKeyBytes: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false
        other as CompositeKeyPair
        return algorithm == other.algorithm &&
            publicKeyBytes.contentEquals(other.publicKeyBytes) &&
            privateKeyBytes.contentEquals(other.privateKeyBytes)
    }

    override fun hashCode(): Int {
        var result = algorithm.hashCode()
        result = 31 * result + publicKeyBytes.contentHashCode()
        result = 31 * result + privateKeyBytes.contentHashCode()
        return result
    }

    override fun toString(): String =
        "CompositeKeyPair(algorithm=$algorithm, publicKeyBytes=${publicKeyBytes.size} bytes, privateKeyBytes=[REDACTED])"
}
