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
import kotlin.js.JsStatic
import kotlin.jvm.JvmStatic
import kotlin.native.ObjCName

/**
 * Key Encapsulation Mechanism (KEM) algorithms (NIST FIPS 203 / RFC 9935).
 *
 * Standards status:
 * - X.509 / PKIX OIDs are standardized in RFC 9935 (`2.16.840.1.101.3.4.4.1..3`, absent parameters).
 * - IANA HPKE KEM Identifiers (`iana.org/assignments/hpke`): `0x0040` (ML-KEM-512),
 *   `0x0041` (ML-KEM-768), `0x0042` (ML-KEM-1024).
 * - Standalone JWE and COSE `alg` identifiers for pure ML-KEM are not yet IANA-registered,
 *   so KMS providers expose raw key generation, encapsulation, and decapsulation operations
 *   without inventing provisional JWE/COSE algorithm identifiers.
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("KemAlgorithm", exact = true)
@JsExportCompat
@Serializable
enum class KemAlgorithm(
    val identifier: String,
    val x509Oid: String?,
    val hpkeKemId: Int,
    val publicKeyBytes: Int,
    val seedBytes: Int,
    val expandedPrivateKeyBytes: Int,
    val ciphertextBytes: Int,
    val sharedSecretBytes: Int,
    val isHybrid: Boolean = false,
    val pqcComponentId: String? = null,
) {
    ML_KEM_512(
        identifier = "ML-KEM-512",
        x509Oid = "2.16.840.1.101.3.4.4.1",
        hpkeKemId = 0x0040,
        publicKeyBytes = 800,
        seedBytes = 64,
        expandedPrivateKeyBytes = 1632,
        ciphertextBytes = 768,
        sharedSecretBytes = 32,
    ),
    ML_KEM_768(
        identifier = "ML-KEM-768",
        x509Oid = "2.16.840.1.101.3.4.4.2",
        hpkeKemId = 0x0041,
        publicKeyBytes = 1184,
        seedBytes = 64,
        expandedPrivateKeyBytes = 2400,
        ciphertextBytes = 1088,
        sharedSecretBytes = 32,
    ),
    ML_KEM_1024(
        identifier = "ML-KEM-1024",
        x509Oid = "2.16.840.1.101.3.4.4.3",
        hpkeKemId = 0x0042,
        publicKeyBytes = 1568,
        seedBytes = 64,
        expandedPrivateKeyBytes = 3168,
        ciphertextBytes = 1568,
        sharedSecretBytes = 32,
    ),
    /** PQ/T hybrid KEM combining ML-KEM-768 + P-256 (`draft-irtf-cfrg-concrete-hybrid-kems-04` / `draft-ietf-hpke-pq-05`). */
    MLKEM768_P256(
        identifier = "MLKEM768-P256",
        x509Oid = null,
        hpkeKemId = 0x0050,
        publicKeyBytes = 1249,
        seedBytes = 32,
        expandedPrivateKeyBytes = 32,
        ciphertextBytes = 1153,
        sharedSecretBytes = 32,
        isHybrid = true,
        pqcComponentId = "ML-KEM-768",
    ),
    /** PQ/T hybrid KEM combining ML-KEM-1024 + P-384 (`draft-irtf-cfrg-concrete-hybrid-kems-04` / `draft-ietf-hpke-pq-05`). */
    MLKEM1024_P384(
        identifier = "MLKEM1024-P384",
        x509Oid = null,
        hpkeKemId = 0x0051,
        publicKeyBytes = 1665,
        seedBytes = 32,
        expandedPrivateKeyBytes = 32,
        ciphertextBytes = 1665,
        sharedSecretBytes = 32,
        isHybrid = true,
        pqcComponentId = "ML-KEM-1024",
    ),
    /** PQ/T hybrid KEM combining ML-KEM-768 + X25519 / X-Wing (`draft-irtf-cfrg-concrete-hybrid-kems-04` / `draft-ietf-hpke-pq-05`). */
    MLKEM768_X25519(
        identifier = "MLKEM768-X25519",
        x509Oid = null,
        hpkeKemId = 0x647A,
        publicKeyBytes = 1216,
        seedBytes = 32,
        expandedPrivateKeyBytes = 32,
        ciphertextBytes = 1120,
        sharedSecretBytes = 32,
        isHybrid = true,
        pqcComponentId = "ML-KEM-768",
    ),
    ;

    override fun toString(): String = identifier

    /** Single-catalog metadata descriptor for this KEM algorithm. */
    val descriptor: AlgorithmDescriptor?
        get() = AlgorithmCatalog.byId(identifier)

    companion object {
        @JsStatic
        @JvmStatic
        fun fromIdentifier(identifier: String): KemAlgorithm? =
            entries.firstOrNull {
                it.identifier.equals(identifier, ignoreCase = true) ||
                    it.name.equals(identifier, ignoreCase = true)
            }

        @JsStatic
        @JvmStatic
        fun fromOid(oid: String): KemAlgorithm? = entries.firstOrNull { it.x509Oid != null && it.x509Oid == oid }

        @JsStatic
        @JvmStatic
        fun fromHpkeKemId(hpkeKemId: Int): KemAlgorithm? = entries.firstOrNull { it.hpkeKemId == hpkeKemId }

        @JsStatic
        @JvmStatic
        fun fromPublicKeyBytes(size: Int): KemAlgorithm? = entries.firstOrNull { it.publicKeyBytes == size }
    }
}
