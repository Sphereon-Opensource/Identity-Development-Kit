/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.sphereon.crypto.core.agility

import com.sphereon.core.compat.JsExportCompat
import com.sphereon.crypto.core.cose.CoseAlgorithm
import com.sphereon.crypto.core.generic.CryptoAlg
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.jose.JwaAlgorithm
import com.sphereon.crypto.core.kms.ContentEncryptionAlgorithm
import com.sphereon.crypto.core.kms.KeyAgreementAlgorithm
import com.sphereon.crypto.core.kms.KeyWrapAlgorithm
import kotlinx.serialization.Serializable
import kotlin.experimental.ExperimentalObjCName
import kotlin.js.JsStatic
import kotlin.jvm.JvmOverloads
import kotlin.jvm.JvmStatic
import kotlin.native.ObjCName

/** High-level cryptographic primitive category of an algorithm descriptor. */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("AlgorithmKind", exact = true)
enum class AlgorithmKind {
    SIGNATURE,
    KEM,
    KEY_AGREEMENT,
    CIPHER,
    KEY_WRAP,
    MAC,
    HASH,
    HYBRID_SIGNATURE,
    HYBRID_KEM,
}

/** Cryptographic algorithm family used for policy matching and quantum-readiness assessment. */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("AlgorithmFamily", exact = true)
enum class AlgorithmFamily {
    RSA,
    ECDSA,
    EDDSA,
    ECDH,
    XDH,
    ML_DSA,
    SLH_DSA,
    LMS,
    XMSS,
    ML_KEM,
    AES,
    CHACHA20_POLY1305,
    HMAC,
    SHA2,
    SHA3,
    PBES2,
    DIRECT,
    HYBRID,
}

/**
 * Single authoritative metadata descriptor for a cryptographic algorithm.
 *
 * All algorithm enums and mappings ([CryptoAlg], [JwaAlgorithm], [CoseAlgorithm],
 * [SignatureAlgorithm], [DigestAlg], [ContentEncryptionAlgorithm], [KeyWrapAlgorithm],
 * [KeyAgreementAlgorithm]) resolve to descriptors in [AlgorithmCatalog] rather than maintaining
 * duplicate hand-kept metadata tables.
 */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("AlgorithmDescriptor", exact = true)
data class AlgorithmDescriptor
    @JvmOverloads
    constructor(
        val id: String,
        val kind: AlgorithmKind,
        val family: AlgorithmFamily,
        val parameterSet: String,
        val classicalSecurityBits: Int? = null,
        val nistPqcCategory: Int? = null,
        val quantumSafe: Boolean,
        val standardReference: String,
        val joseIdentifier: String? = null,
        val coseIdentifier: Int? = null,
        val coseName: String? = null,
        val x509Oid: String? = null,
        val cryptoAlg: CryptoAlg? = null,
        val keySizeBits: Int? = null,
        val digestBits: Int? = null,
        val postQuantumComponentId: String? = null,
        val aliases: List<String> = emptyList(),
    )

/**
 * Single authoritative registry of cryptographic algorithm descriptors across signatures, KEMs,
 * key agreement, symmetric ciphers, key wrap, MACs, and hashes.
 */
@JsExportCompat
@OptIn(ExperimentalObjCName::class)
@ObjCName("AlgorithmCatalog", exact = true)
object AlgorithmCatalog {
    /**
     * Authoritative list of descriptors. Every [CryptoAlg], [JwaAlgorithm], [CoseAlgorithm],
     * [SignatureAlgorithm], [DigestAlg] (except [DigestAlg.NONE]), [ContentEncryptionAlgorithm],
     * [KeyWrapAlgorithm], and [KeyAgreementAlgorithm] resolves into this list.
     */
    @JsStatic
    @JvmStatic
    val all: List<AlgorithmDescriptor> =
        listOf(
            // =========================================================================
            // Classical Signatures — ECDSA
            // =========================================================================
            AlgorithmDescriptor(
                id = "ES256",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.ECDSA,
                parameterSet = "P-256 / SHA-256",
                classicalSecurityBits = 128,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "FIPS 186-5 / RFC 7518 / RFC 9053",
                joseIdentifier = "ES256",
                coseIdentifier = -7,
                coseName = "ES256",
                x509Oid = "1.2.840.10045.4.3.2",
                cryptoAlg = CryptoAlg.ECDSA,
                keySizeBits = 256,
                digestBits = 256,
                aliases = listOf("ECDSA_SHA256", "SHA256withECDSA"),
            ),
            AlgorithmDescriptor(
                id = "ES384",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.ECDSA,
                parameterSet = "P-384 / SHA-384",
                classicalSecurityBits = 192,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "FIPS 186-5 / RFC 7518 / RFC 9053",
                joseIdentifier = "ES384",
                coseIdentifier = -35,
                coseName = "ES384",
                x509Oid = "1.2.840.10045.4.3.3",
                cryptoAlg = CryptoAlg.ECDSA,
                keySizeBits = 384,
                digestBits = 384,
                aliases = listOf("ECDSA_SHA384", "SHA384withECDSA"),
            ),
            AlgorithmDescriptor(
                id = "ES512",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.ECDSA,
                parameterSet = "P-521 / SHA-512",
                classicalSecurityBits = 256,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "FIPS 186-5 / RFC 7518 / RFC 9053",
                joseIdentifier = "ES512",
                coseIdentifier = -36,
                coseName = "ES512",
                x509Oid = "1.2.840.10045.4.3.4",
                cryptoAlg = CryptoAlg.ECDSA,
                keySizeBits = 521,
                digestBits = 512,
                aliases = listOf("ECDSA_SHA512", "SHA512withECDSA"),
            ),
            AlgorithmDescriptor(
                id = "ES256K",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.ECDSA,
                parameterSet = "secp256k1 / SHA-256",
                classicalSecurityBits = 128,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 8812 / SEC 2",
                joseIdentifier = "ES256K",
                coseIdentifier = -47,
                coseName = "ES256K",
                x509Oid = null,
                cryptoAlg = CryptoAlg.ECDSA,
                keySizeBits = 256,
                digestBits = 256,
                aliases = listOf("secp256k1"),
            ),

            // =========================================================================
            // Classical Signatures — EdDSA
            // =========================================================================
            AlgorithmDescriptor(
                id = "Ed25519",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.EDDSA,
                parameterSet = "Ed25519",
                classicalSecurityBits = 128,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 8032 / RFC 8037 / RFC 8410",
                joseIdentifier = "EdDSA",
                coseIdentifier = -8,
                coseName = "EdDSA",
                x509Oid = "1.3.101.112",
                cryptoAlg = CryptoAlg.ED25519,
                keySizeBits = 256,
                digestBits = 512,
                aliases = listOf("ED25519", "EdDSA"),
            ),
            AlgorithmDescriptor(
                id = "Ed448",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.EDDSA,
                parameterSet = "Ed448",
                classicalSecurityBits = 224,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 8032 / RFC 8037 / RFC 8410",
                joseIdentifier = "EdDSA",
                coseIdentifier = -8,
                coseName = "EdDSA",
                x509Oid = "1.3.101.113",
                cryptoAlg = CryptoAlg.ED448,
                keySizeBits = 448,
                digestBits = 912,
                aliases = listOf("ED448"),
            ),

            // =========================================================================
            // Classical Signatures — RSA (PKCS#1 v1.5 and RSASSA-PSS)
            // =========================================================================
            AlgorithmDescriptor(
                id = "RS256",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.RSA,
                parameterSet = "RSASSA-PKCS1-v1_5 / SHA-256",
                classicalSecurityBits = 112,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 8017 / RFC 7518 / RFC 8812",
                joseIdentifier = "RS256",
                coseIdentifier = -257,
                coseName = "RS256",
                x509Oid = "1.2.840.113549.1.1.11",
                cryptoAlg = CryptoAlg.SHA256_WITH_RSA,
                keySizeBits = null,
                digestBits = 256,
                aliases = listOf("RSA_SHA256", "SHA256withRSA", "SHA256_WITH_RSA"),
            ),
            AlgorithmDescriptor(
                id = "RS384",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.RSA,
                parameterSet = "RSASSA-PKCS1-v1_5 / SHA-384",
                classicalSecurityBits = 112,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 8017 / RFC 7518 / RFC 8812",
                joseIdentifier = "RS384",
                coseIdentifier = -258,
                coseName = "RS384",
                x509Oid = "1.2.840.113549.1.1.12",
                cryptoAlg = CryptoAlg.RSA,
                keySizeBits = null,
                digestBits = 384,
                aliases = listOf("RSA_SHA384", "SHA384withRSA"),
            ),
            AlgorithmDescriptor(
                id = "RS512",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.RSA,
                parameterSet = "RSASSA-PKCS1-v1_5 / SHA-512",
                classicalSecurityBits = 112,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 8017 / RFC 7518 / RFC 8812",
                joseIdentifier = "RS512",
                coseIdentifier = -259,
                coseName = "RS512",
                x509Oid = "1.2.840.113549.1.1.13",
                cryptoAlg = CryptoAlg.RSA,
                keySizeBits = null,
                digestBits = 512,
                aliases = listOf("RSA_SHA512", "SHA512withRSA"),
            ),
            AlgorithmDescriptor(
                id = "PS256",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.RSA,
                parameterSet = "RSASSA-PSS / SHA-256 / MGF1",
                classicalSecurityBits = 112,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 8017 / RFC 7518 / RFC 9053",
                joseIdentifier = "PS256",
                coseIdentifier = -37,
                coseName = "PS256",
                x509Oid = "1.2.840.113549.1.1.10",
                cryptoAlg = CryptoAlg.RSA,
                keySizeBits = null,
                digestBits = 256,
                aliases = listOf("RSA_SSA_PSS_SHA256_MGF1", "RSASSA-PSS"),
            ),
            AlgorithmDescriptor(
                id = "PS384",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.RSA,
                parameterSet = "RSASSA-PSS / SHA-384 / MGF1",
                classicalSecurityBits = 112,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 8017 / RFC 7518 / RFC 9053",
                joseIdentifier = "PS384",
                coseIdentifier = -38,
                coseName = "PS384",
                x509Oid = "1.2.840.113549.1.1.10",
                cryptoAlg = CryptoAlg.RSA,
                keySizeBits = null,
                digestBits = 384,
                aliases = listOf("RSA_SSA_PSS_SHA384_MGF1"),
            ),
            AlgorithmDescriptor(
                id = "PS512",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.RSA,
                parameterSet = "RSASSA-PSS / SHA-512 / MGF1",
                classicalSecurityBits = 112,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 8017 / RFC 7518 / RFC 9053",
                joseIdentifier = "PS512",
                coseIdentifier = -39,
                coseName = "PS512",
                x509Oid = "1.2.840.113549.1.1.10",
                cryptoAlg = CryptoAlg.RSA,
                keySizeBits = null,
                digestBits = 512,
                aliases = listOf("RSA_SSA_PSS_SHA512_MGF1"),
            ),
            AlgorithmDescriptor(
                id = "RSA_RAW",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.RSA,
                parameterSet = "RSA raw primitive",
                classicalSecurityBits = 112,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 8017",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "1.2.840.113549.1.1.1",
                cryptoAlg = CryptoAlg.RSA,
                keySizeBits = null,
                digestBits = null,
                aliases = listOf("RSA"),
            ),
            AlgorithmDescriptor(
                id = "RSA_SSA_PSS_RAW_MGF1",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.RSA,
                parameterSet = "RSASSA-PSS / raw digest / MGF1",
                classicalSecurityBits = 112,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 8017",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "1.2.840.113549.1.1.10",
                cryptoAlg = CryptoAlg.RSA,
                keySizeBits = null,
                digestBits = null,
            ),

            // =========================================================================
            // Post-Quantum Signatures — ML-DSA (FIPS 204, RFC 9881, RFC 9964)
            // =========================================================================
            AlgorithmDescriptor(
                id = "ML-DSA-44",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.ML_DSA,
                parameterSet = "ML-DSA-44",
                classicalSecurityBits = 128,
                nistPqcCategory = 2,
                quantumSafe = true,
                standardReference = "FIPS 204 / RFC 9881 / RFC 9964",
                joseIdentifier = "ML-DSA-44",
                coseIdentifier = -48,
                coseName = "ML-DSA-44",
                x509Oid = "2.16.840.1.101.3.4.3.17",
                cryptoAlg = CryptoAlg.ML_DSA,
                keySizeBits = 256,
                digestBits = null,
                aliases = listOf("ML_DSA_44", "id-ml-dsa-44"),
            ),
            AlgorithmDescriptor(
                id = "ML-DSA-65",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.ML_DSA,
                parameterSet = "ML-DSA-65",
                classicalSecurityBits = 192,
                nistPqcCategory = 3,
                quantumSafe = true,
                standardReference = "FIPS 204 / RFC 9881 / RFC 9964",
                joseIdentifier = "ML-DSA-65",
                coseIdentifier = -49,
                coseName = "ML-DSA-65",
                x509Oid = "2.16.840.1.101.3.4.3.18",
                cryptoAlg = CryptoAlg.ML_DSA,
                keySizeBits = 256,
                digestBits = null,
                aliases = listOf("ML_DSA_65", "id-ml-dsa-65"),
            ),
            AlgorithmDescriptor(
                id = "ML-DSA-87",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.ML_DSA,
                parameterSet = "ML-DSA-87",
                classicalSecurityBits = 256,
                nistPqcCategory = 5,
                quantumSafe = true,
                standardReference = "FIPS 204 / RFC 9881 / RFC 9964",
                joseIdentifier = "ML-DSA-87",
                coseIdentifier = -50,
                coseName = "ML-DSA-87",
                x509Oid = "2.16.840.1.101.3.4.3.19",
                cryptoAlg = CryptoAlg.ML_DSA,
                keySizeBits = 256,
                digestBits = null,
                aliases = listOf("ML_DSA_87", "id-ml-dsa-87"),
            ),

            // =========================================================================
            // Post-Quantum Signatures — SLH-DSA (FIPS 205, RFC 9909)
            // JOSE/COSE identifiers left null until draft-ietf-cose-sphincs-plus reaches IANA registration.
            // =========================================================================
            AlgorithmDescriptor(
                id = "SLH-DSA-SHA2-128s",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.SLH_DSA,
                parameterSet = "SLH-DSA-SHA2-128s",
                classicalSecurityBits = 128,
                nistPqcCategory = 1,
                quantumSafe = true,
                standardReference = "FIPS 205 / RFC 9909",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "2.16.840.1.101.3.4.3.20",
                cryptoAlg = CryptoAlg.SLH_DSA,
                keySizeBits = 256,
                aliases = listOf("SLH_DSA_SHA2_128S", "id-slh-dsa-sha2-128s"),
            ),
            AlgorithmDescriptor(
                id = "SLH-DSA-SHA2-128f",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.SLH_DSA,
                parameterSet = "SLH-DSA-SHA2-128f",
                classicalSecurityBits = 128,
                nistPqcCategory = 1,
                quantumSafe = true,
                standardReference = "FIPS 205 / RFC 9909",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "2.16.840.1.101.3.4.3.21",
                cryptoAlg = CryptoAlg.SLH_DSA,
                keySizeBits = 256,
                aliases = listOf("SLH_DSA_SHA2_128F", "id-slh-dsa-sha2-128f"),
            ),
            AlgorithmDescriptor(
                id = "SLH-DSA-SHA2-192s",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.SLH_DSA,
                parameterSet = "SLH-DSA-SHA2-192s",
                classicalSecurityBits = 192,
                nistPqcCategory = 3,
                quantumSafe = true,
                standardReference = "FIPS 205 / RFC 9909",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "2.16.840.1.101.3.4.3.22",
                cryptoAlg = CryptoAlg.SLH_DSA,
                keySizeBits = 384,
                aliases = listOf("SLH_DSA_SHA2_192S", "id-slh-dsa-sha2-192s"),
            ),
            AlgorithmDescriptor(
                id = "SLH-DSA-SHA2-192f",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.SLH_DSA,
                parameterSet = "SLH-DSA-SHA2-192f",
                classicalSecurityBits = 192,
                nistPqcCategory = 3,
                quantumSafe = true,
                standardReference = "FIPS 205 / RFC 9909",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "2.16.840.1.101.3.4.3.23",
                cryptoAlg = CryptoAlg.SLH_DSA,
                keySizeBits = 384,
                aliases = listOf("SLH_DSA_SHA2_192F", "id-slh-dsa-sha2-192f"),
            ),
            AlgorithmDescriptor(
                id = "SLH-DSA-SHA2-256s",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.SLH_DSA,
                parameterSet = "SLH-DSA-SHA2-256s",
                classicalSecurityBits = 256,
                nistPqcCategory = 5,
                quantumSafe = true,
                standardReference = "FIPS 205 / RFC 9909",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "2.16.840.1.101.3.4.3.24",
                cryptoAlg = CryptoAlg.SLH_DSA,
                keySizeBits = 512,
                aliases = listOf("SLH_DSA_SHA2_256S", "id-slh-dsa-sha2-256s"),
            ),
            AlgorithmDescriptor(
                id = "SLH-DSA-SHA2-256f",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.SLH_DSA,
                parameterSet = "SLH-DSA-SHA2-256f",
                classicalSecurityBits = 256,
                nistPqcCategory = 5,
                quantumSafe = true,
                standardReference = "FIPS 205 / RFC 9909",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "2.16.840.1.101.3.4.3.25",
                cryptoAlg = CryptoAlg.SLH_DSA,
                keySizeBits = 512,
                aliases = listOf("SLH_DSA_SHA2_256F", "id-slh-dsa-sha2-256f"),
            ),
            AlgorithmDescriptor(
                id = "SLH-DSA-SHAKE-128s",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.SLH_DSA,
                parameterSet = "SLH-DSA-SHAKE-128s",
                classicalSecurityBits = 128,
                nistPqcCategory = 1,
                quantumSafe = true,
                standardReference = "FIPS 205 / RFC 9909",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "2.16.840.1.101.3.4.3.26",
                cryptoAlg = CryptoAlg.SLH_DSA,
                keySizeBits = 256,
                aliases = listOf("SLH_DSA_SHAKE_128S", "id-slh-dsa-shake-128s"),
            ),
            AlgorithmDescriptor(
                id = "SLH-DSA-SHAKE-128f",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.SLH_DSA,
                parameterSet = "SLH-DSA-SHAKE-128f",
                classicalSecurityBits = 128,
                nistPqcCategory = 1,
                quantumSafe = true,
                standardReference = "FIPS 205 / RFC 9909",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "2.16.840.1.101.3.4.3.27",
                cryptoAlg = CryptoAlg.SLH_DSA,
                keySizeBits = 256,
                aliases = listOf("SLH_DSA_SHAKE_128F", "id-slh-dsa-shake-128f"),
            ),
            AlgorithmDescriptor(
                id = "SLH-DSA-SHAKE-192s",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.SLH_DSA,
                parameterSet = "SLH-DSA-SHAKE-192s",
                classicalSecurityBits = 192,
                nistPqcCategory = 3,
                quantumSafe = true,
                standardReference = "FIPS 205 / RFC 9909",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "2.16.840.1.101.3.4.3.28",
                cryptoAlg = CryptoAlg.SLH_DSA,
                keySizeBits = 384,
                aliases = listOf("SLH_DSA_SHAKE_192S", "id-slh-dsa-shake-192s"),
            ),
            AlgorithmDescriptor(
                id = "SLH-DSA-SHAKE-192f",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.SLH_DSA,
                parameterSet = "SLH-DSA-SHAKE-192f",
                classicalSecurityBits = 192,
                nistPqcCategory = 3,
                quantumSafe = true,
                standardReference = "FIPS 205 / RFC 9909",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "2.16.840.1.101.3.4.3.29",
                cryptoAlg = CryptoAlg.SLH_DSA,
                keySizeBits = 384,
                aliases = listOf("SLH_DSA_SHAKE_192F", "id-slh-dsa-shake-192f"),
            ),
            AlgorithmDescriptor(
                id = "SLH-DSA-SHAKE-256s",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.SLH_DSA,
                parameterSet = "SLH-DSA-SHAKE-256s",
                classicalSecurityBits = 256,
                nistPqcCategory = 5,
                quantumSafe = true,
                standardReference = "FIPS 205 / RFC 9909",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "2.16.840.1.101.3.4.3.30",
                cryptoAlg = CryptoAlg.SLH_DSA,
                keySizeBits = 512,
                aliases = listOf("SLH_DSA_SHAKE_256S", "id-slh-dsa-shake-256s"),
            ),
            AlgorithmDescriptor(
                id = "SLH-DSA-SHAKE-256f",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.SLH_DSA,
                parameterSet = "SLH-DSA-SHAKE-256f",
                classicalSecurityBits = 256,
                nistPqcCategory = 5,
                quantumSafe = true,
                standardReference = "FIPS 205 / RFC 9909",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "2.16.840.1.101.3.4.3.31",
                cryptoAlg = CryptoAlg.SLH_DSA,
                keySizeBits = 512,
                aliases = listOf("SLH_DSA_SHAKE_256F", "id-slh-dsa-shake-256f"),
            ),

            // =========================================================================
            // Post-Quantum Stateful Hash-Based Signatures — LMS & XMSS (SP 800-208)
            // =========================================================================
            AlgorithmDescriptor(
                id = "LMS",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.LMS,
                parameterSet = "HSS/LMS",
                classicalSecurityBits = 128,
                nistPqcCategory = null,
                quantumSafe = true,
                standardReference = "NIST SP 800-208 / RFC 8554 / RFC 8708 / RFC 8778",
                joseIdentifier = null,
                coseIdentifier = -46,
                coseName = "HSS-LMS",
                x509Oid = "1.2.840.113549.1.9.16.3.17",
                aliases = listOf("HSS-LMS", "HSS_LMS"),
            ),
            AlgorithmDescriptor(
                id = "XMSS",
                kind = AlgorithmKind.SIGNATURE,
                family = AlgorithmFamily.XMSS,
                parameterSet = "XMSS/XMSS^MT",
                classicalSecurityBits = 128,
                nistPqcCategory = null,
                quantumSafe = true,
                standardReference = "NIST SP 800-208 / RFC 8391 / RFC 9802",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "0.4.0.127.0.15.1.1.13.0",
                aliases = listOf("XMSSMT", "XMSS-MT"),
            ),

            // =========================================================================
            // Post-Quantum Key Encapsulation — ML-KEM (FIPS 203)
            // =========================================================================
            AlgorithmDescriptor(
                id = "ML-KEM-512",
                kind = AlgorithmKind.KEM,
                family = AlgorithmFamily.ML_KEM,
                parameterSet = "ML-KEM-512",
                classicalSecurityBits = 128,
                nistPqcCategory = 1,
                quantumSafe = true,
                standardReference = "FIPS 203; RFC 9935; IANA HPKE KEM 0x0040",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "2.16.840.1.101.3.4.4.1",
                cryptoAlg = CryptoAlg.ML_KEM,
                keySizeBits = 256,
                aliases = listOf("ML_KEM_512", "id-alg-ml-kem-512"),
            ),
            AlgorithmDescriptor(
                id = "ML-KEM-768",
                kind = AlgorithmKind.KEM,
                family = AlgorithmFamily.ML_KEM,
                parameterSet = "ML-KEM-768",
                classicalSecurityBits = 192,
                nistPqcCategory = 3,
                quantumSafe = true,
                standardReference = "FIPS 203; RFC 9935; IANA HPKE KEM 0x0041",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "2.16.840.1.101.3.4.4.2",
                cryptoAlg = CryptoAlg.ML_KEM,
                keySizeBits = 256,
                aliases = listOf("ML_KEM_768", "id-alg-ml-kem-768"),
            ),
            AlgorithmDescriptor(
                id = "ML-KEM-1024",
                kind = AlgorithmKind.KEM,
                family = AlgorithmFamily.ML_KEM,
                parameterSet = "ML-KEM-1024",
                classicalSecurityBits = 256,
                nistPqcCategory = 5,
                quantumSafe = true,
                standardReference = "FIPS 203; RFC 9935; IANA HPKE KEM 0x0042",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "2.16.840.1.101.3.4.4.3",
                cryptoAlg = CryptoAlg.ML_KEM,
                keySizeBits = 256,
                aliases = listOf("ML_KEM_1024", "id-alg-ml-kem-1024"),
            ),

            // =========================================================================
            // PQ/Traditional Hybrid KEMs (draft-irtf-cfrg-concrete-hybrid-kems / draft-ietf-hpke-pq)
            // =========================================================================
            AlgorithmDescriptor(
                id = "MLKEM768-P256",
                kind = AlgorithmKind.HYBRID_KEM,
                family = AlgorithmFamily.HYBRID,
                parameterSet = "ML-KEM-768 + P-256",
                classicalSecurityBits = 128,
                nistPqcCategory = 3,
                quantumSafe = true,
                standardReference = "draft-irtf-cfrg-concrete-hybrid-kems-04; draft-ietf-hpke-pq-05; ETSI TS 103 744; IANA HPKE KEM 0x0050",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = null,
                cryptoAlg = CryptoAlg.ML_KEM,
                keySizeBits = 256,
                postQuantumComponentId = "ML-KEM-768",
                aliases = listOf("MLKEM768_P256", "SecP256r1MLKEM768"),
            ),
            AlgorithmDescriptor(
                id = "MLKEM1024-P384",
                kind = AlgorithmKind.HYBRID_KEM,
                family = AlgorithmFamily.HYBRID,
                parameterSet = "ML-KEM-1024 + P-384",
                classicalSecurityBits = 192,
                nistPqcCategory = 5,
                quantumSafe = true,
                standardReference = "draft-irtf-cfrg-concrete-hybrid-kems-04; draft-ietf-hpke-pq-05; IANA HPKE KEM 0x0051",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = null,
                cryptoAlg = CryptoAlg.ML_KEM,
                keySizeBits = 384,
                postQuantumComponentId = "ML-KEM-1024",
                aliases = listOf("MLKEM1024_P384", "SecP384r1MLKEM1024"),
            ),
            AlgorithmDescriptor(
                id = "MLKEM768-X25519",
                kind = AlgorithmKind.HYBRID_KEM,
                family = AlgorithmFamily.HYBRID,
                parameterSet = "ML-KEM-768 + X25519 (X-Wing)",
                classicalSecurityBits = 128,
                nistPqcCategory = 3,
                quantumSafe = true,
                standardReference = "draft-irtf-cfrg-concrete-hybrid-kems-04; draft-ietf-hpke-pq-05; ETSI TS 103 744; IANA HPKE KEM 0x647A",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = null,
                cryptoAlg = CryptoAlg.ML_KEM,
                keySizeBits = 256,
                postQuantumComponentId = "ML-KEM-768",
                aliases = listOf("MLKEM768_X25519", "X25519MLKEM768", "X-Wing"),
            ),

            // =========================================================================
            // PQ/Traditional Composite Signatures (draft-ietf-jose-pq-composite-sigs-07)
            // =========================================================================
            AlgorithmDescriptor(
                id = "ML-DSA-44-ES256",
                kind = AlgorithmKind.HYBRID_SIGNATURE,
                family = AlgorithmFamily.HYBRID,
                parameterSet = "ML-DSA-44 + ECDSA P-256 (SHA-256 pre-hash)",
                classicalSecurityBits = 128,
                nistPqcCategory = 2,
                quantumSafe = true,
                standardReference = "draft-ietf-jose-pq-composite-sigs-07; ETSI TS 119 312 v2.1.1 §6.4",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = null,
                cryptoAlg = CryptoAlg.ML_DSA,
                keySizeBits = 256,
                postQuantumComponentId = "ML-DSA-44",
                aliases = listOf("ML_DSA_44_ES256", "COMPSIG-MLDSA44-ECDSA-P256-SHA256"),
            ),
            AlgorithmDescriptor(
                id = "ML-DSA-65-ES256",
                kind = AlgorithmKind.HYBRID_SIGNATURE,
                family = AlgorithmFamily.HYBRID,
                parameterSet = "ML-DSA-65 + ECDSA P-256 (SHA-512 pre-hash)",
                classicalSecurityBits = 128,
                nistPqcCategory = 3,
                quantumSafe = true,
                standardReference = "draft-ietf-jose-pq-composite-sigs-07; ETSI TS 119 312 v2.1.1 §6.4; EUDI ARF #771",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = null,
                cryptoAlg = CryptoAlg.ML_DSA,
                keySizeBits = 256,
                postQuantumComponentId = "ML-DSA-65",
                aliases = listOf("ML_DSA_65_ES256", "COMPSIG-MLDSA65-ECDSA-P256-SHA512"),
            ),
            AlgorithmDescriptor(
                id = "ML-DSA-65-ES384",
                kind = AlgorithmKind.HYBRID_SIGNATURE,
                family = AlgorithmFamily.HYBRID,
                parameterSet = "ML-DSA-65 + ECDSA P-384 (SHA-512 pre-hash)",
                classicalSecurityBits = 192,
                nistPqcCategory = 3,
                quantumSafe = true,
                standardReference = "draft-ietf-jose-pq-composite-sigs-07; ETSI TS 119 312 v2.1.1 §6.4",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = null,
                cryptoAlg = CryptoAlg.ML_DSA,
                keySizeBits = 384,
                postQuantumComponentId = "ML-DSA-65",
                aliases = listOf("ML_DSA_65_ES384", "COMPSIG-MLDSA65-ECDSA-P384-SHA512"),
            ),
            AlgorithmDescriptor(
                id = "ML-DSA-87-ES384",
                kind = AlgorithmKind.HYBRID_SIGNATURE,
                family = AlgorithmFamily.HYBRID,
                parameterSet = "ML-DSA-87 + ECDSA P-384 (SHA-512 pre-hash)",
                classicalSecurityBits = 192,
                nistPqcCategory = 5,
                quantumSafe = true,
                standardReference = "draft-ietf-jose-pq-composite-sigs-07; ETSI TS 119 312 v2.1.1 §6.4; EUDI ARF #771",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = null,
                cryptoAlg = CryptoAlg.ML_DSA,
                keySizeBits = 384,
                postQuantumComponentId = "ML-DSA-87",
                aliases = listOf("ML_DSA_87_ES384", "COMPSIG-MLDSA87-ECDSA-P384-SHA512"),
            ),
            AlgorithmDescriptor(
                id = "ML-DSA-44-Ed25519",
                kind = AlgorithmKind.HYBRID_SIGNATURE,
                family = AlgorithmFamily.HYBRID,
                parameterSet = "ML-DSA-44 + Ed25519 (SHA-512 pre-hash)",
                classicalSecurityBits = 128,
                nistPqcCategory = 2,
                quantumSafe = true,
                standardReference = "draft-ietf-jose-pq-composite-sigs-07; ETSI TS 119 312 v2.1.1 §6.4",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = null,
                cryptoAlg = CryptoAlg.ML_DSA,
                keySizeBits = 256,
                postQuantumComponentId = "ML-DSA-44",
                aliases = listOf("ML_DSA_44_ED25519", "COMPSIG-MLDSA44-Ed25519-SHA512"),
            ),

            // =========================================================================
            // Key Agreement — ECDH-ES & XDH (X25519, X448)
            // =========================================================================
            AlgorithmDescriptor(
                id = "X25519",
                kind = AlgorithmKind.KEY_AGREEMENT,
                family = AlgorithmFamily.XDH,
                parameterSet = "Curve25519",
                classicalSecurityBits = 128,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 7748 / RFC 8410",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "1.3.101.110",
                cryptoAlg = CryptoAlg.X25519,
                keySizeBits = 256,
            ),
            AlgorithmDescriptor(
                id = "X448",
                kind = AlgorithmKind.KEY_AGREEMENT,
                family = AlgorithmFamily.XDH,
                parameterSet = "Curve448",
                classicalSecurityBits = 224,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 7748 / RFC 8410",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "1.3.101.111",
                cryptoAlg = CryptoAlg.X448,
                keySizeBits = 448,
            ),
            AlgorithmDescriptor(
                id = "ECDH-ES",
                kind = AlgorithmKind.KEY_AGREEMENT,
                family = AlgorithmFamily.ECDH,
                parameterSet = "ECDH-ES direct",
                classicalSecurityBits = 128,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 7518 Section 4.6",
                joseIdentifier = "ECDH-ES",
                coseIdentifier = -25,
                coseName = "ECDH-ES + HKDF-256",
                x509Oid = "1.3.132.1.12",
                aliases = listOf("ECDH_ES", "ECKA_DH_SHA256"),
            ),
            AlgorithmDescriptor(
                id = "ECDH-ES+A128KW",
                kind = AlgorithmKind.KEY_AGREEMENT,
                family = AlgorithmFamily.ECDH,
                parameterSet = "ECDH-ES + AES-128-KW",
                classicalSecurityBits = 128,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 7518 Section 4.6",
                joseIdentifier = "ECDH-ES+A128KW",
                coseIdentifier = -29,
                coseName = "ECDH-ES + A128KW",
                x509Oid = null,
                aliases = listOf("ECDH_ES_A128KW"),
            ),
            AlgorithmDescriptor(
                id = "ECDH-ES+A192KW",
                kind = AlgorithmKind.KEY_AGREEMENT,
                family = AlgorithmFamily.ECDH,
                parameterSet = "ECDH-ES + AES-192-KW",
                classicalSecurityBits = 128,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 7518 Section 4.6",
                joseIdentifier = "ECDH-ES+A192KW",
                coseIdentifier = -30,
                coseName = "ECDH-ES + A192KW",
                x509Oid = null,
                aliases = listOf("ECDH_ES_A192KW"),
            ),
            AlgorithmDescriptor(
                id = "ECDH-ES+A256KW",
                kind = AlgorithmKind.KEY_AGREEMENT,
                family = AlgorithmFamily.ECDH,
                parameterSet = "ECDH-ES + AES-256-KW",
                classicalSecurityBits = 128,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 7518 Section 4.6",
                joseIdentifier = "ECDH-ES+A256KW",
                coseIdentifier = -31,
                coseName = "ECDH-ES + A256KW",
                x509Oid = null,
                aliases = listOf("ECDH_ES_A256KW"),
            ),

            // =========================================================================
            // Symmetric Ciphers (Content Encryption)
            // =========================================================================
            AlgorithmDescriptor(
                id = "A128GCM",
                kind = AlgorithmKind.CIPHER,
                family = AlgorithmFamily.AES,
                parameterSet = "AES-128-GCM",
                classicalSecurityBits = 128,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "NIST SP 800-38D / RFC 7518 / RFC 9053",
                joseIdentifier = "A128GCM",
                coseIdentifier = 1,
                coseName = "A128GCM",
                x509Oid = "2.16.840.1.101.3.4.1.6",
                keySizeBits = 128,
                aliases = listOf("AES-128-GCM"),
            ),
            AlgorithmDescriptor(
                id = "A192GCM",
                kind = AlgorithmKind.CIPHER,
                family = AlgorithmFamily.AES,
                parameterSet = "AES-192-GCM",
                classicalSecurityBits = 192,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "NIST SP 800-38D / RFC 7518 / RFC 9053",
                joseIdentifier = "A192GCM",
                coseIdentifier = 2,
                coseName = "A192GCM",
                x509Oid = "2.16.840.1.101.3.4.1.26",
                keySizeBits = 192,
                aliases = listOf("AES-192-GCM"),
            ),
            AlgorithmDescriptor(
                id = "A256GCM",
                kind = AlgorithmKind.CIPHER,
                family = AlgorithmFamily.AES,
                parameterSet = "AES-256-GCM",
                classicalSecurityBits = 256,
                nistPqcCategory = null,
                quantumSafe = true,
                standardReference = "NIST SP 800-38D / RFC 7518 / RFC 9053",
                joseIdentifier = "A256GCM",
                coseIdentifier = 3,
                coseName = "A256GCM",
                x509Oid = "2.16.840.1.101.3.4.1.46",
                keySizeBits = 256,
                aliases = listOf("AES-256-GCM"),
            ),
            AlgorithmDescriptor(
                id = "A128CBC-HS256",
                kind = AlgorithmKind.CIPHER,
                family = AlgorithmFamily.AES,
                parameterSet = "AES-128-CBC / HMAC-SHA-256",
                classicalSecurityBits = 128,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 7518 Section 5.2.3",
                joseIdentifier = "A128CBC-HS256",
                coseIdentifier = null,
                coseName = null,
                x509Oid = null,
                keySizeBits = 128,
                digestBits = 256,
                aliases = listOf("A128CBC_HS256"),
            ),
            AlgorithmDescriptor(
                id = "A192CBC-HS384",
                kind = AlgorithmKind.CIPHER,
                family = AlgorithmFamily.AES,
                parameterSet = "AES-192-CBC / HMAC-SHA-384",
                classicalSecurityBits = 192,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 7518 Section 5.2.4",
                joseIdentifier = "A192CBC-HS384",
                coseIdentifier = null,
                coseName = null,
                x509Oid = null,
                keySizeBits = 192,
                digestBits = 384,
                aliases = listOf("A192CBC_HS384"),
            ),
            AlgorithmDescriptor(
                id = "A256CBC-HS512",
                kind = AlgorithmKind.CIPHER,
                family = AlgorithmFamily.AES,
                parameterSet = "AES-256-CBC / HMAC-SHA-512",
                classicalSecurityBits = 256,
                nistPqcCategory = null,
                quantumSafe = true,
                standardReference = "RFC 7518 Section 5.2.5",
                joseIdentifier = "A256CBC-HS512",
                coseIdentifier = null,
                coseName = null,
                x509Oid = null,
                keySizeBits = 256,
                digestBits = 512,
                aliases = listOf("A256CBC_HS512"),
            ),
            AlgorithmDescriptor(
                id = "ChaCha20/Poly1305",
                kind = AlgorithmKind.CIPHER,
                family = AlgorithmFamily.CHACHA20_POLY1305,
                parameterSet = "ChaCha20-Poly1305 256-bit",
                classicalSecurityBits = 256,
                nistPqcCategory = null,
                quantumSafe = true,
                standardReference = "RFC 8439 / RFC 9053",
                joseIdentifier = null,
                coseIdentifier = 24,
                coseName = "ChaCha20/Poly1305",
                x509Oid = "1.2.840.113549.1.9.16.3.18",
                keySizeBits = 256,
                aliases = listOf("CHACHA20_POLY1305", "ChaCha20-Poly1305"),
            ),

            // =========================================================================
            // Key Wrap / Key Encryption Algorithms
            // =========================================================================
            AlgorithmDescriptor(
                id = "RSA1_5",
                kind = AlgorithmKind.KEY_WRAP,
                family = AlgorithmFamily.RSA,
                parameterSet = "RSAES-PKCS1-v1_5",
                classicalSecurityBits = 112,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 8017 / RFC 7518 Section 4.2",
                joseIdentifier = "RSA1_5",
                coseIdentifier = null,
                coseName = null,
                x509Oid = "1.2.840.113549.1.1.1",
                cryptoAlg = CryptoAlg.RSA,
            ),
            AlgorithmDescriptor(
                id = "RSA-OAEP",
                kind = AlgorithmKind.KEY_WRAP,
                family = AlgorithmFamily.RSA,
                parameterSet = "RSAES-OAEP / SHA-1 / MGF1",
                classicalSecurityBits = 112,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 8017 / RFC 7518 Section 4.3",
                joseIdentifier = "RSA-OAEP",
                coseIdentifier = -40,
                coseName = "RSAES-OAEP w/ RFC 8017 default parameters",
                x509Oid = "1.2.840.113549.1.1.7",
                cryptoAlg = CryptoAlg.RSA,
                aliases = listOf("RSA_OAEP"),
            ),
            AlgorithmDescriptor(
                id = "RSA-OAEP-256",
                kind = AlgorithmKind.KEY_WRAP,
                family = AlgorithmFamily.RSA,
                parameterSet = "RSAES-OAEP / SHA-256 / MGF1",
                classicalSecurityBits = 112,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 8017 / RFC 7518 Section 4.3",
                joseIdentifier = "RSA-OAEP-256",
                coseIdentifier = -41,
                coseName = "RSAES-OAEP w/ SHA-256",
                x509Oid = "1.2.840.113549.1.1.7",
                cryptoAlg = CryptoAlg.RSA,
                digestBits = 256,
                aliases = listOf("RSA_OAEP_256"),
            ),
            AlgorithmDescriptor(
                id = "RSA-OAEP-384",
                kind = AlgorithmKind.KEY_WRAP,
                family = AlgorithmFamily.RSA,
                parameterSet = "RSAES-OAEP / SHA-384 / MGF1",
                classicalSecurityBits = 112,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 8017 / RFC 7518",
                joseIdentifier = "RSA-OAEP-384",
                coseIdentifier = null,
                coseName = null,
                x509Oid = "1.2.840.113549.1.1.7",
                cryptoAlg = CryptoAlg.RSA,
                digestBits = 384,
                aliases = listOf("RSA_OAEP_384"),
            ),
            AlgorithmDescriptor(
                id = "RSA-OAEP-512",
                kind = AlgorithmKind.KEY_WRAP,
                family = AlgorithmFamily.RSA,
                parameterSet = "RSAES-OAEP / SHA-512 / MGF1",
                classicalSecurityBits = 112,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 8017 / RFC 7518 / RFC 8230",
                joseIdentifier = "RSA-OAEP-512",
                coseIdentifier = -42,
                coseName = "RSAES-OAEP w/ SHA-512",
                x509Oid = "1.2.840.113549.1.1.7",
                cryptoAlg = CryptoAlg.RSA,
                digestBits = 512,
                aliases = listOf("RSA_OAEP_512"),
            ),
            AlgorithmDescriptor(
                id = "A128KW",
                kind = AlgorithmKind.KEY_WRAP,
                family = AlgorithmFamily.AES,
                parameterSet = "AES-128 Key Wrap",
                classicalSecurityBits = 128,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 3394 / RFC 7518 / RFC 9053",
                joseIdentifier = "A128KW",
                coseIdentifier = -3,
                coseName = "A128KW",
                x509Oid = "2.16.840.1.101.3.4.1.5",
                keySizeBits = 128,
            ),
            AlgorithmDescriptor(
                id = "A192KW",
                kind = AlgorithmKind.KEY_WRAP,
                family = AlgorithmFamily.AES,
                parameterSet = "AES-192 Key Wrap",
                classicalSecurityBits = 192,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 3394 / RFC 7518 / RFC 9053",
                joseIdentifier = "A192KW",
                coseIdentifier = -4,
                coseName = "A192KW",
                x509Oid = "2.16.840.1.101.3.4.1.25",
                keySizeBits = 192,
            ),
            AlgorithmDescriptor(
                id = "A256KW",
                kind = AlgorithmKind.KEY_WRAP,
                family = AlgorithmFamily.AES,
                parameterSet = "AES-256 Key Wrap",
                classicalSecurityBits = 256,
                nistPqcCategory = null,
                quantumSafe = true,
                standardReference = "RFC 3394 / RFC 7518 / RFC 9053",
                joseIdentifier = "A256KW",
                coseIdentifier = -5,
                coseName = "A256KW",
                x509Oid = "2.16.840.1.101.3.4.1.45",
                keySizeBits = 256,
            ),
            AlgorithmDescriptor(
                id = "A128GCMKW",
                kind = AlgorithmKind.KEY_WRAP,
                family = AlgorithmFamily.AES,
                parameterSet = "AES-128-GCM Key Wrap",
                classicalSecurityBits = 128,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 7518 Section 4.7",
                joseIdentifier = "A128GCMKW",
                coseIdentifier = null,
                coseName = null,
                x509Oid = null,
                keySizeBits = 128,
            ),
            AlgorithmDescriptor(
                id = "A192GCMKW",
                kind = AlgorithmKind.KEY_WRAP,
                family = AlgorithmFamily.AES,
                parameterSet = "AES-192-GCM Key Wrap",
                classicalSecurityBits = 192,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 7518 Section 4.7",
                joseIdentifier = "A192GCMKW",
                coseIdentifier = null,
                coseName = null,
                x509Oid = null,
                keySizeBits = 192,
            ),
            AlgorithmDescriptor(
                id = "A256GCMKW",
                kind = AlgorithmKind.KEY_WRAP,
                family = AlgorithmFamily.AES,
                parameterSet = "AES-256-GCM Key Wrap",
                classicalSecurityBits = 256,
                nistPqcCategory = null,
                quantumSafe = true,
                standardReference = "RFC 7518 Section 4.7",
                joseIdentifier = "A256GCMKW",
                coseIdentifier = null,
                coseName = null,
                x509Oid = null,
                keySizeBits = 256,
            ),
            AlgorithmDescriptor(
                id = "PBES2-HS256+A128KW",
                kind = AlgorithmKind.KEY_WRAP,
                family = AlgorithmFamily.PBES2,
                parameterSet = "PBES2 / HMAC-SHA-256 / AES-128-KW",
                classicalSecurityBits = 128,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 7518 Section 4.8",
                joseIdentifier = "PBES2-HS256+A128KW",
                coseIdentifier = null,
                coseName = null,
                x509Oid = null,
                keySizeBits = 128,
                digestBits = 256,
                aliases = listOf("PBES2_HS256_A128KW"),
            ),
            AlgorithmDescriptor(
                id = "PBES2-HS384+A192KW",
                kind = AlgorithmKind.KEY_WRAP,
                family = AlgorithmFamily.PBES2,
                parameterSet = "PBES2 / HMAC-SHA-384 / AES-192-KW",
                classicalSecurityBits = 192,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 7518 Section 4.8",
                joseIdentifier = "PBES2-HS384+A192KW",
                coseIdentifier = null,
                coseName = null,
                x509Oid = null,
                keySizeBits = 192,
                digestBits = 384,
                aliases = listOf("PBES2_HS384_A192KW"),
            ),
            AlgorithmDescriptor(
                id = "PBES2-HS512+A256KW",
                kind = AlgorithmKind.KEY_WRAP,
                family = AlgorithmFamily.PBES2,
                parameterSet = "PBES2 / HMAC-SHA-512 / AES-256-KW",
                classicalSecurityBits = 256,
                nistPqcCategory = null,
                quantumSafe = true,
                standardReference = "RFC 7518 Section 4.8",
                joseIdentifier = "PBES2-HS512+A256KW",
                coseIdentifier = null,
                coseName = null,
                x509Oid = null,
                keySizeBits = 256,
                digestBits = 512,
                aliases = listOf("PBES2_HS512_A256KW"),
            ),
            AlgorithmDescriptor(
                id = "dir",
                kind = AlgorithmKind.KEY_WRAP,
                family = AlgorithmFamily.DIRECT,
                parameterSet = "Direct CEK",
                classicalSecurityBits = null,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 7518 Section 4.5 / RFC 9053",
                joseIdentifier = "dir",
                coseIdentifier = -6,
                coseName = "direct",
                x509Oid = null,
                aliases = listOf("direct", "DIR", "DIRECT"),
            ),

            // =========================================================================
            // Message Authentication Codes (MAC)
            // =========================================================================
            AlgorithmDescriptor(
                id = "HS256/64",
                kind = AlgorithmKind.MAC,
                family = AlgorithmFamily.HMAC,
                parameterSet = "HMAC-SHA-256 (64-bit tag)",
                classicalSecurityBits = 64,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 2104 / RFC 9053",
                joseIdentifier = null,
                coseIdentifier = 4,
                coseName = "HMAC 256/64",
                x509Oid = "1.2.840.113549.2.9",
                cryptoAlg = CryptoAlg.HMAC,
                keySizeBits = 256,
                digestBits = 256,
                aliases = listOf("HS256_64", "HMAC256_64", "HMAC 256/64"),
            ),
            AlgorithmDescriptor(
                id = "HS256",
                kind = AlgorithmKind.MAC,
                family = AlgorithmFamily.HMAC,
                parameterSet = "HMAC-SHA-256",
                classicalSecurityBits = 256,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "RFC 2104 / RFC 7518 / RFC 9053",
                joseIdentifier = "HS256",
                coseIdentifier = 5,
                coseName = "HMAC 256/256",
                x509Oid = "1.2.840.113549.2.9",
                cryptoAlg = CryptoAlg.HMAC,
                keySizeBits = 256,
                digestBits = 256,
                aliases = listOf("HMAC_SHA256", "HMAC256_256", "HMAC 256/256"),
            ),
            AlgorithmDescriptor(
                id = "HS384",
                kind = AlgorithmKind.MAC,
                family = AlgorithmFamily.HMAC,
                parameterSet = "HMAC-SHA-384",
                classicalSecurityBits = 384,
                nistPqcCategory = null,
                quantumSafe = true,
                standardReference = "RFC 2104 / RFC 7518 / RFC 9053",
                joseIdentifier = "HS384",
                coseIdentifier = 6,
                coseName = "HMAC 384/384",
                x509Oid = "1.2.840.113549.2.10",
                cryptoAlg = CryptoAlg.HMAC,
                keySizeBits = 384,
                digestBits = 384,
                aliases = listOf("HMAC_SHA384", "HMAC384_384", "HMAC 384/384"),
            ),
            AlgorithmDescriptor(
                id = "HS512",
                kind = AlgorithmKind.MAC,
                family = AlgorithmFamily.HMAC,
                parameterSet = "HMAC-SHA-512",
                classicalSecurityBits = 512,
                nistPqcCategory = null,
                quantumSafe = true,
                standardReference = "RFC 2104 / RFC 7518 / RFC 9053",
                joseIdentifier = "HS512",
                coseIdentifier = 7,
                coseName = "HMAC 512/512",
                x509Oid = "1.2.840.113549.2.11",
                cryptoAlg = CryptoAlg.HMAC,
                keySizeBits = 512,
                digestBits = 512,
                aliases = listOf("HMAC_SHA512", "HMAC512_512", "HMAC 512/512"),
            ),

            // =========================================================================
            // Cryptographic Hash Functions
            // =========================================================================
            AlgorithmDescriptor(
                id = "SHA-256",
                kind = AlgorithmKind.HASH,
                family = AlgorithmFamily.SHA2,
                parameterSet = "SHA-256",
                classicalSecurityBits = 128,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "FIPS 180-4 / RFC 9054",
                joseIdentifier = null,
                coseIdentifier = -16,
                coseName = "SHA-256",
                x509Oid = "2.16.840.1.101.3.4.2.1",
                digestBits = 256,
                aliases = listOf("SHA256", "S256"),
            ),
            AlgorithmDescriptor(
                id = "SHA-384",
                kind = AlgorithmKind.HASH,
                family = AlgorithmFamily.SHA2,
                parameterSet = "SHA-384",
                classicalSecurityBits = 192,
                nistPqcCategory = null,
                quantumSafe = true,
                standardReference = "FIPS 180-4 / RFC 9054",
                joseIdentifier = null,
                coseIdentifier = -43,
                coseName = "SHA-384",
                x509Oid = "2.16.840.1.101.3.4.2.2",
                digestBits = 384,
                aliases = listOf("SHA384", "S384"),
            ),
            AlgorithmDescriptor(
                id = "SHA-512",
                kind = AlgorithmKind.HASH,
                family = AlgorithmFamily.SHA2,
                parameterSet = "SHA-512",
                classicalSecurityBits = 256,
                nistPqcCategory = null,
                quantumSafe = true,
                standardReference = "FIPS 180-4 / RFC 9054",
                joseIdentifier = null,
                coseIdentifier = -44,
                coseName = "SHA-512",
                x509Oid = "2.16.840.1.101.3.4.2.3",
                digestBits = 512,
                aliases = listOf("SHA512", "S512"),
            ),
            AlgorithmDescriptor(
                id = "SHA3-256",
                kind = AlgorithmKind.HASH,
                family = AlgorithmFamily.SHA3,
                parameterSet = "SHA3-256",
                classicalSecurityBits = 128,
                nistPqcCategory = null,
                quantumSafe = false,
                standardReference = "FIPS 202",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "2.16.840.1.101.3.4.2.8",
                digestBits = 256,
                aliases = listOf("SHA3_256", "S3-256"),
            ),
            AlgorithmDescriptor(
                id = "SHA3-384",
                kind = AlgorithmKind.HASH,
                family = AlgorithmFamily.SHA3,
                parameterSet = "SHA3-384",
                classicalSecurityBits = 192,
                nistPqcCategory = null,
                quantumSafe = true,
                standardReference = "FIPS 202",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "2.16.840.1.101.3.4.2.9",
                digestBits = 384,
                aliases = listOf("SHA3_384", "S3-384"),
            ),
            AlgorithmDescriptor(
                id = "SHA3-512",
                kind = AlgorithmKind.HASH,
                family = AlgorithmFamily.SHA3,
                parameterSet = "SHA3-512",
                classicalSecurityBits = 256,
                nistPqcCategory = null,
                quantumSafe = true,
                standardReference = "FIPS 202",
                joseIdentifier = null,
                coseIdentifier = null,
                coseName = null,
                x509Oid = "2.16.840.1.101.3.4.2.10",
                digestBits = 512,
                aliases = listOf("SHA3_512", "S3-512"),
            ),
        )

    private val byIdMap: Map<String, AlgorithmDescriptor> by lazy {
        all.associateBy { it.id.lowercase() }
    }

    private val byAliasMap: Map<String, AlgorithmDescriptor> by lazy {
        buildMap {
            fun addIfAbsent(key: String, value: AlgorithmDescriptor) {
                if (!containsKey(key)) put(key, value)
            }
            all.forEach { descriptor ->
                put(descriptor.id.lowercase(), descriptor)
                descriptor.joseIdentifier?.let { addIfAbsent(it.lowercase(), descriptor) }
                descriptor.coseName?.let { addIfAbsent(it.lowercase(), descriptor) }
                descriptor.x509Oid?.let { addIfAbsent(it.lowercase(), descriptor) }
                descriptor.aliases.forEach { alias -> addIfAbsent(alias.lowercase(), descriptor) }
            }
        }
    }

    /** Finds a descriptor by its exact canonical [id] (case-insensitive). */
    @JsStatic
    @JvmStatic
    fun byId(id: String): AlgorithmDescriptor? = byIdMap[id.trim().lowercase()]

    /**
     * Resolves a descriptor from a canonical ID, JOSE identifier, COSE name, X.509 OID, or known
     * internal alias (case-insensitive).
     */
    @JsStatic
    @JvmStatic
    fun resolve(identifier: String): AlgorithmDescriptor? = byAliasMap[identifier.trim().lowercase()]

    /** Returns all descriptors matching a [CryptoAlg]. */
    @JsStatic
    @JvmStatic
    fun byCryptoAlg(alg: CryptoAlg): List<AlgorithmDescriptor> =
        all.filter { it.cryptoAlg == alg || (alg.oid.isNotEmpty() && it.x509Oid == alg.oid) }

    /** Returns the primary descriptor for a [CryptoAlg]. */
    @JsStatic
    @JvmStatic
    fun primaryForCryptoAlg(alg: CryptoAlg): AlgorithmDescriptor? =
        all.firstOrNull { it.cryptoAlg == alg && (alg.oid.isEmpty() || it.x509Oid == alg.oid) }
            ?: byCryptoAlg(alg).firstOrNull()

    /** Returns all descriptors sharing a registered JOSE identifier (e.g. `"EdDSA"` maps to Ed25519 and Ed448). */
    @JsStatic
    @JvmStatic
    fun byJoseIdentifier(jose: String): List<AlgorithmDescriptor> =
        all.filter { it.joseIdentifier != null && it.joseIdentifier.equals(jose, ignoreCase = true) }

    /** Returns the primary descriptor for a [JwaAlgorithm]. */
    @JsStatic
    @JvmStatic
    fun forJwaAlgorithm(alg: JwaAlgorithm): AlgorithmDescriptor? =
        byJoseIdentifier(alg.value).firstOrNull()

    /** Returns all descriptors sharing a registered COSE integer identifier. */
    @JsStatic
    @JvmStatic
    fun byCoseIdentifier(coseId: Int): List<AlgorithmDescriptor> =
        all.filter { it.coseIdentifier == coseId }

    /** Returns the primary descriptor for a [CoseAlgorithm]. */
    @JsStatic
    @JvmStatic
    fun forCoseAlgorithm(alg: CoseAlgorithm): AlgorithmDescriptor? =
        all.firstOrNull { it.coseIdentifier == alg.value && it.coseName.equals(alg.id, ignoreCase = true) }
            ?: byCoseIdentifier(alg.value).firstOrNull()

    /** Returns all descriptors associated with an X.509 OID. */
    @JsStatic
    @JvmStatic
    fun byX509Oid(oid: String): List<AlgorithmDescriptor> =
        all.filter { it.x509Oid == oid || it.aliases.contains(oid) }

    /** Returns the primary descriptor for a [SignatureAlgorithm]. */
    @JsStatic
    @JvmStatic
    fun forSignatureAlgorithm(alg: SignatureAlgorithm): AlgorithmDescriptor? =
        resolve(alg.serialName)
            ?: alg.jose?.let { forJwaAlgorithm(it) }
            ?: alg.cose?.let { forCoseAlgorithm(it) }
            ?: primaryForCryptoAlg(alg.cryptoAlgorithm)

    /** Returns the descriptor for a [DigestAlg], or null for [DigestAlg.NONE]. */
    @JsStatic
    @JvmStatic
    fun forDigestAlgorithm(alg: DigestAlg): AlgorithmDescriptor? =
        if (alg == DigestAlg.NONE) {
            null
        } else {
            resolve(alg.javaName) ?: resolve(alg.internalName) ?: byX509Oid(alg.oid).firstOrNull()
        }

    /** Returns the descriptor for a [ContentEncryptionAlgorithm]. */
    @JsStatic
    @JvmStatic
    fun forContentEncryptionAlgorithm(alg: ContentEncryptionAlgorithm): AlgorithmDescriptor? =
        resolve(alg.identifier)

    /** Returns the descriptor for a [KeyWrapAlgorithm]. */
    @JsStatic
    @JvmStatic
    fun forKeyWrapAlgorithm(alg: KeyWrapAlgorithm): AlgorithmDescriptor? =
        resolve(alg.identifier)

    /** Returns the descriptor for a [KeyAgreementAlgorithm]. */
    @JsStatic
    @JvmStatic
    fun forKeyAgreementAlgorithm(alg: KeyAgreementAlgorithm): AlgorithmDescriptor? =
        resolve(alg.identifier)
}
