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

import com.sphereon.crypto.core.kms.CompositeKeyPair
import com.sphereon.crypto.core.kms.CompositeSignatureAlgorithm
import dev.whyoleg.cryptography.random.CryptographyRandom

/**
 * Pure Kotlin Multiplatform `draft-ietf-jose-pq-composite-sigs-07` engine used by all non-JVM
 * targets (`js`, `wasmJs`, `iosArm64`, `iosSimulatorArm64`, `linuxX64`) and cross-verified against
 * JVM / Bouncy Castle.
 */
object PureKotlinCompositeSignatureEngine {
    private const val ML_DSA_SEED_SIZE = 32
    private const val ED25519_KEY_SIZE = 32
    private const val ED25519_SIG_SIZE = 64

    private val COMPOSITE_PREFIX = "CompositeAlgorithmSignatures2025".encodeToByteArray()

    // RFC 5915 / draft-ietf-jose-pq-composite-sigs-07 §4.2.2 Table 3 exact DER templates
    private val P256_EC_PRIV_PREFIX = byteArrayOf(0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20)
    private val P256_EC_PRIV_SUFFIX =
        byteArrayOf(0xA0.toByte(), 0x0A, 0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x03, 0x01, 0x07)
    private val P384_EC_PRIV_PREFIX = byteArrayOf(0x30, 0x3E, 0x02, 0x01, 0x01, 0x04, 0x30)
    private val P384_EC_PRIV_SUFFIX =
        byteArrayOf(0xA0.toByte(), 0x07, 0x06, 0x05, 0x2B, 0x81.toByte(), 0x04, 0x00, 0x22)

    private val ALL_ALGORITHMS: Array<CompositeSignatureAlgorithm> =
        CompositeSignatureAlgorithm.entries.toTypedArray()

    fun supportedAlgorithms(): Array<CompositeSignatureAlgorithm> = ALL_ALGORITHMS

    private fun CompositeSignatureAlgorithm.ecCurveOrNull(): KmpClassicalCurves.WeierstrassCurve? =
        when (traditionalCurve) {
            "P-256" -> KmpClassicalCurves.P256
            "P-384" -> KmpClassicalCurves.P384
            else -> null
        }

    fun generateKeyPair(algorithm: CompositeSignatureAlgorithm): CompositeKeyPair {
        val (pqPubBytes, pqSeed) = PureKotlinMlDsa.generateKeyPair(algorithm.pqAlgorithm)
        val tradPubBytes: ByteArray
        val tradPrivBytes: ByteArray
        if (algorithm.traditionalCurve == "Ed25519") {
            tradPrivBytes = CryptographyRandom.nextBytes(ED25519_KEY_SIZE)
            tradPubBytes = KmpClassicalCurves.ed25519PublicFromPrivate(tradPrivBytes)
        } else {
            val curve = requireNotNull(algorithm.ecCurveOrNull())
            val dBytes = KmpClassicalCurves.generateRandomEcScalar(curve)
            tradPubBytes = KmpClassicalCurves.ecPublicFromPrivate(curve, dBytes)
            tradPrivBytes = encodeTable3EcPrivateKey(algorithm.traditionalCurve, dBytes, curve)
        }
        return CompositeKeyPair(
            algorithm = algorithm,
            publicKeyBytes = pqPubBytes + tradPubBytes,
            privateKeyBytes = pqSeed + tradPrivBytes,
        )
    }

    fun derivePublicKey(
        algorithm: CompositeSignatureAlgorithm,
        privateKeyBytes: ByteArray,
    ): ByteArray {
        require(privateKeyBytes.size > ML_DSA_SEED_SIZE) {
            "Composite private key too short (${privateKeyBytes.size} bytes) for ${algorithm.identifier}"
        }
        val pqSeed = privateKeyBytes.copyOfRange(0, ML_DSA_SEED_SIZE)
        val tradPrivBytes = privateKeyBytes.copyOfRange(ML_DSA_SEED_SIZE, privateKeyBytes.size)
        val (pqPubBytes, _) = PureKotlinMlDsa.keyGenInternal(algorithm.pqAlgorithm, pqSeed)
        val tradPubBytes =
            if (algorithm.traditionalCurve == "Ed25519") {
                require(tradPrivBytes.size == ED25519_KEY_SIZE) {
                    "Expected $ED25519_KEY_SIZE-byte Ed25519 private key, got ${tradPrivBytes.size}"
                }
                KmpClassicalCurves.ed25519PublicFromPrivate(tradPrivBytes)
            } else {
                val curve = requireNotNull(algorithm.ecCurveOrNull())
                val dBytes = decodeTable3EcPrivateKey(algorithm.traditionalCurve, tradPrivBytes, curve)
                KmpClassicalCurves.ecPublicFromPrivate(curve, dBytes)
            }
        return pqPubBytes + tradPubBytes
    }

    fun sign(
        algorithm: CompositeSignatureAlgorithm,
        privateKeyBytes: ByteArray,
        message: ByteArray,
    ): ByteArray {
        require(privateKeyBytes.size > ML_DSA_SEED_SIZE) {
            "Composite private key too short (${privateKeyBytes.size} bytes) for ${algorithm.identifier}"
        }
        val pqSeed = privateKeyBytes.copyOfRange(0, ML_DSA_SEED_SIZE)
        val tradPrivBytes = privateKeyBytes.copyOfRange(ML_DSA_SEED_SIZE, privateKeyBytes.size)
        val mPrime = buildMPrime(algorithm, message)
        val labelBytes = algorithm.label.encodeToByteArray()

        val pqSig =
            PureKotlinMlDsa.sign(
                algorithm = algorithm.pqAlgorithm,
                privateKeyBytes = pqSeed,
                message = mPrime,
                context = labelBytes,
            )
        require(pqSig.size == algorithm.pqSignatureBytes) {
            "Expected ${algorithm.pqSignatureBytes}-byte ML-DSA signature, got ${pqSig.size}"
        }

        val tradSig =
            if (algorithm.traditionalCurve == "Ed25519") {
                require(tradPrivBytes.size == ED25519_KEY_SIZE) {
                    "Expected $ED25519_KEY_SIZE-byte Ed25519 private key, got ${tradPrivBytes.size}"
                }
                KmpClassicalCurves.ed25519Sign(tradPrivBytes, mPrime)
            } else {
                val curve = requireNotNull(algorithm.ecCurveOrNull())
                val dBytes = decodeTable3EcPrivateKey(algorithm.traditionalCurve, tradPrivBytes, curve)
                val hashOfMPrime =
                    if (algorithm.traditionalCurve == "P-256") {
                        KmpHashesAndAeads.sha256(mPrime)
                    } else {
                        KmpHashesAndAeads.sha384(mPrime)
                    }
                val (rBytes, sBytes) = KmpClassicalCurves.ecdsaSignHashDeterministic(curve, dBytes, hashOfMPrime)
                encodeMinimalDerEcdsaSignature(rBytes, sBytes)
            }
        return pqSig + tradSig
    }

    fun verify(
        algorithm: CompositeSignatureAlgorithm,
        publicKeyBytes: ByteArray,
        message: ByteArray,
        signature: ByteArray,
    ): Boolean {
        if (publicKeyBytes.size != algorithm.totalPublicKeyBytes) return false
        if (signature.size <= algorithm.pqSignatureBytes) return false

        val pqPubBytes = publicKeyBytes.copyOfRange(0, algorithm.pqPublicKeyBytes)
        val tradPubBytes = publicKeyBytes.copyOfRange(algorithm.pqPublicKeyBytes, publicKeyBytes.size)
        val pqSigBytes = signature.copyOfRange(0, algorithm.pqSignatureBytes)
        val tradSigBytes = signature.copyOfRange(algorithm.pqSignatureBytes, signature.size)

        val mPrime = buildMPrime(algorithm, message)
        val labelBytes = algorithm.label.encodeToByteArray()

        val pqValid =
            PureKotlinMlDsa.verify(
                algorithm = algorithm.pqAlgorithm,
                publicKeyBytes = pqPubBytes,
                message = mPrime,
                signature = pqSigBytes,
                context = labelBytes,
            )

        val tradValid =
            runCatching {
                if (algorithm.traditionalCurve == "Ed25519") {
                    if (tradPubBytes.size != ED25519_KEY_SIZE || tradSigBytes.size != ED25519_SIG_SIZE) {
                        false
                    } else {
                        KmpClassicalCurves.ed25519Verify(tradPubBytes, mPrime, tradSigBytes)
                    }
                } else {
                    val curve = requireNotNull(algorithm.ecCurveOrNull())
                    val (rBytes, sBytes) = decodeMinimalDerEcdsaSignature(tradSigBytes, curve.coordSize)
                    val hashOfMPrime =
                        if (algorithm.traditionalCurve == "P-256") {
                            KmpHashesAndAeads.sha256(mPrime)
                        } else {
                            KmpHashesAndAeads.sha384(mPrime)
                        }
                    KmpClassicalCurves.ecdsaVerifyHash(curve, tradPubBytes, hashOfMPrime, rBytes, sBytes)
                }
            }.getOrDefault(false)

        return pqValid && tradValid
    }

    private fun buildMPrime(
        algorithm: CompositeSignatureAlgorithm,
        message: ByteArray,
    ): ByteArray {
        val preHash =
            when (algorithm.preHashAlgorithm) {
                "SHA-256" -> KmpHashesAndAeads.sha256(message)
                "SHA-512" -> KmpHashesAndAeads.sha512(message)
                else -> throw IllegalArgumentException("Unsupported pre-hash: ${algorithm.preHashAlgorithm}")
            }
        val labelBytes = algorithm.label.encodeToByteArray()
        return KmpHashesAndAeads.concat(COMPOSITE_PREFIX, labelBytes, byteArrayOf(0x00), preHash)
    }

    private fun encodeTable3EcPrivateKey(
        curveName: String,
        dFixed: ByteArray,
        curve: KmpClassicalCurves.WeierstrassCurve,
    ): ByteArray {
        val (prefix, suffix) =
            when (curveName) {
                "P-256" -> P256_EC_PRIV_PREFIX to P256_EC_PRIV_SUFFIX
                "P-384" -> P384_EC_PRIV_PREFIX to P384_EC_PRIV_SUFFIX
                else -> throw IllegalArgumentException("Unsupported curve: $curveName")
            }
        require(dFixed.size == curve.coordSize) { "Expected ${curve.coordSize}-byte EC scalar for $curveName" }
        val d = KmpBigInt.fromBytesBigEndian(dFixed)
        require(!d.isZero && d < curve.n) { "EC private scalar out of range for $curveName" }
        return KmpHashesAndAeads.concat(prefix, dFixed, suffix)
    }

    private fun decodeTable3EcPrivateKey(
        curveName: String,
        encoded: ByteArray,
        curve: KmpClassicalCurves.WeierstrassCurve,
    ): ByteArray {
        val (prefix, suffix) =
            when (curveName) {
                "P-256" -> P256_EC_PRIV_PREFIX to P256_EC_PRIV_SUFFIX
                "P-384" -> P384_EC_PRIV_PREFIX to P384_EC_PRIV_SUFFIX
                else -> throw IllegalArgumentException("Unsupported curve: $curveName")
            }
        val expectedLen = prefix.size + curve.coordSize + suffix.size
        require(encoded.size == expectedLen) {
            "Expected $expectedLen-byte Table 3 ECPrivateKey for $curveName, got ${encoded.size}"
        }
        for (i in prefix.indices) {
            require(encoded[i] == prefix[i]) { "Invalid Table 3 ECPrivateKey prefix for $curveName" }
        }
        val suffixStart = prefix.size + curve.coordSize
        for (i in suffix.indices) {
            require(encoded[suffixStart + i] == suffix[i]) { "Invalid Table 3 ECPrivateKey parameters for $curveName" }
        }
        val dBytes = encoded.copyOfRange(prefix.size, suffixStart)
        val d = KmpBigInt.fromBytesBigEndian(dBytes)
        require(!d.isZero && d < curve.n) { "EC private scalar out of range for $curveName" }
        return dBytes
    }

    private fun encodeMinimalDerEcdsaSignature(
        r: ByteArray,
        s: ByteArray,
    ): ByteArray {
        val rDer = encodeMinimalDerPositiveInt(r)
        val sDer = encodeMinimalDerPositiveInt(s)
        val bodySize = rDer.size + sDer.size
        require(bodySize < 0x80) { "Unexpected ECDSA DER body size: $bodySize" }
        val out = ByteArray(2 + bodySize)
        out[0] = 0x30
        out[1] = bodySize.toByte()
        rDer.copyInto(out, 2)
        sDer.copyInto(out, 2 + rDer.size)
        return out
    }

    private fun encodeMinimalDerPositiveInt(unsignedBytes: ByteArray): ByteArray {
        var start = 0
        while (start < unsignedBytes.size - 1 && unsignedBytes[start] == 0x00.toByte()) {
            start++
        }
        val needsLeadingZero = (unsignedBytes[start].toInt() and 0x80) != 0
        val valueLen = unsignedBytes.size - start
        val totalLen = valueLen + if (needsLeadingZero) 1 else 0
        val out = ByteArray(2 + totalLen)
        out[0] = 0x02
        out[1] = totalLen.toByte()
        var dst = 2
        if (needsLeadingZero) out[dst++] = 0x00
        unsignedBytes.copyInto(out, destinationOffset = dst, startIndex = start)
        return out
    }

    private fun decodeMinimalDerEcdsaSignature(
        der: ByteArray,
        coordSize: Int,
    ): Pair<ByteArray, ByteArray> {
        val maxDerSize = if (coordSize == 32) 72 else 104
        require(der.size in 8..maxDerSize) { "ECDSA DER signature length ${der.size} out of bounds [8, $maxDerSize]" }
        require(der[0] == 0x30.toByte()) { "Expected ASN.1 SEQUENCE tag 0x30" }
        val seqLen = der[1].toInt() and 0xFF
        require(seqLen < 0x80 && 2 + seqLen == der.size) { "Non-minimal or invalid DER SEQUENCE length" }
        val (nextOffset, rBytes) = readMinimalDerPositiveInt(der, 2, coordSize)
        val (endOffset, sBytes) = readMinimalDerPositiveInt(der, nextOffset, coordSize)
        require(endOffset == der.size) { "Trailing bytes in ECDSA DER signature" }
        return rBytes to sBytes
    }

    private fun readMinimalDerPositiveInt(
        der: ByteArray,
        offset: Int,
        coordSize: Int,
    ): Pair<Int, ByteArray> {
        require(offset + 2 < der.size && der[offset] == 0x02.toByte()) { "Expected ASN.1 INTEGER tag 0x02" }
        val intLen = der[offset + 1].toInt() and 0xFF
        require(intLen in 1..127 && offset + 2 + intLen <= der.size) { "Invalid DER INTEGER length" }
        val first = der[offset + 2]
        require((first.toInt() and 0x80) == 0) { "ECDSA signature integer must be positive" }
        var magStart = offset + 2
        var magLen = intLen
        if (first == 0x00.toByte()) {
            require(intLen > 1 && (der[offset + 3].toInt() and 0x80) != 0) { "Non-minimal DER INTEGER padding" }
            magStart++
            magLen--
        }
        require(magLen in 1..coordSize) { "ECDSA integer exceeds coordinate size $coordSize" }
        val out = ByteArray(coordSize)
        der.copyInto(out, destinationOffset = coordSize - magLen, startIndex = magStart, endIndex = magStart + magLen)
        require(out.any { it != 0x00.toByte() }) { "ECDSA integer must not be zero" }
        return (offset + 2 + intLen) to out
    }
}
