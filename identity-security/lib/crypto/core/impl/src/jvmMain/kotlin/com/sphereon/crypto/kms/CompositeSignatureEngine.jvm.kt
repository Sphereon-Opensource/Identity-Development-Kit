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

import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.kms.CompositeKeyPair
import com.sphereon.crypto.core.kms.CompositeSignatureAlgorithm
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA384Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithContext
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import org.bouncycastle.math.ec.FixedPointCombMultiplier
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner
import org.bouncycastle.util.BigIntegers
import java.math.BigInteger
import java.security.SecureRandom

private const val ML_DSA_SEED_SIZE = 32
private const val ED25519_KEY_SIZE = 32
private const val ED25519_SIG_SIZE = 64

private val COMPOSITE_PREFIX = "CompositeAlgorithmSignatures2025".encodeToByteArray()
private val COMPOSITE_RANDOM = SecureRandom()

// RFC 5915 / draft-ietf-jose-pq-composite-sigs-07 §4.2.2 Table 3 exact DER templates (no [1] publicKey)
private val P256_EC_PRIV_PREFIX = byteArrayOf(0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20)
private val P256_EC_PRIV_SUFFIX =
    byteArrayOf(0xA0.toByte(), 0x0A, 0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x03, 0x01, 0x07)
private val P384_EC_PRIV_PREFIX = byteArrayOf(0x30, 0x3E, 0x02, 0x01, 0x01, 0x04, 0x30)
private val P384_EC_PRIV_SUFFIX =
    byteArrayOf(0xA0.toByte(), 0x07, 0x06, 0x05, 0x2B, 0x81.toByte(), 0x04, 0x00, 0x22)

private val COMPOSITE_P256_DOMAIN: ECDomainParameters by lazy {
    val x9 = CustomNamedCurves.getByName("P-256")
    ECDomainParameters(x9.curve, x9.g, x9.n, x9.h)
}

private val COMPOSITE_P384_DOMAIN: ECDomainParameters by lazy {
    val x9 = CustomNamedCurves.getByName("P-384")
    ECDomainParameters(x9.curve, x9.g, x9.n, x9.h)
}

private val ALL_JVM_COMPOSITE_ALGORITHMS: Array<CompositeSignatureAlgorithm> =
    CompositeSignatureAlgorithm.entries.toTypedArray()

internal actual fun platformSupportedCompositeAlgorithms(): Array<CompositeSignatureAlgorithm> =
    ALL_JVM_COMPOSITE_ALGORITHMS

private fun CompositeSignatureAlgorithm.mlDsaParams(): MLDSAParameters =
    when (pqAlgorithm) {
        SignatureAlgorithm.ML_DSA_44 -> MLDSAParameters.ml_dsa_44
        SignatureAlgorithm.ML_DSA_65 -> MLDSAParameters.ml_dsa_65
        SignatureAlgorithm.ML_DSA_87 -> MLDSAParameters.ml_dsa_87
        else -> throw IllegalArgumentException("Unsupported ML-DSA component: $pqAlgorithm")
    }

private fun CompositeSignatureAlgorithm.ecDomainOrNull(): ECDomainParameters? =
    when (traditionalCurve) {
        "P-256" -> COMPOSITE_P256_DOMAIN
        "P-384" -> COMPOSITE_P384_DOMAIN
        else -> null
    }

private fun CompositeSignatureAlgorithm.coordSize(): Int =
    when (traditionalCurve) {
        "P-256" -> 32
        "P-384" -> 48
        "Ed25519" -> 32
        else -> throw IllegalArgumentException("Unsupported curve: $traditionalCurve")
    }

internal actual fun platformGenerateCompositeKeyPair(algorithm: CompositeSignatureAlgorithm): CompositeKeyPair {
    val mldsaGen = MLDSAKeyPairGenerator()
    mldsaGen.init(MLDSAKeyGenerationParameters(COMPOSITE_RANDOM, algorithm.mlDsaParams()))
    val pqPair = mldsaGen.generateKeyPair()
    val pqPriv = pqPair.private as MLDSAPrivateKeyParameters
    val pqPub = pqPair.public as MLDSAPublicKeyParameters
    val pqSeed = requireNotNull(pqPriv.seed) { "BC ML-DSA generated key did not expose 32-byte seed" }
    val pqPubBytes = pqPub.encoded

    val tradPubBytes: ByteArray
    val tradPrivBytes: ByteArray
    if (algorithm.traditionalCurve == "Ed25519") {
        val edPriv = Ed25519PrivateKeyParameters(COMPOSITE_RANDOM)
        tradPrivBytes = edPriv.encoded
        tradPubBytes = edPriv.generatePublicKey().encoded
    } else {
        val domain = requireNotNull(algorithm.ecDomainOrNull())
        val coordSize = algorithm.coordSize()
        val d = generateRandomScalar(domain.n)
        tradPubBytes = FixedPointCombMultiplier().multiply(domain.g, d).normalize().getEncoded(false)
        tradPrivBytes = encodeTable3EcPrivateKey(algorithm.traditionalCurve, BigIntegers.asUnsignedByteArray(coordSize, d), domain.n)
    }

    return CompositeKeyPair(
        algorithm = algorithm,
        publicKeyBytes = pqPubBytes + tradPubBytes,
        privateKeyBytes = pqSeed + tradPrivBytes,
    )
}

internal actual fun platformDeriveCompositePublicKey(
    algorithm: CompositeSignatureAlgorithm,
    privateKeyBytes: ByteArray,
): ByteArray {
    require(privateKeyBytes.size > ML_DSA_SEED_SIZE) {
        "Composite private key too short (${privateKeyBytes.size} bytes) for ${algorithm.identifier}"
    }
    val pqSeed = privateKeyBytes.copyOfRange(0, ML_DSA_SEED_SIZE)
    val tradPrivBytes = privateKeyBytes.copyOfRange(ML_DSA_SEED_SIZE, privateKeyBytes.size)
    val pqPriv = MLDSAPrivateKeyParameters(algorithm.mlDsaParams(), pqSeed)
    val pqPubBytes = pqPriv.publicKeyParameters.encoded

    val tradPubBytes =
        if (algorithm.traditionalCurve == "Ed25519") {
            require(tradPrivBytes.size == ED25519_KEY_SIZE) {
                "Expected $ED25519_KEY_SIZE-byte Ed25519 private key, got ${tradPrivBytes.size}"
            }
            Ed25519PrivateKeyParameters(tradPrivBytes, 0).generatePublicKey().encoded
        } else {
            val domain = requireNotNull(algorithm.ecDomainOrNull())
            val dBytes = decodeTable3EcPrivateKey(algorithm.traditionalCurve, tradPrivBytes, domain.n)
            val d = BigInteger(1, dBytes)
            FixedPointCombMultiplier().multiply(domain.g, d).normalize().getEncoded(false)
        }
    return pqPubBytes + tradPubBytes
}

internal actual fun platformCompositeSign(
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

    // 1. ML-DSA signature over M' with context = label
    val pqPriv = MLDSAPrivateKeyParameters(algorithm.mlDsaParams(), pqSeed)
    val pqSigner = MLDSASigner()
    pqSigner.init(true, ParametersWithContext(pqPriv, labelBytes))
    pqSigner.update(mPrime, 0, mPrime.size)
    val pqSig = pqSigner.generateSignature()
    require(pqSig.size == algorithm.pqSignatureBytes) {
        "Expected ${algorithm.pqSignatureBytes}-byte ML-DSA signature, got ${pqSig.size}"
    }

    // 2. Traditional signature over M'
    val tradSig =
        if (algorithm.traditionalCurve == "Ed25519") {
            require(tradPrivBytes.size == ED25519_KEY_SIZE) {
                "Expected $ED25519_KEY_SIZE-byte Ed25519 private key, got ${tradPrivBytes.size}"
            }
            val edPriv = Ed25519PrivateKeyParameters(tradPrivBytes, 0)
            val edSigner = Ed25519Signer()
            edSigner.init(true, edPriv)
            edSigner.update(mPrime, 0, mPrime.size)
            edSigner.generateSignature()
        } else {
            val domain = requireNotNull(algorithm.ecDomainOrNull())
            val dBytes = decodeTable3EcPrivateKey(algorithm.traditionalCurve, tradPrivBytes, domain.n)
            val d = BigInteger(1, dBytes)
            val ecdsaDigest =
                if (algorithm.traditionalCurve == "P-256") SHA256Digest() else SHA384Digest()
            val hashOfMPrime = computeDigest(ecdsaDigest, mPrime)
            val kCalcDigest =
                if (algorithm.traditionalCurve == "P-256") SHA256Digest() else SHA384Digest()
            val ecdsa = ECDSASigner(HMacDSAKCalculator(kCalcDigest))
            ecdsa.init(true, ECPrivateKeyParameters(d, domain))
            val rs = ecdsa.generateSignature(hashOfMPrime)
            val coordSize = algorithm.coordSize()
            encodeMinimalDerEcdsaSignature(
                BigIntegers.asUnsignedByteArray(coordSize, rs[0]),
                BigIntegers.asUnsignedByteArray(coordSize, rs[1]),
            )
        }

    return pqSig + tradSig
}

internal actual fun platformCompositeVerify(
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

    // 1. Verify ML-DSA signature over M' with context = label
    val pqValid =
        runCatching {
            val pqPub = MLDSAPublicKeyParameters(algorithm.mlDsaParams(), pqPubBytes)
            val pqVerifier = MLDSASigner()
            pqVerifier.init(false, ParametersWithContext(pqPub, labelBytes))
            pqVerifier.update(mPrime, 0, mPrime.size)
            pqVerifier.verifySignature(pqSigBytes)
        }.getOrDefault(false)

    // 2. Verify classical signature over M' (always evaluate both; require BOTH true)
    val tradValid =
        runCatching {
            if (algorithm.traditionalCurve == "Ed25519") {
                if (tradPubBytes.size != ED25519_KEY_SIZE || tradSigBytes.size != ED25519_SIG_SIZE) {
                    false
                } else {
                    val edPub = Ed25519PublicKeyParameters(tradPubBytes, 0)
                    val edVerifier = Ed25519Signer()
                    edVerifier.init(false, edPub)
                    edVerifier.update(mPrime, 0, mPrime.size)
                    edVerifier.verifySignature(tradSigBytes)
                }
            } else {
                val domain = requireNotNull(algorithm.ecDomainOrNull())
                val coordSize = algorithm.coordSize()
                if (tradPubBytes.size != 1 + 2 * coordSize || tradPubBytes[0] != 0x04.toByte()) {
                    false
                } else {
                    val point = domain.curve.decodePoint(tradPubBytes).normalize()
                    if (point.isInfinity || !point.isValid) {
                        false
                    } else {
                        val (rBytes, sBytes) = decodeMinimalDerEcdsaSignature(tradSigBytes, coordSize)
                        val r = BigInteger(1, rBytes)
                        val s = BigInteger(1, sBytes)
                        val ecdsaDigest =
                            if (algorithm.traditionalCurve == "P-256") SHA256Digest() else SHA384Digest()
                        val hashOfMPrime = computeDigest(ecdsaDigest, mPrime)
                        val ecdsa = ECDSASigner()
                        ecdsa.init(false, ECPublicKeyParameters(point, domain))
                        ecdsa.verifySignature(hashOfMPrime, r, s)
                    }
                }
            }
        }.getOrDefault(false)

    return pqValid && tradValid
}

/**
 * `M' = "CompositeAlgorithmSignatures2025" || label || 0x00 || PreHash(M)`
 * per `draft-ietf-jose-pq-composite-sigs-07`.
 */
private fun buildMPrime(
    algorithm: CompositeSignatureAlgorithm,
    message: ByteArray,
): ByteArray {
    val preHash =
        when (algorithm.preHashAlgorithm) {
            "SHA-256" -> computeDigest(SHA256Digest(), message)
            "SHA-512" -> computeDigest(SHA512Digest(), message)
            else -> throw IllegalArgumentException("Unsupported pre-hash: ${algorithm.preHashAlgorithm}")
        }
    val labelBytes = algorithm.label.encodeToByteArray()
    val out = ByteArray(COMPOSITE_PREFIX.size + labelBytes.size + 1 + preHash.size)
    var offset = 0
    COMPOSITE_PREFIX.copyInto(out, offset)
    offset += COMPOSITE_PREFIX.size
    labelBytes.copyInto(out, offset)
    offset += labelBytes.size
    out[offset++] = 0x00
    preHash.copyInto(out, offset)
    return out
}

private fun computeDigest(
    digest: org.bouncycastle.crypto.Digest,
    input: ByteArray,
): ByteArray {
    digest.update(input, 0, input.size)
    val out = ByteArray(digest.digestSize)
    digest.doFinal(out, 0)
    return out
}

private fun generateRandomScalar(order: BigInteger): BigInteger {
    val bitLength = order.bitLength()
    while (true) {
        val candidate = BigIntegers.createRandomBigInteger(bitLength, COMPOSITE_RANDOM)
        if (candidate > BigInteger.ZERO && candidate < order) {
            return candidate
        }
    }
}

private fun encodeTable3EcPrivateKey(
    curve: String,
    dFixed: ByteArray,
    order: BigInteger,
): ByteArray {
    val (prefix, suffix, expectedSize) =
        when (curve) {
            "P-256" -> Triple(P256_EC_PRIV_PREFIX, P256_EC_PRIV_SUFFIX, 32)
            "P-384" -> Triple(P384_EC_PRIV_PREFIX, P384_EC_PRIV_SUFFIX, 48)
            else -> throw IllegalArgumentException("Unsupported curve: $curve")
        }
    require(dFixed.size == expectedSize) { "Expected $expectedSize-byte EC scalar for $curve" }
    val d = BigInteger(1, dFixed)
    require(d > BigInteger.ZERO && d < order) { "EC private scalar out of range for $curve" }
    return prefix + dFixed + suffix
}

private fun decodeTable3EcPrivateKey(
    curve: String,
    encoded: ByteArray,
    order: BigInteger,
): ByteArray {
    val (prefix, suffix, coordSize) =
        when (curve) {
            "P-256" -> Triple(P256_EC_PRIV_PREFIX, P256_EC_PRIV_SUFFIX, 32)
            "P-384" -> Triple(P384_EC_PRIV_PREFIX, P384_EC_PRIV_SUFFIX, 48)
            else -> throw IllegalArgumentException("Unsupported curve: $curve")
        }
    val expectedLen = prefix.size + coordSize + suffix.size
    require(encoded.size == expectedLen) {
        "Expected $expectedLen-byte Table 3 ECPrivateKey for $curve, got ${encoded.size}"
    }
    for (i in prefix.indices) {
        require(encoded[i] == prefix[i]) { "Invalid Table 3 ECPrivateKey prefix for $curve" }
    }
    val suffixStart = prefix.size + coordSize
    for (i in suffix.indices) {
        require(encoded[suffixStart + i] == suffix[i]) { "Invalid Table 3 ECPrivateKey parameters for $curve" }
    }
    val dBytes = encoded.copyOfRange(prefix.size, suffixStart)
    val d = BigInteger(1, dBytes)
    require(d > BigInteger.ZERO && d < order) { "EC private scalar out of range for $curve" }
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
    if (needsLeadingZero) {
        out[dst++] = 0x00
    }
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
