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

import com.sphereon.crypto.core.kms.KemAlgorithm
import com.sphereon.crypto.core.kms.KemEncapsulationResult
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1TaggedObject
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.SHA3Digest
import org.bouncycastle.crypto.digests.SHAKEDigest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.jcajce.interfaces.MLKEMPrivateKey
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.math.ec.FixedPointCombMultiplier
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import org.bouncycastle.util.BigIntegers
import java.math.BigInteger
import java.security.KeyFactory
import java.security.SecureRandom
import java.security.Security
import java.security.spec.PKCS8EncodedKeySpec

private val ALL_JVM_PQC_KEM_ALGORITHMS: Array<KemAlgorithm> =
    arrayOf(
        KemAlgorithm.ML_KEM_512,
        KemAlgorithm.ML_KEM_768,
        KemAlgorithm.ML_KEM_1024,
        KemAlgorithm.MLKEM768_P256,
        KemAlgorithm.MLKEM1024_P384,
        KemAlgorithm.MLKEM768_X25519,
    )

private val SECURE_RANDOM = SecureRandom()

private val P256_DOMAIN: ECDomainParameters by lazy {
    val x9 = CustomNamedCurves.getByName("P-256")
    ECDomainParameters(x9.curve, x9.g, x9.n, x9.h)
}

private val P384_DOMAIN: ECDomainParameters by lazy {
    val x9 = CustomNamedCurves.getByName("P-384")
    ECDomainParameters(x9.curve, x9.g, x9.n, x9.h)
}

private data class HybridKemSpec(
    val algorithm: KemAlgorithm,
    val pqAlgorithm: KemAlgorithm,
    val traditionalElementSize: Int,
    val traditionalScalarSize: Int,
    val traditionalSeedSize: Int,
    val labelBytes: ByteArray,
    val isX25519: Boolean,
    val ecDomain: ECDomainParameters?,
)

private val HYBRID_SPECS: Map<KemAlgorithm, HybridKemSpec> by lazy {
    mapOf(
        KemAlgorithm.MLKEM768_P256 to
            HybridKemSpec(
                algorithm = KemAlgorithm.MLKEM768_P256,
                pqAlgorithm = KemAlgorithm.ML_KEM_768,
                traditionalElementSize = 65,
                traditionalScalarSize = 32,
                traditionalSeedSize = 128,
                labelBytes = "MLKEM768-P256".encodeToByteArray(),
                isX25519 = false,
                ecDomain = P256_DOMAIN,
            ),
        KemAlgorithm.MLKEM1024_P384 to
            HybridKemSpec(
                algorithm = KemAlgorithm.MLKEM1024_P384,
                pqAlgorithm = KemAlgorithm.ML_KEM_1024,
                traditionalElementSize = 97,
                traditionalScalarSize = 48,
                traditionalSeedSize = 48,
                labelBytes = "MLKEM1024-P384".encodeToByteArray(),
                isX25519 = false,
                ecDomain = P384_DOMAIN,
            ),
        KemAlgorithm.MLKEM768_X25519 to
            HybridKemSpec(
                algorithm = KemAlgorithm.MLKEM768_X25519,
                pqAlgorithm = KemAlgorithm.ML_KEM_768,
                traditionalElementSize = 32,
                traditionalScalarSize = 32,
                traditionalSeedSize = 32,
                // "\.//^\" (hex: 5c2e2f2f5e5c) per draft-irtf-cfrg-concrete-hybrid-kems / X-Wing
                labelBytes = byteArrayOf(0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c),
                isX25519 = true,
                ecDomain = null,
            ),
    )
}

private fun ensureBcKemProvider(): String {
    if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
        Security.addProvider(BouncyCastleProvider())
    }
    return BouncyCastleProvider.PROVIDER_NAME
}

private fun KemAlgorithm.toBcMlKemParameters(): MLKEMParameters =
    when (this) {
        KemAlgorithm.ML_KEM_512 -> MLKEMParameters.ml_kem_512
        KemAlgorithm.ML_KEM_768 -> MLKEMParameters.ml_kem_768
        KemAlgorithm.ML_KEM_1024 -> MLKEMParameters.ml_kem_1024
        else -> throw IllegalArgumentException("${this.identifier} is not a pure ML-KEM algorithm")
    }

private fun KemAlgorithm.toBcMlKemSpec(): MLKEMParameterSpec =
    when (this) {
        KemAlgorithm.ML_KEM_512 -> MLKEMParameterSpec.ml_kem_512
        KemAlgorithm.ML_KEM_768 -> MLKEMParameterSpec.ml_kem_768
        KemAlgorithm.ML_KEM_1024 -> MLKEMParameterSpec.ml_kem_1024
        else -> throw IllegalArgumentException("${this.identifier} is not a pure ML-KEM algorithm")
    }

internal actual fun supportedPqcKemAlgorithms(): Array<KemAlgorithm> = ALL_JVM_PQC_KEM_ALGORITHMS

internal actual fun generatePqcKemKeyPair(algorithm: KemAlgorithm): PqcRawKeyPair {
    if (algorithm.isHybrid) {
        val seed = ByteArray(algorithm.seedBytes)
        SECURE_RANDOM.nextBytes(seed)
        val expanded = expandHybridSeed(algorithm, seed)
        return PqcRawKeyPair(
            publicKeyBytes = expanded.publicKeyBytes,
            privateKeyBytes = seed,
        )
    }
    val gen = MLKEMKeyPairGenerator()
    gen.init(MLKEMKeyGenerationParameters(SECURE_RANDOM, algorithm.toBcMlKemParameters()))
    val pair = gen.generateKeyPair()
    val pub = pair.public as MLKEMPublicKeyParameters
    val priv = pair.private as MLKEMPrivateKeyParameters
    // Store and export the compact 64-byte (d || z) seed form per FIPS 203 / RFC 9935.
    val seed = requireNotNull(priv.seed) { "BC ML-KEM generated key did not expose 64-byte seed form" }
    return PqcRawKeyPair(
        publicKeyBytes = pub.encoded,
        privateKeyBytes = seed,
    )
}

internal actual fun normalizePqcKemImportedPrivateKey(
    algorithm: KemAlgorithm,
    privateKeyBytes: ByteArray,
    publicKeyBytes: ByteArray?,
): PqcRawKeyPair {
    if (algorithm.isHybrid) {
        val expanded = expandHybridSeed(algorithm, privateKeyBytes)
        if (publicKeyBytes != null) {
            require(expanded.publicKeyBytes.contentEquals(publicKeyBytes)) {
                "Imported ${algorithm.identifier} public key bytes do not match private seed"
            }
        }
        return PqcRawKeyPair(
            publicKeyBytes = expanded.publicKeyBytes,
            privateKeyBytes = privateKeyBytes.copyOf(),
        )
    }
    val priv = decodeMlKemPrivateKey(algorithm, privateKeyBytes)
    val derivedPub = priv.publicKey
    if (publicKeyBytes != null) {
        require(derivedPub.contentEquals(publicKeyBytes)) {
            "Imported ${algorithm.identifier} public key bytes do not match private key"
        }
    }
    // Prefer compact 64-byte seed form when available; keep expanded dk otherwise.
    val storedPriv = priv.seed ?: priv.encoded
    return PqcRawKeyPair(
        publicKeyBytes = derivedPub,
        privateKeyBytes = storedPriv,
    )
}

internal actual fun encapsulatePqcKem(
    algorithm: KemAlgorithm,
    publicKeyBytes: ByteArray,
): KemEncapsulationResult {
    if (algorithm.isHybrid) {
        return encapsulateHybridKem(algorithm, publicKeyBytes)
    }
    require(publicKeyBytes.size == algorithm.publicKeyBytes) {
        "${algorithm.identifier} encapsulation key must be ${algorithm.publicKeyBytes} bytes, got ${publicKeyBytes.size}"
    }
    val pub = MLKEMPublicKeyParameters(algorithm.toBcMlKemParameters(), publicKeyBytes)
    val generator = MLKEMGenerator(SECURE_RANDOM)
    val encapsulated = generator.generateEncapsulated(pub)
    return KemEncapsulationResult(
        ciphertext = encapsulated.encapsulation,
        sharedSecret = encapsulated.secret,
    )
}

internal actual fun decapsulatePqcKem(
    algorithm: KemAlgorithm,
    privateKeyBytes: ByteArray,
    ciphertext: ByteArray,
): ByteArray {
    if (algorithm.isHybrid) {
        return decapsulateHybridKem(algorithm, privateKeyBytes, ciphertext)
    }
    require(ciphertext.size == algorithm.ciphertextBytes) {
        "${algorithm.identifier} ciphertext must be ${algorithm.ciphertextBytes} bytes, got ${ciphertext.size}"
    }
    val priv = decodeMlKemPrivateKey(algorithm, privateKeyBytes)
    val extractor = MLKEMExtractor(priv)
    return extractor.extractSecret(ciphertext)
}

private data class ExpandedHybridKey(
    val spec: HybridKemSpec,
    val pqPriv: MLKEMPrivateKeyParameters,
    val tradEcScalar: BigInteger?,
    val tradX25519Priv: X25519PrivateKeyParameters?,
    val ekT: ByteArray,
    val publicKeyBytes: ByteArray,
)

/**
 * Expands a 32-byte hybrid KEM seed per `draft-irtf-cfrg-concrete-hybrid-kems-04` / `draft-ietf-hpke-pq-05` §4:
 * `seed_full = SHAKE256(seed, 64 + Nseed_T)` -> `ML-KEM.KeyGen_internal(seed_pq)` + `RandomScalar(seed_T)`.
 */
private fun expandHybridSeed(
    algorithm: KemAlgorithm,
    seed: ByteArray,
): ExpandedHybridKey {
    val spec = requireNotNull(HYBRID_SPECS[algorithm]) { "Unsupported hybrid KEM: ${algorithm.identifier}" }
    require(seed.size == algorithm.seedBytes) {
        "${algorithm.identifier} private seed must be ${algorithm.seedBytes} bytes, got ${seed.size}"
    }
    val seedFull = shake256(seed, 64 + spec.traditionalSeedSize)
    val seedPq = seedFull.copyOfRange(0, 64)
    val seedT = seedFull.copyOfRange(64, seedFull.size)
    val pqPriv = MLKEMPrivateKeyParameters(spec.pqAlgorithm.toBcMlKemParameters(), seedPq)
    val pqPubBytes = pqPriv.publicKey
    val tradEcScalar: BigInteger?
    val tradX25519Priv: X25519PrivateKeyParameters?
    val ekT: ByteArray
    if (spec.isX25519) {
        val xPriv = X25519PrivateKeyParameters(seedT, 0)
        tradX25519Priv = xPriv
        tradEcScalar = null
        ekT = xPriv.generatePublicKey().encoded
    } else {
        val domain = requireNotNull(spec.ecDomain)
        val scalarBytes = rejectionSampleEcScalar(domain.n, spec.traditionalScalarSize, seedT)
        val d = BigInteger(1, scalarBytes)
        tradEcScalar = d
        tradX25519Priv = null
        ekT = FixedPointCombMultiplier().multiply(domain.g, d).normalize().getEncoded(false)
    }
    return ExpandedHybridKey(
        spec = spec,
        pqPriv = pqPriv,
        tradEcScalar = tradEcScalar,
        tradX25519Priv = tradX25519Priv,
        ekT = ekT,
        publicKeyBytes = pqPubBytes + ekT,
    )
}

private fun encapsulateHybridKem(
    algorithm: KemAlgorithm,
    publicKeyBytes: ByteArray,
): KemEncapsulationResult {
    val spec = requireNotNull(HYBRID_SPECS[algorithm]) { "Unsupported hybrid KEM: ${algorithm.identifier}" }
    require(publicKeyBytes.size == algorithm.publicKeyBytes) {
        "${algorithm.identifier} encapsulation key must be ${algorithm.publicKeyBytes} bytes, got ${publicKeyBytes.size}"
    }
    val pqPubLen = spec.pqAlgorithm.publicKeyBytes
    val pqPubBytes = publicKeyBytes.copyOfRange(0, pqPubLen)
    val ekT = publicKeyBytes.copyOfRange(pqPubLen, publicKeyBytes.size)

    val pqPub = MLKEMPublicKeyParameters(spec.pqAlgorithm.toBcMlKemParameters(), pqPubBytes)
    val pqEncap = MLKEMGenerator(SECURE_RANDOM).generateEncapsulated(pqPub)
    val ctPq = pqEncap.encapsulation
    val ssPq = pqEncap.secret

    val ctT: ByteArray
    val ssT: ByteArray
    if (spec.isX25519) {
        val ephSeed = ByteArray(32)
        SECURE_RANDOM.nextBytes(ephSeed)
        val ephPriv = X25519PrivateKeyParameters(ephSeed, 0)
        ctT = ephPriv.generatePublicKey().encoded
        ssT = computeX25519Agreement(ephPriv, ekT)
    } else {
        val domain = requireNotNull(spec.ecDomain)
        val peerPoint = decodeAndValidateEcPoint(domain, ekT, spec.traditionalElementSize)
        val ephD = generateRandomEcScalar(domain.n)
        ctT = FixedPointCombMultiplier().multiply(domain.g, ephD).normalize().getEncoded(false)
        ssT = computeEcdhAgreement(domain, ephD, peerPoint, spec.traditionalScalarSize)
    }

    val ssH = c2priCombiner(ssPq, ssT, ctT, ekT, spec.labelBytes)
    return KemEncapsulationResult(
        ciphertext = ctPq + ctT,
        sharedSecret = ssH,
    )
}

private fun decapsulateHybridKem(
    algorithm: KemAlgorithm,
    privateKeyBytes: ByteArray,
    ciphertext: ByteArray,
): ByteArray {
    val spec = requireNotNull(HYBRID_SPECS[algorithm]) { "Unsupported hybrid KEM: ${algorithm.identifier}" }
    require(ciphertext.size == algorithm.ciphertextBytes) {
        "${algorithm.identifier} ciphertext must be ${algorithm.ciphertextBytes} bytes, got ${ciphertext.size}"
    }
    val expanded = expandHybridSeed(algorithm, privateKeyBytes)
    val pqCtLen = spec.pqAlgorithm.ciphertextBytes
    val ctPq = ciphertext.copyOfRange(0, pqCtLen)
    val ctT = ciphertext.copyOfRange(pqCtLen, ciphertext.size)

    val ssPq = MLKEMExtractor(expanded.pqPriv).extractSecret(ctPq)
    val ssT =
        if (spec.isX25519) {
            computeX25519Agreement(requireNotNull(expanded.tradX25519Priv), ctT)
        } else {
            val domain = requireNotNull(spec.ecDomain)
            val peerPoint = decodeAndValidateEcPoint(domain, ctT, spec.traditionalElementSize)
            computeEcdhAgreement(domain, requireNotNull(expanded.tradEcScalar), peerPoint, spec.traditionalScalarSize)
        }
    return c2priCombiner(ssPq, ssT, ctT, expanded.ekT, spec.labelBytes)
}

private fun shake256(
    input: ByteArray,
    outputLength: Int,
): ByteArray {
    val digest = SHAKEDigest(256)
    digest.update(input, 0, input.size)
    val out = ByteArray(outputLength)
    digest.doFinal(out, 0, outputLength)
    return out
}

/**
 * C2PRI combiner per `draft-irtf-cfrg-concrete-hybrid-kems-04` §3 / `draft-ietf-hpke-pq-05` §4:
 * `SHA3-256(ss_pq || ss_T || ct_T || ek_T || label)`.
 */
private fun c2priCombiner(
    ssPq: ByteArray,
    ssT: ByteArray,
    ctT: ByteArray,
    ekT: ByteArray,
    labelBytes: ByteArray,
): ByteArray {
    val digest = SHA3Digest(256)
    digest.update(ssPq, 0, ssPq.size)
    digest.update(ssT, 0, ssT.size)
    digest.update(ctT, 0, ctT.size)
    digest.update(ekT, 0, ekT.size)
    digest.update(labelBytes, 0, labelBytes.size)
    val out = ByteArray(32)
    digest.doFinal(out, 0)
    return out
}

private fun rejectionSampleEcScalar(
    order: BigInteger,
    scalarSize: Int,
    seed: ByteArray,
): ByteArray {
    var offset = 0
    while (offset + scalarSize <= seed.size) {
        val candidate = seed.copyOfRange(offset, offset + scalarSize)
        val value = BigInteger(1, candidate)
        if (value > BigInteger.ZERO && value < order) {
            return candidate
        }
        offset += scalarSize
    }
    throw IllegalStateException("Rejection sampling exhausted $scalarSize-byte EC scalar seed")
}

private fun generateRandomEcScalar(order: BigInteger): BigInteger {
    val bitLength = order.bitLength()
    while (true) {
        val candidate = BigIntegers.createRandomBigInteger(bitLength, SECURE_RANDOM)
        if (candidate > BigInteger.ZERO && candidate < order) {
            return candidate
        }
    }
}

private fun decodeAndValidateEcPoint(
    domain: ECDomainParameters,
    encoded: ByteArray,
    expectedSize: Int,
): org.bouncycastle.math.ec.ECPoint {
    require(encoded.size == expectedSize && encoded[0] == 0x04.toByte()) {
        "Expected uncompressed X9.62 EC point of $expectedSize bytes, got ${encoded.size}"
    }
    val point = domain.curve.decodePoint(encoded).normalize()
    require(!point.isInfinity && point.isValid) {
        "EC public point is not on curve or is point at infinity"
    }
    return point
}

private fun computeEcdhAgreement(
    domain: ECDomainParameters,
    privateScalar: BigInteger,
    peerPoint: org.bouncycastle.math.ec.ECPoint,
    scalarSize: Int,
): ByteArray {
    val agreement = ECDHBasicAgreement()
    agreement.init(ECPrivateKeyParameters(privateScalar, domain))
    val z = agreement.calculateAgreement(ECPublicKeyParameters(peerPoint, domain))
    return BigIntegers.asUnsignedByteArray(scalarSize, z)
}

private fun computeX25519Agreement(
    privateKey: X25519PrivateKeyParameters,
    peerPublicBytes: ByteArray,
): ByteArray {
    require(peerPublicBytes.size == 32) {
        "Expected 32-byte X25519 public key, got ${peerPublicBytes.size}"
    }
    val peerPub = X25519PublicKeyParameters(peerPublicBytes, 0)
    val sharedSecret = ByteArray(32)
    val agreement = X25519Agreement()
    agreement.init(privateKey)
    agreement.calculateAgreement(peerPub, sharedSecret, 0)
    var acc = 0
    for (b in sharedSecret) {
        acc = acc or (b.toInt() and 0xFF)
    }
    require(acc != 0) { "Non-contributory X25519 shared secret (all-zero output)" }
    return sharedSecret
}

private fun decodeMlKemPrivateKey(
    algorithm: KemAlgorithm,
    privateKeyBytes: ByteArray,
): MLKEMPrivateKeyParameters {
    val params = algorithm.toBcMlKemParameters()
    // 1. Compact 64-byte (d || z) seed or expanded dk (1632 / 2400 / 3168 bytes)
    if (privateKeyBytes.size == algorithm.seedBytes || privateKeyBytes.size == algorithm.expandedPrivateKeyBytes) {
        return MLKEMPrivateKeyParameters(params, privateKeyBytes)
    }
    // 2. RFC 9935 PKCS#8 DER PrivateKeyInfo or bare CHOICE ([0] seed tag 0x80 / SEQUENCE { seed, expanded } tag 0x30)
    if (privateKeyBytes.isNotEmpty() && (privateKeyBytes[0] == 0x30.toByte() || privateKeyBytes[0] == 0x80.toByte())) {
        if (privateKeyBytes[0] == 0x30.toByte()) {
            val provider = ensureBcKemProvider()
            val kf = KeyFactory.getInstance("ML-KEM", provider)
            val parsed = runCatching { kf.generatePrivate(PKCS8EncodedKeySpec(privateKeyBytes)) as MLKEMPrivateKey }.getOrNull()
            if (parsed != null) {
                require(parsed.parameterSpec == algorithm.toBcMlKemSpec()) {
                    "Imported PKCS#8 ML-KEM key parameter set ${parsed.parameterSpec.name} does not match ${algorithm.identifier}"
                }
                val raw = parsed.seed ?: parsed.privateData
                return MLKEMPrivateKeyParameters(params, raw)
            }
        }
        // Bare RFC 9935 ML-KEM-PrivateKey CHOICE ([0] seed or SEQUENCE { seed, expanded })
        extractMlKemSeedFromAsn1Choice(privateKeyBytes, algorithm.seedBytes, params)?.let { seed ->
            return MLKEMPrivateKeyParameters(params, seed)
        }
    }
    throw IllegalArgumentException(
        "Unsupported ${algorithm.identifier} private key encoding (${privateKeyBytes.size} bytes); " +
            "expected ${algorithm.seedBytes}-byte seed, ${algorithm.expandedPrivateKeyBytes}-byte expanded dk, or PKCS#8 DER",
    )
}

private fun extractMlKemSeedFromAsn1Choice(
    bytes: ByteArray,
    seedLen: Int,
    params: MLKEMParameters,
): ByteArray? =
    when (val prim = runCatching { ASN1Primitive.fromByteArray(bytes) }.getOrNull()) {
        is ASN1TaggedObject -> {
            if (prim.tagNo == 0) {
                runCatching { ASN1OctetString.getInstance(prim, false).octets }.getOrNull()
                    ?.takeIf { it.size == seedLen }
            } else {
                null
            }
        }
        is ASN1Sequence -> {
            if (prim.size() == 2) {
                val first = runCatching { ASN1OctetString.getInstance(prim.getObjectAt(0)).octets }.getOrNull()
                val second = runCatching { ASN1OctetString.getInstance(prim.getObjectAt(1)).octets }.getOrNull()
                if (first != null && first.size == seedLen && second != null) {
                    val derived = MLKEMPrivateKeyParameters(params, first).encoded
                    require(java.security.MessageDigest.isEqual(derived, second)) {
                        "RFC 9935 'both' ML-KEM expanded key does not match seed"
                    }
                    first
                } else {
                    null
                }
            } else {
                null
            }
        }
        else -> null
    }
