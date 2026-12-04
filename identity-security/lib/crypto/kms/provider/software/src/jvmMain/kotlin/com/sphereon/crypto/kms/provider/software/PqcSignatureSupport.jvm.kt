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

import com.sphereon.crypto.core.generic.SignatureAlgorithm
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1TaggedObject
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo
import org.bouncycastle.jcajce.interfaces.MLDSAPrivateKey
import org.bouncycastle.jcajce.interfaces.MLDSAPublicKey
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec
import org.bouncycastle.jcajce.spec.MLDSAPrivateKeySpec
import org.bouncycastle.jcajce.spec.MLDSAPublicKeySpec
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyGenerationParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyPairGenerator
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner
import org.bouncycastle.pqc.crypto.util.PrivateKeyFactory
import org.bouncycastle.crypto.params.ParametersWithRandom
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec

private val ALL_JVM_PQC_SIGNATURE_ALGORITHMS: Array<SignatureAlgorithm> =
    arrayOf(
        SignatureAlgorithm.ML_DSA_44,
        SignatureAlgorithm.ML_DSA_65,
        SignatureAlgorithm.ML_DSA_87,
        SignatureAlgorithm.SLH_DSA_SHA2_128S,
        SignatureAlgorithm.SLH_DSA_SHA2_128F,
        SignatureAlgorithm.SLH_DSA_SHA2_192S,
        SignatureAlgorithm.SLH_DSA_SHA2_192F,
        SignatureAlgorithm.SLH_DSA_SHA2_256S,
        SignatureAlgorithm.SLH_DSA_SHA2_256F,
        SignatureAlgorithm.SLH_DSA_SHAKE_128S,
        SignatureAlgorithm.SLH_DSA_SHAKE_128F,
        SignatureAlgorithm.SLH_DSA_SHAKE_192S,
        SignatureAlgorithm.SLH_DSA_SHAKE_192F,
        SignatureAlgorithm.SLH_DSA_SHAKE_256S,
        SignatureAlgorithm.SLH_DSA_SHAKE_256F,
    )

private const val ML_DSA_SEED_BYTES = 32

private fun ensureBcProvider(): String {
    if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
        Security.addProvider(BouncyCastleProvider())
    }
    return BouncyCastleProvider.PROVIDER_NAME
}

private fun SignatureAlgorithm.toMlDsaSpecOrNull(): MLDSAParameterSpec? =
    when (this) {
        SignatureAlgorithm.ML_DSA_44 -> MLDSAParameterSpec.ml_dsa_44
        SignatureAlgorithm.ML_DSA_65 -> MLDSAParameterSpec.ml_dsa_65
        SignatureAlgorithm.ML_DSA_87 -> MLDSAParameterSpec.ml_dsa_87
        else -> null
    }

private fun SignatureAlgorithm.toSlhDsaParamsOrNull(): SLHDSAParameters? =
    when (this) {
        SignatureAlgorithm.SLH_DSA_SHA2_128S -> SLHDSAParameters.sha2_128s
        SignatureAlgorithm.SLH_DSA_SHA2_128F -> SLHDSAParameters.sha2_128f
        SignatureAlgorithm.SLH_DSA_SHA2_192S -> SLHDSAParameters.sha2_192s
        SignatureAlgorithm.SLH_DSA_SHA2_192F -> SLHDSAParameters.sha2_192f
        SignatureAlgorithm.SLH_DSA_SHA2_256S -> SLHDSAParameters.sha2_256s
        SignatureAlgorithm.SLH_DSA_SHA2_256F -> SLHDSAParameters.sha2_256f
        SignatureAlgorithm.SLH_DSA_SHAKE_128S -> SLHDSAParameters.shake_128s
        SignatureAlgorithm.SLH_DSA_SHAKE_128F -> SLHDSAParameters.shake_128f
        SignatureAlgorithm.SLH_DSA_SHAKE_192S -> SLHDSAParameters.shake_192s
        SignatureAlgorithm.SLH_DSA_SHAKE_192F -> SLHDSAParameters.shake_192f
        SignatureAlgorithm.SLH_DSA_SHAKE_256S -> SLHDSAParameters.shake_256s
        SignatureAlgorithm.SLH_DSA_SHAKE_256F -> SLHDSAParameters.shake_256f
        else -> null
    }

internal actual fun supportedPqcSignatureAlgorithms(): Array<SignatureAlgorithm> = ALL_JVM_PQC_SIGNATURE_ALGORITHMS

internal actual fun generatePqcSignatureKeyPair(algorithm: SignatureAlgorithm): PqcRawKeyPair {
    val provider = ensureBcProvider()
    algorithm.toMlDsaSpecOrNull()?.let { spec ->
        val kpg = KeyPairGenerator.getInstance("ML-DSA", provider)
        kpg.initialize(spec, SecureRandom())
        val pair = kpg.generateKeyPair()
        val priv = pair.private as MLDSAPrivateKey
        val pub = pair.public as MLDSAPublicKey
        // Store and export the 32-byte FIPS 204 / RFC 9881 / RFC 9964 seed form.
        val seed = requireNotNull(priv.seed) { "BC ML-DSA generated key did not expose seed form" }
        return PqcRawKeyPair(
            publicKeyBytes = pub.publicData,
            privateKeyBytes = seed,
        )
    }
    algorithm.toSlhDsaParamsOrNull()?.let { params ->
        val gen = SLHDSAKeyPairGenerator()
        gen.init(SLHDSAKeyGenerationParameters(SecureRandom(), params))
        val pair = gen.generateKeyPair()
        val priv = pair.private as SLHDSAPrivateKeyParameters
        val pub = pair.public as SLHDSAPublicKeyParameters
        return PqcRawKeyPair(
            publicKeyBytes = pub.encoded,
            privateKeyBytes = priv.encoded,
        )
    }
    throw UnsupportedOperationException("Unsupported post-quantum signature algorithm: $algorithm")
}

internal actual fun normalizePqcImportedPrivateKey(
    algorithm: SignatureAlgorithm,
    privateKeyBytes: ByteArray,
    publicKeyBytes: ByteArray?,
): PqcRawKeyPair {
    val provider = ensureBcProvider()
    algorithm.toMlDsaSpecOrNull()?.let { spec ->
        val priv = decodeMlDsaPrivateKey(spec, privateKeyBytes, publicKeyBytes, provider)
        val derivedPub = priv.publicKey.publicData
        if (publicKeyBytes != null) {
            require(publicKeyBytes.contentEquals(derivedPub)) {
                "Imported ML-DSA public key bytes do not match private key material"
            }
        }
        // Prefer storing the 32-byte seed when available (seed import or PKCS#8 seed/both form);
        // keep expanded form when importing an expanded-only key that carries no seed.
        val canonicalPriv = priv.seed ?: priv.privateData
        return PqcRawKeyPair(
            publicKeyBytes = derivedPub,
            privateKeyBytes = canonicalPriv,
        )
    }
    algorithm.toSlhDsaParamsOrNull()?.let { params ->
        val priv = decodeSlhDsaPrivateKey(params, privateKeyBytes)
        val derivedPub = priv.encodedPublicKey
        if (publicKeyBytes != null) {
            require(publicKeyBytes.contentEquals(derivedPub)) {
                "Imported SLH-DSA public key bytes do not match private key material"
            }
        }
        return PqcRawKeyPair(
            publicKeyBytes = derivedPub,
            privateKeyBytes = priv.encoded,
        )
    }
    throw UnsupportedOperationException("Unsupported post-quantum signature algorithm: $algorithm")
}

internal actual fun signPqcRaw(
    algorithm: SignatureAlgorithm,
    privateKeyBytes: ByteArray,
    publicKeyBytes: ByteArray?,
    message: ByteArray,
): ByteArray {
    val provider = ensureBcProvider()
    algorithm.toMlDsaSpecOrNull()?.let { spec ->
        val priv = decodeMlDsaPrivateKey(spec, privateKeyBytes, publicKeyBytes, provider)
        val sig = Signature.getInstance("ML-DSA", provider)
        sig.initSign(priv, SecureRandom())
        sig.update(message)
        return sig.sign()
    }
    algorithm.toSlhDsaParamsOrNull()?.let { params ->
        val priv = decodeSlhDsaPrivateKey(params, privateKeyBytes)
        val signer = SLHDSASigner()
        // Hedged FIPS 205 pure-mode signing with SecureRandom
        signer.init(true, ParametersWithRandom(priv, SecureRandom()))
        return signer.generateSignature(message)
    }
    throw UnsupportedOperationException("Unsupported post-quantum signature algorithm: $algorithm")
}

internal actual fun verifyPqcRaw(
    algorithm: SignatureAlgorithm,
    publicKeyBytes: ByteArray,
    message: ByteArray,
    signature: ByteArray,
): Boolean {
    val provider = ensureBcProvider()
    algorithm.toMlDsaSpecOrNull()?.let { spec ->
        return try {
            val kf = KeyFactory.getInstance("ML-DSA", provider)
            val pub = kf.generatePublic(MLDSAPublicKeySpec(spec, publicKeyBytes))
            val sig = Signature.getInstance("ML-DSA", provider)
            sig.initVerify(pub)
            sig.update(message)
            sig.verify(signature)
        } catch (_: Exception) {
            false
        }
    }
    algorithm.toSlhDsaParamsOrNull()?.let { params ->
        return try {
            val pub = SLHDSAPublicKeyParameters(params, publicKeyBytes)
            val signer = SLHDSASigner()
            signer.init(false, pub)
            signer.verifySignature(message, signature)
        } catch (_: Exception) {
            false
        }
    }
    throw UnsupportedOperationException("Unsupported post-quantum signature algorithm: $algorithm")
}

private fun decodeMlDsaPrivateKey(
    spec: MLDSAParameterSpec,
    privateKeyBytes: ByteArray,
    publicKeyBytes: ByteArray?,
    provider: String,
): MLDSAPrivateKey {
    val kf = KeyFactory.getInstance("ML-DSA", provider)
    // 1. Compact 32-byte seed (FIPS 204 / RFC 9881 / RFC 9964 preferred form)
    if (privateKeyBytes.size == ML_DSA_SEED_BYTES) {
        return kf.generatePrivate(MLDSAPrivateKeySpec(spec, privateKeyBytes)) as MLDSAPrivateKey
    }
    // 2. PKCS#8 DER PrivateKeyInfo or RFC 9881 bare CHOICE ([0] seed tag 0x80 / SEQUENCE { seed, expanded } tag 0x30)
    if (privateKeyBytes.isNotEmpty() && (privateKeyBytes[0] == 0x30.toByte() || privateKeyBytes[0] == 0x80.toByte())) {
        if (privateKeyBytes[0] == 0x30.toByte()) {
            val pkcs8Parsed = runCatching { kf.generatePrivate(PKCS8EncodedKeySpec(privateKeyBytes)) as MLDSAPrivateKey }.getOrNull()
            if (pkcs8Parsed != null) {
                require(pkcs8Parsed.parameterSpec == spec) {
                    "Imported PKCS#8 ML-DSA key parameter set ${pkcs8Parsed.parameterSpec.name} does not match requested ${spec.name}"
                }
                return pkcs8Parsed
            }
        }
        // RFC 9881 bare CHOICE wrapper inside priv ([0] seed or SEQUENCE { seed, expanded })
        extractMlDsaSeedFromAsn1Choice(privateKeyBytes, kf, spec)?.let { seed ->
            return kf.generatePrivate(MLDSAPrivateKeySpec(spec, seed)) as MLDSAPrivateKey
        }
    }
    // 3. Expanded raw ML-DSA secret key (2560, 4032, or 4896 bytes per FIPS 204)
    return kf.generatePrivate(MLDSAPrivateKeySpec(spec, privateKeyBytes, publicKeyBytes)) as MLDSAPrivateKey
}

private fun extractMlDsaSeedFromAsn1Choice(
    bytes: ByteArray,
    kf: KeyFactory,
    spec: MLDSAParameterSpec,
): ByteArray? =
    when (val prim = runCatching { ASN1Primitive.fromByteArray(bytes) }.getOrNull()) {
        is ASN1TaggedObject -> {
            if (prim.tagNo == 0) {
                runCatching { ASN1OctetString.getInstance(prim, false).octets }.getOrNull()
                    ?.takeIf { it.size == ML_DSA_SEED_BYTES }
            } else {
                null
            }
        }
        is ASN1Sequence -> {
            if (prim.size() == 2) {
                val first = runCatching { ASN1OctetString.getInstance(prim.getObjectAt(0)).octets }.getOrNull()
                val second = runCatching { ASN1OctetString.getInstance(prim.getObjectAt(1)).octets }.getOrNull()
                if (first != null && first.size == ML_DSA_SEED_BYTES && second != null) {
                    val derived = (kf.generatePrivate(MLDSAPrivateKeySpec(spec, first)) as MLDSAPrivateKey).privateData
                    require(java.security.MessageDigest.isEqual(derived, second)) {
                        "RFC 9881 'both' ML-DSA expanded key does not match seed"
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

private fun decodeSlhDsaPrivateKey(
    params: SLHDSAParameters,
    privateKeyBytes: ByteArray,
): SLHDSAPrivateKeyParameters {
    val expectedRawLen = params.n * 4
    if (privateKeyBytes.size == expectedRawLen) {
        return SLHDSAPrivateKeyParameters(params, privateKeyBytes)
    }
    // Accept PKCS#8 DER PrivateKeyInfo (RFC 9909)
    if (privateKeyBytes.isNotEmpty() && privateKeyBytes[0] == 0x30.toByte()) {
        val parsed =
            runCatching {
                val pki = PrivateKeyInfo.getInstance(privateKeyBytes)
                PrivateKeyFactory.createKey(pki) as SLHDSAPrivateKeyParameters
            }.getOrNull()
        if (parsed != null) {
            require(parsed.parameters == params) {
                "Imported PKCS#8 SLH-DSA key parameter set ${parsed.parameters.name} does not match requested ${params.name}"
            }
            return parsed
        }
    }
    throw IllegalArgumentException(
        "Invalid SLH-DSA private key length ${privateKeyBytes.size} for ${params.name}; expected $expectedRawLen raw bytes or PKCS#8 DER",
    )
}
