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
import com.sphereon.crypto.pqc.PureKotlinMlDsa
import com.sphereon.crypto.pqc.PureKotlinSlhDsa

private val ALL_KMP_PQC_SIGNATURE_ALGORITHMS: Array<SignatureAlgorithm> =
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

internal actual fun supportedPqcSignatureAlgorithms(): Array<SignatureAlgorithm> = ALL_KMP_PQC_SIGNATURE_ALGORITHMS

internal actual fun generatePqcSignatureKeyPair(algorithm: SignatureAlgorithm): PqcRawKeyPair {
    if (PureKotlinMlDsa.paramsOrNull(algorithm) != null) {
        val (pk, seed) = PureKotlinMlDsa.generateKeyPair(algorithm)
        return PqcRawKeyPair(publicKeyBytes = pk, privateKeyBytes = seed)
    }
    if (PureKotlinSlhDsa.paramsOrNull(algorithm) != null) {
        val (pk, sk) = PureKotlinSlhDsa.generateKeyPair(algorithm)
        return PqcRawKeyPair(publicKeyBytes = pk, privateKeyBytes = sk)
    }
    throw UnsupportedOperationException("Unsupported post-quantum signature algorithm: $algorithm")
}

internal actual fun normalizePqcImportedPrivateKey(
    algorithm: SignatureAlgorithm,
    privateKeyBytes: ByteArray,
    publicKeyBytes: ByteArray?,
): PqcRawKeyPair {
    if (PureKotlinMlDsa.paramsOrNull(algorithm) != null) {
        val (pk, priv) = PureKotlinMlDsa.normalizeImportedPrivateKey(algorithm, privateKeyBytes, publicKeyBytes)
        return PqcRawKeyPair(publicKeyBytes = pk, privateKeyBytes = priv)
    }
    if (PureKotlinSlhDsa.paramsOrNull(algorithm) != null) {
        val (pk, priv) = PureKotlinSlhDsa.normalizeImportedPrivateKey(algorithm, privateKeyBytes, publicKeyBytes)
        return PqcRawKeyPair(publicKeyBytes = pk, privateKeyBytes = priv)
    }
    throw UnsupportedOperationException("Unsupported post-quantum signature algorithm: $algorithm")
}

internal actual fun signPqcRaw(
    algorithm: SignatureAlgorithm,
    privateKeyBytes: ByteArray,
    publicKeyBytes: ByteArray?,
    message: ByteArray,
): ByteArray {
    if (PureKotlinMlDsa.paramsOrNull(algorithm) != null) {
        return PureKotlinMlDsa.sign(algorithm, privateKeyBytes, message)
    }
    if (PureKotlinSlhDsa.paramsOrNull(algorithm) != null) {
        return PureKotlinSlhDsa.sign(algorithm, privateKeyBytes, message)
    }
    throw UnsupportedOperationException("Unsupported post-quantum signature algorithm: $algorithm")
}

internal actual fun verifyPqcRaw(
    algorithm: SignatureAlgorithm,
    publicKeyBytes: ByteArray,
    message: ByteArray,
    signature: ByteArray,
): Boolean {
    if (PureKotlinMlDsa.paramsOrNull(algorithm) != null) {
        return PureKotlinMlDsa.verify(algorithm, publicKeyBytes, message, signature)
    }
    if (PureKotlinSlhDsa.paramsOrNull(algorithm) != null) {
        return PureKotlinSlhDsa.verify(algorithm, publicKeyBytes, message, signature)
    }
    throw UnsupportedOperationException("Unsupported post-quantum signature algorithm: $algorithm")
}
