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
import com.sphereon.crypto.pqc.PureKotlinMlKem

private val ALL_KMP_PQC_KEM_ALGORITHMS: Array<KemAlgorithm> =
    arrayOf(
        KemAlgorithm.ML_KEM_512,
        KemAlgorithm.ML_KEM_768,
        KemAlgorithm.ML_KEM_1024,
        KemAlgorithm.MLKEM768_P256,
        KemAlgorithm.MLKEM1024_P384,
        KemAlgorithm.MLKEM768_X25519,
    )

internal actual fun supportedPqcKemAlgorithms(): Array<KemAlgorithm> = ALL_KMP_PQC_KEM_ALGORITHMS

internal actual fun generatePqcKemKeyPair(algorithm: KemAlgorithm): PqcRawKeyPair {
    val (pk, priv) = PureKotlinMlKem.generateHybridOrPureKeyPair(algorithm)
    return PqcRawKeyPair(publicKeyBytes = pk, privateKeyBytes = priv)
}

internal actual fun normalizePqcKemImportedPrivateKey(
    algorithm: KemAlgorithm,
    privateKeyBytes: ByteArray,
    publicKeyBytes: ByteArray?,
): PqcRawKeyPair {
    val (pk, priv) = PureKotlinMlKem.normalizeHybridOrPureImportedPrivateKey(algorithm, privateKeyBytes, publicKeyBytes)
    return PqcRawKeyPair(publicKeyBytes = pk, privateKeyBytes = priv)
}

internal actual fun encapsulatePqcKem(
    algorithm: KemAlgorithm,
    publicKeyBytes: ByteArray,
): KemEncapsulationResult = PureKotlinMlKem.encapsulateHybridOrPure(algorithm, publicKeyBytes)

internal actual fun decapsulatePqcKem(
    algorithm: KemAlgorithm,
    privateKeyBytes: ByteArray,
    ciphertext: ByteArray,
): ByteArray = PureKotlinMlKem.decapsulateHybridOrPure(algorithm, privateKeyBytes, ciphertext)
