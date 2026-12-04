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

internal expect fun supportedPqcKemAlgorithms(): Array<KemAlgorithm>

internal expect fun generatePqcKemKeyPair(algorithm: KemAlgorithm): PqcRawKeyPair

/**
 * Normalizes an imported ML-KEM private key (64-byte FIPS 203 `(d, z)` seed, expanded `dk`,
 * or RFC 9935 PKCS#8 DER) into the canonical storage form (64-byte seed when available,
 * otherwise expanded `dk`) along with its derived public encapsulation key `ek`.
 */
internal expect fun normalizePqcKemImportedPrivateKey(
    algorithm: KemAlgorithm,
    privateKeyBytes: ByteArray,
    publicKeyBytes: ByteArray?,
): PqcRawKeyPair

internal expect fun encapsulatePqcKem(
    algorithm: KemAlgorithm,
    publicKeyBytes: ByteArray,
): KemEncapsulationResult

internal expect fun decapsulatePqcKem(
    algorithm: KemAlgorithm,
    privateKeyBytes: ByteArray,
    ciphertext: ByteArray,
): ByteArray
