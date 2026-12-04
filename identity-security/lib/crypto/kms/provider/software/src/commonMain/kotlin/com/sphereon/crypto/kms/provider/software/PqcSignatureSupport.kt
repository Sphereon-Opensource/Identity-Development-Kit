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

internal data class PqcRawKeyPair(
    val publicKeyBytes: ByteArray,
    /**
     * Compact seed encoding where the standard allows it (32-byte seed for ML-DSA per FIPS 204 /
     * RFC 9881 / RFC 9964; 4n-byte secret key for SLH-DSA per FIPS 205), or expanded private key
     * bytes if imported from an expanded-only input that has no recoverable seed.
     */
    val privateKeyBytes: ByteArray,
)

/** Returns the post-quantum signature algorithms natively supported on this target platform. */
internal expect fun supportedPqcSignatureAlgorithms(): Array<SignatureAlgorithm>

/** Generates a FIPS-final ML-DSA or SLH-DSA key pair on supported platforms. */
internal expect fun generatePqcSignatureKeyPair(algorithm: SignatureAlgorithm): PqcRawKeyPair

/**
 * Validates and normalizes an imported post-quantum private key (accepting compact seed form,
 * expanded form, or PKCS#8 DER) into a canonical [PqcRawKeyPair].
 */
internal expect fun normalizePqcImportedPrivateKey(
    algorithm: SignatureAlgorithm,
    privateKeyBytes: ByteArray,
    publicKeyBytes: ByteArray? = null,
): PqcRawKeyPair

/** Produces a raw pure-mode FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA) signature. */
internal expect fun signPqcRaw(
    algorithm: SignatureAlgorithm,
    privateKeyBytes: ByteArray,
    publicKeyBytes: ByteArray?,
    message: ByteArray,
): ByteArray

/** Verifies a raw pure-mode FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA) signature. */
internal expect fun verifyPqcRaw(
    algorithm: SignatureAlgorithm,
    publicKeyBytes: ByteArray,
    message: ByteArray,
    signature: ByteArray,
): Boolean
