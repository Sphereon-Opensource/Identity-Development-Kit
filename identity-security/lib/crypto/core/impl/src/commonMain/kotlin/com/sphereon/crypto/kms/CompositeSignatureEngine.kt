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

import com.sphereon.crypto.core.kms.CompositeKeyPair
import com.sphereon.crypto.core.kms.CompositeSignatureAlgorithm

/**
 * PQ/Traditional composite signature engine implementing `draft-ietf-jose-pq-composite-sigs-07`
 * (aligned with OpenWallet Foundation Multipaz, ETSI TS 119 312 v2.1.1 §6.4, and EUDI ARF Issue #771).
 *
 * Message encoding:
 * `M' = "CompositeAlgorithmSignatures2025" || label || 0x00 || PreHash(M)`
 *
 * Signature wire format:
 * `sig = ML-DSA.Sign(sk_pq, M', ctx = label) || TraditionalSign(sk_trad, M')`
 * (minimal DER for ECDSA P-256/P-384; 64-byte raw for Ed25519).
 *
 * Verification succeeds ONLY when BOTH the post-quantum ML-DSA signature AND the classical
 * ECDSA/Ed25519 signature verify over `M'`.
 *
 * Supported across all Kotlin Multiplatform targets (JVM via Bouncy Castle; JS, WasmJs,
 * Apple Native, and Linux Native via [com.sphereon.crypto.pqc.PureKotlinCompositeSignatureEngine]).
 */
object CompositeSignatureEngine {
    /** Returns the composite signature algorithms supported on the current platform. */
    fun supportedAlgorithms(): Array<CompositeSignatureAlgorithm> = platformSupportedCompositeAlgorithms()

    /** Generates a fresh PQ/T composite key pair in `draft-ietf-jose-pq-composite-sigs-07` wire encoding. */
    fun generateKeyPair(algorithm: CompositeSignatureAlgorithm): CompositeKeyPair =
        platformGenerateCompositeKeyPair(algorithm)

    /** Signs [message] with BOTH the ML-DSA and classical components over `M'`. */
    fun sign(
        algorithm: CompositeSignatureAlgorithm,
        privateKeyBytes: ByteArray,
        message: ByteArray,
    ): ByteArray = platformCompositeSign(algorithm, privateKeyBytes, message)

    /**
     * Verifies a composite [signature] over [message]. Returns `true` ONLY if BOTH the ML-DSA
     * signature and the classical ECDSA/Ed25519 signature verify strictly.
     */
    fun verify(
        algorithm: CompositeSignatureAlgorithm,
        publicKeyBytes: ByteArray,
        message: ByteArray,
        signature: ByteArray,
    ): Boolean = platformCompositeVerify(algorithm, publicKeyBytes, message, signature)

    /** Derives the composite public key bytes from a `draft-ietf-jose-pq-composite-sigs-07` private key. */
    fun derivePublicKey(
        algorithm: CompositeSignatureAlgorithm,
        privateKeyBytes: ByteArray,
    ): ByteArray = platformDeriveCompositePublicKey(algorithm, privateKeyBytes)
}

internal expect fun platformSupportedCompositeAlgorithms(): Array<CompositeSignatureAlgorithm>

internal expect fun platformGenerateCompositeKeyPair(algorithm: CompositeSignatureAlgorithm): CompositeKeyPair

internal expect fun platformDeriveCompositePublicKey(
    algorithm: CompositeSignatureAlgorithm,
    privateKeyBytes: ByteArray,
): ByteArray

internal expect fun platformCompositeSign(
    algorithm: CompositeSignatureAlgorithm,
    privateKeyBytes: ByteArray,
    message: ByteArray,
): ByteArray

internal expect fun platformCompositeVerify(
    algorithm: CompositeSignatureAlgorithm,
    publicKeyBytes: ByteArray,
    message: ByteArray,
    signature: ByteArray,
): Boolean
