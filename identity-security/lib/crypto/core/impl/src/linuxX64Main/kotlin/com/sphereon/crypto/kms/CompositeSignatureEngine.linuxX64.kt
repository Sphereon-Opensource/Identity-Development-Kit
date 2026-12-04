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
import com.sphereon.crypto.pqc.PureKotlinCompositeSignatureEngine

internal actual fun platformSupportedCompositeAlgorithms(): Array<CompositeSignatureAlgorithm> =
    PureKotlinCompositeSignatureEngine.supportedAlgorithms()

internal actual fun platformGenerateCompositeKeyPair(algorithm: CompositeSignatureAlgorithm): CompositeKeyPair =
    PureKotlinCompositeSignatureEngine.generateKeyPair(algorithm)

internal actual fun platformDeriveCompositePublicKey(
    algorithm: CompositeSignatureAlgorithm,
    privateKeyBytes: ByteArray,
): ByteArray = PureKotlinCompositeSignatureEngine.derivePublicKey(algorithm, privateKeyBytes)

internal actual fun platformCompositeSign(
    algorithm: CompositeSignatureAlgorithm,
    privateKeyBytes: ByteArray,
    message: ByteArray,
): ByteArray = PureKotlinCompositeSignatureEngine.sign(algorithm, privateKeyBytes, message)

internal actual fun platformCompositeVerify(
    algorithm: CompositeSignatureAlgorithm,
    publicKeyBytes: ByteArray,
    message: ByteArray,
    signature: ByteArray,
): Boolean = PureKotlinCompositeSignatureEngine.verify(algorithm, publicKeyBytes, message, signature)
