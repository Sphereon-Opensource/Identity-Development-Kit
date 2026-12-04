/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.core.security

import com.sphereon.crypto.pqc.KmpHashesAndAeads

/**
 * Pure Kotlin RFC 8439 ChaCha20-Poly1305 AEAD implementation for wasmJs.
 */
internal actual class ChaCha20Poly1305Aead actual constructor() {
    actual suspend fun seal(
        key: ByteArray,
        nonce: ByteArray,
        plaintext: ByteArray,
        associatedData: ByteArray?,
    ): ByteArray = KmpHashesAndAeads.chacha20Poly1305Encrypt(key, nonce, associatedData ?: ByteArray(0), plaintext)

    actual suspend fun open(
        key: ByteArray,
        nonce: ByteArray,
        ciphertextAndTag: ByteArray,
        associatedData: ByteArray?,
    ): ByteArray = KmpHashesAndAeads.chacha20Poly1305Decrypt(key, nonce, associatedData ?: ByteArray(0), ciphertextAndTag)
}
