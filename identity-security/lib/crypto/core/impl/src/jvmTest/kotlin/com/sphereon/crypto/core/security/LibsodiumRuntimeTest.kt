/*
 * © 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0 (the "License").
 */

package com.sphereon.crypto.core.security

import com.ionspin.kotlin.crypto.LibsodiumInitializer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertSame

class LibsodiumRuntimeTest {
    @Test
    fun startupAndIndependentAeadsKeepOneNativeBinding() = runTest {
        LibsodiumStartup.onBeforeStart()
        val startupBinding = LibsodiumInitializer.sodiumJna
        (1..4).map { index ->
            async(Dispatchers.Default) {
                val aead = ChaCha20Poly1305Aead()
                val key = ByteArray(32)
                val nonce = ByteArray(12).apply { this[0] = index.toByte() }
                val message = byteArrayOf(1, 2, 3)
                val sealed = aead.seal(key, nonce, message, null)
                assertContentEquals(message, aead.open(key, nonce, sealed, null))
                assertSame(startupBinding, LibsodiumInitializer.sodiumJna)
            }
        }.awaitAll()
        LibsodiumStartup.onBeforeStart()
        assertSame(startupBinding, LibsodiumInitializer.sodiumJna)
    }
}
