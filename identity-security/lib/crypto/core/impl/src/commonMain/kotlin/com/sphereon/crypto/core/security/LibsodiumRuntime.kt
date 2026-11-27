/*
 * © 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0 (the "License").
 */

package com.sphereon.crypto.core.security

import kotlin.concurrent.Volatile
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** Shares native library loading across crypto operations and application graphs in this process. */
object LibsodiumRuntime {
    private val initialization = Mutex()

    @Volatile
    private var initialized = false

    suspend fun initialize() {
        if (initialized) return
        initialization.withLock {
            if (!initialized) {
                initializePlatformLibsodium()
                initialized = true
            }
        }
    }
}

internal expect suspend fun initializePlatformLibsodium()
