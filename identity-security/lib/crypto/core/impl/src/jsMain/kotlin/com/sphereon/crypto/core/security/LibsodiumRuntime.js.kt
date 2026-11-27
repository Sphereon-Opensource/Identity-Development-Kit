/*
 * © 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0 (the "License").
 */

package com.sphereon.crypto.core.security

// JS uses the @noble/ciphers implementation.
internal actual suspend fun initializePlatformLibsodium() = Unit
