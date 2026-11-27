/*
 * © 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0 (the "License").
 */

package com.sphereon.crypto.core.security

// Libsodium bindings are unavailable on this target.
internal actual suspend fun initializePlatformLibsodium() = Unit
