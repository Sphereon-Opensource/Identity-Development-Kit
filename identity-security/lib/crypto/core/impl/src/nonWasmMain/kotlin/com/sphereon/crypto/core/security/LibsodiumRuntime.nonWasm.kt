/*
 * © 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0 (the "License").
 */

package com.sphereon.crypto.core.security

import com.ionspin.kotlin.crypto.LibsodiumInitializer

internal actual suspend fun initializePlatformLibsodium() = LibsodiumInitializer.initialize()
