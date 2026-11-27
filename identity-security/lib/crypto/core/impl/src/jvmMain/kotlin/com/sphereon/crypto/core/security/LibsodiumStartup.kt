/*
 * © 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0 (the "License").
 */

package com.sphereon.crypto.core.security

import com.sphereon.core.api.AppLifecycleHook
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.IntoSet
import dev.zacsweers.metro.Provides

@ContributesTo(AppScope::class)
interface LibsodiumStartupGraph {
    @Provides @IntoSet
    fun libsodiumStartup(): AppLifecycleHook = LibsodiumStartup
}

internal object LibsodiumStartup : AppLifecycleHook {
    override suspend fun onBeforeStart() = LibsodiumRuntime.initialize()
}
