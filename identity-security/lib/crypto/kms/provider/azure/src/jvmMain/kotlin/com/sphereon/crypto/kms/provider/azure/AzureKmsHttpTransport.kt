/*
 * © 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0 (the "License").
 */

package com.sphereon.crypto.kms.provider.azure

import com.azure.core.http.HttpClient
import com.azure.core.util.Configuration
import com.sphereon.core.api.AppLifecycleHook
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.IntoSet
import dev.zacsweers.metro.Provides

@ContributesTo(AppScope::class)
interface AzureKmsTransportStartupGraph {
    @Provides @IntoSet
    fun azureKmsTransportStartup(): AppLifecycleHook = AzureKmsHttpTransport
}

internal object AzureKmsHttpTransport : AppLifecycleHook {
    private val sharingEnabled = Configuration.getGlobalConfiguration().get("AZURE_ENABLE_HTTP_CLIENT_SHARING", true)
    private val sharedTransport by lazy { HttpClient.createDefault() }

    override suspend fun onBeforeStart() {
        client()
    }

    // SDK builders keep their own credentials and policies. Only the HTTP transport is shared.
    fun client(): HttpClient? = if (sharingEnabled) sharedTransport else null
}
