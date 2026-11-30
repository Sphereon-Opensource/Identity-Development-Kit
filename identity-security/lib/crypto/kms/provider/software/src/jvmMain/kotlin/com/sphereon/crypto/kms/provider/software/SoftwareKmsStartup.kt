/*
 * © 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0 (the "License").
 */

package com.sphereon.crypto.kms.provider.software

import com.sphereon.core.api.AppLifecycleHook
import com.sphereon.crypto.core.kms.KeyStoreLoaderOpts
import com.sphereon.crypto.core.kms.model.PredefinedKeyStoreTypes
import com.sphereon.crypto.kms.keystore.software.Pkcs12Loader
import dev.whyoleg.cryptography.CryptographyProvider
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.IntoSet
import dev.zacsweers.metro.Provides
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.ByteArrayOutputStream
import java.security.KeyStore

@ContributesTo(AppScope::class)
interface SoftwareKmsStartupGraph {
    @Provides @IntoSet
    fun softwareKmsStartup(): AppLifecycleHook = SoftwareKmsStartup
}

internal object SoftwareKmsStartup : AppLifecycleHook {
    private val initialization = Mutex()
    private var initialized = false

    override suspend fun onBeforeStart() {
        initialization.withLock {
            if (initialized) return

            // Exercise the same default backend and loader used by the Software KMS.
            CryptographyProvider.Default
            val type = PredefinedKeyStoreTypes.PKCS12.keyStoreType
            val bytes = ByteArrayOutputStream()
            KeyStore.getInstance(type).apply {
                load(null, null)
                store(bytes, CharArray(0))
            }
            // Go directly through the loader so the disposable fixture never enters the tenant store cache.
            Pkcs12Loader().load(KeyStoreLoaderOpts(type, KeyStoreLoaderOpts.Source.Bytes(bytes.toByteArray()), ""))

            initialized = true
        }
    }
}
