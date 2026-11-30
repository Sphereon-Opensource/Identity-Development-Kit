/*
 * © 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0 (the "License").
 */

package com.sphereon.crypto.kms.provider.software

import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.test.runTest
import kotlin.test.Test

class SoftwareKmsStartupTest {
    @Test
    fun initializesWithoutTenantContext() = runTest {
        listOf(
            async { SoftwareKmsStartup.onBeforeStart() },
            async { SoftwareKmsStartup.onBeforeStart() },
        ).awaitAll()
    }
}
