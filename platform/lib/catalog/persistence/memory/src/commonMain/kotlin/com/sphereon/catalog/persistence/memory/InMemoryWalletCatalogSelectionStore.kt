/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.catalog.persistence.memory

import com.sphereon.catalog.store.WalletCatalogSelectionStore
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** Default wallet catalog selection store, next to [InMemoryAttestationCatalogStore]; a persistent store replaces it. */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class)
class InMemoryWalletCatalogSelectionStore : WalletCatalogSelectionStore {
    private val mutex = Mutex()
    private val selections = linkedMapOf<String, List<String>>()

    override suspend fun findSelection(tenantId: String): IdkResult<List<String>?, IdkError> = mutex.withLock { Ok(selections[tenantId]) }

    override suspend fun saveSelection(
        tenantId: String,
        catalogIds: List<String>,
    ): IdkResult<Unit, IdkError> =
        mutex.withLock {
            selections[tenantId] = catalogIds.toList()
            Ok(Unit)
        }

    override suspend fun clearSelection(tenantId: String): IdkResult<Unit, IdkError> =
        mutex.withLock {
            selections.remove(tenantId)
            Ok(Unit)
        }
}
