/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.catalog.store

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError

/**
 * The tenant's selection of wallet catalogs, kept with the tenant's catalog data. No stored selection means every
 * published catalog of the tenant is a wallet catalog.
 */
interface WalletCatalogSelectionStore {
    /** The stored catalog ids in their order, or null when the tenant stored no selection. */
    suspend fun findSelection(tenantId: String): IdkResult<List<String>?, IdkError>

    /** Replaces the tenant's selection; an empty list is a selection of no catalog. */
    suspend fun saveSelection(
        tenantId: String,
        catalogIds: List<String>,
    ): IdkResult<Unit, IdkError>

    /** Removes the tenant's selection, so every published catalog is a wallet catalog again. */
    suspend fun clearSelection(tenantId: String): IdkResult<Unit, IdkError>
}
