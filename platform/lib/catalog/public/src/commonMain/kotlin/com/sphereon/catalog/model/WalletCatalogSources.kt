/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.catalog.model

import com.sphereon.core.compat.JsExportCompat
import kotlinx.serialization.Serializable
import kotlin.jvm.JvmOverloads

/**
 * A published catalog of the tenant that its wallets can be given.
 *
 * [imported] is derived from the catalog's records: it is true when the catalog holds at least one type and every
 * type was imported from another party's catalog (a remote TS 11 catalog or a rulebook tree), so the catalog stands
 * for that other party's catalog rather than one the tenant authored.
 */
@JsExportCompat
@Serializable
data class WalletCatalogSource
    @JvmOverloads
    constructor(
        val catalogId: String,
        val slug: String,
        val displayName: String,
        val description: String? = null,
        val imported: Boolean = false,
    )

/**
 * Which catalogs the wallets of a tenant have, as the tenant's administrator set it.
 *
 * [useAllPublished] is true when no selection is stored: every published catalog of the tenant is a wallet catalog,
 * in [catalogs] order. Otherwise [selectedCatalogIds] is the stored selection in the order wallets show it; a selected
 * catalog that is not published (any more) is not a wallet catalog. [catalogs] lists every published catalog of the
 * tenant, so a console can offer the ones that are not selected.
 */
@JsExportCompat
@Serializable
data class WalletCatalogSources
    @JvmOverloads
    constructor(
        val useAllPublished: Boolean,
        val selectedCatalogIds: List<String> = emptyList(),
        val catalogs: List<WalletCatalogSource> = emptyList(),
    )

/** The catalogs a wallet of the tenant has, in the order it shows them. */
fun WalletCatalogSources.effectiveCatalogs(): List<WalletCatalogSource> {
    if (useAllPublished) return catalogs
    val published = catalogs.associateBy { it.catalogId }
    return selectedCatalogIds.distinct().mapNotNull { published[it] }
}
