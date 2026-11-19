/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.catalog.command

import com.sphereon.catalog.model.WalletCatalogSources
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.http.describe.HttpEndpointDescriptor
import com.sphereon.core.api.http.describe.HttpMethod
import com.sphereon.core.api.http.describe.MediaType
import com.sphereon.core.api.service.ActionType
import com.sphereon.core.api.service.PublicApiCommand
import com.sphereon.core.api.service.ServiceCommand
import com.sphereon.core.compat.JsExportCompat
import kotlinx.serialization.Serializable
import kotlin.jvm.JvmOverloads

/** Reads the wallet catalog selection of the session tenant. It takes no input: the tenant is the session's. */
@JsExportCompat
@Serializable
class GetWalletCatalogSourcesArgs {
    override fun equals(other: Any?): Boolean = other is GetWalletCatalogSourcesArgs

    override fun hashCode(): Int = 0
}

/**
 * Sets the wallet catalog selection of the session tenant. [useAllPublished] removes the selection, so every published
 * catalog is a wallet catalog; [catalogIds] must then be empty. Otherwise [catalogIds] is the selection in the order
 * wallets show it: tenant catalog ids, each present once. An empty list gives the tenant's wallets no catalog.
 */
@JsExportCompat
@Serializable
data class PutWalletCatalogSourcesArgs
    @JvmOverloads
    constructor(
        val useAllPublished: Boolean,
        val catalogIds: List<String> = emptyList(),
    )

@JsExportCompat
interface GetWalletCatalogSourcesCommand :
    ServiceCommand<GetWalletCatalogSourcesArgs, WalletCatalogSources, IdkError>,
    PublicApiCommand {
    override val actionType: ActionType get() = ActionType.READ
    override val commandId: String get() = COMMAND_ID
    override val httpEndpoint: HttpEndpointDescriptor get() = ENDPOINT

    companion object {
        const val COMMAND_ID = "catalog.attestation.get-wallet-sources"
        val ENDPOINT =
            HttpEndpointDescriptor(
                method = HttpMethod.GET,
                pathPattern = "/walletsources",
                produces = setOf(MediaType.ApplicationJson),
                commandId = COMMAND_ID,
                operationId = "getWalletCatalogSources",
                tags = setOf("WalletSources"),
            )
    }
}

@JsExportCompat
interface PutWalletCatalogSourcesCommand :
    ServiceCommand<PutWalletCatalogSourcesArgs, WalletCatalogSources, IdkError>,
    PublicApiCommand {
    override val actionType: ActionType get() = ActionType.UPDATE
    override val commandId: String get() = COMMAND_ID
    override val httpEndpoint: HttpEndpointDescriptor get() = ENDPOINT

    companion object {
        const val COMMAND_ID = "catalog.attestation.put-wallet-sources"

        /** The most catalogs one selection can hold. */
        const val MAX_CATALOGS = 100

        val ENDPOINT =
            HttpEndpointDescriptor(
                method = HttpMethod.PUT,
                pathPattern = "/walletsources",
                consumes = setOf(MediaType.ApplicationJson),
                produces = setOf(MediaType.ApplicationJson),
                commandId = COMMAND_ID,
                operationId = "putWalletCatalogSources",
                tags = setOf("WalletSources"),
            )
    }
}
