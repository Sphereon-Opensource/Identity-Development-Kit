/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.catalog.impl.command

import com.sphereon.catalog.authorization.CatalogAuthorization
import com.sphereon.catalog.authorization.CatalogPermissionIds
import com.sphereon.catalog.authorization.CatalogResourceIds
import com.sphereon.catalog.authorization.DenyAllCatalogAuthorization
import com.sphereon.catalog.client.CatalogSessionHydrator
import com.sphereon.catalog.command.GetWalletCatalogSourcesArgs
import com.sphereon.catalog.command.GetWalletCatalogSourcesCommand
import com.sphereon.catalog.command.PutWalletCatalogSourcesArgs
import com.sphereon.catalog.command.PutWalletCatalogSourcesCommand
import com.sphereon.catalog.impl.client.NoOpCatalogSessionHydrator
import com.sphereon.catalog.model.AttestationCatalogStatus
import com.sphereon.catalog.model.WalletCatalogSource
import com.sphereon.catalog.model.WalletCatalogSources
import com.sphereon.catalog.store.AttestationCatalogStore
import com.sphereon.catalog.store.WalletCatalogSelectionStore
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ExposeImplBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn

/**
 * The wallet catalog selection of [tenantId] next to every published catalog of the tenant. A catalog counts as
 * imported when it holds types and all of them were imported from another party's catalog; the store answers that
 * from the type records' provenance in one read, without loading any type or document.
 */
internal suspend fun readWalletCatalogSources(
    store: AttestationCatalogStore,
    selections: WalletCatalogSelectionStore,
    tenantId: String,
): IdkResult<WalletCatalogSources, IdkError> {
    val published = store.listCatalogs(tenantId, AttestationCatalogStatus.PUBLISHED).getOrElse { return Err(it) }
    val importedIds = store.listImportedCatalogIds(tenantId).getOrElse { return Err(it) }
    val catalogs =
        published
            .filter { it.status == AttestationCatalogStatus.PUBLISHED }
            .map { catalog ->
                WalletCatalogSource(
                    catalogId = catalog.id,
                    slug = catalog.slug,
                    displayName = catalog.displayName,
                    description = catalog.description,
                    imported = catalog.id in importedIds,
                )
            }
    val selection = selections.findSelection(tenantId).getOrElse { return Err(it) }
    return Ok(
        WalletCatalogSources(
            useAllPublished = selection == null,
            selectedCatalogIds = selection.orEmpty(),
            catalogs = catalogs,
        ),
    )
}

/**
 * A read: the tenant's administrators read it to edit the selection and a wallet service reads it to know which
 * catalogs its wallets have. Neither may change anything through it, so it does not consult the write boundary.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class GetWalletCatalogSourcesCommandImpl(
    execution: SessionExecution,
    private val store: AttestationCatalogStore,
    private val selections: WalletCatalogSelectionStore,
    private val hydrator: CatalogSessionHydrator = NoOpCatalogSessionHydrator(),
) : TypedServiceCommandAdapter<GetWalletCatalogSourcesArgs, WalletCatalogSources, IdkError>(
        commandId = GetWalletCatalogSourcesCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<GetWalletCatalogSourcesArgs>(),
        outputTypeToken = typeToken<WalletCatalogSources>(),
    ),
    GetWalletCatalogSourcesCommand {
    override val commandId: String get() = GetWalletCatalogSourcesCommand.COMMAND_ID

    override suspend fun supports(args: Any): Boolean = args is GetWalletCatalogSourcesArgs

    override suspend fun doExecute(
        args: GetWalletCatalogSourcesArgs,
        applyDuring: (GetWalletCatalogSourcesArgs) -> GetWalletCatalogSourcesArgs,
    ): IdkResult<WalletCatalogSources, IdkError> {
        applyDuring(args)
        hydrator.hydrate(store, execution.tenantId)
        return readWalletCatalogSources(store, selections, execution.tenantId)
    }
}

/** Catalog management: the caller needs `catalog.manage`. Every id must name a catalog of the session tenant. */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class PutWalletCatalogSourcesCommandImpl(
    execution: SessionExecution,
    private val store: AttestationCatalogStore,
    private val selections: WalletCatalogSelectionStore,
    private val authorization: CatalogAuthorization = DenyAllCatalogAuthorization,
) : TypedServiceCommandAdapter<PutWalletCatalogSourcesArgs, WalletCatalogSources, IdkError>(
        commandId = PutWalletCatalogSourcesCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<PutWalletCatalogSourcesArgs>(),
        outputTypeToken = typeToken<WalletCatalogSources>(),
    ),
    PutWalletCatalogSourcesCommand {
    override val commandId: String get() = PutWalletCatalogSourcesCommand.COMMAND_ID

    override suspend fun supports(args: Any): Boolean = args is PutWalletCatalogSourcesArgs

    override suspend fun doExecute(
        args: PutWalletCatalogSourcesArgs,
        applyDuring: (PutWalletCatalogSourcesArgs) -> PutWalletCatalogSourcesArgs,
    ): IdkResult<WalletCatalogSources, IdkError> {
        val input = applyDuring(args)
        authorization.authorize(execution, CatalogPermissionIds.MANAGE, CatalogResourceIds.WALLET_SOURCES).getOrElse { return Err(it) }
        val tenantId = execution.tenantId
        if (input.useAllPublished) {
            if (input.catalogIds.isNotEmpty()) {
                return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(arg = "catalogIds", message = "catalogIds must be empty when useAllPublished is true"))
            }
            selections.clearSelection(tenantId).getOrElse { return Err(it) }
            return readWalletCatalogSources(store, selections, tenantId)
        }
        if (input.catalogIds.size > PutWalletCatalogSourcesCommand.MAX_CATALOGS) {
            return Err(
                IdkError.ILLEGAL_ARGUMENT_ERROR(
                    arg = "catalogIds",
                    message = "A selection holds at most ${PutWalletCatalogSourcesCommand.MAX_CATALOGS} catalogs",
                ),
            )
        }
        val seen = mutableSetOf<String>()
        for (catalogId in input.catalogIds) {
            if (catalogId.isBlank()) {
                return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(arg = "catalogIds", message = "A catalog id is blank"))
            }
            if (!seen.add(catalogId)) {
                return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(arg = catalogId, message = "Catalog $catalogId is selected more than once"))
            }
            store.findCatalogById(tenantId, catalogId).getOrElse { return Err(it) }
                ?: return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(arg = catalogId, message = "Catalog $catalogId does not exist"))
        }
        selections.saveSelection(tenantId, input.catalogIds).getOrElse { return Err(it) }
        return readWalletCatalogSources(store, selections, tenantId)
    }
}
