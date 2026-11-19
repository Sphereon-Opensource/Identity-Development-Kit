/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

@file:OptIn(ExperimentalTime::class)

package com.sphereon.catalog.command

import com.sphereon.catalog.model.CatalogDocument
import com.sphereon.catalog.model.CatalogTypeView
import com.sphereon.catalog.model.PaginatedSchemaList
import com.sphereon.core.api.binary.TypeToken
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.ActionType
import com.sphereon.core.api.service.ServiceCommand
import kotlinx.serialization.Serializable
import kotlin.time.ExperimentalTime
import kotlin.time.Instant

/*
 * The wallet's client view of the catalogs of one wallet unit, as a wallet service serves them under the
 * `wallet.catalog.*` command ids. Every input is on the args class, the wallet unit included; the wallet
 * service decides whether the session may operate that unit. The wallet itself never fetches a catalog
 * address: adding, removing and fetching a holder-added catalog again are done by the wallet service.
 */

/** Where an effective catalog of a wallet unit comes from. */
@Serializable
enum class WalletUnitCatalogOrigin {
    /** A catalog the wallet's own tenant published. */
    TENANT,

    /** Another party's catalog that the tenant imported and gave the tenant's wallets. */
    CONFIGURED_EXTERNAL,

    /** A public catalog the holder added to this wallet unit by its address. */
    USER_ADDED,
}

/** One catalog of a wallet unit. [id] is what the type commands take. */
@Serializable
data class WalletUnitCatalog(
    val id: String,
    val slug: String,
    val displayName: String,
    val description: String? = null,
    val origin: WalletUnitCatalogOrigin,
    /** The https address a [WalletUnitCatalogOrigin.USER_ADDED] catalog was added by; null otherwise. */
    val sourceUrl: String? = null,
    /**
     * For a [WalletUnitCatalogOrigin.USER_ADDED] catalog: whether its listing was a signed JWS whose signature the
     * wallet service checked against a key it could establish. It states what was observed, not trust. Null for the
     * tenant's catalogs.
     */
    val signatureVerified: Boolean? = null,
    /** When the wallet service fetched the kept copy of a [WalletUnitCatalogOrigin.USER_ADDED] catalog. */
    val fetchedAt: Instant? = null,
)

@Serializable
data class WalletUnitCatalogList(
    val items: List<WalletUnitCatalog>,
)

@Serializable
data class ListWalletUnitCatalogsArgs(
    val walletUnitId: String,
) {
    init {
        require(walletUnitId.isNotBlank()) { "wallet_catalog_wallet_unit_blank" }
    }
}

@Serializable
data class ListWalletUnitCatalogTypesArgs(
    val walletUnitId: String,
    val catalogId: String,
    val limit: Int = DEFAULT_LIMIT,
    val offset: Int = 0,
) {
    init {
        require(walletUnitId.isNotBlank()) { "wallet_catalog_wallet_unit_blank" }
        require(catalogId.isNotBlank()) { "wallet_catalog_catalog_id_blank" }
        require(limit in 1..MAX_LIMIT) { "wallet_catalog_limit_invalid" }
        require(offset >= 0) { "wallet_catalog_offset_invalid" }
    }

    companion object {
        const val DEFAULT_LIMIT = 20
        const val MAX_LIMIT = 100
    }
}

@Serializable
data class GetWalletUnitCatalogTypeArgs(
    val walletUnitId: String,
    val catalogId: String,
    val schemaId: String,
    /** Preferred language of the display texts, a BCP 47 tag; null means the type's default. */
    val locale: String? = null,
) {
    init {
        require(walletUnitId.isNotBlank()) { "wallet_catalog_wallet_unit_blank" }
        require(catalogId.isNotBlank()) { "wallet_catalog_catalog_id_blank" }
        require(schemaId.isNotBlank()) { "wallet_catalog_schema_id_blank" }
    }
}

@Serializable
data class GetWalletUnitCatalogTypeRulebookArgs(
    val walletUnitId: String,
    val catalogId: String,
    val schemaId: String,
) {
    init {
        require(walletUnitId.isNotBlank()) { "wallet_catalog_wallet_unit_blank" }
        require(catalogId.isNotBlank()) { "wallet_catalog_catalog_id_blank" }
        require(schemaId.isNotBlank()) { "wallet_catalog_schema_id_blank" }
    }
}

@Serializable
data class AddWalletUnitCatalogArgs(
    val walletUnitId: String,
    /** The https base address of a public catalog, or the address of its `/schemas` listing. */
    val url: String,
    /** Name to show; null means the host name of the address. */
    val displayName: String? = null,
) {
    init {
        require(walletUnitId.isNotBlank()) { "wallet_catalog_wallet_unit_blank" }
        require(url.isNotBlank()) { "wallet_catalog_url_blank" }
        require(url.length <= MAX_URL_LENGTH) { "wallet_catalog_url_too_long" }
        require(displayName == null || displayName.length <= MAX_DISPLAY_NAME_LENGTH) { "wallet_catalog_display_name_too_long" }
    }

    companion object {
        const val MAX_URL_LENGTH = 2048
        const val MAX_DISPLAY_NAME_LENGTH = 200
    }
}

/** The added catalog, and whether this call added it ([created]) or the unit already had one at that address. */
@Serializable
data class WalletUnitCatalogAdded(
    val catalog: WalletUnitCatalog,
    val created: Boolean,
)

@Serializable
data class RemoveWalletUnitCatalogArgs(
    val walletUnitId: String,
    val catalogId: String,
) {
    init {
        require(walletUnitId.isNotBlank()) { "wallet_catalog_wallet_unit_blank" }
        require(catalogId.isNotBlank()) { "wallet_catalog_catalog_id_blank" }
    }
}

@Serializable
data class WalletUnitCatalogRemoved(
    val catalogId: String,
)

@Serializable
data class RefreshWalletUnitCatalogArgs(
    val walletUnitId: String,
    val catalogId: String,
) {
    init {
        require(walletUnitId.isNotBlank()) { "wallet_catalog_wallet_unit_blank" }
        require(catalogId.isNotBlank()) { "wallet_catalog_catalog_id_blank" }
    }
}

interface ListWalletUnitCatalogsCommand : ServiceCommand<ListWalletUnitCatalogsArgs, WalletUnitCatalogList, IdkError> {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.READ
    override val inputTypeToken: TypeToken<ListWalletUnitCatalogsArgs> get() = typeToken<ListWalletUnitCatalogsArgs>()
    override val outputTypeToken: TypeToken<WalletUnitCatalogList> get() = typeToken<WalletUnitCatalogList>()

    companion object {
        const val COMMAND_ID = "wallet.catalog.list-catalogs"
    }
}

interface ListWalletUnitCatalogTypesCommand : ServiceCommand<ListWalletUnitCatalogTypesArgs, PaginatedSchemaList, IdkError> {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.READ
    override val inputTypeToken: TypeToken<ListWalletUnitCatalogTypesArgs> get() = typeToken<ListWalletUnitCatalogTypesArgs>()
    override val outputTypeToken: TypeToken<PaginatedSchemaList> get() = typeToken<PaginatedSchemaList>()

    companion object {
        const val COMMAND_ID = "wallet.catalog.list-types"
    }
}

interface GetWalletUnitCatalogTypeCommand : ServiceCommand<GetWalletUnitCatalogTypeArgs, CatalogTypeView, IdkError> {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.READ
    override val inputTypeToken: TypeToken<GetWalletUnitCatalogTypeArgs> get() = typeToken<GetWalletUnitCatalogTypeArgs>()
    override val outputTypeToken: TypeToken<CatalogTypeView> get() = typeToken<CatalogTypeView>()

    companion object {
        const val COMMAND_ID = "wallet.catalog.get-type"
    }
}

interface GetWalletUnitCatalogTypeRulebookCommand : ServiceCommand<GetWalletUnitCatalogTypeRulebookArgs, CatalogDocument, IdkError> {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.READ
    override val inputTypeToken: TypeToken<GetWalletUnitCatalogTypeRulebookArgs> get() = typeToken<GetWalletUnitCatalogTypeRulebookArgs>()
    override val outputTypeToken: TypeToken<CatalogDocument> get() = typeToken<CatalogDocument>()

    companion object {
        const val COMMAND_ID = "wallet.catalog.get-type-rulebook"
    }
}

interface AddWalletUnitCatalogCommand : ServiceCommand<AddWalletUnitCatalogArgs, WalletUnitCatalogAdded, IdkError> {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.CREATE
    override val inputTypeToken: TypeToken<AddWalletUnitCatalogArgs> get() = typeToken<AddWalletUnitCatalogArgs>()
    override val outputTypeToken: TypeToken<WalletUnitCatalogAdded> get() = typeToken<WalletUnitCatalogAdded>()

    companion object {
        const val COMMAND_ID = "wallet.catalog.add-catalog"
    }
}

interface RemoveWalletUnitCatalogCommand : ServiceCommand<RemoveWalletUnitCatalogArgs, WalletUnitCatalogRemoved, IdkError> {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.DELETE
    override val inputTypeToken: TypeToken<RemoveWalletUnitCatalogArgs> get() = typeToken<RemoveWalletUnitCatalogArgs>()
    override val outputTypeToken: TypeToken<WalletUnitCatalogRemoved> get() = typeToken<WalletUnitCatalogRemoved>()

    companion object {
        const val COMMAND_ID = "wallet.catalog.remove-catalog"
    }
}

interface RefreshWalletUnitCatalogCommand : ServiceCommand<RefreshWalletUnitCatalogArgs, WalletUnitCatalog, IdkError> {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.UPDATE
    override val inputTypeToken: TypeToken<RefreshWalletUnitCatalogArgs> get() = typeToken<RefreshWalletUnitCatalogArgs>()
    override val outputTypeToken: TypeToken<WalletUnitCatalog> get() = typeToken<WalletUnitCatalog>()

    companion object {
        const val COMMAND_ID = "wallet.catalog.refresh-catalog"
    }
}

/** The read command ids of a wallet unit's catalog view. */
val WALLET_UNIT_CATALOG_READ_COMMAND_IDS: List<String> =
    listOf(
        ListWalletUnitCatalogsCommand.COMMAND_ID,
        ListWalletUnitCatalogTypesCommand.COMMAND_ID,
        GetWalletUnitCatalogTypeCommand.COMMAND_ID,
        GetWalletUnitCatalogTypeRulebookCommand.COMMAND_ID,
    )

/** The command ids that change the catalogs a holder added to a wallet unit. */
val WALLET_UNIT_CATALOG_USER_COMMAND_IDS: List<String> =
    listOf(
        AddWalletUnitCatalogCommand.COMMAND_ID,
        RemoveWalletUnitCatalogCommand.COMMAND_ID,
        RefreshWalletUnitCatalogCommand.COMMAND_ID,
    )

/** Every command id of a wallet unit's catalog view: the reads, then the changes. */
val WALLET_UNIT_CATALOG_COMMAND_IDS: List<String> = WALLET_UNIT_CATALOG_READ_COMMAND_IDS + WALLET_UNIT_CATALOG_USER_COMMAND_IDS

/**
 * The refusal codes a wallet service gives when a holder adds or fetches a catalog again. The service sends
 * them as the error message; a wallet transport that reads one from a refused response passes it on as the
 * error code.
 */
object WalletUnitCatalogErrors {
    /** Not an https address, or it carries user info, a query or a fragment, or has no host. */
    const val URL_INVALID = "wallet_catalog_url_invalid"

    /** The host does not resolve, resolves to a non-public address, or the port is not allowed. */
    const val URL_NOT_ALLOWED = "wallet_catalog_url_not_allowed"

    /** The wallet unit already holds the most added catalogs it may hold. */
    const val LIMIT_REACHED = "wallet_catalog_user_limit_reached"

    /** The address could not be fetched: unreachable, an HTTP error, a redirect or the time limit. */
    const val FETCH_FAILED = "wallet_catalog_fetch_failed"

    /** A response or the whole copy is larger than the wallet service accepts. */
    const val TOO_LARGE = "wallet_catalog_too_large"

    /** The response is not a catalog listing with at least one type. */
    const val LISTING_INVALID = "wallet_catalog_listing_invalid"

    val ALL: Set<String> = setOf(URL_INVALID, URL_NOT_ALLOWED, LIMIT_REACHED, FETCH_FAILED, TOO_LARGE, LISTING_INVALID)

    /** The refusal code [error] carries, from its code or its message; null when it is not one of [ALL]. */
    fun of(error: IdkError): String? =
        error.code.takeIf { it in ALL } ?: error.message.defaultMessage.takeIf { it in ALL }
}
