/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history

import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.ActionType
import com.sphereon.core.api.service.ServiceCommand
import kotlinx.serialization.Serializable

// ---------------------------------------------------------------- records

@Serializable
data class ListWalletInteractionRecordsArgs(
    val query: WalletInteractionRecordQuery,
)

interface ListWalletInteractionRecordsCommand : ServiceCommand<ListWalletInteractionRecordsArgs, WalletInteractionRecordPage, IdkError> {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.LIST

    companion object { const val COMMAND_ID = "wallet.history.list-records" }
}

@Serializable
data class GetWalletInteractionRecordArgs(
    val walletUnitId: String,
    val recordId: String,
) {
    init {
        require(walletUnitId.isNotBlank() && recordId.isNotBlank()) { "wallet_history_record_key_blank" }
    }
}

@Serializable
data class GetWalletInteractionRecordResult(
    val record: WalletSealedInteractionRecord? = null,
)

interface GetWalletInteractionRecordCommand : ServiceCommand<GetWalletInteractionRecordArgs, GetWalletInteractionRecordResult, IdkError> {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.READ

    companion object { const val COMMAND_ID = "wallet.history.get-record" }
}

@Serializable
data class VerifyWalletInteractionRecordsArgs(
    val walletUnitId: String,
) {
    init {
        require(walletUnitId.isNotBlank()) { "wallet_history_wallet_unit_blank" }
    }
}

interface VerifyWalletInteractionRecordsCommand :
    ServiceCommand<VerifyWalletInteractionRecordsArgs, WalletRecordChainVerification, IdkError> {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.EXECUTE

    companion object { const val COMMAND_ID = "wallet.history.verify-records" }
}

@Serializable
data class RevealWalletRecordClaimsArgs(
    val walletUnitId: String,
    val recordId: String,
    val credentialRecordId: String,
) {
    init {
        require(walletUnitId.isNotBlank() && recordId.isNotBlank() && credentialRecordId.isNotBlank()) {
            "wallet_history_reveal_key_blank"
        }
    }
}

/** Opens the sealed claim values of one credential in a record. The content protection decides whether the caller may. */
interface RevealWalletRecordClaimsCommand : ServiceCommand<RevealWalletRecordClaimsArgs, WalletRecordRevealedClaims, IdkError> {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.READ

    companion object { const val COMMAND_ID = "wallet.history.reveal-claims" }
}

// ---------------------------------------------------------------- cards

@Serializable
data class GetWalletCardHistoryArgs(
    val walletUnitId: String,
    val credentialRecordId: String,
    val includeRemovalState: Boolean = false,
) {
    init {
        require(walletUnitId.isNotBlank() && credentialRecordId.isNotBlank()) { "wallet_history_card_key_blank" }
    }
}

/** Current unit-scoped storage and deletion-claim state, independent of list filters. */
@Serializable
enum class WalletCredentialRemovalState {
    /** The unit holds the credential and the caller may remove it. */
    HELD,

    /** The unit no longer holds the credential. */
    ABSENT,

    /** A deletion of the credential is under way or waiting to be completed. */
    PENDING,

    /** The unit holds the credential and the caller may not remove it. */
    DENIED,
    ;

    companion object {
        fun fromValue(value: String): WalletCredentialRemovalState =
            entries.firstOrNull { it.name.equals(value, ignoreCase = true) }
                ?: throw IllegalArgumentException("Unknown credential removal state: $value")
    }
}

@Serializable
data class GetWalletCardHistoryResult(
    val card: WalletCardHistory? = null,
    /** Whether the session's user may delete this card (see [WalletCredentialDeletionPermission]). */
    val canDelete: Boolean = false,
    /** Older deployments omit this and cannot receive selection approvals. */
    val supportsSelectionDeletion: Boolean = false,
    val removalState: WalletCredentialRemovalState? = null,
)

interface GetWalletCardHistoryCommand : ServiceCommand<GetWalletCardHistoryArgs, GetWalletCardHistoryResult, IdkError> {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.READ

    companion object { const val COMMAND_ID = "wallet.history.get-card" }
}

@Serializable
data class ListWalletSharedCardsArgs(
    val walletUnitId: String,
    val partyId: String,
) {
    init {
        require(walletUnitId.isNotBlank() && partyId.isNotBlank()) { "wallet_history_shared_cards_key_blank" }
    }
}

@Serializable
data class ListWalletSharedCardsResult(
    val cards: List<WalletSharedCard>,
)

/** Which card instance went to a relying party, newest first. */
interface ListWalletSharedCardsCommand : ServiceCommand<ListWalletSharedCardsArgs, ListWalletSharedCardsResult, IdkError> {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.LIST

    companion object { const val COMMAND_ID = "wallet.history.list-shared-cards" }
}

@Serializable
data class DeleteWalletCredentialArgs(
    val walletUnitId: String,
    val credentialRecordId: String,
    /**
     * The holder's approval of this deletion, collected by a managed client's passkey ceremony and
     * consumed before anything is deleted. Null when the wallet that holds the credential asks its
     * own user authentication instead (an on-device wallet).
     */
    val approval: WalletCredentialDeletionApproval?,
) {
    init {
        require(walletUnitId.isNotBlank() && credentialRecordId.isNotBlank()) { "wallet_history_delete_key_blank" }
    }
}

/**
 * A completed deletion. [record] is the sealed DELETED record; when sealing it failed after the
 * credential was deleted, [record] is null, [recordPending] is true and the record is sealed later
 * from the pending-deletion outbox.
 */
@Serializable
data class DeleteWalletCredentialResult(
    val record: WalletSealedInteractionRecord? = null,
    val recordPending: Boolean = false,
)

/**
 * Deletes a credential and seals a deletion record with its last snapshot. The holder's approval is
 * consumed first; the approver is the authenticated user of the session. A credential that is not in
 * the wallet is NOT_FOUND. The record is sealed only once the deletion succeeded.
 */
interface DeleteWalletCredentialCommand : ServiceCommand<DeleteWalletCredentialArgs, DeleteWalletCredentialResult, IdkError> {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.DELETE

    companion object { const val COMMAND_ID = "wallet.history.delete-credential" }
}

// ---------------------------------------------------------------- contacts

@Serializable
data class ListWalletContactsArgs(
    val walletUnitId: String,
) {
    init {
        require(walletUnitId.isNotBlank()) { "wallet_history_wallet_unit_blank" }
    }
}

@Serializable
data class ListWalletContactsResult(
    val contacts: List<WalletPartyContactProfile>,
    /** The contact name per party id, for the contacts the wallet has a name for. */
    val contactNames: Map<String, String> = emptyMap(),
)

interface ListWalletContactsCommand : ServiceCommand<ListWalletContactsArgs, ListWalletContactsResult, IdkError> {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.LIST

    companion object { const val COMMAND_ID = "wallet.history.list-contacts" }
}

@Serializable
data class GetWalletContactArgs(
    val walletUnitId: String,
    val partyId: String,
) {
    init {
        require(walletUnitId.isNotBlank() && partyId.isNotBlank()) { "wallet_history_contact_key_blank" }
    }
}

@Serializable
data class GetWalletContactResult(
    val contact: WalletPartyContactProfile? = null,
    /** Whether the session's user may delete the cards held from this contact. */
    val canDelete: Boolean = false,
    /** The name the wallet shows for this contact, or null when it has none yet. */
    val contactName: String? = null,
    /** Whether the holder can give this contact a name of their own. */
    val canRename: Boolean = false,
)

interface GetWalletContactCommand : ServiceCommand<GetWalletContactArgs, GetWalletContactResult, IdkError> {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.READ

    companion object { const val COMMAND_ID = "wallet.history.get-contact" }
}

@Serializable
data class RenameWalletContactArgs(
    val walletUnitId: String,
    val partyId: String,
    /** The holder's name for the contact. Null or blank goes back to the name from the party's metadata. */
    val name: String? = null,
) {
    init {
        require(walletUnitId.isNotBlank() && partyId.isNotBlank()) { "wallet_history_contact_key_blank" }
        require(name == null || name.length <= 160) { "wallet_history_contact_name_too_long" }
    }
}

@Serializable
data class RenameWalletContactResult(
    /** The name the wallet shows for the contact after the change. */
    val contactName: String? = null,
)

/** Stores the holder's own name for a contact; every later interaction with the party shows it. */
interface RenameWalletContactCommand : ServiceCommand<RenameWalletContactArgs, RenameWalletContactResult, IdkError> {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.UPDATE

    companion object { const val COMMAND_ID = "wallet.history.rename-contact" }
}

// ---------------------------------------------------------------- identity checks

@Serializable
data class RunWalletIdentityCheckArgs(
    val walletUnitId: String,
    val partyId: String,
    val identifierType: String,
    val identifier: String,
    val kind: WalletIdentityCheckKind,
) {
    init {
        require(walletUnitId.isNotBlank() && partyId.isNotBlank()) { "wallet_history_contact_key_blank" }
        require(identifierType.isNotBlank() && identifier.isNotBlank()) { "wallet_identity_check_identifier_blank" }
    }
}

/** Runs one identity check now and stores its result. The identifier must belong to the contact. */
interface RunWalletIdentityCheckCommand : ServiceCommand<RunWalletIdentityCheckArgs, WalletIdentityCheckResult, IdkError> {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.EXECUTE

    companion object { const val COMMAND_ID = "wallet.history.run-identity-check" }
}

@Serializable
data class ListWalletIdentityChecksArgs(
    val walletUnitId: String,
    val partyId: String,
) {
    init {
        require(walletUnitId.isNotBlank() && partyId.isNotBlank()) { "wallet_history_contact_key_blank" }
    }
}

@Serializable
data class ListWalletIdentityChecksResult(
    val results: List<WalletIdentityCheckResult>,
)

interface ListWalletIdentityChecksCommand : ServiceCommand<ListWalletIdentityChecksArgs, ListWalletIdentityChecksResult, IdkError> {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.LIST

    companion object { const val COMMAND_ID = "wallet.history.list-identity-checks" }
}

// ---------------------------------------------------------------- scheduled checks

@Serializable
data class RunWalletScheduledChecksArgs(
    val walletUnitId: String,
    /** Limit the run to these check ids; empty runs every registered scheduled check. */
    val checkIds: Set<String> = emptySet(),
) {
    init {
        require(walletUnitId.isNotBlank()) { "wallet_history_wallet_unit_blank" }
    }
}

@Serializable
data class RunWalletScheduledChecksResult(
    val runs: List<WalletScheduledCheckRun>,
)

/** Entry point for a host scheduler. Today this runs the credential status check. */
interface RunWalletScheduledChecksCommand : ServiceCommand<RunWalletScheduledChecksArgs, RunWalletScheduledChecksResult, IdkError> {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.EXECUTE

    companion object { const val COMMAND_ID = "wallet.history.run-scheduled-checks" }
}

/** Typed accessors for the history commands of the session's command registry. */
@dev.zacsweers.metro.ContributesTo(com.sphereon.di.session.SessionScope::class)
interface WalletHistoryCommandBindings {
    @dev.zacsweers.metro.Provides
    fun listWalletInteractionRecords(registry: com.sphereon.core.api.service.SessionScopedCommandRegistry): ListWalletInteractionRecordsCommand =
        registry.typed(ListWalletInteractionRecordsCommand.COMMAND_ID)

    @dev.zacsweers.metro.Provides
    fun getWalletInteractionRecord(registry: com.sphereon.core.api.service.SessionScopedCommandRegistry): GetWalletInteractionRecordCommand =
        registry.typed(GetWalletInteractionRecordCommand.COMMAND_ID)

    @dev.zacsweers.metro.Provides
    fun verifyWalletInteractionRecords(registry: com.sphereon.core.api.service.SessionScopedCommandRegistry): VerifyWalletInteractionRecordsCommand =
        registry.typed(VerifyWalletInteractionRecordsCommand.COMMAND_ID)

    @dev.zacsweers.metro.Provides
    fun revealWalletRecordClaims(registry: com.sphereon.core.api.service.SessionScopedCommandRegistry): RevealWalletRecordClaimsCommand =
        registry.typed(RevealWalletRecordClaimsCommand.COMMAND_ID)

    @dev.zacsweers.metro.Provides
    fun getWalletCardHistory(registry: com.sphereon.core.api.service.SessionScopedCommandRegistry): GetWalletCardHistoryCommand =
        registry.typed(GetWalletCardHistoryCommand.COMMAND_ID)

    @dev.zacsweers.metro.Provides
    fun listWalletSharedCards(registry: com.sphereon.core.api.service.SessionScopedCommandRegistry): ListWalletSharedCardsCommand =
        registry.typed(ListWalletSharedCardsCommand.COMMAND_ID)

    @dev.zacsweers.metro.Provides
    fun deleteWalletCredential(registry: com.sphereon.core.api.service.SessionScopedCommandRegistry): DeleteWalletCredentialCommand =
        registry.typed(DeleteWalletCredentialCommand.COMMAND_ID)

    @dev.zacsweers.metro.Provides
    fun listWalletContacts(registry: com.sphereon.core.api.service.SessionScopedCommandRegistry): ListWalletContactsCommand =
        registry.typed(ListWalletContactsCommand.COMMAND_ID)

    @dev.zacsweers.metro.Provides
    fun getWalletContact(registry: com.sphereon.core.api.service.SessionScopedCommandRegistry): GetWalletContactCommand =
        registry.typed(GetWalletContactCommand.COMMAND_ID)

    @dev.zacsweers.metro.Provides
    fun runWalletIdentityCheck(registry: com.sphereon.core.api.service.SessionScopedCommandRegistry): RunWalletIdentityCheckCommand =
        registry.typed(RunWalletIdentityCheckCommand.COMMAND_ID)

    @dev.zacsweers.metro.Provides
    fun listWalletIdentityChecks(registry: com.sphereon.core.api.service.SessionScopedCommandRegistry): ListWalletIdentityChecksCommand =
        registry.typed(ListWalletIdentityChecksCommand.COMMAND_ID)

    @dev.zacsweers.metro.Provides
    fun runWalletScheduledChecks(registry: com.sphereon.core.api.service.SessionScopedCommandRegistry): RunWalletScheduledChecksCommand =
        registry.typed(RunWalletScheduledChecksCommand.COMMAND_ID)
}

private inline fun <reified T : ServiceCommand<*, *, *>> com.sphereon.core.api.service.SessionScopedCommandRegistry.typed(commandId: String): T =
    get(commandId) as? T ?: error("No binding for $commandId")
