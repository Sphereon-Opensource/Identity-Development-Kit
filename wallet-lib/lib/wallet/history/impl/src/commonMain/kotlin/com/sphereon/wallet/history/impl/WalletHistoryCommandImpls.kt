/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history.impl

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.di.session.SessionScope
import com.sphereon.wallet.history.DeleteWalletCredentialArgs
import com.sphereon.wallet.history.DeleteWalletCredentialCommand
import com.sphereon.wallet.history.DeleteWalletCredentialResult
import com.sphereon.wallet.history.GetWalletCardHistoryArgs
import com.sphereon.wallet.history.GetWalletCardHistoryCommand
import com.sphereon.wallet.history.GetWalletCardHistoryResult
import com.sphereon.wallet.history.GetWalletContactArgs
import com.sphereon.wallet.history.GetWalletContactCommand
import com.sphereon.wallet.history.GetWalletContactResult
import com.sphereon.wallet.history.GetWalletInteractionRecordArgs
import com.sphereon.wallet.history.GetWalletInteractionRecordCommand
import com.sphereon.wallet.history.GetWalletInteractionRecordResult
import com.sphereon.wallet.history.ListWalletContactsArgs
import com.sphereon.wallet.history.ListWalletContactsCommand
import com.sphereon.wallet.history.ListWalletContactsResult
import com.sphereon.wallet.history.ListWalletIdentityChecksArgs
import com.sphereon.wallet.history.ListWalletIdentityChecksCommand
import com.sphereon.wallet.history.ListWalletIdentityChecksResult
import com.sphereon.wallet.history.ListWalletInteractionRecordsArgs
import com.sphereon.wallet.history.ListWalletInteractionRecordsCommand
import com.sphereon.wallet.history.ListWalletSharedCardsArgs
import com.sphereon.wallet.history.ListWalletSharedCardsCommand
import com.sphereon.wallet.history.ListWalletSharedCardsResult
import com.sphereon.wallet.history.RenameWalletContactArgs
import com.sphereon.wallet.history.RenameWalletContactCommand
import com.sphereon.wallet.history.RenameWalletContactResult
import com.sphereon.wallet.history.WalletContactNameSource
import com.sphereon.wallet.history.RevealWalletRecordClaimsArgs
import com.sphereon.wallet.history.RevealWalletRecordClaimsCommand
import com.sphereon.wallet.history.RunWalletIdentityCheckArgs
import com.sphereon.wallet.history.RunWalletIdentityCheckCommand
import com.sphereon.wallet.history.RunWalletScheduledChecksArgs
import com.sphereon.wallet.history.RunWalletScheduledChecksCommand
import com.sphereon.wallet.history.RunWalletScheduledChecksResult
import com.sphereon.wallet.history.VerifyWalletInteractionRecordsArgs
import com.sphereon.wallet.history.VerifyWalletInteractionRecordsCommand
import com.sphereon.wallet.history.WalletCredentialDeletionPermission
import com.sphereon.wallet.history.WalletCredentialRemovalState
import com.sphereon.wallet.history.WalletIdentityCheckResult
import com.sphereon.wallet.history.WalletInteractionRecord
import com.sphereon.wallet.history.WalletInteractionRecordPage
import com.sphereon.wallet.history.WalletInteractionRecordQuery
import com.sphereon.wallet.history.WalletInteractionRecordStore
import com.sphereon.wallet.history.WalletPartySourceStore
import com.sphereon.wallet.history.WalletRecordedCredentialDeletion
import com.sphereon.wallet.history.WalletRecordChainVerification
import com.sphereon.wallet.history.WalletRecordOrder
import com.sphereon.wallet.history.WalletRecordRevealedClaims
import com.sphereon.wallet.history.WalletScheduledCheck
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn

@Inject
@SingleIn(SessionScope::class)
class ListWalletInteractionRecordsCommandImpl(
    execution: SessionExecution,
    private val records: WalletInteractionRecordStore,
) : TypedServiceCommandAdapter<ListWalletInteractionRecordsArgs, WalletInteractionRecordPage, IdkError>(
        commandId = ListWalletInteractionRecordsCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<ListWalletInteractionRecordsArgs>(),
        outputTypeToken = typeToken<WalletInteractionRecordPage>(),
    ),
    ListWalletInteractionRecordsCommand {
    override val commandId: String get() = ListWalletInteractionRecordsCommand.COMMAND_ID

    override suspend fun doExecute(
        args: ListWalletInteractionRecordsArgs,
        applyDuring: (ListWalletInteractionRecordsArgs) -> ListWalletInteractionRecordsArgs,
    ): IdkResult<WalletInteractionRecordPage, IdkError> = records.list(applyDuring(args).query)
}

@Inject
@SingleIn(SessionScope::class)
class GetWalletInteractionRecordCommandImpl(
    execution: SessionExecution,
    private val records: WalletInteractionRecordStore,
) : TypedServiceCommandAdapter<GetWalletInteractionRecordArgs, GetWalletInteractionRecordResult, IdkError>(
        commandId = GetWalletInteractionRecordCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<GetWalletInteractionRecordArgs>(),
        outputTypeToken = typeToken<GetWalletInteractionRecordResult>(),
    ),
    GetWalletInteractionRecordCommand {
    override val commandId: String get() = GetWalletInteractionRecordCommand.COMMAND_ID

    override suspend fun doExecute(
        args: GetWalletInteractionRecordArgs,
        applyDuring: (GetWalletInteractionRecordArgs) -> GetWalletInteractionRecordArgs,
    ): IdkResult<GetWalletInteractionRecordResult, IdkError> {
        val input = applyDuring(args)
        return records.get(input.walletUnitId, input.recordId).map { GetWalletInteractionRecordResult(it) }
    }
}

@Inject
@SingleIn(SessionScope::class)
class VerifyWalletInteractionRecordsCommandImpl(
    execution: SessionExecution,
    private val records: WalletInteractionRecordStore,
) : TypedServiceCommandAdapter<VerifyWalletInteractionRecordsArgs, WalletRecordChainVerification, IdkError>(
        commandId = VerifyWalletInteractionRecordsCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<VerifyWalletInteractionRecordsArgs>(),
        outputTypeToken = typeToken<WalletRecordChainVerification>(),
    ),
    VerifyWalletInteractionRecordsCommand {
    override val commandId: String get() = VerifyWalletInteractionRecordsCommand.COMMAND_ID

    override suspend fun doExecute(
        args: VerifyWalletInteractionRecordsArgs,
        applyDuring: (VerifyWalletInteractionRecordsArgs) -> VerifyWalletInteractionRecordsArgs,
    ): IdkResult<WalletRecordChainVerification, IdkError> = records.verify(applyDuring(args).walletUnitId)
}

@Inject
@SingleIn(SessionScope::class)
class RevealWalletRecordClaimsCommandImpl(
    execution: SessionExecution,
    private val records: WalletInteractionRecordStore,
    private val snapshotter: WalletRecordCredentialSnapshotter,
) : TypedServiceCommandAdapter<RevealWalletRecordClaimsArgs, WalletRecordRevealedClaims, IdkError>(
        commandId = RevealWalletRecordClaimsCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<RevealWalletRecordClaimsArgs>(),
        outputTypeToken = typeToken<WalletRecordRevealedClaims>(),
    ),
    RevealWalletRecordClaimsCommand {
    override val commandId: String get() = RevealWalletRecordClaimsCommand.COMMAND_ID

    override suspend fun doExecute(
        args: RevealWalletRecordClaimsArgs,
        applyDuring: (RevealWalletRecordClaimsArgs) -> RevealWalletRecordClaimsArgs,
    ): IdkResult<WalletRecordRevealedClaims, IdkError> {
        val input = applyDuring(args)
        val sealed = records.get(input.walletUnitId, input.recordId).getOrElse { return Err(it) }
            ?: return Err(IdkError.NOT_FOUND_ERROR(resource = "wallet_record:${input.recordId}"))
        val credential = sealed.record.credentials.firstOrNull { it.credentialRecordId == input.credentialRecordId }
            ?: return Err(IdkError.NOT_FOUND_ERROR(resource = "wallet_record_credential:${input.credentialRecordId}"))
        return snapshotter
            .open(input.walletUnitId, input.recordId, credential)
            .map { WalletRecordRevealedClaims(input.recordId, input.credentialRecordId, it) }
    }
}

@Inject
@SingleIn(SessionScope::class)
class GetWalletCardHistoryCommandImpl(
    execution: SessionExecution,
    private val deletion: WalletRecordedCredentialDeletion,
    private val records: WalletInteractionRecordStore,
    private val permission: WalletCredentialDeletionPermission,
) : TypedServiceCommandAdapter<GetWalletCardHistoryArgs, GetWalletCardHistoryResult, IdkError>(
        commandId = GetWalletCardHistoryCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<GetWalletCardHistoryArgs>(),
        outputTypeToken = typeToken<GetWalletCardHistoryResult>(),
    ),
    GetWalletCardHistoryCommand {
    override val commandId: String get() = GetWalletCardHistoryCommand.COMMAND_ID

    override suspend fun doExecute(
        args: GetWalletCardHistoryArgs,
        applyDuring: (GetWalletCardHistoryArgs) -> GetWalletCardHistoryArgs,
    ): IdkResult<GetWalletCardHistoryResult, IdkError> {
        val input = applyDuring(args)
        val cardRecords =
            records.collect(WalletInteractionRecordQuery(input.walletUnitId, credentialRecordId = input.credentialRecordId, order = WalletRecordOrder.OLDEST_FIRST, limit = 500))
                .getOrElse { return Err(it) }
        val card = WalletCardHistoryProjector.project(input.walletUnitId, input.credentialRecordId, cardRecords)
        val state = if (input.includeRemovalState) {
            deletion.removalState(input.walletUnitId, input.credentialRecordId).getOrElse { return Err(it) }
        } else {
            null
        }
        // A held credential can predate its interaction history. The state check verifies permission and ownership.
        val canDelete = if (state != null) {
            state == WalletCredentialRemovalState.HELD && card?.deleted != true
        } else {
            card != null && !card.deleted && permission.check(input.walletUnitId).isOk
        }
        return Ok(GetWalletCardHistoryResult(card, canDelete, supportsSelectionDeletion = deletion.supportsSelection, removalState = state))
    }
}

@Inject
@SingleIn(SessionScope::class)
class ListWalletSharedCardsCommandImpl(
    execution: SessionExecution,
    private val records: WalletInteractionRecordStore,
) : TypedServiceCommandAdapter<ListWalletSharedCardsArgs, ListWalletSharedCardsResult, IdkError>(
        commandId = ListWalletSharedCardsCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<ListWalletSharedCardsArgs>(),
        outputTypeToken = typeToken<ListWalletSharedCardsResult>(),
    ),
    ListWalletSharedCardsCommand {
    override val commandId: String get() = ListWalletSharedCardsCommand.COMMAND_ID

    override suspend fun doExecute(
        args: ListWalletSharedCardsArgs,
        applyDuring: (ListWalletSharedCardsArgs) -> ListWalletSharedCardsArgs,
    ): IdkResult<ListWalletSharedCardsResult, IdkError> {
        val input = applyDuring(args)
        val shared =
            records.collect(
                WalletInteractionRecordQuery(
                    input.walletUnitId,
                    partyId = input.partyId,
                    kinds = setOf(com.sphereon.wallet.history.WalletInteractionRecordKind.SHARED),
                    limit = 500,
                ),
            ).getOrElse { return Err(it) }
        val versions = mutableMapOf<String, String?>()
        for (record in shared) {
            for (credential in record.credentials) {
                for (instance in credential.instances) {
                    if (instance.instanceId in versions) continue
                    versions[instance.instanceId] =
                        records
                            .list(
                                WalletInteractionRecordQuery(
                                    input.walletUnitId,
                                    instanceId = instance.instanceId,
                                    kinds =
                                        setOf(
                                            com.sphereon.wallet.history.WalletInteractionRecordKind.RECEIVED,
                                            com.sphereon.wallet.history.WalletInteractionRecordKind.REFRESHED,
                                        ),
                                    limit = 1,
                                ),
                            ).getOrElse { return Err(it) }
                            .records
                            .firstOrNull()
                            ?.record
                            ?.recordId
                }
            }
        }
        return Ok(ListWalletSharedCardsResult(WalletCardHistoryProjector.sharedWith(input.partyId, shared) { _, instanceId -> versions[instanceId] }))
    }
}

@Inject
@SingleIn(SessionScope::class)
class DeleteWalletCredentialCommandImpl(
    execution: SessionExecution,
    private val deletion: WalletRecordedCredentialDeletion,
) : TypedServiceCommandAdapter<DeleteWalletCredentialArgs, DeleteWalletCredentialResult, IdkError>(
        commandId = DeleteWalletCredentialCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<DeleteWalletCredentialArgs>(),
        outputTypeToken = typeToken<DeleteWalletCredentialResult>(),
    ),
    DeleteWalletCredentialCommand {
    override val commandId: String get() = DeleteWalletCredentialCommand.COMMAND_ID

    override suspend fun doExecute(
        args: DeleteWalletCredentialArgs,
        applyDuring: (DeleteWalletCredentialArgs) -> DeleteWalletCredentialArgs,
    ): IdkResult<DeleteWalletCredentialResult, IdkError> {
        val input = applyDuring(args)
        return deletion.delete(execution, input.walletUnitId, input.credentialRecordId, input.approval)
    }
}

@Inject
@SingleIn(SessionScope::class)
class ListWalletContactsCommandImpl(
    execution: SessionExecution,
    private val partySources: WalletPartySourceStore,
    private val contactNames: Set<WalletContactNameSource>,
) : TypedServiceCommandAdapter<ListWalletContactsArgs, ListWalletContactsResult, IdkError>(
        commandId = ListWalletContactsCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<ListWalletContactsArgs>(),
        outputTypeToken = typeToken<ListWalletContactsResult>(),
    ),
    ListWalletContactsCommand {
    override val commandId: String get() = ListWalletContactsCommand.COMMAND_ID

    override suspend fun doExecute(
        args: ListWalletContactsArgs,
        applyDuring: (ListWalletContactsArgs) -> ListWalletContactsArgs,
    ): IdkResult<ListWalletContactsResult, IdkError> {
        val walletUnitId = applyDuring(args).walletUnitId
        val contacts =
            partySources
                .list(walletUnitId)
                .getOrElse { return Err(it) }
                .map(WalletContactResolver::resolve)
                .sortedByDescending { it.updatedAtEpochSeconds }
        val names = LinkedHashMap<String, String>()
        contacts.forEach { contact -> contactNames.nameOf(walletUnitId, contact.partyId)?.let { names[contact.partyId] = it } }
        return Ok(ListWalletContactsResult(contacts, names))
    }
}

/** The first name any source holds for the party; blank names count as none. */
internal suspend fun Set<WalletContactNameSource>.nameOf(
    walletUnitId: String,
    partyId: String,
): String? {
    for (source in this) {
        source.nameOf(walletUnitId, partyId)?.trim()?.takeIf { it.isNotEmpty() }?.let { return it }
    }
    return null
}

@Inject
@SingleIn(SessionScope::class)
class RenameWalletContactCommandImpl(
    execution: SessionExecution,
    private val partySources: WalletPartySourceStore,
    private val contactNames: Set<WalletContactNameSource>,
) : TypedServiceCommandAdapter<RenameWalletContactArgs, RenameWalletContactResult, IdkError>(
        commandId = RenameWalletContactCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<RenameWalletContactArgs>(),
        outputTypeToken = typeToken<RenameWalletContactResult>(),
    ),
    RenameWalletContactCommand {
    override val commandId: String get() = RenameWalletContactCommand.COMMAND_ID

    override suspend fun doExecute(
        args: RenameWalletContactArgs,
        applyDuring: (RenameWalletContactArgs) -> RenameWalletContactArgs,
    ): IdkResult<RenameWalletContactResult, IdkError> {
        val input = applyDuring(args)
        val source =
            contactNames.firstOrNull()
                ?: return Err(IdkError.UNSUPPORTED_OPERATION_ERROR(operation = "wallet-contact-rename", reason = "This wallet keeps contact names in its own directory"))
        // Only a party this wallet unit met can be named.
        partySources.get(input.walletUnitId, input.partyId).getOrElse { return Err(it) }
            ?: return Err(IdkError.NOT_FOUND_ERROR(resource = "wallet_contact:${input.partyId}", message = "wallet_history_contact_not_found"))
        source.rename(input.walletUnitId, input.partyId, input.name?.trim()?.takeIf { it.isNotEmpty() }).getOrElse { return Err(it) }
        return Ok(RenameWalletContactResult(contactNames.nameOf(input.walletUnitId, input.partyId)))
    }
}

@Inject
@SingleIn(SessionScope::class)
class GetWalletContactCommandImpl(
    execution: SessionExecution,
    private val partySources: WalletPartySourceStore,
    private val permission: WalletCredentialDeletionPermission,
    private val contactNames: Set<WalletContactNameSource>,
) : TypedServiceCommandAdapter<GetWalletContactArgs, GetWalletContactResult, IdkError>(
        commandId = GetWalletContactCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<GetWalletContactArgs>(),
        outputTypeToken = typeToken<GetWalletContactResult>(),
    ),
    GetWalletContactCommand {
    override val commandId: String get() = GetWalletContactCommand.COMMAND_ID

    override suspend fun doExecute(
        args: GetWalletContactArgs,
        applyDuring: (GetWalletContactArgs) -> GetWalletContactArgs,
    ): IdkResult<GetWalletContactResult, IdkError> {
        val input = applyDuring(args)
        val contact = partySources.get(input.walletUnitId, input.partyId).getOrElse { return Err(it) }?.let(WalletContactResolver::resolve)
        return Ok(
            GetWalletContactResult(
                contact = contact,
                canDelete = contact != null && permission.check(input.walletUnitId).isOk,
                contactName = contact?.let { contactNames.nameOf(input.walletUnitId, input.partyId) },
                canRename = contact != null && contactNames.isNotEmpty(),
            ),
        )
    }
}

@Inject
@SingleIn(SessionScope::class)
class RunWalletIdentityCheckCommandImpl(
    execution: SessionExecution,
    private val checks: WalletIdentityCheckService,
) : TypedServiceCommandAdapter<RunWalletIdentityCheckArgs, WalletIdentityCheckResult, IdkError>(
        commandId = RunWalletIdentityCheckCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<RunWalletIdentityCheckArgs>(),
        outputTypeToken = typeToken<WalletIdentityCheckResult>(),
    ),
    RunWalletIdentityCheckCommand {
    override val commandId: String get() = RunWalletIdentityCheckCommand.COMMAND_ID

    override suspend fun doExecute(
        args: RunWalletIdentityCheckArgs,
        applyDuring: (RunWalletIdentityCheckArgs) -> RunWalletIdentityCheckArgs,
    ): IdkResult<WalletIdentityCheckResult, IdkError> {
        val input = applyDuring(args)
        return checks.run(input.walletUnitId, input.partyId, input.identifierType, input.identifier, input.kind)
    }
}

@Inject
@SingleIn(SessionScope::class)
class ListWalletIdentityChecksCommandImpl(
    execution: SessionExecution,
    private val checks: WalletIdentityCheckService,
) : TypedServiceCommandAdapter<ListWalletIdentityChecksArgs, ListWalletIdentityChecksResult, IdkError>(
        commandId = ListWalletIdentityChecksCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<ListWalletIdentityChecksArgs>(),
        outputTypeToken = typeToken<ListWalletIdentityChecksResult>(),
    ),
    ListWalletIdentityChecksCommand {
    override val commandId: String get() = ListWalletIdentityChecksCommand.COMMAND_ID

    override suspend fun doExecute(
        args: ListWalletIdentityChecksArgs,
        applyDuring: (ListWalletIdentityChecksArgs) -> ListWalletIdentityChecksArgs,
    ): IdkResult<ListWalletIdentityChecksResult, IdkError> {
        // A read lists the stored results only; checks run through the run command, one at a time.
        val input = applyDuring(args)
        return checks.list(input.walletUnitId, input.partyId).map { ListWalletIdentityChecksResult(it) }
    }
}

@Inject
@SingleIn(SessionScope::class)
class RunWalletScheduledChecksCommandImpl(
    execution: SessionExecution,
    private val checks: Set<WalletScheduledCheck>,
    private val deletion: WalletRecordedCredentialDeletion,
) : TypedServiceCommandAdapter<RunWalletScheduledChecksArgs, RunWalletScheduledChecksResult, IdkError>(
        commandId = RunWalletScheduledChecksCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<RunWalletScheduledChecksArgs>(),
        outputTypeToken = typeToken<RunWalletScheduledChecksResult>(),
    ),
    RunWalletScheduledChecksCommand {
    override val commandId: String get() = RunWalletScheduledChecksCommand.COMMAND_ID

    override suspend fun doExecute(
        args: RunWalletScheduledChecksArgs,
        applyDuring: (RunWalletScheduledChecksArgs) -> RunWalletScheduledChecksArgs,
    ): IdkResult<RunWalletScheduledChecksResult, IdkError> {
        val input = applyDuring(args)
        // Deletions whose record could not be sealed at the time are completed on every run.
        deletion.sealPending(input.walletUnitId)
        val selected = checks.filter { input.checkIds.isEmpty() || it.checkId in input.checkIds }.sortedBy { it.checkId }
        val runs = selected.map { check -> check.run(input.walletUnitId).getOrElse { return Err(it) } }
        return Ok(RunWalletScheduledChecksResult(runs))
    }
}

/** Every page of a query, in the query's order. */
internal suspend fun WalletInteractionRecordStore.collect(query: WalletInteractionRecordQuery): IdkResult<List<WalletInteractionRecord>, IdkError> {
    val out = mutableListOf<WalletInteractionRecord>()
    var cursor: String? = null
    do {
        val page = list(query.copy(cursor = cursor)).getOrElse { return Err(it) }
        page.records.mapTo(out) { it.record }
        cursor = page.nextCursor
    } while (cursor != null)
    return Ok(out)
}
