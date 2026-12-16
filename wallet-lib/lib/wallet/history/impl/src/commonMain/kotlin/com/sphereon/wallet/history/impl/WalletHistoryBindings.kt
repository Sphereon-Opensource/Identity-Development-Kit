/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history.impl

import com.sphereon.core.api.log.SessionLogService
import com.sphereon.core.api.service.ServiceCommand
import com.sphereon.core.api.service.SessionScopedCommandRegistry
import com.sphereon.di.session.SessionScope
import com.sphereon.wallet.credential.WalletCredentialStore
import com.sphereon.wallet.credential.store.WalletCredentialBodyProtector
import com.sphereon.wallet.history.DeleteWalletCredentialCommand
import com.sphereon.wallet.history.DeleteWalletCredentialsCommand
import com.sphereon.wallet.history.GetWalletCardHistoryCommand
import com.sphereon.wallet.history.GetWalletContactCommand
import com.sphereon.wallet.history.GetWalletInteractionRecordCommand
import com.sphereon.wallet.history.ListWalletContactsCommand
import com.sphereon.wallet.history.ListWalletIdentityChecksCommand
import com.sphereon.wallet.history.ListWalletInteractionRecordsCommand
import com.sphereon.wallet.history.ListWalletSharedCardsCommand
import com.sphereon.wallet.history.RenameWalletContactCommand
import com.sphereon.wallet.history.RevealWalletRecordClaimsCommand
import com.sphereon.wallet.history.WalletContactNameSource
import com.sphereon.wallet.history.RunWalletIdentityCheckCommand
import com.sphereon.wallet.history.RunWalletScheduledChecksCommand
import com.sphereon.wallet.history.VerifyWalletInteractionRecordsCommand
import com.sphereon.wallet.history.WalletCredentialDeletionAuthorizer
import com.sphereon.wallet.history.WalletCredentialDeletionPermission
import com.sphereon.wallet.history.WalletCredentialLifecycleRecorder
import com.sphereon.wallet.history.WalletCredentialStatusResolver
import com.sphereon.wallet.history.WalletIdentityCheckExecutor
import com.sphereon.wallet.history.WalletIdentityCheckResultStore
import com.sphereon.wallet.history.WalletInteractionRecordStore
import com.sphereon.wallet.history.WalletInteractionRecordWriter
import com.sphereon.wallet.history.WalletPartySourceStore
import com.sphereon.wallet.history.WalletPendingDeletionStore
import com.sphereon.wallet.history.WalletRecordClaimValueSource
import com.sphereon.wallet.history.WalletRecordedCredentialDeletion
import com.sphereon.wallet.history.WalletScheduledCheck
import com.sphereon.wallet.interaction.WalletCounterpartyTrustResolver
import com.sphereon.wallet.interaction.WalletInteractionDiagnostics
import com.sphereon.wallet.interaction.WalletInteractionSessionId
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.IntoMap
import dev.zacsweers.metro.IntoSet
import dev.zacsweers.metro.Multibinds
import dev.zacsweers.metro.Provides
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.StringKey

/**
 * History services of a session graph. The host binds the persistence ports
 * ([WalletInteractionRecordStore], [WalletPartySourceStore], [WalletIdentityCheckResultStore],
 * [WalletPendingDeletionStore]), the credential store and content protection, the
 * [WalletRecordClaimValueSource], the [WalletCredentialStatusResolver] and the
 * [WalletCredentialDeletionAuthorizer]; this module wires the writers, checks and commands on top.
 */
@ContributesTo(SessionScope::class)
interface WalletHistoryBindings {
    /** Hosts that keep contact names contribute a source; a wallet with its own directory contributes none. */
    @Multibinds(allowEmpty = true)
    fun walletContactNameSources(): Set<WalletContactNameSource>

    @Provides
    @SingleIn(SessionScope::class)
    fun walletRecordCredentialSnapshotter(
        credentialStore: WalletCredentialStore,
        claimValues: WalletRecordClaimValueSource,
        protector: WalletCredentialBodyProtector,
    ): WalletRecordCredentialSnapshotter = WalletRecordCredentialSnapshotter(credentialStore, claimValues, protector)

    @Provides
    @SingleIn(SessionScope::class)
    fun defaultWalletInteractionRecordWriter(
        records: WalletInteractionRecordStore,
        snapshotter: WalletRecordCredentialSnapshotter,
        partySources: WalletPartySourceStore,
        statusResolver: WalletCredentialStatusResolver,
        credentialStore: WalletCredentialStore,
        log: SessionLogService,
    ): DefaultWalletInteractionRecordWriter =
        DefaultWalletInteractionRecordWriter(
            records = records,
            snapshotter = snapshotter,
            partySources = partySources,
            diagnostics = HistoryLogDiagnostics(log),
            statusResolver = statusResolver,
            credentialStore = credentialStore,
        )

    @Provides
    fun walletInteractionRecordWriter(writer: DefaultWalletInteractionRecordWriter): WalletInteractionRecordWriter = writer

    @Provides
    fun walletCredentialLifecycleRecorder(writer: DefaultWalletInteractionRecordWriter): WalletCredentialLifecycleRecorder = writer

    @Provides
    @SingleIn(SessionScope::class)
    fun walletRecordedCredentialDeletion(
        credentialStore: WalletCredentialStore,
        recorder: WalletCredentialLifecycleRecorder,
        records: WalletInteractionRecordStore,
        authorizer: WalletCredentialDeletionAuthorizer,
        permission: WalletCredentialDeletionPermission,
        pending: WalletPendingDeletionStore,
    ): WalletRecordedCredentialDeletion = WalletRecordedCredentialDeletion(credentialStore, recorder, records, authorizer, permission, pending)

    @Provides
    @SingleIn(SessionScope::class)
    fun walletIdentityCheckService(
        executors: Set<WalletIdentityCheckExecutor>,
        results: WalletIdentityCheckResultStore,
        partySources: WalletPartySourceStore,
    ): WalletIdentityCheckService = WalletIdentityCheckService(executors, results, partySources)

    /** Certificate checks run the wallet's own trust evaluation, the one interactions use. */
    @Provides
    @IntoSet
    fun certificateViewCheckExecutor(trustResolver: WalletCounterpartyTrustResolver): WalletIdentityCheckExecutor = CertificateViewCheckExecutor(trustResolver)

    @Provides
    @IntoSet
    fun certificateStatusCheckExecutor(trustResolver: WalletCounterpartyTrustResolver): WalletIdentityCheckExecutor = CertificateStatusCheckExecutor(trustResolver)

    @Provides
    @IntoSet
    fun didResolutionCheckExecutor(registry: SessionScopedCommandRegistry): WalletIdentityCheckExecutor = DidResolutionCheckExecutor(registry)

    @Provides
    @IntoSet
    fun credentialStatusScheduledCheck(
        credentialStore: WalletCredentialStore,
        statusResolver: WalletCredentialStatusResolver,
        records: WalletInteractionRecordStore,
        recorder: WalletCredentialLifecycleRecorder,
    ): WalletScheduledCheck = CredentialStatusScheduledCheck(credentialStore, statusResolver, records, recorder)
}

@ContributesTo(SessionScope::class)
interface WalletHistoryCommandDescriptors {
    @Provides
    @IntoMap
    @StringKey(ListWalletInteractionRecordsCommand.COMMAND_ID)
    fun listWalletInteractionRecords(impl: ListWalletInteractionRecordsCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides
    @IntoMap
    @StringKey(GetWalletInteractionRecordCommand.COMMAND_ID)
    fun getWalletInteractionRecord(impl: GetWalletInteractionRecordCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides
    @IntoMap
    @StringKey(VerifyWalletInteractionRecordsCommand.COMMAND_ID)
    fun verifyWalletInteractionRecords(impl: VerifyWalletInteractionRecordsCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides
    @IntoMap
    @StringKey(RevealWalletRecordClaimsCommand.COMMAND_ID)
    fun revealWalletRecordClaims(impl: RevealWalletRecordClaimsCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides
    @IntoMap
    @StringKey(GetWalletCardHistoryCommand.COMMAND_ID)
    fun getWalletCardHistory(impl: GetWalletCardHistoryCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides
    @IntoMap
    @StringKey(ListWalletSharedCardsCommand.COMMAND_ID)
    fun listWalletSharedCards(impl: ListWalletSharedCardsCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides
    @IntoMap
    @StringKey(DeleteWalletCredentialCommand.COMMAND_ID)
    fun deleteWalletCredential(impl: DeleteWalletCredentialCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides
    @IntoMap
    @StringKey(DeleteWalletCredentialsCommand.COMMAND_ID)
    fun deleteWalletCredentials(impl: DeleteWalletCredentialsCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides
    @IntoMap
    @StringKey(ListWalletContactsCommand.COMMAND_ID)
    fun listWalletContacts(impl: ListWalletContactsCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides
    @IntoMap
    @StringKey(GetWalletContactCommand.COMMAND_ID)
    fun getWalletContact(impl: GetWalletContactCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides
    @IntoMap
    @StringKey(RenameWalletContactCommand.COMMAND_ID)
    fun renameWalletContact(impl: RenameWalletContactCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides
    @IntoMap
    @StringKey(RunWalletIdentityCheckCommand.COMMAND_ID)
    fun runWalletIdentityCheck(impl: RunWalletIdentityCheckCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides
    @IntoMap
    @StringKey(ListWalletIdentityChecksCommand.COMMAND_ID)
    fun listWalletIdentityChecks(impl: ListWalletIdentityChecksCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides
    @IntoMap
    @StringKey(RunWalletScheduledChecksCommand.COMMAND_ID)
    fun runWalletScheduledChecks(impl: RunWalletScheduledChecksCommandImpl): ServiceCommand<*, *, *> = impl
}

private class HistoryLogDiagnostics(
    private val log: SessionLogService,
) : WalletInteractionDiagnostics {
    override fun warn(
        event: String,
        sessionId: WalletInteractionSessionId?,
        details: Map<String, String>,
    ) {
        val metadata = linkedMapOf("tag" to "wallet.history")
        sessionId?.let { metadata["session"] = it.value }
        metadata.putAll(details)
        log.warn(message = "wallet.history $event", metadata = metadata)
    }
}
