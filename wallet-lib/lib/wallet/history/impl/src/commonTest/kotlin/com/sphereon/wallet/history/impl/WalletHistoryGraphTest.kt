/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history.impl

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.SessionScopedCommandRegistry
import com.sphereon.core.defaults.app.DefaultRootScopeProvider
import com.sphereon.di.app.AbstractAppGraph
import com.sphereon.di.app.RootScopeProvider
import com.sphereon.di.context.PrincipalAware
import com.sphereon.di.context.TenantAware
import com.sphereon.di.context.TenantContextData
import com.sphereon.di.session.SessionScope
import com.sphereon.wallet.credential.CredentialInstance
import com.sphereon.wallet.credential.CredentialRecord
import com.sphereon.wallet.credential.StorageProfile
import com.sphereon.wallet.credential.WalletCredentialStore
import com.sphereon.wallet.credential.WalletHolderVerificationMethod
import com.sphereon.wallet.credential.WalletUnitProfile
import com.sphereon.wallet.credential.WalletUnitStore
import com.sphereon.wallet.credential.store.WalletCredentialBodyProtector
import com.sphereon.wallet.history.DeleteWalletCredentialArgs
import com.sphereon.wallet.history.DeleteWalletCredentialCommand
import com.sphereon.wallet.history.GetWalletCardHistoryArgs
import com.sphereon.wallet.history.GetWalletCardHistoryCommand
import com.sphereon.wallet.history.GetWalletContactArgs
import com.sphereon.wallet.history.GetWalletContactCommand
import com.sphereon.wallet.history.GetWalletInteractionRecordArgs
import com.sphereon.wallet.history.GetWalletInteractionRecordCommand
import com.sphereon.wallet.history.ListWalletContactsArgs
import com.sphereon.wallet.history.ListWalletContactsCommand
import com.sphereon.wallet.history.ListWalletIdentityChecksArgs
import com.sphereon.wallet.history.ListWalletIdentityChecksCommand
import com.sphereon.wallet.history.ListWalletInteractionRecordsArgs
import com.sphereon.wallet.history.ListWalletInteractionRecordsCommand
import com.sphereon.wallet.history.ListWalletSharedCardsArgs
import com.sphereon.wallet.history.ListWalletSharedCardsCommand
import com.sphereon.wallet.history.RevealWalletRecordClaimsArgs
import com.sphereon.wallet.history.RevealWalletRecordClaimsCommand
import com.sphereon.wallet.history.RunWalletIdentityCheckArgs
import com.sphereon.wallet.history.RunWalletIdentityCheckCommand
import com.sphereon.wallet.history.RunWalletScheduledChecksArgs
import com.sphereon.wallet.history.RunWalletScheduledChecksCommand
import com.sphereon.wallet.history.VerifyWalletInteractionRecordsArgs
import com.sphereon.wallet.history.VerifyWalletInteractionRecordsCommand
import com.sphereon.wallet.history.WalletCredentialStatusObservation
import com.sphereon.wallet.history.WalletCredentialStatusResolver
import com.sphereon.wallet.history.WalletCredentialStatusValue
import com.sphereon.wallet.history.WalletIdentityCheckKind
import com.sphereon.wallet.history.WalletIdentityCheckResultStore
import com.sphereon.wallet.history.WalletIdentityCheckVerdict
import com.sphereon.wallet.history.WalletCredentialDeletionApproval
import com.sphereon.wallet.history.WalletCredentialDeletionAuthorizer
import com.sphereon.wallet.history.WalletCredentialDeletionPermission
import com.sphereon.wallet.history.WalletPendingDeletion
import com.sphereon.wallet.history.WalletRecordApprover
import com.sphereon.wallet.history.WalletPendingDeletionStore
import com.sphereon.wallet.history.WalletInteractionRecord
import com.sphereon.wallet.history.WalletSealedInteractionRecord
import com.sphereon.wallet.history.WalletInteractionRecordKind
import com.sphereon.wallet.history.WalletInteractionRecordQuery
import com.sphereon.wallet.history.WalletInteractionRecordStore
import com.sphereon.wallet.history.WalletInteractionRecordWriter
import com.sphereon.wallet.history.WalletPartyIdentifierTypes
import com.sphereon.wallet.history.WalletPartySourceStore
import com.sphereon.wallet.history.WalletRecordClaimValueSource
import com.sphereon.wallet.history.WalletScheduledCheck
import com.sphereon.wallet.interaction.WalletAttributeSource
import com.sphereon.wallet.interaction.WalletAttributeSourceKind
import com.sphereon.wallet.interaction.WalletCounterpartyClientAuthentication
import com.sphereon.wallet.interaction.WalletCounterpartyRole
import com.sphereon.wallet.interaction.WalletCounterpartySummary
import com.sphereon.wallet.interaction.WalletCounterpartyTrustRequest
import com.sphereon.wallet.interaction.WalletCounterpartyTrustResolver
import com.sphereon.wallet.interaction.WalletCounterpartyTrustSummary
import com.sphereon.wallet.interaction.WalletCredentialPreview
import com.sphereon.wallet.interaction.WalletDisclosureSummary
import com.sphereon.wallet.interaction.WalletEntryPointKind
import com.sphereon.wallet.interaction.WalletEntryPointSummary
import com.sphereon.wallet.interaction.WalletInteractionFlowKind
import com.sphereon.wallet.interaction.WalletInteractionSessionId
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletInteractionStatus
import com.sphereon.wallet.interaction.WalletProtocol
import com.sphereon.wallet.interaction.WalletTrustSource
import com.sphereon.wallet.interaction.WalletTrustSourceType
import com.sphereon.wallet.interaction.WalletTrustStatus
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.DependencyGraph
import dev.zacsweers.metro.Named
import dev.zacsweers.metro.Provides
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.createGraphFactory
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Instant

@DependencyGraph(AppScope::class)
abstract class WalletHistoryTestAppGraph : AbstractAppGraph() {
    @DependencyGraph.Factory
    fun interface Factory {
        fun create(
            @Provides application: Any,
            @Provides @Named("appId") appId: String,
            @Provides @Named("profile") profile: String,
            @Provides @Named("version") version: String,
            @Provides rootScopeProvider: RootScopeProvider,
        ): WalletHistoryTestAppGraph
    }
}

/** The ports a host binds: here durable KV stores on an in-memory KV, a map credential store and test protection. */
@ContributesTo(SessionScope::class)
interface WalletHistoryTestHostBindings {
    @Provides
    @SingleIn(SessionScope::class)
    fun recordStore(): WalletInteractionRecordStore = FlakyRecordStore(KvWalletInteractionRecordStore(memoryKv()))

    @Provides
    @SingleIn(SessionScope::class)
    fun pendingDeletions(): WalletPendingDeletionStore = InMemoryWalletPendingDeletionStore()

    /** Stands in for the activation-decision gate: a decision approves one credential, once. */
    @Provides
    @SingleIn(SessionScope::class)
    fun deletionAuthorizer(): WalletCredentialDeletionAuthorizer = TestDeletionAuthorizer()

    /** Stands in for the unit's member permissions: units listed in [TestDeletionPermission.denied] refuse deletion. */
    @Provides
    @SingleIn(SessionScope::class)
    fun testDeletionPermission(): TestDeletionPermission = TestDeletionPermission()

    @Provides
    fun deletionPermission(permission: TestDeletionPermission): WalletCredentialDeletionPermission = permission

    @Provides
    @SingleIn(SessionScope::class)
    fun partySourceStore(): WalletPartySourceStore = KvWalletPartySourceStore(memoryKv())

    @Provides
    @SingleIn(SessionScope::class)
    fun identityCheckResultStore(): WalletIdentityCheckResultStore = KvWalletIdentityCheckResultStore(memoryKv())

    @Provides
    @SingleIn(SessionScope::class)
    fun credentialStore(): WalletCredentialStore = TestCredentialStore()

    @Provides
    fun protector(): WalletCredentialBodyProtector = ContextBoundTestProtector

    @Provides
    fun claimValues(): WalletRecordClaimValueSource = TestClaimValues(mapOf("adl" to ADL_VALUES))

    @Provides
    fun statusResolver(): WalletCredentialStatusResolver =
        object : WalletCredentialStatusResolver {
            override suspend fun resolve(
                record: CredentialRecord,
                instance: CredentialInstance,
            ): IdkResult<WalletCredentialStatusObservation?, IdkError> = Ok(WalletCredentialStatusObservation(WalletCredentialStatusValue.SUSPENDED))
        }

    @Provides
    fun walletUnitStore(): WalletUnitStore = UnusedWalletUnitStore

    /** Stands in for the wallet's trust evaluation: only the test certificate is on a trusted list. */
    @Provides
    fun trustResolver(): WalletCounterpartyTrustResolver =
        object : WalletCounterpartyTrustResolver {
            override suspend fun resolve(input: WalletCounterpartyTrustRequest): WalletCounterpartyTrustSummary =
                WalletCounterpartyTrustSummary(
                    counterparty = input.counterparty,
                    status =
                        if (input.clientAuthentication?.certificateChain?.firstOrNull() == TEST_CERTIFICATE) {
                            WalletTrustStatus.TRUSTED
                        } else {
                            WalletTrustStatus.UNKNOWN
                        },
                )
        }
}

/** Accessors the test reads from the session graph. */
@ContributesTo(SessionScope::class)
interface WalletHistoryTestAccess {
    val walletInteractionRecordWriter: WalletInteractionRecordWriter
    val testCredentialStore: WalletCredentialStore
    val testRecordStore: WalletInteractionRecordStore
    val testPendingDeletions: WalletPendingDeletionStore
    val testDeletionPermission: TestDeletionPermission
    val walletScheduledChecks: Set<WalletScheduledCheck>
}

private object UnusedWalletUnitStore : WalletUnitStore {
    private val unused = IdkError.UNSUPPORTED_OPERATION_ERROR("wallet-unit-store", "not used by the history tests")

    override suspend fun putWalletUnit(profile: WalletUnitProfile, storageProfile: StorageProfile): IdkResult<WalletUnitProfile, IdkError> = Err(unused)

    override suspend fun getWalletUnit(walletUnitId: String): IdkResult<WalletUnitProfile?, IdkError> = Err(unused)

    override suspend fun registerHolderVerificationMethod(
        walletUnitId: String,
        keyAlias: String,
        method: WalletHolderVerificationMethod,
    ): IdkResult<WalletUnitProfile, IdkError> = Err(unused)

    override suspend fun getStorageProfile(walletUnitId: String): IdkResult<StorageProfile?, IdkError> = Err(unused)

    override suspend fun listWalletUnits(includeArchived: Boolean): IdkResult<List<WalletUnitProfile>, IdkError> = Err(unused)

    override suspend fun archiveWalletUnit(walletUnitId: String, archivedAt: Instant): IdkResult<WalletUnitProfile?, IdkError> = Err(unused)

    override suspend fun resolveStorageProfile(walletUnitId: String): IdkResult<StorageProfile, IdkError> = Err(unused)
}

private object TestTenantAware : TenantAware {
    override val tenant: TenantContextData =
        object : TenantContextData {
            override val tenantId: String = "wallet-history-tenant"
        }
}

private data class TestPrincipal(
    override val principal: Any?,
) : PrincipalAware

/** A record store whose next [failAppends] appends fail, as a history database that is briefly down. */
class FlakyRecordStore(
    private val delegate: WalletInteractionRecordStore,
) : WalletInteractionRecordStore by delegate {
    var failAppends = 0

    override suspend fun append(record: WalletInteractionRecord): IdkResult<WalletSealedInteractionRecord, IdkError> {
        if (failAppends > 0) {
            failAppends--
            return Err(IdkError.INVALID_STATE(message = "history_database_unavailable"))
        }
        return delegate.append(record)
    }
}

class TestDeletionPermission : WalletCredentialDeletionPermission {
    val denied = mutableSetOf<String>()

    override suspend fun check(walletUnitId: String): IdkResult<Unit, IdkError> =
        if (walletUnitId in denied) Err(WalletCredentialDeletionPermission.denied(walletUnitId)) else Ok(Unit)
}

class TestDeletionAuthorizer : WalletCredentialDeletionAuthorizer {
    private val consumed = mutableSetOf<String>()

    override suspend fun authorize(
        walletUnitId: String,
        credentialRecordId: String,
        approval: WalletCredentialDeletionApproval?,
    ): IdkResult<Unit, IdkError> {
        if (approval == null || approval.activationDecisionId != "decision-$credentialRecordId" || !consumed.add(approval.activationDecisionId)) {
            return Err(IdkError.FORBIDDEN_ERROR(message = "wallet_credential_delete_activation_refused"))
        }
        return Ok(Unit)
    }
}

private fun approval(credentialRecordId: String): WalletCredentialDeletionApproval =
    WalletCredentialDeletionApproval("decision-$credentialRecordId", "nonce-$credentialRecordId", "https://wallet.example")

class WalletHistoryGraphTest {
    private val app =
        createGraphFactory<WalletHistoryTestAppGraph.Factory>()
            .create(
                application = "WalletHistoryGraphTest",
                appId = "com.sphereon.wallet.history-test",
                profile = "test",
                version = "0.1.0",
                rootScopeProvider = DefaultRootScopeProvider(),
            ).also { it.initRootScopeProvider() }
    private val session =
        app.userContextManager
            .createOrGetWithId(
                contextId = "wallet-history-graph-user",
                tenantAware = TestTenantAware,
                principalAware = TestPrincipal("marieke"),
                makeActive = false,
            ).sessionContextManager
            .createOrGetFromId("wallet-history-graph", principalType = com.sphereon.di.context.PrincipalType.USER)
    private val access = session.graph as WalletHistoryTestAccess
    private val registry = (session.graph as SessionScopedCommandRegistry.Graph).sessionScopedCommandRegistry

    private inline fun <reified T> command(id: String): T = registry.get(id) as T

    @Test
    fun theSessionGraphServesTheHistoryCommandsOverTheWrittenRecords() =
        runTest {
            val credentials = access.testCredentialStore
            credentials.putCredential(UNIT, adlRecord(instances = (1..2).map { instance("adl", "adl-v1-$it", "receive-1") }))
            access.walletInteractionRecordWriter.interactionEnded(receiveState()).getOrThrow()
            credentials.putCredential(
                UNIT,
                adlRecord(instances = listOf(instance("adl", "adl-v1-1", "receive-1", presentedIn = "share-1"), instance("adl", "adl-v1-2", "receive-1"))),
            )
            access.walletInteractionRecordWriter.interactionEnded(shareState()).getOrThrow()

            val page =
                command<ListWalletInteractionRecordsCommand>(ListWalletInteractionRecordsCommand.COMMAND_ID)
                    .execute(ListWalletInteractionRecordsArgs(WalletInteractionRecordQuery(UNIT)))
                    .getOrThrow()
            assertEquals(listOf(WalletInteractionRecordKind.SHARED, WalletInteractionRecordKind.RECEIVED), page.records.map { it.record.kind })

            val shareId = page.records.first().record.recordId
            val record =
                command<GetWalletInteractionRecordCommand>(GetWalletInteractionRecordCommand.COMMAND_ID)
                    .execute(GetWalletInteractionRecordArgs(UNIT, shareId))
                    .getOrThrow()
                    .record!!
            assertEquals(2L, record.seal.sequence)

            val revealed =
                command<RevealWalletRecordClaimsCommand>(RevealWalletRecordClaimsCommand.COMMAND_ID)
                    .execute(RevealWalletRecordClaimsArgs(UNIT, shareId, "adl"))
                    .getOrThrow()
            assertEquals(setOf("assessment_result", "level", "student_number"), revealed.values.keys)

            val card =
                command<GetWalletCardHistoryCommand>(GetWalletCardHistoryCommand.COMMAND_ID)
                    .execute(GetWalletCardHistoryArgs(UNIT, "adl"))
                    .getOrThrow()
                    .card!!
            assertEquals(listOf("adl-v1-1"), card.relyingParties.map { it.instanceId })

            val shared =
                command<ListWalletSharedCardsCommand>(ListWalletSharedCardsCommand.COMMAND_ID)
                    .execute(ListWalletSharedCardsArgs(UNIT, "verifier-party"))
                    .getOrThrow()
            assertEquals(listOf("adl-v1-1"), shared.cards.map { it.instanceId })
            assertEquals(card.versions.single().versionId, shared.cards.single().versionId)

            val contacts =
                command<ListWalletContactsCommand>(ListWalletContactsCommand.COMMAND_ID)
                    .execute(ListWalletContactsArgs(UNIT))
                    .getOrThrow()
                    .contacts
            assertEquals(setOf("issuer-party", "verifier-party"), contacts.map { it.partyId }.toSet())
            val verifier =
                command<GetWalletContactCommand>(GetWalletContactCommand.COMMAND_ID)
                    .execute(GetWalletContactArgs(UNIT, "verifier-party"))
                    .getOrThrow()
                    .contact!!
            assertEquals("Sphereon ID Tech", verifier.displayName?.value)

            val thumbprint = certificateThumbprint(TEST_CERTIFICATE)
            val view =
                command<RunWalletIdentityCheckCommand>(RunWalletIdentityCheckCommand.COMMAND_ID)
                    .execute(RunWalletIdentityCheckArgs(UNIT, "verifier-party", WalletPartyIdentifierTypes.X509, thumbprint, WalletIdentityCheckKind.CERTIFICATE_VIEW))
                    .getOrThrow()
            assertEquals(WalletIdentityCheckVerdict.PASSED, view.verdict)
            // Listing never runs a check: only the view that ran is there.
            val listed =
                command<ListWalletIdentityChecksCommand>(ListWalletIdentityChecksCommand.COMMAND_ID)
                    .execute(ListWalletIdentityChecksArgs(UNIT, "verifier-party"))
                    .getOrThrow()
                    .results
            assertEquals(listOf(WalletIdentityCheckKind.CERTIFICATE_VIEW), listed.map { it.kind })
            val status =
                command<RunWalletIdentityCheckCommand>(RunWalletIdentityCheckCommand.COMMAND_ID)
                    .execute(RunWalletIdentityCheckArgs(UNIT, "verifier-party", WalletPartyIdentifierTypes.X509, thumbprint, WalletIdentityCheckKind.CERTIFICATE_STATUS))
                    .getOrThrow()
            assertEquals(WalletIdentityCheckVerdict.PASSED, status.verdict)

            assertEquals(listOf(CredentialStatusScheduledCheck.CHECK_ID), access.walletScheduledChecks.map { it.checkId })
            val runs =
                command<RunWalletScheduledChecksCommand>(RunWalletScheduledChecksCommand.COMMAND_ID)
                    .execute(RunWalletScheduledChecksArgs(UNIT))
                    .getOrThrow()
                    .runs
            assertEquals(1, runs.single().recordIds.size)

            val deleted =
                command<DeleteWalletCredentialCommand>(DeleteWalletCredentialCommand.COMMAND_ID)
                    .execute(DeleteWalletCredentialArgs(UNIT, "adl", approval("adl")))
                    .getOrThrow()
            assertFalse(deleted.recordPending)
            // The approver is the session's authenticated user, not something the caller passed.
            assertEquals("marieke", deleted.record!!.record.approver?.principal)
            assertEquals(WalletInteractionRecordKind.DELETED, deleted.record!!.record.kind)
            assertEquals(null, credentials.getCredential(UNIT, "adl").getOrThrow())
            val afterDelete =
                command<GetWalletCardHistoryCommand>(GetWalletCardHistoryCommand.COMMAND_ID)
                    .execute(GetWalletCardHistoryArgs(UNIT, "adl"))
                    .getOrThrow()
                    .card!!
            assertTrue(afterDelete.deleted)
            assertEquals(WalletCredentialStatusValue.SUSPENDED, afterDelete.versions.single().status)

            val verification =
                command<VerifyWalletInteractionRecordsCommand>(VerifyWalletInteractionRecordsCommand.COMMAND_ID)
                    .execute(VerifyWalletInteractionRecordsArgs(UNIT))
                    .getOrThrow()
            assertTrue(verification.intact)
            assertEquals(4, verification.recordCount)
            assertFalse(verification.problems.isNotEmpty())
        }

    @Test
    fun aFailedDeletionSealsNoRecord() =
        runTest {
            val credentials = access.testCredentialStore as TestCredentialStore
            credentials.putCredential(UNIT, adlRecord(instances = listOf(instance("adl", "adl-v1-1", "receive-1"))))
            credentials.deleteFailure = IdkError.INVALID_STATE(message = "store_unavailable")
            val delete = command<DeleteWalletCredentialCommand>(DeleteWalletCredentialCommand.COMMAND_ID)

            assertTrue(delete.execute(DeleteWalletCredentialArgs(UNIT, "adl", approval("adl"))).isErr)
            assertTrue(access.testPendingDeletions.list(UNIT).getOrThrow().isEmpty())

            val records =
                command<ListWalletInteractionRecordsCommand>(ListWalletInteractionRecordsCommand.COMMAND_ID)
                    .execute(ListWalletInteractionRecordsArgs(WalletInteractionRecordQuery(UNIT)))
                    .getOrThrow()
                    .records
            assertTrue(records.none { it.record.kind == WalletInteractionRecordKind.DELETED })
            assertTrue(credentials.getCredential(UNIT, "adl").getOrThrow() != null)

            // A credential that is not there is NOT_FOUND, never a success, and leaves no record either.
            credentials.deleteFailure = null
            val missing = delete.execute(DeleteWalletCredentialArgs(UNIT, "missing", approval("missing")))
            assertTrue(missing.isErr)
            assertEquals("NOT_FOUND_ERROR", missing.error.code)
        }

    @Test
    fun aDeletionWithoutTheHoldersApprovalIsRefusedAndAnApprovalWorksOnce() =
        runTest {
            val credentials = access.testCredentialStore as TestCredentialStore
            credentials.putCredential(UNIT, adlRecord(instances = listOf(instance("adl", "adl-v1-1", "receive-1"))))
            credentials.putCredential(UNIT, adlRecord(id = "other", instances = listOf(instance("other", "other-v1-1", "receive-2"))))
            val delete = command<DeleteWalletCredentialCommand>(DeleteWalletCredentialCommand.COMMAND_ID)

            // An approval for another credential, or none at all, deletes nothing.
            val wrong = delete.execute(DeleteWalletCredentialArgs(UNIT, "adl", approval("other")))
            assertTrue(wrong.isErr)
            assertEquals("FORBIDDEN", wrong.error.code)
            assertTrue(credentials.getCredential(UNIT, "adl").getOrThrow() != null)
            assertTrue(access.testPendingDeletions.list(UNIT).getOrThrow().isEmpty())

            assertTrue(delete.execute(DeleteWalletCredentialArgs(UNIT, "adl", approval("adl"))).isOk)
            // The same decision cannot be spent twice.
            credentials.putCredential(UNIT, adlRecord(instances = listOf(instance("adl", "adl-v2-1", "receive-3"))))
            assertTrue(delete.execute(DeleteWalletCredentialArgs(UNIT, "adl", approval("adl"))).isErr)
            assertTrue(credentials.getCredential(UNIT, "adl").getOrThrow() != null)
        }

    @Test
    fun shouldAllowRemovalOfAHeldCredentialWithoutReceiptHistoryOnlyWithPermission() =
        runTest {
            val card = command<GetWalletCardHistoryCommand>(GetWalletCardHistoryCommand.COMMAND_ID)
            val args = GetWalletCardHistoryArgs(UNIT, "adl", includeRemovalState = true)
            assertFalse(card.execute(args).getOrThrow().canDelete)

            val credentials = access.testCredentialStore as TestCredentialStore
            credentials.putCredential(UNIT, adlRecord(instances = listOf(instance("adl", "adl-v1-1", "receive-1"))))
            val held = card.execute(args).getOrThrow()
            assertEquals(null, held.card)
            assertTrue(held.canDelete)
            assertFalse(card.execute(GetWalletCardHistoryArgs(UNIT, "adl")).getOrThrow().canDelete)

            access.testDeletionPermission.denied += UNIT
            assertFalse(card.execute(args).getOrThrow().canDelete)
        }

    @Test
    fun withoutTheDeletePermissionTheUserGetsPermissionDeniedAndTheApprovalIsKept() =
        runTest {
            val credentials = access.testCredentialStore as TestCredentialStore
            credentials.putCredential(UNIT, adlRecord(instances = listOf(instance("adl", "adl-v1-1", "receive-1"))))
            access.walletInteractionRecordWriter.interactionEnded(receiveState()).getOrThrow()
            access.testDeletionPermission.denied += UNIT
            val delete = command<DeleteWalletCredentialCommand>(DeleteWalletCredentialCommand.COMMAND_ID)
            val card = command<GetWalletCardHistoryCommand>(GetWalletCardHistoryCommand.COMMAND_ID)

            // The views say so up front.
            assertFalse(card.execute(GetWalletCardHistoryArgs(UNIT, "adl")).getOrThrow().canDelete)
            val refused = delete.execute(DeleteWalletCredentialArgs(UNIT, "adl", approval("adl")))
            assertTrue(refused.isErr)
            assertEquals(WalletCredentialDeletionPermission.PERMISSION_DENIED, refused.error.code)
            assertTrue(credentials.getCredential(UNIT, "adl").getOrThrow() != null)

            // Granted afterwards, the same approval still works: the refusal did not consume it.
            access.testDeletionPermission.denied -= UNIT
            assertTrue(card.execute(GetWalletCardHistoryArgs(UNIT, "adl")).getOrThrow().canDelete)
            assertTrue(delete.execute(DeleteWalletCredentialArgs(UNIT, "adl", approval("adl"))).isOk)
            assertFalse(card.execute(GetWalletCardHistoryArgs(UNIT, "adl")).getOrThrow().canDelete)
            credentials.putCredential(UNIT, adlRecord(instances = listOf(instance("adl", "adl-v2-1", "receive-3"))))
            assertFalse(card.execute(GetWalletCardHistoryArgs(UNIT, "adl", includeRemovalState = true)).getOrThrow().canDelete)
        }

    @Test
    fun aSealThatFailsAfterTheDeleteIsCompletedFromTheOutbox() =
        runTest {
            val credentials = access.testCredentialStore as TestCredentialStore
            credentials.putCredential(UNIT, adlRecord(instances = listOf(instance("adl", "adl-v1-1", "receive-1"))))
            val records = access.testRecordStore as FlakyRecordStore
            records.failAppends = 3

            val result =
                command<DeleteWalletCredentialCommand>(DeleteWalletCredentialCommand.COMMAND_ID)
                    .execute(DeleteWalletCredentialArgs(UNIT, "adl", approval("adl")))
                    .getOrThrow()

            // The deletion happened and says so; its record is pending, not lost.
            assertTrue(result.recordPending)
            assertEquals(null, credentials.getCredential(UNIT, "adl").getOrThrow())
            assertEquals(listOf("adl"), access.testPendingDeletions.list(UNIT).getOrThrow().map { it.credentialRecordId })

            command<RunWalletScheduledChecksCommand>(RunWalletScheduledChecksCommand.COMMAND_ID)
                .execute(RunWalletScheduledChecksArgs(UNIT))
                .getOrThrow()

            val deletedRecords =
                command<ListWalletInteractionRecordsCommand>(ListWalletInteractionRecordsCommand.COMMAND_ID)
                    .execute(ListWalletInteractionRecordsArgs(WalletInteractionRecordQuery(UNIT, kinds = setOf(WalletInteractionRecordKind.DELETED))))
                    .getOrThrow()
                    .records
            assertEquals("marieke", deletedRecords.single().record.approver?.principal)
            assertTrue(access.testPendingDeletions.list(UNIT).getOrThrow().isEmpty())
        }

    private suspend fun deletedRecords() =
        command<ListWalletInteractionRecordsCommand>(ListWalletInteractionRecordsCommand.COMMAND_ID)
            .execute(ListWalletInteractionRecordsArgs(WalletInteractionRecordQuery(UNIT, kinds = setOf(WalletInteractionRecordKind.DELETED))))
            .getOrThrow()
            .records

    @Test
    fun aStoreErrorAfterTheCardWasRemovedStillSealsItsRecord() =
        runTest {
            val credentials = access.testCredentialStore as TestCredentialStore
            credentials.putCredential(UNIT, adlRecord(instances = listOf(instance("adl", "adl-v1-1", "receive-1"))))
            credentials.deleteThenFail = IdkError.INVALID_STATE(message = "vault_timeout")

            val result = command<DeleteWalletCredentialCommand>(DeleteWalletCredentialCommand.COMMAND_ID).execute(DeleteWalletCredentialArgs(UNIT, "adl", approval("adl")))

            // The caller sees the store's error, but the card is gone and its removal is on record.
            assertTrue(result.isErr)
            assertEquals(null, credentials.getCredential(UNIT, "adl").getOrThrow())
            assertEquals("marieke", deletedRecords().single().record.approver?.principal)
            assertTrue(access.testPendingDeletions.list(UNIT).getOrThrow().isEmpty())
        }

    @Test
    fun aStoreErrorWhileTheCardCannotBeReadKeepsTheEntryUntilTheStoreAnswers() =
        runTest {
            val credentials = access.testCredentialStore as TestCredentialStore
            credentials.putCredential(UNIT, adlRecord(instances = listOf(instance("adl", "adl-v1-1", "receive-1"))))
            val delete = command<DeleteWalletCredentialCommand>(DeleteWalletCredentialCommand.COMMAND_ID)
            val scheduled = command<RunWalletScheduledChecksCommand>(RunWalletScheduledChecksCommand.COMMAND_ID)
            // The delete removes the card and fails; the store cannot be read right after either.
            credentials.deleteThenFail = IdkError.INVALID_STATE(message = "vault_timeout")
            credentials.failReadsAfterDelete = IdkError.INVALID_STATE(message = "vault_down")
            assertTrue(delete.execute(DeleteWalletCredentialArgs(UNIT, "adl", approval("adl"))).isErr)

            // Nothing is sealed on a failed read; the entry waits.
            assertEquals(listOf("adl"), access.testPendingDeletions.list(UNIT).getOrThrow().map { it.credentialRecordId })
            scheduled.execute(RunWalletScheduledChecksArgs(UNIT))
            assertTrue(deletedRecords().isEmpty())
            assertEquals(1, access.testPendingDeletions.list(UNIT).getOrThrow().size)

            // Once the store confirms the card is gone, the record is sealed exactly once.
            credentials.readFailure = null
            credentials.failReadsAfterDelete = null
            credentials.deleteThenFail = null
            scheduled.execute(RunWalletScheduledChecksArgs(UNIT)).getOrThrow()
            scheduled.execute(RunWalletScheduledChecksArgs(UNIT)).getOrThrow()
            assertEquals(1, deletedRecords().size)
            assertTrue(access.testPendingDeletions.list(UNIT).getOrThrow().isEmpty())
        }

    @Test
    fun aSecondDeletionOfTheSameCardIsRefusedAndCannotClearTheFirstOnesEntry() =
        runTest {
            val credentials = access.testCredentialStore as TestCredentialStore
            credentials.putCredential(UNIT, adlRecord(instances = listOf(instance("adl", "adl-v1-1", "receive-1"))))
            val envelope = credentials.getCredentialEnvelope(UNIT, "adl").getOrThrow()!!
            // A deletion of this card is under way in another session.
            val running = WalletPendingDeletion(UNIT, "adl", envelope, WalletRecordApprover(principal = "other"), Long.MAX_VALUE / 2, deletionId = "running")
            access.testPendingDeletions.claim(running).getOrThrow()

            val second = command<DeleteWalletCredentialCommand>(DeleteWalletCredentialCommand.COMMAND_ID).execute(DeleteWalletCredentialArgs(UNIT, "adl", approval("adl")))

            assertEquals(WalletPendingDeletionStore.CLAIMED, second.error.code)
            assertTrue(credentials.getCredential(UNIT, "adl").getOrThrow() != null)
            assertEquals(listOf("running"), access.testPendingDeletions.list(UNIT).getOrThrow().map { it.deletionId })
            // Another deletion's release never clears the running entry.
            access.testPendingDeletions.release(running.copy(deletionId = "loser")).getOrThrow()
            assertEquals(listOf("running"), access.testPendingDeletions.list(UNIT).getOrThrow().map { it.deletionId })
            access.testPendingDeletions.release(running).getOrThrow()

            // The second deletion's approval was not spent: it works once the first one is done.
            assertTrue(command<DeleteWalletCredentialCommand>(DeleteWalletCredentialCommand.COMMAND_ID).execute(DeleteWalletCredentialArgs(UNIT, "adl", approval("adl"))).isOk)
            assertEquals(1, deletedRecords().size)
        }

    @Test
    fun anAnonymousSessionCannotDeleteOrApprove() =
        runTest {
            val anonymous =
                app.userContextManager.getAnonymous().sessionContextManager.createOrGetFromId(
                    "wallet-history-graph-anonymous",
                    principalType = com.sphereon.di.context.PrincipalType.ANONYMOUS,
                )
            val anonymousAccess = anonymous.graph as WalletHistoryTestAccess
            anonymousAccess.testCredentialStore.putCredential(UNIT, adlRecord(instances = listOf(instance("adl", "adl-v1-1", "receive-1"))))
            val anonymousRegistry = (anonymous.graph as SessionScopedCommandRegistry.Graph).sessionScopedCommandRegistry
            val delete = anonymousRegistry.get(DeleteWalletCredentialCommand.COMMAND_ID) as DeleteWalletCredentialCommand

            val result = delete.execute(DeleteWalletCredentialArgs(UNIT, "adl", approval("adl")))

            assertTrue(result.isErr)
            assertTrue(anonymousAccess.testCredentialStore.getCredential(UNIT, "adl").getOrThrow() != null)
        }

    private fun receiveState(): WalletInteractionState {
        val issuer =
            WalletCounterpartySummary(
                role = WalletCounterpartyRole.ISSUER,
                identifier = "https://kw1c.example/oid4vci",
                displayName = "KW1C",
                displayNameSource = WalletAttributeSource(WalletAttributeSourceKind.SELF_ASSERTED),
                partyId = "issuer-party",
            )
        return WalletInteractionState(
            sessionId = WalletInteractionSessionId("receive-1"),
            walletUnitId = UNIT,
            status = WalletInteractionStatus.Completed,
            flowKind = WalletInteractionFlowKind.CredentialReceive,
            protocol = WalletProtocol.OID4VCI,
            entryPoint = WalletEntryPointSummary(WalletEntryPointKind.RAW_QR),
            counterparty = issuer,
            receivedCredentialPreview = listOf(WalletCredentialPreview(id = "adl")),
            terminal = true,
        )
    }

    private fun shareState(): WalletInteractionState {
        val verifier =
            WalletCounterpartySummary(
                role = WalletCounterpartyRole.VERIFIER,
                identifier = "x509_san_dns:verifier.example",
                displayName = "Verifier",
                displayNameSource = WalletAttributeSource(WalletAttributeSourceKind.SELF_ASSERTED),
                partyId = "verifier-party",
            )
        return WalletInteractionState(
            sessionId = WalletInteractionSessionId("share-1"),
            walletUnitId = UNIT,
            status = WalletInteractionStatus.Completed,
            flowKind = WalletInteractionFlowKind.CredentialPresent,
            protocol = WalletProtocol.OID4VP,
            entryPoint = WalletEntryPointSummary(WalletEntryPointKind.NFC_HANDOVER),
            counterparty = verifier,
            trust =
                WalletCounterpartyTrustSummary(
                    counterparty = verifier,
                    status = WalletTrustStatus.TRUSTED,
                    sources = listOf(WalletTrustSource(WalletTrustSourceType.X509, "verifier.example")),
                    clientAuthentication =
                        WalletCounterpartyClientAuthentication(
                            scheme = WalletCounterpartyClientAuthentication.SCHEME_X509_SAN_DNS,
                            identifier = "verifier.example",
                            certificateChain = listOf(TEST_CERTIFICATE),
                        ),
                ),
            disclosure = WalletDisclosureSummary(verifier = verifier, selectedCredentialIds = listOf("adl")),
            terminal = true,
        )
    }
}
