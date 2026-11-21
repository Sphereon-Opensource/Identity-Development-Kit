/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.openid.oid4vci.issuer.impl.command

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vci.common.model.CredentialNotificationEvent
import com.sphereon.openid.oid4vci.common.model.DeferredCredentialRequest
import com.sphereon.openid.oid4vci.issuer.attribute.CredentialAttributeContribution
import com.sphereon.openid.oid4vci.issuer.attribute.CredentialAttributeContributor
import com.sphereon.openid.oid4vci.issuer.bridge.ValidatedTokenContext
import com.sphereon.openid.oid4vci.issuer.command.HandleDeferredCredentialRequestArgs
import com.sphereon.openid.oid4vci.issuer.impl.store.InMemoryTestKvStoreManager
import com.sphereon.openid.oid4vci.issuer.impl.store.KvDeferredCredentialStore
import com.sphereon.openid.oid4vci.issuer.impl.store.NoOpSessionExecution
import com.sphereon.openid.oid4vci.issuer.impl.store.UnconfiguredKvStoreService
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialEntry
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStatus
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStore
import com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection
import com.sphereon.openid.oid4vci.issuer.store.IssuanceSession
import com.sphereon.openid.oid4vci.issuer.store.IssuanceSessionStatus
import com.sphereon.openid.oid4vci.issuer.store.NotificationReceipt
import com.sphereon.openid.oid4vci.issuer.store.NotificationSessionIdentity
import com.sphereon.openid.oid4vci.issuer.store.NotificationStateStore
import com.sphereon.openid.oid4vci.issuer.config.CredentialSigningConfig
import com.sphereon.openid.oid4vci.issuer.config.Oid4vciIssuerConfigProvider
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuanceLifecycleHook
import com.sphereon.openid.oid4vci.issuer.format.CredentialFormatHandler
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import com.sphereon.openid.oid4vci.issuer.hook.RecipientIdentifierClaim
import com.sphereon.openid.oid4vci.issuer.hook.RecipientIdentifierClaimsSource

class HandleDeferredCredentialAtomicDeliveryTest {
    @Test
    fun concurrentPendingPollsClaimTheRealReexecutionPipelineBeforeOneSdJwtIssue() = runTest {
        val issuerId = "11111111-1111-4111-8111-111111111111"
        val transactionId = "txn-pending-race"
        val configurationId = "EmployeeCredential"
        val selection = IssuanceDesignSelection.NoDesign
        val now = Clock.System.now().toEpochMilliseconds()
        val manager = InMemoryTestKvStoreManager()
        val seedStore = store(manager)
        val pending = DeferredCredentialEntry(
            transactionId = transactionId,
            issuanceSessionId = "session-pending-race",
            instanceId = issuerId,
            credentialConfigurationId = configurationId,
            status = DeferredCredentialStatus.PENDING,
            createdAt = now,
            expiresAt = now + 60_000,
            designSelection = selection,
        )
        assertTrue(seedStore.create(pending).isOk)

        val sessionStore = RecordingSessionStore()
        val snapshot = com.sphereon.openid.oid4vci.issuer.impl.testAuthorizationSnapshot(issuerId)
        sessionStore.create(
            IssuanceSession(
                sessionId = pending.issuanceSessionId,
                instanceId = issuerId,
                issuerId = "https://issuer.example.test",
                credentialConfigurationIds = listOf(configurationId),
                status = IssuanceSessionStatus.DEFERRED,
                authorizationPolicySnapshot = snapshot,
                createdAt = now,
                expiresAt = pending.expiresAt,
                lifecycleCorrelationId = "correlation-pending-race",
                preSeededAttributes = mapOf("given_name" to JsonPrimitive("Ada")),
                designSelections = mapOf(configurationId to selection),
            ),
        )

        val signingFixture = com.sphereon.openid.oid4vci.issuer.impl.format.IssuerConformanceFixtureTest.FakeSdJwtService()
        val handler = com.sphereon.openid.oid4vci.issuer.impl.format.IssuerConformanceFixtureTest().createSdJwtVcHandler(signingFixture)
        val configProvider = object : Oid4vciIssuerConfigProvider {
            override val issuerIdentifier = "https://issuer.example.test"
            override val credentialConfigurations = mapOf(
                configurationId to CredentialConfigurationSupported(format = "dc+sd-jwt", vct = "urn:example:employee"),
            )
            override val authorizationServers: List<String>? = null
            override val display: List<com.sphereon.openid.oid4vc.common.DisplayProperties>? = null
            override suspend fun credentialSigningConfigs() = mapOf(
                configurationId to CredentialSigningConfig(signingKeyAlias = "recording-issuer-key", expirationInDays = 1),
            )
        }

        val pendingReadBarrier = ReadyReadBarrier(parties = 2)
        val acceptedTransitions = mutableListOf<DeferredCredentialStatus>()
        val firstStore = ReadyReadBarrierStore(store(manager), pendingReadBarrier, DeferredCredentialStatus.PENDING) {
            acceptedTransitions += it.status
        }
        val secondStore = ReadyReadBarrierStore(store(manager), pendingReadBarrier, DeferredCredentialStatus.PENDING) {
            acceptedTransitions += it.status
        }
        val args = HandleDeferredCredentialRequestArgs(
            accessToken = "test-access-token",
            deferredRequest = DeferredCredentialRequest(transactionId = transactionId),
        )
        val results = coroutineScope {
            listOf(
                async { reexecutingCommand(firstStore, sessionStore, snapshot, configProvider, handler).execute(args) },
                async { reexecutingCommand(secondStore, sessionStore, snapshot, configProvider, handler).execute(args) },
            ).awaitAll()
        }

        val issued = results.filter { it.isOk && it.value.credentials?.isNotEmpty() == true }
        assertEquals(1, issued.size, "only the command that wins PENDING -> ISSUING may run the SD-JWT handler")
        assertEquals(1, results.size - issued.size, "the losing poll may remain pending or observe the consumed transaction")
        assertEquals(1, signingFixture.issueCalls, "the actual SD-JWT format handler may invoke its signer once")
        assertEquals(JsonPrimitive("Ada"), signingFixture.lastArgs?.payload?.claims?.get("given_name"))
        assertEquals(
            listOf(DeferredCredentialStatus.ISSUING, DeferredCredentialStatus.READY, DeferredCredentialStatus.DELIVERED),
            acceptedTransitions,
        )

        val persisted = assertNotNull(store(manager).get(transactionId).getOrThrow())
        assertEquals(DeferredCredentialStatus.DELIVERED, persisted.status)
        assertEquals(selection, persisted.designSelection)
        assertNotNull(persisted.credentialResponse)
    }

    @Test
    fun concurrentReadyPollsConsumeThePersistedCredentialAtMostOnce() = runTest {
        val issuerId = "11111111-1111-4111-8111-111111111111"
        val transactionId = "txn-ready-race"
        val configurationId = "EmployeeCredential"
        val selection = IssuanceDesignSelection.Pinned("design-stable", 7)
        val credential = JsonPrimitive("opaque-credential-response")
        val now = Clock.System.now().toEpochMilliseconds()
        val manager = InMemoryTestKvStoreManager()
        val seedStore = store(manager)
        val pending = DeferredCredentialEntry(
            transactionId = transactionId,
            issuanceSessionId = "session-ready-race",
            instanceId = issuerId,
            credentialConfigurationId = configurationId,
            status = DeferredCredentialStatus.PENDING,
            createdAt = now,
            expiresAt = now + 60_000,
            designSelection = selection,
        )
        assertTrue(seedStore.create(pending).isOk)
        assertTrue(seedStore.update(pending.copy(status = DeferredCredentialStatus.ISSUING)).isOk)
        val ready = pending.copy(status = DeferredCredentialStatus.READY, credentialResponse = credential)
        assertTrue(seedStore.update(ready).isOk)

        val sessionStore = RecordingSessionStore()
        val snapshot = com.sphereon.openid.oid4vci.issuer.impl.testAuthorizationSnapshot(issuerId)
        sessionStore.create(
            IssuanceSession(
                sessionId = ready.issuanceSessionId,
                instanceId = issuerId,
                issuerId = "https://issuer.example.test",
                credentialConfigurationIds = listOf(configurationId),
                status = IssuanceSessionStatus.DEFERRED,
                authorizationPolicySnapshot = snapshot,
                createdAt = now,
                expiresAt = ready.expiresAt,
                designSelections = mapOf(configurationId to selection),
            ),
        )

        // Force both independent command/store instances to read the same persisted READY value
        // before either reaches READY -> DELIVERED. This makes the owner CAS, rather than test
        // scheduling, decide which poll may return the credential.
        val readyReadBarrier = ReadyReadBarrier(parties = 2)
        val firstStore = ReadyReadBarrierStore(store(manager), readyReadBarrier)
        val secondStore = ReadyReadBarrierStore(store(manager), readyReadBarrier)
        val firstCommand = command(firstStore, sessionStore, snapshot)
        val secondCommand = command(secondStore, sessionStore, snapshot)
        val args = HandleDeferredCredentialRequestArgs(
            accessToken = "test-access-token",
            deferredRequest = DeferredCredentialRequest(transactionId = transactionId),
        )

        val results = coroutineScope {
            listOf(
                async { firstCommand.execute(args) },
                async { secondCommand.execute(args) },
            ).awaitAll()
        }

        val deliveredResponses = results.filter { result -> result.isOk && result.value.credentials?.isNotEmpty() == true }
        assertEquals(1, deliveredResponses.size, "a concurrent READY race must return the stored credential to one poll only")
        assertEquals(1, results.count { it.isErr }, "the losing poll must observe the failed atomic consume")
        assertEquals(credential, deliveredResponses.single().value.credentials?.single()?.credential)

        val restartedStore = store(manager)
        val persisted = assertNotNull(restartedStore.get(transactionId).getOrThrow())
        assertEquals(DeferredCredentialStatus.DELIVERED, persisted.status)
        assertEquals(credential, persisted.credentialResponse)
        assertEquals(selection, persisted.designSelection)

        // This represents a lost first HTTP response after the durable consume. The protocol
        // invalidates the transaction; it does not promise replay after the READY -> DELIVERED
        // transition or exactly-once delivery to the remote wallet.
        val replay = command(restartedStore, sessionStore, snapshot).execute(args)
        assertTrue(replay.isErr, "a response lost after durable consume must not make the transaction reusable")
    }

    @Test
    fun persistedIssuingStateAfterRestartDoesNotReexecuteSigning() = runTest {
        val issuerId = "11111111-1111-4111-8111-111111111111"
        val transactionId = "txn-issuing-restart"
        val selection = IssuanceDesignSelection.Pinned("design-stable", 7)
        val now = Clock.System.now().toEpochMilliseconds()
        val manager = InMemoryTestKvStoreManager()
        val store = store(manager)
        val issuing = DeferredCredentialEntry(
            transactionId = transactionId,
            issuanceSessionId = "session-issuing-restart",
            instanceId = issuerId,
            credentialConfigurationId = "EmployeeCredential",
            status = DeferredCredentialStatus.ISSUING,
            createdAt = now,
            expiresAt = now + 60_000,
            designSelection = selection,
        )
        assertTrue(store.create(issuing.copy(status = DeferredCredentialStatus.PENDING)).isOk)
        assertTrue(store.update(issuing).isOk)

        val sessionStore = RecordingSessionStore()
        val snapshot = com.sphereon.openid.oid4vci.issuer.impl.testAuthorizationSnapshot(issuerId)
        sessionStore.create(
            IssuanceSession(
                sessionId = issuing.issuanceSessionId,
                instanceId = issuerId,
                issuerId = "https://issuer.example.test",
                credentialConfigurationIds = listOf("EmployeeCredential"),
                status = IssuanceSessionStatus.DEFERRED,
                authorizationPolicySnapshot = snapshot,
                createdAt = now,
                expiresAt = issuing.expiresAt,
                designSelections = mapOf("EmployeeCredential" to selection),
            ),
        )
        val restartedStore = store(manager)
        val response = command(restartedStore, sessionStore, snapshot).execute(
            HandleDeferredCredentialRequestArgs(
                accessToken = "test-access-token",
                deferredRequest = DeferredCredentialRequest(transactionId = transactionId),
            ),
        )

        assertTrue(response.isOk)
        assertEquals(transactionId, response.value.transactionId)
        assertTrue(response.value.credentials.isNullOrEmpty(), "an ambiguous signing outcome must not be signed again")
        val persisted = assertNotNull(restartedStore.get(transactionId).getOrThrow())
        assertEquals(DeferredCredentialStatus.ISSUING, persisted.status)
        assertEquals(selection, persisted.designSelection)
        assertEquals(null, persisted.credentialResponse)
    }

    private fun command(
        deferredStore: DeferredCredentialStore,
        sessionStore: RecordingSessionStore,
        snapshot: com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationPolicySnapshot,
    ) = HandleDeferredCredentialRequestCommandImpl(
        execution = TestSessionExecution(),
        asBridge = NoOpAsBridge().apply {
            validatedTokenContext = ValidatedTokenContext(
                authorizationServerId = snapshot.authorizationServerId.toString(),
                authorizationServerIssuer = snapshot.authorizationServerIssuer,
                subject = "wallet-subject",
                clientId = "wallet-client",
                scope = "credential",
                credentialConfigurationIds = listOf("EmployeeCredential"),
            )
        },
        deferredStore = deferredStore,
        sessionStore = sessionStore,
        notificationStore = NoOpNotificationStateStore,
        clock = Clock.System,
        reExecutorFactory = DeferredPipelineReExecutorFactory(
            recipientIdentifierClaims = NoRecipientIdentifierClaims,
            deferredStore = deferredStore,
            sessionStore = sessionStore,
            attributeContributor = object : CredentialAttributeContributor {
                override suspend fun contribute(
                    session: IssuanceSession,
                    tokenContext: ValidatedTokenContext,
                    credentialConfigurationId: String,
                ): IdkResult<CredentialAttributeContribution, IdkError> =
                    Ok(CredentialAttributeContribution(attributes = emptyMap()))
            },
            issuerConfigProvider = PublishedConfigurationsIssuerConfigProvider("EmployeeCredential"),
        ),
    )

    private fun reexecutingCommand(
        deferredStore: DeferredCredentialStore,
        sessionStore: RecordingSessionStore,
        snapshot: com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationPolicySnapshot,
        configProvider: Oid4vciIssuerConfigProvider,
        handler: CredentialFormatHandler,
    ) = HandleDeferredCredentialRequestCommandImpl(
        execution = TestSessionExecution(
            appConfig = TestAppConfigService(mapOf("oid4vci.business-authorization.mode" to "ordinary")),
        ),
        asBridge = NoOpAsBridge().apply {
            validatedTokenContext = ValidatedTokenContext(
                authorizationServerId = snapshot.authorizationServerId.toString(),
                authorizationServerIssuer = snapshot.authorizationServerIssuer,
                subject = "wallet-subject",
                clientId = "wallet-client",
                scope = "credential",
                credentialConfigurationIds = listOf("EmployeeCredential"),
            )
        },
        deferredStore = deferredStore,
        sessionStore = sessionStore,
        notificationStore = NoOpNotificationStateStore,
        clock = Clock.System,
        reExecutorFactory = DeferredPipelineReExecutorFactory(
            recipientIdentifierClaims = NoRecipientIdentifierClaims,
            deferredStore = deferredStore,
            sessionStore = sessionStore,
            attributeContributor = object : CredentialAttributeContributor {
                override suspend fun contribute(
                    session: IssuanceSession,
                    tokenContext: ValidatedTokenContext,
                    credentialConfigurationId: String,
                ): IdkResult<CredentialAttributeContribution, IdkError> =
                    Ok(CredentialAttributeContribution(attributes = emptyMap()))
            },
            issuerConfigProvider = configProvider,
            formatDispatch = DeferredPipelineReExecutorFactory.FormatDispatch(formatHandlers = setOf(handler)),
            lifecycleHook = object : Oid4vciIssuanceLifecycleHook {},
        ),
    )

    private fun store(manager: InMemoryTestKvStoreManager) = KvDeferredCredentialStore(
        kvStoreManager = manager,
        kvStoreService = UnconfiguredKvStoreService,
        execution = NoOpSessionExecution(),
    )

    private class ReadyReadBarrier(private val parties: Int) {
        private val mutex = Mutex()
        private val released = CompletableDeferred<Unit>()
        private var arrivals = 0

        suspend fun arriveAndWait() {
            mutex.withLock {
                arrivals += 1
                if (arrivals == parties) released.complete(Unit)
            }
            released.await()
        }
    }

    private class ReadyReadBarrierStore(
        private val delegate: DeferredCredentialStore,
        private val barrier: ReadyReadBarrier,
        private val waitForStatus: DeferredCredentialStatus = DeferredCredentialStatus.READY,
        private val onAcceptedUpdate: ((DeferredCredentialEntry) -> Unit)? = null,
    ) : DeferredCredentialStore {
        override suspend fun create(entry: DeferredCredentialEntry): IdkResult<DeferredCredentialEntry, IdkError> =
            delegate.create(entry)

        override suspend fun get(transactionId: String): IdkResult<DeferredCredentialEntry?, IdkError> {
            val result = delegate.get(transactionId)
            if (result.isOk && result.value?.status == waitForStatus) barrier.arriveAndWait()
            return result
        }

        override suspend fun update(entry: DeferredCredentialEntry): IdkResult<DeferredCredentialEntry, IdkError> =
            delegate.update(entry).also { result -> if (result.isOk) onAcceptedUpdate?.invoke(result.value) }
    }

    private object NoOpNotificationStateStore : NotificationStateStore {
        override suspend fun registerNotification(
            notificationId: String,
            protocolSessionId: String,
            instanceId: String,
            ttlSeconds: Long,
        ): IdkResult<Unit, IdkError> = Ok(Unit)

        override suspend fun getNotificationIdentity(notificationId: String): IdkResult<NotificationSessionIdentity?, IdkError> = Ok(null)

        override suspend fun recordNotification(
            notificationId: String,
            event: CredentialNotificationEvent,
        ): IdkResult<NotificationReceipt?, IdkError> = Ok(null)
    }
}

/** No designated identifier claims: these tests do not exercise recipient binding. */
private val NoRecipientIdentifierClaims = object : RecipientIdentifierClaimsSource {
    override suspend fun designated(): List<RecipientIdentifierClaim> = emptyList()
}
