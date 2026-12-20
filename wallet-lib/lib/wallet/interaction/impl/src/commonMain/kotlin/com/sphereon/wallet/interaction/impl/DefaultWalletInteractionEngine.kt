/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.impl

import com.sphereon.ktor.http.client.provider.withCounterpartyEgress
import com.sphereon.wallet.interaction.WalletCounterpartyTrustResolver
import com.sphereon.wallet.interaction.WalletIssuerAuthenticationResolver
import com.sphereon.wallet.interaction.WalletDisplayMessage
import com.sphereon.wallet.interaction.WalletEntryPoint
import com.sphereon.wallet.interaction.WalletFailureDisposition
import com.sphereon.wallet.interaction.WalletInteractionAction
import com.sphereon.wallet.interaction.WalletInteractionActionType
import com.sphereon.wallet.interaction.WalletInteractionTaskProjection
import com.sphereon.wallet.interaction.WalletInteractionClient
import com.sphereon.wallet.interaction.WalletInteractionContext
import com.sphereon.wallet.interaction.WalletInteractionDiagnostics
import com.sphereon.wallet.interaction.WalletInteractionEngine
import com.sphereon.wallet.interaction.WalletInteractionFailureCodes
import com.sphereon.wallet.interaction.WalletInteractionInput
import com.sphereon.wallet.interaction.WalletInteractionPrivateSessionData
import com.sphereon.wallet.interaction.WalletInteractionPrivateSessionStore
import com.sphereon.wallet.interaction.WalletInteractionProtocolAdapter
import com.sphereon.wallet.interaction.WalletInteractionRevisionConflictException
import com.sphereon.wallet.interaction.WalletInteractionSession
import com.sphereon.wallet.interaction.WalletInteractionSessionId
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletInteractionStateEvent
import com.sphereon.wallet.interaction.WalletInteractionStateEventSource
import com.sphereon.wallet.interaction.WalletInteractionStatus
import com.sphereon.wallet.interaction.WalletProtocolExecutor
import com.sphereon.wallet.interaction.WalletProtocolMatchStrength
import com.sphereon.wallet.interaction.WalletSecurityGate
import com.sphereon.wallet.interaction.WalletTrustPolicy
import com.sphereon.wallet.interaction.classifiedWalletInteractionError
import com.sphereon.wallet.interaction.walletInteractionStage
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlin.random.Random

class LocalWalletInteractionClient(
    private val engine: WalletInteractionEngine,
) : WalletInteractionClient by engine

class DefaultWalletInteractionEngine(
    adapters: List<WalletInteractionProtocolAdapter> = emptyList(),
    private val sessionIdGenerator: WalletInteractionSessionIdGenerator = RandomWalletInteractionSessionIdGenerator(),
    private val protocolExecutor: WalletProtocolExecutor = WalletProtocolExecutor.walletApp,
    private val counterpartyEncounterRegistry: com.sphereon.wallet.interaction.WalletCounterpartyEncounterRegistry =
        com.sphereon.wallet.interaction.WalletCounterpartyEncounterRegistry.none,
    private val trustResolver: WalletCounterpartyTrustResolver = WalletCounterpartyTrustResolver.unresolved,
    private val issuerAuthenticationResolver: WalletIssuerAuthenticationResolver = WalletIssuerAuthenticationResolver.none,
    private val trustPolicy: WalletTrustPolicy = WalletTrustPolicy.warn,
    private val securityGate: WalletSecurityGate = WalletSecurityGate.deny,
    private val sensitiveInputAuthority: com.sphereon.wallet.interaction.WalletInteractionSensitiveInputAuthority,
    private val privateSessionStore: WalletInteractionPrivateSessionStore,
    private val sessionStore: WalletInteractionSessionStore,
    private val launchAuthorities: Set<com.sphereon.wallet.interaction.WalletInteractionLaunchAuthority> = emptySet(),
    private val diagnostics: WalletInteractionDiagnostics,
) : WalletInteractionEngine,
    WalletInteractionStateEventSource {
    private val registry = WalletInteractionProtocolRegistry(adapters)
    private val sessions = mutableMapOf<WalletInteractionSessionId, SessionRecord>()
    private val mutexMapLock = Mutex()
    private val sessionMutexes = mutableMapOf<WalletInteractionSessionId, Mutex>()

    private suspend fun sessionMutex(sessionId: WalletInteractionSessionId): Mutex =
        mutexMapLock.withLock { sessionMutexes.getOrPut(sessionId) { Mutex() } }

    fun register(adapter: WalletInteractionProtocolAdapter): DefaultWalletInteractionEngine {
        registry.register(adapter)
        return this
    }

    suspend fun listTasks(
        walletUnitId: String,
        limit: Int = 100,
    ): List<WalletInteractionTaskProjection> =
        sessionStore.listTasks(walletUnitId, limit)

    override suspend fun start(input: WalletInteractionInput): WalletInteractionSession {
        // Admission is before private input, session state, protocol matching or network work.
        // Missing composition must never silently classify a business wallet as an ordinary one.
        val authority = launchAuthorities.singleOrNull()
            ?: com.sphereon.core.api.Err(com.sphereon.core.api.error.IdkError.FORBIDDEN_ERROR(
                message = "wallet_interaction_launch_authority_missing_or_ambiguous",
            )).getOrThrow()
        val admitted = walletInteractionStage("engine.launch-authorize") { authority.authorize(input) }.getOrThrow()
        return startAdmitted(input.copy(processBinding = admitted))
    }

    private suspend fun startAdmitted(input: WalletInteractionInput): WalletInteractionSession {
        val sessionId = sessionIdGenerator.next()
        walletInteractionStage("engine.launch-input-store") { storeLaunchInput(sessionId, input) }
        val resolving = WalletInteractionState.resolving(sessionId, input)
        val record = SessionRecord(input = input, state = MutableStateFlow(resolving), adapter = null)
        sessions[sessionId] = record
        walletInteractionStage("engine.state-persist") { persist(record) }

        val matches = walletInteractionStage("engine.adapter-match") { registry.matches(input.entryPoint) }
        val selected = registry.select(matches)
        val next =
            when (selected) {
                is WalletProtocolSelection.None -> {
                    resolving.next(
                        status = WalletInteractionStatus.UnsupportedEntryPoint,
                        terminal = true,
                        message =
                            WalletDisplayMessage(
                                titleKey = "wallet.interaction.status.unsupported_entry_point",
                                textKey = "wallet.interaction.error.no_registered_adapter",
                            ),
                    )
                }

                is WalletProtocolSelection.Ambiguous -> {
                    resolving.copy(
                        status = WalletInteractionStatus.ImplementationChoiceRequired,
                        revision = resolving.revision + 1,
                        implementationChoices = selected.adapters.map { it.capability.toChoice() },
                    )
                }

                is WalletProtocolSelection.Selected -> {
                    record.adapter = selected.adapter
                    // Every network fetch a protocol adapter makes on a counterparty URL runs under the egress rule.
                    walletInteractionStage("engine.adapter-start") {
                        withCounterpartyEgress { selected.adapter.start(contextFor(sessionId, input), input.entryPoint).state }
                    }
                }
            }

        val updated = walletInteractionStage("engine.state-persist") { update(record, next) }
        walletInteractionStage("engine.private-cleanup") { cleanupPrivateSessionIfTerminal(updated) }
        return WalletInteractionSession(sessionId, updated)
    }

    override suspend fun load(sessionId: WalletInteractionSessionId): WalletInteractionSession =
        sessionMutex(sessionId).withLock {
            val record = requireRecord(sessionId)
            WalletInteractionSession(sessionId, record.state.value)
        }

    override suspend fun resume(sessionId: WalletInteractionSessionId): WalletInteractionSession =
        sessionMutex(sessionId).withLock {
            val record = requireRecord(sessionId)
            val state = record.state.value
            if (state.status != WalletInteractionStatus.Failed) {
                return@withLock WalletInteractionSession(sessionId, state)
            }
            if (state.error?.disposition != WalletFailureDisposition.RESUMABLE) {
                throw IllegalStateException("wallet_interaction_resume_not_allowed")
            }
            val waiting =
                lastWaitingState(sessionId)
                    ?: throw IllegalStateException("wallet_interaction_resume_not_allowed")
            update(
                record,
                waiting.copy(
                    revision = state.revision + 1,
                    error = null,
                    terminal = false,
                ),
            )
            WalletInteractionSession(sessionId, record.state.value)
        }

    override suspend fun dispatch(
        sessionId: WalletInteractionSessionId,
        action: WalletInteractionAction,
    ) {
        sessionMutex(sessionId).withLock {
            val record = walletInteractionStage("engine.record-load") { requireRecord(sessionId) }
            dispatchLocked(sessionId, record, action, onBeforePersist = null)
        }
    }

    override suspend fun dispatch(
        sessionId: WalletInteractionSessionId,
        action: WalletInteractionAction,
        expectedRevision: Long,
        idempotencyKey: String,
    ): WalletInteractionState =
        dispatchWithReceipt(sessionId, action, expectedRevision, idempotencyKey).state

    override suspend fun dispatchWithReceipt(
        sessionId: WalletInteractionSessionId,
        action: WalletInteractionAction,
        expectedRevision: Long,
        idempotencyKey: String,
    ): com.sphereon.wallet.interaction.WalletInteractionDispatchResult =
        sessionMutex(sessionId).withLock {
            require(idempotencyKey.isNotBlank()) { "wallet_interaction_action_idempotency_key_blank" }
            require(expectedRevision >= 0) { "wallet_interaction_expected_process_revision_invalid" }
            val record = walletInteractionStage("engine.record-load") { requireRecord(sessionId) }
            val canonicalJson = engineJson.encodeToString(WalletInteractionAction.serializer(), action.canonicalize())
            record.receipts[idempotencyKey]?.let { existing ->
                if (existing.expectedRevision == expectedRevision && existing.canonicalActionJson == canonicalJson) {
                    return@withLock com.sphereon.wallet.interaction.WalletInteractionDispatchResult(
                        state = existing.resultingState,
                        replayed = true,
                    )
                }
                throw IllegalStateException("wallet_interaction_idempotency_conflict")
            }
            val current = record.state.value
            if (current.revision != expectedRevision) {
                throw WalletInteractionRevisionConflictException(
                    expectedRevision = expectedRevision,
                    actualRevision = current.revision,
                    latestState = current,
                )
            }
            val updated =
                dispatchLocked(sessionId, record, action) { finalState ->
                    while (record.receipts.size >= MAX_ACTION_RECEIPTS) {
                        val oldest = record.receipts.keys.firstOrNull() ?: break
                        record.receipts.remove(oldest)
                    }
                    record.receipts[idempotencyKey] =
                        WalletInteractionActionReceipt(
                            idempotencyKey = idempotencyKey,
                            expectedRevision = expectedRevision,
                            canonicalActionJson = canonicalJson,
                            resultingState = finalState,
                        )
                }
            com.sphereon.wallet.interaction.WalletInteractionDispatchResult(state = updated, replayed = false)
        }

    private suspend fun dispatchLocked(
        sessionId: WalletInteractionSessionId,
        record: SessionRecord,
        action: WalletInteractionAction,
        onBeforePersist: ((WalletInteractionState) -> Unit)?,
    ): WalletInteractionState {
        if (record.state.value.terminal && action.type != WalletInteractionActionType.CANCEL) {
            val terminalState = record.state.value
            if (onBeforePersist != null) {
                onBeforePersist(terminalState)
                walletInteractionStage("engine.state-persist") { persist(record) }
            }
            return terminalState
        }

        val next =
            when (action.type) {
                WalletInteractionActionType.CHOOSE_IMPLEMENTATION -> {
                    walletInteractionStage("engine.adapter-start") { chooseImplementation(sessionId, record, action) }
                }

                WalletInteractionActionType.CANCEL -> {
                    val current = record.state.value
                    val adapter = record.adapter
                    val ended = current.next(status = WalletInteractionStatus.Cancelled, terminal = true)
                    // The protocol answers the counterparty first; a failure there never blocks the cancel.
                    if (current.terminal || adapter == null) {
                        ended
                    } else {
                        try {
                            walletInteractionStage("engine.adapter-cancel") {
                                withCounterpartyEgress { adapter.cancel(contextFor(sessionId, record.input), current) }
                            }
                        } catch (cancelled: kotlinx.coroutines.CancellationException) {
                            throw cancelled
                        } catch (_: Exception) {
                            ended
                        }
                    }
                }

                else -> {
                    val adapter = record.adapter
                    if (adapter == null) {
                        record.state.value.next(
                            status = WalletInteractionStatus.Failed,
                            terminal = true,
                            error =
                                classifiedWalletInteractionError(
                                    code = WalletInteractionFailureCodes.NO_ADAPTER,
                                    messageKey = "wallet.interaction.error.no_adapter",
                                ),
                        )
                    } else {
                        walletInteractionStage("engine.adapter-handle") {
                            withCounterpartyEgress { adapter.handle(contextFor(sessionId, record.input), record.state.value, action) }
                        }
                    }
                }
            }

        val updated = walletInteractionStage("engine.state-persist") { update(record, next, onBeforePersist) }
        walletInteractionStage("engine.private-cleanup") { cleanupPrivateSessionIfTerminal(updated) }
        return updated
    }

    override suspend fun cancel(sessionId: WalletInteractionSessionId) {
        dispatch(sessionId, WalletInteractionAction.cancel())
    }

    override fun observe(sessionId: WalletInteractionSessionId): StateFlow<WalletInteractionState> {
        val record = sessions[sessionId] ?: throw unknownSession(sessionId)
        return record.state.asStateFlow()
    }

    override fun observeEvents(
        sessionId: WalletInteractionSessionId,
        afterRevision: Long?,
    ): Flow<WalletInteractionStateEvent> = sessionStore.observeEvents(sessionId, afterRevision)

    override suspend fun events(
        sessionId: WalletInteractionSessionId,
        afterRevision: Long?,
    ): List<WalletInteractionStateEvent> = sessionStore.events(sessionId, afterRevision)

    private suspend fun chooseImplementation(
        sessionId: WalletInteractionSessionId,
        record: SessionRecord,
        action: WalletInteractionAction,
    ): WalletInteractionState {
        val adapterId = action.implementationId
        val adapter = adapterId?.let { registry.get(it) }
        if (adapter == null) {
            return record.state.value.next(
                status = WalletInteractionStatus.ImplementationChoiceRequired,
                error =
                    classifiedWalletInteractionError(
                        code = WalletInteractionFailureCodes.UNKNOWN_ADAPTER,
                        messageKey = "wallet.interaction.error.unknown_adapter",
                        arguments = mapOf("adapterId" to adapterId.orEmpty()),
                    ),
            )
        }

        record.adapter = adapter
        return withCounterpartyEgress { adapter.start(contextFor(sessionId, record.input), record.input.entryPoint).state }
    }

    private fun contextFor(
        sessionId: WalletInteractionSessionId,
        input: WalletInteractionInput,
    ): WalletInteractionContext =
        WalletInteractionContext(
            sessionId = sessionId,
            walletUnitId = input.walletUnitId,
            executionOwner = input.executionOwner,
            protocolExecutor = protocolExecutor.withExecutionOwner(input.executionOwner),
            counterpartyEncounterRegistry = counterpartyEncounterRegistry,
            trustResolver = trustResolver,
            issuerAuthenticationResolver = issuerAuthenticationResolver,
            trustPolicy = trustPolicy,
            securityGate = securityGate,
            privateSessionStore = privateSessionStore,
            sensitiveInputAuthority = sensitiveInputAuthority,
            attributes = input.metadata,
            diagnostics = diagnostics,
        )

    private suspend fun cleanupPrivateSessionIfTerminal(state: WalletInteractionState) {
        if (state.terminal &&
            state.completionHandoffRef == null &&
            state.error?.disposition != WalletFailureDisposition.RESUMABLE
        ) {
            sensitiveInputAuthority.clear(state.sessionId)
            privateSessionStore.removeSession(state.sessionId)
        }
    }

    private suspend fun lastWaitingState(sessionId: WalletInteractionSessionId): WalletInteractionState? =
        sessionStore
            .events(sessionId)
            .asReversed()
            .map { event -> event.state }
            .firstOrNull { waiting -> waiting.status.isWaitingForResume() }

    private suspend fun update(
        record: SessionRecord,
        state: WalletInteractionState,
        onBeforePersist: ((WalletInteractionState) -> Unit)? = null,
    ): WalletInteractionState {
        val current = record.state.value
        val updated =
            if (state.revision <= current.revision && state != current) {
                state.copy(revision = current.revision + 1)
            } else {
                state
            }
        record.state.value = updated
        onBeforePersist?.invoke(updated)
        updated.error?.takeIf { it != current.error }?.let { error ->
            diagnostics.warn(
                event = "interaction.failed",
                sessionId = updated.sessionId,
                details =
                    buildMap {
                        put("status", updated.status.name)
                        put("terminal", updated.terminal.toString())
                        put("code", error.code)
                        put("disposition", error.disposition.name)
                        error.messageKey?.let { put("messageKey", it) }
                        error.arguments.forEach { (name, value) -> put("arg.$name", value) }
                    },
            )
        }
        persist(record)
        return updated
    }

    private suspend fun persist(record: SessionRecord) {
        val state = record.state.value
        sessionStore.save(
            WalletInteractionStoredSession(
                sessionId = state.sessionId,
                input = record.input.redactedForReplay(),
                adapterId = record.adapter?.capability?.adapterId ?: state.adapterId,
                state = state,
                actionReceipts = record.receipts.values.toList(),
            ),
        )
    }

    private suspend fun restoreSession(sessionId: WalletInteractionSessionId): SessionRecord? {
        val stored = sessionStore.load(sessionId) ?: return null
        val adapter = stored.adapterId?.let { adapterId -> registry.get(adapterId) }
        val input = restoreLaunchInput(sessionId, stored.input)
        val receipts = LinkedHashMap<String, WalletInteractionActionReceipt>()
        stored.actionReceipts.takeLast(MAX_ACTION_RECEIPTS).forEach { receipts[it.idempotencyKey] = it }
        return SessionRecord(
            input = input,
            state = MutableStateFlow(stored.state),
            adapter = adapter,
            receipts = receipts,
        ).also { record -> sessions[sessionId] = record }
    }

    private suspend fun requireRecord(sessionId: WalletInteractionSessionId): SessionRecord {
        val cached = sessions[sessionId] ?: return restoreSession(sessionId) ?: throw unknownSession(sessionId)
        // Product authorities can persist a decision between command admission and dispatch.
        // Re-read through the protected store even at the same revision: read scope may change.
        val stored = sessionStore.load(sessionId) ?: throw unknownSession(sessionId)
        require(stored.input.walletUnitId == cached.input.walletUnitId &&
            stored.input.processBinding == cached.input.processBinding) { "wallet_interaction_persisted_identity_changed" }
        if (stored.state.revision >= cached.state.value.revision) {
            cached.state.value = stored.state
            cached.adapter = stored.adapterId?.let { registry.get(it) }
        }
        stored.actionReceipts.forEach { receipt ->
            if (!cached.receipts.containsKey(receipt.idempotencyKey)) {
                while (cached.receipts.size >= MAX_ACTION_RECEIPTS) {
                    val oldest = cached.receipts.keys.firstOrNull() ?: break
                    cached.receipts.remove(oldest)
                }
                cached.receipts[receipt.idempotencyKey] = receipt
            }
        }
        return cached
    }

    private fun unknownSession(sessionId: WalletInteractionSessionId): IllegalArgumentException = IllegalArgumentException("wallet_interaction_session_unknown")

    private suspend fun storeLaunchInput(
        sessionId: WalletInteractionSessionId,
        input: WalletInteractionInput,
    ) {
        privateSessionStore.put(
            sessionId,
            WalletInteractionPrivateSessionData(
                namespace = CORE_PRIVATE_NAMESPACE,
                values = mapOf(LAUNCH_INPUT_KEY to engineJson.encodeToString(input)),
            ),
        )
    }

    private suspend fun restoreLaunchInput(
        sessionId: WalletInteractionSessionId,
        fallback: WalletInteractionInput,
    ): WalletInteractionInput =
        privateSessionStore
            .get(sessionId, CORE_PRIVATE_NAMESPACE)
            ?.values
            ?.get(LAUNCH_INPUT_KEY)
            ?.let { encoded -> runCatching { engineJson.decodeFromString(WalletInteractionInput.serializer(), encoded) }.getOrNull() }
            ?: fallback

    internal suspend fun storedSession(sessionId: WalletInteractionSessionId): WalletInteractionStoredSession? =
        sessionStore.load(sessionId)

    internal suspend fun saveVerifiedWalletAppOutcome(session: WalletInteractionStoredSession) {
        sessionStore.save(session)
    }
}

private fun WalletInteractionInput.redactedForReplay(): WalletInteractionInput = copy(entryPoint = entryPoint.redactedForReplay())

private fun WalletEntryPoint.redactedForReplay(): WalletEntryPoint =
    WalletEntryPoint(
        kind = kind,
        source = source,
        parsedType = parsedType,
    )

private data class SessionRecord(
    val input: WalletInteractionInput,
    val state: MutableStateFlow<WalletInteractionState>,
    var adapter: WalletInteractionProtocolAdapter?,
    val receipts: LinkedHashMap<String, WalletInteractionActionReceipt> = LinkedHashMap(),
)

private const val MAX_ACTION_RECEIPTS = 64

fun interface WalletInteractionSessionIdGenerator {
    fun next(): WalletInteractionSessionId
}

class RandomWalletInteractionSessionIdGenerator : WalletInteractionSessionIdGenerator {
    override fun next(): WalletInteractionSessionId = WalletInteractionSessionId("wi-${Random.nextLong().toString().replace("-", "n")}")
}

class FixedWalletInteractionSessionIdGenerator(
    private val prefix: String = "wi-test",
) : WalletInteractionSessionIdGenerator {
    private var nextValue: Long = 0

    override fun next(): WalletInteractionSessionId {
        nextValue += 1
        return WalletInteractionSessionId("$prefix-$nextValue")
    }
}

private const val CORE_PRIVATE_NAMESPACE = "wallet-interaction-core"
private const val LAUNCH_INPUT_KEY = "launch_input"

private val engineJson: Json =
    Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        explicitNulls = false
        classDiscriminator = "type"
    }

private class WalletInteractionProtocolRegistry(
    adapters: List<WalletInteractionProtocolAdapter>,
) {
    private val adaptersById = linkedMapOf<String, WalletInteractionProtocolAdapter>()

    init {
        adapters.forEach(::register)
    }

    fun register(adapter: WalletInteractionProtocolAdapter) {
        adaptersById[adapter.capability.adapterId] = adapter
    }

    fun get(adapterId: String): WalletInteractionProtocolAdapter? = adaptersById[adapterId]

    suspend fun matches(entryPoint: com.sphereon.wallet.interaction.WalletEntryPoint): List<AdapterMatch> =
        adaptersById.values
            .map { adapter -> AdapterMatch(adapter, adapter.canHandle(entryPoint)) }
            .filter { it.match.canHandle }

    fun select(matches: List<AdapterMatch>): WalletProtocolSelection {
        if (matches.isEmpty()) return WalletProtocolSelection.None

        val strongestRank = matches.maxOf { it.match.strength.rank }
        val strongest = matches.filter { it.match.strength.rank == strongestRank }
        val highestPriority = strongest.maxOf { it.match.priority + it.adapter.capability.priority }
        val best = strongest.filter { it.match.priority + it.adapter.capability.priority == highestPriority }

        return when {
            best.size == 1 -> WalletProtocolSelection.Selected(best.single().adapter)
            strongestRank >= WalletProtocolMatchStrength.STRONG.rank -> WalletProtocolSelection.Ambiguous(best.map { it.adapter })
            else -> WalletProtocolSelection.Selected(best.first().adapter)
        }
    }
}

private data class AdapterMatch(
    val adapter: WalletInteractionProtocolAdapter,
    val match: com.sphereon.wallet.interaction.WalletProtocolMatch,
)

private sealed class WalletProtocolSelection {
    data object None : WalletProtocolSelection()

    data class Selected(
        val adapter: WalletInteractionProtocolAdapter,
    ) : WalletProtocolSelection()

    data class Ambiguous(
        val adapters: List<WalletInteractionProtocolAdapter>,
    ) : WalletProtocolSelection()
}

private val WalletProtocolMatchStrength.rank: Int
    get() =
        when (this) {
            WalletProtocolMatchStrength.NONE -> 0
            WalletProtocolMatchStrength.WEAK -> 1
            WalletProtocolMatchStrength.STRONG -> 2
        }

private fun WalletInteractionStatus.isWaitingForResume(): Boolean =
    when (this) {
        WalletInteractionStatus.Failed,
        WalletInteractionStatus.Cancelled,
        WalletInteractionStatus.Completed,
        WalletInteractionStatus.UnsupportedEntryPoint,
        WalletInteractionStatus.ResolvingEntryPoint,
        -> false
        else -> true
    }
