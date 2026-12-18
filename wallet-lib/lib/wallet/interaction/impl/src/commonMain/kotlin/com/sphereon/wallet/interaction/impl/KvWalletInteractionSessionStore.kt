/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.impl

import com.sphereon.core.api.log.Log
import com.sphereon.data.store.kv.KotlinxSerializationJsonKvCodec
import com.sphereon.data.store.kv.KvNamespace
import com.sphereon.data.store.kv.KvStore
import com.sphereon.data.store.kv.KvStoreListing
import com.sphereon.wallet.history.WalletInteractionRecordWriter
import com.sphereon.wallet.interaction.WalletInteractionSessionId
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletInteractionStateEvent
import com.sphereon.wallet.interaction.WalletInteractionTaskProjection
import com.sphereon.wallet.interaction.taskProjection
import com.sphereon.wallet.interaction.walletInteractionStage
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.launch
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlin.time.Clock
import kotlin.time.Duration

/**
 * KV-backed interaction session store for backend and web-wallet runtimes.
 *
 * Persisted events contain the same UI-safe [WalletInteractionState] sent to clients.
 * Protocol secrets belong in [KvWalletInteractionPrivateSessionStore], not in these
 * replayable UI state events.
 *
 * When a save makes an interaction final, [recordWriter] seals its interaction record. History is
 * read from the record store (`wallet.history.*`); session rows are not a history source.
 */
class KvWalletInteractionSessionStore(
    private val kv: KvStore,
    private val ttl: Duration = Duration.INFINITE,
    private val liveEventBus: WalletInteractionLiveEventBus = ProcessLocalWalletInteractionLiveEventBus(),
    json: Json = walletInteractionStoreJson,
    private val clock: Clock = Clock.System,
    private val recordWriter: WalletInteractionRecordWriter? = null,
) : WalletInteractionSessionStore {
    private val sessionNamespace =
        KvNamespace(
            name = SESSION_NAMESPACE,
            codec = KotlinxSerializationJsonKvCodec(json, WalletInteractionStoredSession.serializer()),
        )
    private val eventNamespace =
        KvNamespace(
            name = EVENT_NAMESPACE,
            codec = KotlinxSerializationJsonKvCodec(json, KvWalletInteractionEventHistory.serializer()),
        )
    private val taskNamespace =
        KvNamespace(
            name = TASK_NAMESPACE,
            codec = KotlinxSerializationJsonKvCodec(json, WalletInteractionTaskProjection.serializer()),
        )

    override suspend fun save(session: WalletInteractionStoredSession) {
        val previous = kv.get(sessionNamespace, session.sessionId.value).getOrThrow()
        val pending = previous?.historyPending == true ||
            (recordWriter != null && session.state.endsInteraction() && previous?.state?.endsInteraction() != true)
        val stored = session.copy(historyPending = pending)
        kv.put(sessionNamespace, session.sessionId.value, stored, ttl).getOrThrow()

        val event = session.state.toEvent()
        val history = eventHistory(session.sessionId)
        if (history.events.lastOrNull()?.revision != event.revision || history.events.lastOrNull()?.state != event.state) {
            kv.put(eventNamespace, session.sessionId.value, history.copy(events = history.events + event), ttl).getOrThrow()
            liveEventBus.publish(event)
        }
        recordTask(session.state)
        repairHistory(stored)
    }

    /**
     * Seals the record of a session whose history write is still pending, then clears the marker.
     *
     * A failed write leaves the marker for the next [save] or [load] without blocking terminal cleanup.
     * The marker is cleared only while the stored session is still the one that was repaired, and the store
     * has no atomic compare-and-set, so a save of the same session that lands between that check and the write is
     * overwritten by the repaired copy.
     */
    private suspend fun repairHistory(session: WalletInteractionStoredSession): WalletInteractionStoredSession {
        if (!session.historyPending || recordWriter == null) {
            return session
        }
        walletInteractionStage("session-store.history-record") { recordWriter.interactionEnded(session.state) }
            .getOrElse { error ->
                Log.app().withTag("wallet.history").warn(
                    message = "History write pending for session ${session.sessionId.value}",
                    metadata = mapOf("code" to error.code),
                )
                return session
            }
        val current = kv.get(sessionNamespace, session.sessionId.value).getOrThrow()
        if (current != session) {
            return checkNotNull(current) { "Session ${session.sessionId.value} expired during repair" }
        }
        val repaired = session.copy(historyPending = false)
        kv.put(sessionNamespace, session.sessionId.value, repaired, ttl).getOrThrow()
        return repaired
    }

    override suspend fun load(sessionId: WalletInteractionSessionId): WalletInteractionStoredSession? =
        kv.get(sessionNamespace, sessionId.value).getOrThrow()?.let { repairHistory(it) }

    override suspend fun events(
        sessionId: WalletInteractionSessionId,
        afterRevision: Long?,
    ): List<WalletInteractionStateEvent> =
        eventHistory(sessionId)
            .events
            .filter { event -> afterRevision == null || event.revision > afterRevision }

    override fun observeEvents(
        sessionId: WalletInteractionSessionId,
        afterRevision: Long?,
    ): Flow<WalletInteractionStateEvent> =
        flow {
            coroutineScope {
                val bufferedLiveEvents = Channel<WalletInteractionStateEvent>(Channel.UNLIMITED)
                val liveCollector =
                    launch(start = CoroutineStart.UNDISPATCHED) {
                        try {
                            liveEventBus.observeEvents(sessionId, afterRevision).collect { event -> bufferedLiveEvents.send(event) }
                        } finally {
                            bufferedLiveEvents.close()
                        }
                    }
                val emittedIdentities = mutableSetOf<Pair<WalletInteractionSessionId, Long>>()
                try {
                    events(sessionId, afterRevision).forEach { event ->
                        if (emittedIdentities.add(event.identity())) emit(event)
                    }
                    for (event in bufferedLiveEvents) {
                        if (emittedIdentities.add(event.identity())) emit(event)
                    }
                } finally {
                    liveCollector.cancel()
                    bufferedLiveEvents.close()
                }
            }
        }

    override suspend fun remove(sessionId: WalletInteractionSessionId) {
        kv.delete(sessionNamespace, sessionId.value).getOrThrow()
        kv.delete(eventNamespace, sessionId.value).getOrThrow()
        kv.delete(taskNamespace, sessionId.value).getOrThrow()
    }

    override suspend fun listTasks(
        walletUnitId: String,
        limit: Int,
    ): List<WalletInteractionTaskProjection> {
        val listing = kv as? KvStoreListing ?: error("wallet_interaction_task_listing_unavailable")
        val tasks = mutableListOf<WalletInteractionTaskProjection>()
        for (key in listing.listKeys(taskNamespace).getOrThrow()) {
            kv.get(taskNamespace, key).getOrThrow()?.takeIf { it.walletUnitId == walletUnitId }?.let(tasks::add)
        }
        return tasks
            .sortedWith(compareByDescending<WalletInteractionTaskProjection> { it.updatedAtEpochSeconds }.thenBy { it.sessionId })
            .take(limit)
    }

    /**
     * Keeps the task index in step with the session: a non-terminal state is an open task, a
     * terminal one closes it. The index carries the times the state does not: when the task opened
     * and when it last changed.
     */
    private suspend fun recordTask(state: WalletInteractionState) {
        val now = clock.now().epochSeconds
        val existing = kv.get(taskNamespace, state.sessionId.value).getOrThrow()
        val task = state.taskProjection(openedAtEpochSeconds = existing?.openedAtEpochSeconds ?: now, nowEpochSeconds = now)
        when {
            task == null -> if (existing != null) kv.delete(taskNamespace, state.sessionId.value).getOrThrow()
            existing == null || existing.revision != task.revision || existing.status != task.status ->
                kv.put(taskNamespace, state.sessionId.value, task, ttl).getOrThrow()
        }
    }

    private suspend fun eventHistory(sessionId: WalletInteractionSessionId): KvWalletInteractionEventHistory = kv.get(eventNamespace, sessionId.value).getOrThrow() ?: KvWalletInteractionEventHistory()

    private fun WalletInteractionState.toEvent(): WalletInteractionStateEvent =
        WalletInteractionStateEvent(
            sessionId = sessionId,
            revision = revision,
            state = this,
        )

    private fun WalletInteractionStateEvent.identity(): Pair<WalletInteractionSessionId, Long> = sessionId to revision

    private companion object {
        const val SESSION_NAMESPACE = "wallet-interaction-sessions"
        const val EVENT_NAMESPACE = "wallet-interaction-events"
        const val TASK_NAMESPACE = "wallet-interaction-tasks"
    }
}

@Serializable
private data class KvWalletInteractionEventHistory(
    val events: List<WalletInteractionStateEvent> = emptyList(),
)

internal val walletInteractionStoreJson: Json =
    Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        explicitNulls = false
    }
