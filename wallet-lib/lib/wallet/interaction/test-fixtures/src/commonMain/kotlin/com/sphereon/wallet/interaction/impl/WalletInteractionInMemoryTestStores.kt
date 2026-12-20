/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.impl

import com.sphereon.wallet.interaction.WalletInteractionPrivateSessionData
import com.sphereon.wallet.interaction.WalletInteractionPrivateSessionStore
import com.sphereon.wallet.interaction.WalletInteractionSessionId
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletInteractionStateEvent
import com.sphereon.wallet.interaction.WalletInteractionTaskProjection
import com.sphereon.wallet.interaction.taskProjection
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Instant

/** Test-only process-local storage. Production graphs must bind durable stores. */
class InMemoryWalletInteractionPrivateSessionStore(
    private val clock: Clock = Clock.System,
) : WalletInteractionPrivateSessionStore {
    private val mutex = Mutex()
    private val sessions = mutableMapOf<WalletInteractionSessionId, MutableMap<String, StoredEntry>>()

    override suspend fun put(sessionId: WalletInteractionSessionId, data: WalletInteractionPrivateSessionData) {
        mutex.withLock {
            sessions.getOrPut(sessionId) { linkedMapOf() }[data.namespace] = StoredEntry(data, expiresAt = null)
        }
    }

    override suspend fun get(sessionId: WalletInteractionSessionId, namespace: String): WalletInteractionPrivateSessionData? =
        mutex.withLock {
            val map = sessions[sessionId] ?: return@withLock null
            val entry = map[namespace] ?: return@withLock null
            if (entry.isExpired(clock.now())) {
                map.remove(namespace)
                if (map.isEmpty()) sessions.remove(sessionId)
                return@withLock null
            }
            entry.data
        }

    override suspend fun claimIfAbsent(
        sessionId: WalletInteractionSessionId,
        data: WalletInteractionPrivateSessionData,
        ttl: Duration,
    ): Boolean =
        mutex.withLock {
            val now = clock.now()
            val map = sessions.getOrPut(sessionId) { linkedMapOf() }
            val existing = map[data.namespace]
            if (existing != null && !existing.isExpired(now)) {
                return@withLock false
            }
            val expiresAt = if (ttl.isFinite()) now + ttl else null
            map[data.namespace] = StoredEntry(data, expiresAt = expiresAt)
            true
        }

    override suspend fun remove(sessionId: WalletInteractionSessionId, namespace: String) {
        mutex.withLock {
            sessions[sessionId]?.remove(namespace)
            if (sessions[sessionId]?.isEmpty() == true) sessions.remove(sessionId)
        }
    }

    override suspend fun removeSession(sessionId: WalletInteractionSessionId) {
        mutex.withLock {
            sessions.remove(sessionId)
        }
    }

    private data class StoredEntry(
        val data: WalletInteractionPrivateSessionData,
        val expiresAt: Instant?,
    ) {
        fun isExpired(now: Instant): Boolean = expiresAt != null && now >= expiresAt
    }
}

/** Test-only process-local storage. Production graphs must bind durable stores. */
class InMemoryWalletInteractionSessionStore(
    private val liveEventBus: WalletInteractionLiveEventBus = ProcessLocalWalletInteractionLiveEventBus(),
) : WalletInteractionSessionStore {
    private val sessions = mutableMapOf<WalletInteractionSessionId, WalletInteractionStoredSession>()
    private val eventHistory = mutableMapOf<WalletInteractionSessionId, MutableList<WalletInteractionStateEvent>>()
    private val tasks = mutableMapOf<WalletInteractionSessionId, WalletInteractionTaskProjection>()

    override suspend fun save(session: WalletInteractionStoredSession) {
        sessions[session.sessionId] = session
        val now = kotlin.time.Clock.System.now().epochSeconds
        val task = session.state.taskProjection(tasks[session.sessionId]?.openedAtEpochSeconds ?: now, now)
        if (task == null) tasks.remove(session.sessionId) else tasks[session.sessionId] = task
        val event = session.state.toEvent()
        val events = eventHistory.getOrPut(session.sessionId) { mutableListOf() }
        if (events.lastOrNull()?.revision != event.revision || events.lastOrNull()?.state != event.state) {
            events.add(event)
            liveEventBus.publish(event)
        }
    }

    override suspend fun load(sessionId: WalletInteractionSessionId): WalletInteractionStoredSession? = sessions[sessionId]

    override suspend fun events(sessionId: WalletInteractionSessionId, afterRevision: Long?): List<WalletInteractionStateEvent> =
        eventHistory[sessionId].orEmpty().filter { event -> afterRevision == null || event.revision > afterRevision }

    override fun observeEvents(sessionId: WalletInteractionSessionId, afterRevision: Long?): Flow<WalletInteractionStateEvent> =
        flow {
            events(sessionId, afterRevision).forEach { event -> emit(event) }
            emitAll(liveEventBus.observeEvents(sessionId, afterRevision))
        }

    override suspend fun remove(sessionId: WalletInteractionSessionId) {
        sessions.remove(sessionId)
        eventHistory.remove(sessionId)
        tasks.remove(sessionId)
    }

    override suspend fun listTasks(walletUnitId: String, limit: Int): List<WalletInteractionTaskProjection> =
        tasks.values
            .filter { it.walletUnitId == walletUnitId }
            .sortedWith(compareByDescending<WalletInteractionTaskProjection> { it.updatedAtEpochSeconds }.thenBy { it.sessionId })
            .take(limit)

    private fun WalletInteractionState.toEvent(): WalletInteractionStateEvent =
        WalletInteractionStateEvent(sessionId = sessionId, revision = revision, state = this)
}
