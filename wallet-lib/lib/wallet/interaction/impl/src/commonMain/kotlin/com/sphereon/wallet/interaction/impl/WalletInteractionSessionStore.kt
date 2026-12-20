/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.impl

import com.sphereon.wallet.history.WalletInteractionRecordKind
import com.sphereon.wallet.history.WalletRecordOutcome
import com.sphereon.wallet.history.WalletSealedInteractionRecord
import com.sphereon.wallet.interaction.WalletCounterpartySummary
import com.sphereon.wallet.interaction.WalletFailureDisposition
import com.sphereon.wallet.interaction.WalletInteractionInput
import com.sphereon.wallet.interaction.WalletInteractionStatus
import com.sphereon.wallet.interaction.WalletInteractionActivityProjection
import com.sphereon.wallet.interaction.WalletInteractionSessionId
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletInteractionStateEvent
import com.sphereon.wallet.interaction.WalletInteractionTaskProjection
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.filter
import kotlinx.serialization.Serializable

@Serializable
data class WalletInteractionActionReceipt(
    val idempotencyKey: String,
    val expectedRevision: Long,
    val canonicalActionJson: String,
    val resultingState: WalletInteractionState,
)

@Serializable
data class WalletInteractionStoredSession(
    val sessionId: WalletInteractionSessionId,
    val input: WalletInteractionInput,
    val adapterId: String?,
    val state: WalletInteractionState,
    val historyPending: Boolean = false,
    val actionReceipts: List<WalletInteractionActionReceipt> = emptyList(),
)

interface WalletInteractionSessionStore {
    suspend fun save(session: WalletInteractionStoredSession)

    suspend fun load(sessionId: WalletInteractionSessionId): WalletInteractionStoredSession?

    suspend fun events(
        sessionId: WalletInteractionSessionId,
        afterRevision: Long? = null,
    ): List<WalletInteractionStateEvent>

    fun observeEvents(
        sessionId: WalletInteractionSessionId,
        afterRevision: Long? = null,
    ): Flow<WalletInteractionStateEvent>

    suspend fun remove(sessionId: WalletInteractionSessionId)

    /** Open holder tasks of [walletUnitId], most recently updated first. */
    suspend fun listTasks(
        walletUnitId: String,
        limit: Int = 100,
    ): List<WalletInteractionTaskProjection> = emptyList()
}

interface WalletInteractionLiveEventBus {
    suspend fun publish(event: WalletInteractionStateEvent)

    fun observeEvents(
        sessionId: WalletInteractionSessionId,
        afterRevision: Long? = null,
    ): Flow<WalletInteractionStateEvent>
}

class ProcessLocalWalletInteractionLiveEventBus(
    extraBufferCapacity: Int = 64,
) : WalletInteractionLiveEventBus {
    private val liveEvents = MutableSharedFlow<WalletInteractionStateEvent>(extraBufferCapacity = extraBufferCapacity)

    override suspend fun publish(event: WalletInteractionStateEvent) {
        liveEvents.emit(event)
    }

    override fun observeEvents(
        sessionId: WalletInteractionSessionId,
        afterRevision: Long?,
    ): Flow<WalletInteractionStateEvent> =
        liveEvents.filter { event ->
            event.sessionId == sessionId && (afterRevision == null || event.revision > afterRevision)
        }
}

/** A final state that ends the interaction. A resumable failure can still continue, so it does not. */
fun WalletInteractionState.endsInteraction(): Boolean =
    terminal && error?.disposition != WalletFailureDisposition.RESUMABLE

/** Record kinds the business conduit lists as interaction activity. */
val WALLET_ACTIVITY_RECORD_KINDS: Set<WalletInteractionRecordKind> =
    setOf(
        WalletInteractionRecordKind.RECEIVED,
        WalletInteractionRecordKind.SHARED,
        WalletInteractionRecordKind.DECLINED,
        WalletInteractionRecordKind.FAILED,
        WalletInteractionRecordKind.SIGN_IN,
    )

/** The business conduit activity row of an interaction record. Records without an interaction session are not activity. */
fun WalletSealedInteractionRecord.toActivityProjection(): WalletInteractionActivityProjection? {
    val sessionId = record.technical.sessionId ?: return null
    return WalletInteractionActivityProjection(
        sequence = seal.sequence,
        recordedAtEpochSeconds = record.occurredAtEpochSeconds,
        sessionId = sessionId,
        walletUnitId = record.walletUnitId,
        flowKind = record.technical.flowKind,
        status =
            when (record.outcome) {
                WalletRecordOutcome.DECLINED, WalletRecordOutcome.CANCELLED -> WalletInteractionStatus.Cancelled
                WalletRecordOutcome.REFUSED, WalletRecordOutcome.UNCONFIRMED, WalletRecordOutcome.FAILED -> WalletInteractionStatus.Failed
                else -> WalletInteractionStatus.Completed
            },
        counterparty =
            record.counterparty?.let { counterparty ->
                WalletCounterpartySummary(
                    role = counterparty.role,
                    identifier = counterparty.identifier,
                    displayName = counterparty.displayName,
                    logoUri = counterparty.logoUri,
                    partyId = counterparty.partyId,
                )
            },
        credentialRecordIds = record.credentials.mapTo(linkedSetOf()) { it.credentialRecordId },
        authorizationDecision = record.decision,
    )
}
