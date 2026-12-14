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
import com.sphereon.wallet.credential.CredentialLifecycleState
import com.sphereon.wallet.credential.CredentialStatusSnapshot
import com.sphereon.wallet.credential.WalletCredentialStore
import com.sphereon.wallet.history.WalletCredentialLifecycleRecorder
import com.sphereon.wallet.history.WalletCredentialStatusObservation
import com.sphereon.wallet.history.WalletCredentialStatusResolver
import com.sphereon.wallet.history.WalletCredentialStatusValue
import com.sphereon.wallet.history.WalletInteractionRecordKind
import com.sphereon.wallet.history.WalletInteractionRecordQuery
import com.sphereon.wallet.history.WalletInteractionRecordStore
import com.sphereon.wallet.history.WalletRecordStatusChange
import com.sphereon.wallet.history.WalletScheduledCheck
import com.sphereon.wallet.history.WalletScheduledCheckRun
import kotlinx.coroutines.CancellationException
import kotlin.time.Clock

/**
 * The scheduled credential status check. For every held credential it asks the status resolver
 * about the current version and writes a status change record when the status differs from the
 * last one the wallet recorded; it also records when the current version's validity has ended.
 */
class CredentialStatusScheduledCheck(
    private val credentialStore: WalletCredentialStore,
    private val statusResolver: WalletCredentialStatusResolver,
    private val records: WalletInteractionRecordStore,
    private val recorder: WalletCredentialLifecycleRecorder,
    private val clock: Clock = Clock.System,
    override val intervalSeconds: Long = DEFAULT_INTERVAL_SECONDS,
) : WalletScheduledCheck {
    override val checkId: String = CHECK_ID

    override suspend fun run(walletUnitId: String): IdkResult<WalletScheduledCheckRun, IdkError> {
        val started = clock.now()
        val metadata = credentialStore.listMetadata(walletUnitId).getOrElse { return Err(it) }
        val written = mutableListOf<String>()
        val failures = mutableListOf<String>()
        var examined = 0
        for (credential in metadata) {
            if (credential.lifecycleSummary.tombstone) continue
            examined++
            try {
                val envelope = credentialStore.getCredentialEnvelope(walletUnitId, credential.credentialRecordId).getOrElse { throw IllegalStateException(it.code) }
                    ?: continue
                val current = envelope.instances.filter { it.lifecycleState == CredentialLifecycleState.ACTIVE }
                val representative = current.firstOrNull() ?: continue
                val now = clock.now()

                val observed = statusResolver.resolve(envelope, representative).getOrElse { throw IllegalStateException(it.code) }
                if (observed != null && observed.status != WalletCredentialStatusValue.UNKNOWN) {
                    syncCredentialStoreStatus(credentialStore, walletUnitId, envelope.id, current.map { it.id }.toSet(), observed, now)
                    val known = lastRecordedStatus(walletUnitId, envelope.id)
                    if (observed.status != known) {
                        recorder
                            .recordStatusChange(
                                walletUnitId = walletUnitId,
                                credentialRecordId = envelope.id,
                                change =
                                    WalletRecordStatusChange(
                                        from = known,
                                        to = observed.status,
                                        statusReference = observed.statusReference,
                                        statusIndex = observed.statusIndex,
                                        observedAtEpochSeconds = now.epochSeconds,
                                    ),
                                instanceIds = current.map { it.id },
                            ).getOrElse { throw IllegalStateException(it.code) }
                            .let { written += it.record.recordId }
                    }
                }

                val validUntil = current.mapNotNull { it.validity.validUntil }.maxOrNull()
                if (validUntil != null && validUntil < now && !expiryRecorded(walletUnitId, envelope.id)) {
                    recorder
                        .recordExpiry(walletUnitId, envelope.id, validUntil.epochSeconds, current.map { it.id })
                        .getOrElse { throw IllegalStateException(it.code) }
                        .let { written += it.record.recordId }
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Exception) {
                failures += "${credential.credentialRecordId}: ${failure.message ?: failure::class.simpleName}"
            }
        }
        return Ok(
            WalletScheduledCheckRun(
                checkId = checkId,
                walletUnitId = walletUnitId,
                startedAtEpochSeconds = started.epochSeconds,
                finishedAtEpochSeconds = clock.now().epochSeconds,
                examined = examined,
                recordIds = written,
                failures = failures,
            ),
        )
    }

    /** The status of the last status change record since the current version arrived; valid when there is none. */
    private suspend fun lastRecordedStatus(
        walletUnitId: String,
        credentialRecordId: String,
    ): WalletCredentialStatusValue {
        val latest =
            records
                .list(
                    WalletInteractionRecordQuery(
                        walletUnitId = walletUnitId,
                        credentialRecordId = credentialRecordId,
                        kinds =
                            setOf(
                                WalletInteractionRecordKind.STATUS_CHANGED,
                                WalletInteractionRecordKind.RECEIVED,
                                WalletInteractionRecordKind.REFRESHED,
                            ),
                        limit = 1,
                    ),
                ).getOrElse { throw IllegalStateException(it.code) }
                .records
                .firstOrNull()
                ?.record
        return latest?.statusChange?.to ?: WalletCredentialStatusValue.VALID
    }

    private suspend fun expiryRecorded(
        walletUnitId: String,
        credentialRecordId: String,
    ): Boolean =
        records
            .list(
                WalletInteractionRecordQuery(
                    walletUnitId = walletUnitId,
                    credentialRecordId = credentialRecordId,
                    kinds = setOf(WalletInteractionRecordKind.EXPIRED, WalletInteractionRecordKind.RECEIVED, WalletInteractionRecordKind.REFRESHED),
                    limit = 1,
                ),
            ).getOrElse { throw IllegalStateException(it.code) }
            .records
            .firstOrNull()
            ?.record
            ?.kind == WalletInteractionRecordKind.EXPIRED

    companion object {
        const val CHECK_ID: String = "credential-status"
        const val DEFAULT_INTERVAL_SECONDS: Long = 6 * 60 * 60
    }
}

internal suspend fun syncCredentialStoreStatus(
    credentialStore: WalletCredentialStore?,
    walletUnitId: String,
    credentialRecordId: String,
    instanceIds: Set<String>,
    observed: WalletCredentialStatusObservation,
    observedAt: kotlin.time.Instant,
) {
    val store = credentialStore ?: return
    val envelope = store.getCredentialEnvelope(walletUnitId, credentialRecordId).getOrNull() ?: return
    var changed = false
    val updatedInstances =
        envelope.instances.map { instance ->
            if (instance.id !in instanceIds) return@map instance
            val nextLifecycle =
                when (observed.status) {
                    WalletCredentialStatusValue.REVOKED -> CredentialLifecycleState.REVOKED
                    WalletCredentialStatusValue.SUSPENDED ->
                        if (instance.lifecycleState == CredentialLifecycleState.REVOKED) CredentialLifecycleState.REVOKED else CredentialLifecycleState.SUSPENDED
                    WalletCredentialStatusValue.VALID ->
                        if (instance.lifecycleState == CredentialLifecycleState.SUSPENDED) CredentialLifecycleState.ACTIVE else instance.lifecycleState
                    WalletCredentialStatusValue.UNKNOWN -> instance.lifecycleState
                }
            val nextSnapshot =
                CredentialStatusSnapshot(
                    status = observed.status.name,
                    checkedAt = observedAt,
                    source = observed.statusReference,
                )
            if (instance.lifecycleState == nextLifecycle && instance.status?.status == nextSnapshot.status && instance.status?.source == nextSnapshot.source) {
                instance
            } else {
                changed = true
                instance.copy(
                    lifecycleState = nextLifecycle,
                    status = nextSnapshot,
                    updatedAt = observedAt,
                )
            }
        }
    if (!changed) return
    store.putCredential(walletUnitId, envelope.copy(instances = updatedInstances, updatedAt = observedAt))
}
