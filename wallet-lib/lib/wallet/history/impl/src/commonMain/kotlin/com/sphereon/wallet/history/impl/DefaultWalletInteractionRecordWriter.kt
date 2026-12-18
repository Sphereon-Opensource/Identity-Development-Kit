/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history.impl

import com.sphereon.wallet.history.WalletRecordedCredentialDeletion
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.wallet.credential.CredentialLifecycleState
import com.sphereon.wallet.credential.CredentialRecord
import com.sphereon.wallet.credential.CredentialStatusSnapshot
import com.sphereon.wallet.credential.WalletCredentialStore
import com.sphereon.wallet.history.WalletCredentialLifecycleRecorder
import com.sphereon.wallet.history.WalletCredentialStatusObservation
import com.sphereon.wallet.history.WalletCredentialStatusResolver
import com.sphereon.wallet.history.WalletCredentialStatusValue
import com.sphereon.wallet.history.WalletInteractionRecord
import com.sphereon.wallet.history.WalletInteractionRecordKind
import com.sphereon.wallet.history.WalletInteractionRecordQuery
import com.sphereon.wallet.history.WalletInteractionRecordStore
import com.sphereon.wallet.history.WalletInteractionRecordWriter
import com.sphereon.wallet.history.WalletPartySourceStore
import com.sphereon.wallet.history.WalletRecordApprover
import com.sphereon.wallet.history.WalletRecordCardFace
import com.sphereon.wallet.history.WalletRecordCounterparty
import com.sphereon.wallet.history.WalletRecordCredential
import com.sphereon.wallet.history.WalletRecordEntry
import com.sphereon.wallet.history.WalletRecordEntryKind
import com.sphereon.wallet.history.WalletRecordOrder
import com.sphereon.wallet.history.WalletRecordOutcome
import com.sphereon.wallet.history.WalletRecordPurpose
import com.sphereon.wallet.history.WalletRecordReferences
import com.sphereon.wallet.history.WalletRecordStatusChange
import com.sphereon.wallet.history.WalletRecordTechnicalDetails
import com.sphereon.wallet.history.WalletRecordTrustPath
import com.sphereon.wallet.history.WalletSealedInteractionRecord
import com.sphereon.wallet.interaction.WalletCounterpartySummary
import com.sphereon.wallet.interaction.WalletEntryPointKind
import com.sphereon.wallet.interaction.WalletInteractionActivityType
import com.sphereon.wallet.interaction.WalletInteractionDiagnostics
import com.sphereon.wallet.interaction.WalletInteractionFlowKind
import com.sphereon.wallet.credential.recordPresentationBindings
import com.sphereon.wallet.interaction.PresentationDelivery
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletInteractionStatus
import com.sphereon.wallet.interaction.WalletProtocol
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlin.time.Clock

/** Record id of the record that closes an interaction session. */
fun interactionRecordId(sessionId: String): String = "interaction:$sessionId"

private const val RECORDED_AT_METADATA = "recordedAtEpochSeconds"

/**
 * Seals interaction records when interactions end and when credential lifecycle events happen,
 * and keeps contact sources current from what each interaction evaluated.
 *
 * [deliveryOutcomesEnabled] stores a failed presentation as [WalletRecordOutcome.REFUSED] or
 * [WalletRecordOutcome.UNCONFIRMED] according to the recorded delivery. While it is off, a failed presentation is
 * stored as [WalletRecordOutcome.FAILED] and readers derive the delivery outcome from the stored technical error code.
 */
class DefaultWalletInteractionRecordWriter(
    private val records: WalletInteractionRecordStore,
    private val snapshotter: WalletRecordCredentialSnapshotter,
    private val partySources: WalletPartySourceStore? = null,
    private val diagnostics: WalletInteractionDiagnostics = WalletInteractionDiagnostics.none,
    private val clock: Clock = Clock.System,
    private val partyObserver: WalletPartySourceObserver = WalletPartySourceObserver(),
    private val statusResolver: WalletCredentialStatusResolver? = null,
    private val credentialStore: WalletCredentialStore? = null,
    private val deliveryOutcomesEnabled: Boolean = false,
) : WalletInteractionRecordWriter,
    WalletCredentialLifecycleRecorder {
    override suspend fun interactionEnded(state: WalletInteractionState): IdkResult<WalletSealedInteractionRecord?, IdkError> =
        guarded("history.record.interaction_failed", state) {
            existingInteraction(state)
                .getOrElse { return@guarded Err(it) }?.let { return@guarded Ok(it) }
            val submission = state.presentationSubmission
            if (submission != null && submission.delivery != PresentationDelivery.NOT_SENT && submission.recordsByQuery.isNotEmpty()) {
                requireNotNull(credentialStore).recordPresentationBindings(
                    state.walletUnitId, state.sessionId.value, requireNotNull(submission.verifier),
                    submission.recordsByQuery, submission.instancesByQuery,
                )
            }
            // A verified app outcome carries the time the wallet app recorded the end of the interaction.
            val now = state.activity?.metadata?.get(RECORDED_AT_METADATA)?.toLongOrNull() ?: clock.now().epochSeconds
            observeParty(state, now)
            val record = buildInteractionRecord(state, now) ?: return@guarded Ok(null)
            val sealed = records.append(record).getOrElse { error ->
                if (error.code == IdkError.ALREADY_EXISTS_ERROR().code) {
                    // A concurrent repair can seal the same session with a different IV or timestamp.
                    existingInteraction(state).getOrElse { return@guarded Err(it) }?.let { return@guarded Ok(it) }
                }
                return@guarded Err(error)
            }
            if (state.status == WalletInteractionStatus.Completed && state.flowKind == WalletInteractionFlowKind.CredentialReceive) {
                observeReceivedCredentialStatuses(state)
            }
            Ok(sealed)
        }

    private suspend fun existingInteraction(state: WalletInteractionState): IdkResult<WalletSealedInteractionRecord?, IdkError> {
        val id = interactionRecordId(state.sessionId.value)
        val existing = records.get(state.walletUnitId, id).getOrElse { return Err(it) } ?: return Ok(null)
        val record = existing.record
        if (record.walletUnitId != state.walletUnitId || record.recordId != id || record.technical.sessionId != state.sessionId.value) {
            return Err(IdkError.ALREADY_EXISTS_ERROR(resource = "wallet_record:$id", message = "wallet_record_id_taken"))
        }
        return Ok(existing)
    }

    private suspend fun observeReceivedCredentialStatuses(state: WalletInteractionState) {
        val resolver = statusResolver ?: return
        for (preview in state.receivedCredentialPreview) {
            try {
                val envelope = snapshotter.envelope(state.walletUnitId, preview.id) ?: continue
                val newInstances = envelope.instances.filter { it.issuanceSessionId == state.sessionId.value }
                val representative = newInstances.firstOrNull { it.statusPointers.isNotEmpty() } ?: continue
                val observed = resolver.resolve(envelope, representative).getOrElse { error ->
                    diagnostics.warn("history.record.initial_status_check_failed", state.sessionId, mapOf("credentialRecordId" to envelope.id, "error" to error.code))
                    continue
                } ?: continue
                if (observed.status == WalletCredentialStatusValue.UNKNOWN) continue
                val observedAt = clock.now()
                val instanceIds = newInstances.map { it.id }
                syncCredentialStoreStatus(credentialStore, state.walletUnitId, envelope.id, instanceIds.toSet(), observed, observedAt)
                if (observed.status == WalletCredentialStatusValue.REVOKED || observed.status == WalletCredentialStatusValue.SUSPENDED) {
                    recordStatusChange(
                        walletUnitId = state.walletUnitId,
                        credentialRecordId = envelope.id,
                        change =
                            WalletRecordStatusChange(
                                from = WalletCredentialStatusValue.VALID,
                                to = observed.status,
                                statusReference = observed.statusReference,
                                statusIndex = observed.statusIndex,
                                observedAtEpochSeconds = observedAt.epochSeconds,
                            ),
                        instanceIds = instanceIds,
                    ).onFailure { error ->
                        diagnostics.warn("history.record.initial_status_change_failed", state.sessionId, mapOf("credentialRecordId" to envelope.id, "error" to error.code))
                    }
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Exception) {
                diagnostics.warn("history.record.initial_status_check_failed", state.sessionId, mapOf("credentialRecordId" to preview.id, "error" to (failure.message ?: failure::class.simpleName.orEmpty())))
            }
        }
    }

    override suspend fun recordStatusChange(
        walletUnitId: String,
        credentialRecordId: String,
        change: WalletRecordStatusChange,
        instanceIds: List<String>,
    ): IdkResult<WalletSealedInteractionRecord, IdkError> =
        lifecycle(
            walletUnitId = walletUnitId,
            credentialRecordId = credentialRecordId,
            kind = WalletInteractionRecordKind.STATUS_CHANGED,
            outcome =
                when (change.to) {
                    com.sphereon.wallet.history.WalletCredentialStatusValue.REVOKED -> WalletRecordOutcome.REVOKED
                    com.sphereon.wallet.history.WalletCredentialStatusValue.SUSPENDED -> WalletRecordOutcome.SUSPENDED
                    else -> WalletRecordOutcome.REINSTATED
                },
            occurredAt = change.observedAtEpochSeconds,
            instanceIds = instanceIds,
            statusChange = change,
        )

    override suspend fun recordExpiry(
        walletUnitId: String,
        credentialRecordId: String,
        expiredAtEpochSeconds: Long,
        instanceIds: List<String>,
    ): IdkResult<WalletSealedInteractionRecord, IdkError> =
        lifecycle(walletUnitId, credentialRecordId, WalletInteractionRecordKind.EXPIRED, WalletRecordOutcome.EXPIRED, expiredAtEpochSeconds, instanceIds)

    override suspend fun recordRefresh(
        walletUnitId: String,
        credentialRecordId: String,
        newInstanceIds: List<String>,
        refreshedAtEpochSeconds: Long,
    ): IdkResult<WalletSealedInteractionRecord, IdkError> {
        require(newInstanceIds.isNotEmpty()) { "wallet_record_refresh_instances_empty" }
        return lifecycle(walletUnitId, credentialRecordId, WalletInteractionRecordKind.REFRESHED, WalletRecordOutcome.REPLACED, refreshedAtEpochSeconds, newInstanceIds)
    }

    override suspend fun recordDeletion(
        envelope: CredentialRecord,
        approver: WalletRecordApprover,
        deletedAtEpochSeconds: Long,
    ): IdkResult<WalletSealedInteractionRecord, IdkError> {
        val recordId = WalletRecordedCredentialDeletion.deletedRecordId(envelope.id)
        val credential =
            snapshotter.snapshot(
                walletUnitId = envelope.walletUnitId,
                recordId = recordId,
                credentialRecordId = envelope.id,
                envelope = envelope,
                instances = envelope.instances,
                claimPaths = null,
                valueInstanceId = null,
            )
        val issuerRecord = latestDelivery(envelope.walletUnitId, envelope.id)
        return records.append(
            WalletInteractionRecord(
                recordId = recordId,
                walletUnitId = envelope.walletUnitId,
                kind = WalletInteractionRecordKind.DELETED,
                occurredAtEpochSeconds = deletedAtEpochSeconds,
                outcome = WalletRecordOutcome.REMOVED,
                counterparty = issuerRecord?.counterparty,
                credentials = listOf(credential),
                approver = approver,
                entry = WalletRecordEntry(WalletRecordEntryKind.WALLET),
                references = WalletRecordReferences(partyId = issuerRecord?.partyId, previousRecordIds = listOfNotNull(issuerRecord?.recordId)),
            ),
        )
    }

    private suspend fun lifecycle(
        walletUnitId: String,
        credentialRecordId: String,
        kind: WalletInteractionRecordKind,
        outcome: WalletRecordOutcome,
        occurredAt: Long,
        instanceIds: List<String>,
        statusChange: WalletRecordStatusChange? = null,
    ): IdkResult<WalletSealedInteractionRecord, IdkError> {
        val recordId = "${kind.name.lowercase()}:$credentialRecordId:$occurredAt:${instanceIds.sorted().joinToString(",").hashCode().toUInt()}"
        val envelope = snapshotter.envelope(walletUnitId, credentialRecordId)
        val instances = envelope?.instances.orEmpty().filter { instanceIds.isEmpty() || it.id in instanceIds }
        val credential =
            snapshotter.snapshot(
                walletUnitId = walletUnitId,
                recordId = recordId,
                credentialRecordId = credentialRecordId,
                envelope = envelope,
                instances = instances,
                claimPaths = null,
                valueInstanceId = if (kind == WalletInteractionRecordKind.REFRESHED) instances.firstOrNull()?.id else null,
            ).let { snapshot ->
                if (snapshot.instances.isEmpty() && instanceIds.isNotEmpty()) {
                    snapshot.copy(instances = instanceIds.map { com.sphereon.wallet.history.WalletRecordCredentialInstance(it) })
                } else {
                    snapshot
                }
            }
        val previous = latestDelivery(walletUnitId, credentialRecordId)
        return records.append(
            WalletInteractionRecord(
                recordId = recordId,
                walletUnitId = walletUnitId,
                kind = kind,
                occurredAtEpochSeconds = occurredAt,
                outcome = outcome,
                counterparty = previous?.counterparty,
                credentials = listOf(credential),
                entry = WalletRecordEntry(WalletRecordEntryKind.WALLET),
                statusChange = statusChange,
                references = WalletRecordReferences(partyId = previous?.partyId, previousRecordIds = listOfNotNull(previous?.recordId)),
            ),
        )
    }

    private suspend fun buildInteractionRecord(
        state: WalletInteractionState,
        now: Long,
    ): WalletInteractionRecord? {
        val flowKind = state.flowKind
        val counterpartySummary = state.counterparty ?: state.credentialOffer?.issuer
        if (flowKind == null && counterpartySummary == null) return null
        if (state.status == WalletInteractionStatus.UnsupportedEntryPoint) return null
        val recordId = interactionRecordId(state.sessionId.value)
        val delivery = state.presentationSubmission?.delivery
        val sent = state.presentationSubmission?.takeUnless { it.delivery == PresentationDelivery.NOT_SENT }
        // A submission without recorded credentials names no card, so the selected disclosure decides which ones were presented.
        val withRecords = sent?.takeIf { it.recordsByQuery.isNotEmpty() }
        val receive = flowKind == WalletInteractionFlowKind.CredentialReceive
        val signIn = state.activity?.type == WalletInteractionActivityType.LOGIN
        val previousRecordIds = mutableListOf<String>()
        val credentials = mutableListOf<WalletRecordCredential>()
        var refreshed = false

        when {
            state.status == WalletInteractionStatus.Completed && receive -> {
                for (preview in state.receivedCredentialPreview) {
                    val envelope = snapshotter.envelope(state.walletUnitId, preview.id)
                    val newInstances = envelope?.instances.orEmpty().filter { it.issuanceSessionId == state.sessionId.value }
                    // A new version of a card the wallet already had: an earlier delivery of the same record,
                    // or of a record the new one replaced (same issuer, configuration and subject binding).
                    val previous =
                        latestDelivery(state.walletUnitId, preview.id, excludingRecordId = recordId)
                            ?: envelope?.lineage()?.let { replacedDelivery(state.walletUnitId, preview.id, it, excludingRecordId = recordId) }
                    if (previous != null) {
                        refreshed = true
                        previousRecordIds += previous.recordId
                    }
                    credentials +=
                        snapshotter.snapshot(
                            walletUnitId = state.walletUnitId,
                            recordId = recordId,
                            credentialRecordId = preview.id,
                            envelope = envelope,
                            instances = newInstances,
                            claimPaths = null,
                            valueInstanceId = newInstances.firstOrNull()?.id,
                            fallbackFace = preview.branding?.let { branding ->
                                WalletRecordCardFace(
                                    name = branding.name ?: preview.name ?: preview.id,
                                    description = branding.description,
                                    logoUri = branding.logoUri,
                                    backgroundColor = branding.backgroundColor,
                                    backgroundImageUri = branding.backgroundImageUri,
                                    textColor = branding.textColor,
                                    locale = branding.locale,
                                )
                            },
                        )
                }
            }
            !receive && (sent != null || state.status == WalletInteractionStatus.Completed) -> {
                val selected = withRecords?.recordsByQuery?.values?.flatten() ?: state.disclosure?.selectedCredentialIds.orEmpty()
                for (credentialRecordId in selected.distinct()) {
                    val envelope = snapshotter.envelope(state.walletUnitId, credentialRecordId)
                    val presented =
                        envelope?.instances.orEmpty().filter { instance ->
                            instance.bindingRefs.any { binding ->
                                binding.interactionId == state.sessionId.value && (withRecords == null ||
                                    (credentialRecordId in withRecords.recordsByQuery[binding.presentationId].orEmpty() &&
                                        instance.id in withRecords.instancesByQuery[binding.presentationId].orEmpty()))
                            }
                        }
                    if (withRecords != null && presented.isEmpty()) continue
                    presented.forEach { instance -> deliveryOf(state.walletUnitId, instance.id)?.let { previousRecordIds += it } }
                    credentials +=
                        snapshotter.snapshot(
                            walletUnitId = state.walletUnitId,
                            recordId = recordId,
                            credentialRecordId = credentialRecordId,
                            envelope = envelope,
                            instances = presented,
                            claimPaths = disclosedPaths(state, credentialRecordId),
                            valueInstanceId = presented.firstOrNull()?.id,
                        )
                }
            }
            !receive -> {
                // Declined or failed requests keep the candidate cards and what was asked, never values.
                val candidates =
                    state.disclosure?.selectedCredentialIds.orEmpty().ifEmpty {
                        state.credentialSelection?.requirements.orEmpty().flatMap { it.candidateCredentialIds }
                    }.distinct()
                for (credentialRecordId in candidates) {
                    val envelope = snapshotter.envelope(state.walletUnitId, credentialRecordId) ?: continue
                    credentials +=
                        snapshotter.snapshot(
                            walletUnitId = state.walletUnitId,
                            recordId = recordId,
                            credentialRecordId = credentialRecordId,
                            envelope = envelope,
                            instances = emptyList(),
                            claimPaths = disclosedPaths(state, credentialRecordId),
                            valueInstanceId = null,
                        )
                }
            }
        }

        val (kind, outcome) =
            when (if (delivery == PresentationDelivery.DELIVERED) WalletInteractionStatus.Completed else state.status) {
                WalletInteractionStatus.Completed ->
                    when {
                        receive && refreshed -> WalletInteractionRecordKind.REFRESHED to WalletRecordOutcome.REPLACED
                        receive -> WalletInteractionRecordKind.RECEIVED to WalletRecordOutcome.STORED
                        signIn -> WalletInteractionRecordKind.SIGN_IN to WalletRecordOutcome.COMPLETED
                        else -> WalletInteractionRecordKind.SHARED to WalletRecordOutcome.DELIVERED
                    }
                WalletInteractionStatus.Cancelled -> WalletInteractionRecordKind.DECLINED to WalletRecordOutcome.DECLINED
                else -> WalletInteractionRecordKind.FAILED to when {
                    !deliveryOutcomesEnabled -> WalletRecordOutcome.FAILED
                    delivery == PresentationDelivery.REFUSED -> WalletRecordOutcome.REFUSED
                    delivery == PresentationDelivery.UNCONFIRMED -> WalletRecordOutcome.UNCONFIRMED
                    else -> WalletRecordOutcome.FAILED
                }
            }
        val counterparty = counterpartySummary?.toRecordCounterparty(state)
        val decision = state.activity?.authorizationDecision
        return WalletInteractionRecord(
            recordId = recordId,
            walletUnitId = state.walletUnitId,
            kind = kind,
            occurredAtEpochSeconds = now,
            outcome = outcome,
            counterparty = counterparty,
            credentials = credentials,
            purpose = purpose(state),
            trust = state.trust?.let { trust ->
                WalletRecordTrustPath(
                    status = trust.status,
                    chain = trust.trustChain,
                    sources = trust.sources,
                    admittingDomain = trust.domainAdmission?.admittingDomain,
                    organisation = trust.organisation,
                )
            },
            entry = state.entryPoint?.let { WalletRecordEntry(it.kind.toRecordEntryKind(), it.scheme) },
            approver =
                decision?.let {
                    WalletRecordApprover(principal = it.principal, representedParty = it.representedParty, decisionId = it.decisionId)
                },
            decision = decision,
            technical =
                WalletRecordTechnicalDetails(
                    protocol = state.protocol,
                    flowKind = flowKind,
                    sessionId = state.sessionId.value,
                    clientId = counterpartySummary?.identifier?.takeIf { state.protocol == WalletProtocol.OID4VP },
                    clientIdScheme = counterpartySummary?.metadata?.get("client_id_scheme"),
                    queryIds = state.credentialSelection?.requirements.orEmpty().map { it.id },
                    // The query of a request URI can carry one-time tokens; the record keeps only where it pointed.
                    requestUri = counterpartySummary?.metadata?.get("request_uri")?.substringBefore('?')?.substringBefore('#'),
                    responseUri = counterpartySummary?.metadata?.get("response_uri"),
                    credentialIssuer = state.credentialOffer?.issuer?.identifier,
                    credentialConfigurationIds = state.selectedCredentialConfigurationIds.ifEmpty { state.credentialOffer?.credentialConfigurationIds.orEmpty() },
                    errorCode = when (delivery) {
                        PresentationDelivery.NOT_SENT -> WalletInteractionRecord.NOT_SENT
                        PresentationDelivery.REFUSED -> WalletInteractionRecord.REFUSED
                        PresentationDelivery.UNCONFIRMED -> WalletInteractionRecord.UNCONFIRMED
                        PresentationDelivery.DELIVERED, null -> state.error?.code
                    },
                ),
            references = WalletRecordReferences(partyId = counterparty?.partyId, previousRecordIds = previousRecordIds.distinct()),
        )
    }

    private suspend fun observeParty(
        state: WalletInteractionState,
        now: Long,
    ) {
        val store = partySources ?: return
        val observation = partyObserver.observe(state, now) ?: return
        store.record(observation).onFailure { error ->
            diagnostics.warn("history.party_sources.failed", state.sessionId, mapOf("code" to error.code))
        }
    }

    /** The receive or refresh record that delivered an instance. */
    private suspend fun deliveryOf(
        walletUnitId: String,
        instanceId: String,
    ): String? =
        records
            .list(
                WalletInteractionRecordQuery(
                    walletUnitId = walletUnitId,
                    instanceId = instanceId,
                    kinds = setOf(WalletInteractionRecordKind.RECEIVED, WalletInteractionRecordKind.REFRESHED),
                    limit = 1,
                ),
            ).getOrNull()
            ?.records
            ?.firstOrNull()
            ?.record
            ?.recordId

    /**
     * The newest delivery of the same card line under another credential record that is no longer
     * in the wallet, without a deletion record: the record the new version replaced. A card the
     * holder deleted, or one still held next to the new one, is a different card.
     */
    private suspend fun replacedDelivery(
        walletUnitId: String,
        credentialRecordId: String,
        lineage: String,
        excludingRecordId: String,
    ): WalletInteractionRecord? {
        val earlier =
            records
                .list(
                    WalletInteractionRecordQuery(
                        walletUnitId = walletUnitId,
                        lineage = lineage,
                        kinds = setOf(WalletInteractionRecordKind.RECEIVED, WalletInteractionRecordKind.REFRESHED),
                        limit = 2,
                        order = WalletRecordOrder.NEWEST_FIRST,
                    ),
                ).getOrNull()
                ?.records
                ?.map { it.record }
                ?.firstOrNull { it.recordId != excludingRecordId } ?: return null
        val replacedId = earlier.credentials.firstOrNull { it.lineage == lineage }?.credentialRecordId ?: return null
        if (replacedId == credentialRecordId) return earlier
        if (snapshotter.envelope(walletUnitId, replacedId) != null) return null
        val deleted =
            records
                .list(
                    WalletInteractionRecordQuery(
                        walletUnitId = walletUnitId,
                        credentialRecordId = replacedId,
                        kinds = setOf(WalletInteractionRecordKind.DELETED),
                        limit = 1,
                    ),
                ).getOrNull()
                ?.records
                .orEmpty()
        return earlier.takeIf { deleted.isEmpty() }
    }

    /**
     * The newest receive or refresh record of a credential, other than [excludingRecordId] (the record
     * of the interaction being written, when its terminal state is saved again).
     */
    private suspend fun latestDelivery(
        walletUnitId: String,
        credentialRecordId: String,
        excludingRecordId: String? = null,
    ): WalletInteractionRecord? =
        records
            .list(
                WalletInteractionRecordQuery(
                    walletUnitId = walletUnitId,
                    credentialRecordId = credentialRecordId,
                    kinds = setOf(WalletInteractionRecordKind.RECEIVED, WalletInteractionRecordKind.REFRESHED),
                    limit = 2,
                    order = WalletRecordOrder.NEWEST_FIRST,
                ),
            ).getOrNull()
            ?.records
            ?.map { it.record }
            ?.firstOrNull { it.recordId != excludingRecordId }

    private suspend fun <T> guarded(
        event: String,
        state: WalletInteractionState,
        block: suspend () -> IdkResult<T, IdkError>,
    ): IdkResult<T, IdkError> {
        val result =
            try {
                block()
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Exception) {
                Err(IdkError.INVALID_STATE(message = failure.message ?: "wallet_record_write_failed", throwable = failure))
            }
        result.onFailure { error -> diagnostics.warn(event, state.sessionId, mapOf("code" to error.code)) }
        return result
    }
}

private fun WalletCounterpartySummary.toRecordCounterparty(state: WalletInteractionState): WalletRecordCounterparty =
    WalletRecordCounterparty(
        role = role,
        identifier = identifier,
        partyId = partyId ?: state.counterpartyEncounter?.counterparty?.partyId,
        displayName = displayName,
        displayNameSource = displayNameSource?.kind,
        logoUri = logoUri,
    )

private fun purpose(state: WalletInteractionState): WalletRecordPurpose? {
    val registered = state.credentialSelection?.purpose ?: state.credentialSelection?.requirements?.firstNotNullOfOrNull { it.purpose }
    val text = registered?.purpose?.firstOrNull() ?: return null
    return WalletRecordPurpose(
        text = text.value,
        lang = text.lang,
        intendedUseIdentifier = registered.intendedUseIdentifier,
        source = registered.source.kind,
    )
}

/** The claim paths disclosed from one credential, from the candidate disclosures, else the requested claims. */
private fun disclosedPaths(
    state: WalletInteractionState,
    credentialRecordId: String,
): List<List<String>>? {
    val requirements = state.credentialSelection?.requirements.orEmpty()
    val submitted = state.presentationSubmission?.takeUnless { it.delivery == PresentationDelivery.NOT_SENT }
    val candidatePaths =
        requirements
            .filter { submitted == null || credentialRecordId in submitted.recordsByQuery[it.id].orEmpty() }
            .flatMap { it.candidateDisclosures }
            .filter { it.credentialId == credentialRecordId }
            .flatMap { it.disclosedClaims }
            .map { claim -> claim.path.map { it.pathSegment() } }
    if (submitted != null || candidatePaths.isNotEmpty()) return candidatePaths.distinct()
    val requested = state.disclosure?.requestedClaims.orEmpty().map { claim -> claim.path.map { it.pathSegment() } }
    return requested.distinct().ifEmpty { null }
}

private fun kotlinx.serialization.json.JsonElement.pathSegment(): String =
    when (this) {
        is JsonNull -> "*"
        is JsonPrimitive -> contentOrNull ?: "*"
        else -> toString()
    }

private fun WalletEntryPointKind.toRecordEntryKind(): WalletRecordEntryKind =
    when (this) {
        WalletEntryPointKind.RAW_QR -> WalletRecordEntryKind.QR_CODE
        WalletEntryPointKind.DEEP_LINK, WalletEntryPointKind.UNIVERSAL_LINK, WalletEntryPointKind.HTTPS_LINK -> WalletRecordEntryKind.LINK
        WalletEntryPointKind.NFC_HANDOVER -> WalletRecordEntryKind.NFC
        WalletEntryPointKind.BLE_HANDOVER -> WalletRecordEntryKind.BLE
        WalletEntryPointKind.WIFI_AWARE_HANDOVER -> WalletRecordEntryKind.WIFI_AWARE
        WalletEntryPointKind.PARSED_OBJECT -> WalletRecordEntryKind.APPLICATION
    }
