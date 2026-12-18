/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history.impl

import com.sphereon.wallet.history.WalletCardHistory
import com.sphereon.wallet.history.WalletCardInstance
import com.sphereon.wallet.history.WalletCardInstancePresentation
import com.sphereon.wallet.history.WalletCardInstanceState
import com.sphereon.wallet.history.WalletCardRelyingParty
import com.sphereon.wallet.history.WalletCardVersion
import com.sphereon.wallet.history.WalletCardVersionState
import com.sphereon.wallet.history.WalletCredentialStatusValue
import com.sphereon.wallet.history.WalletInteractionRecord
import com.sphereon.wallet.history.WalletInteractionRecordKind
import com.sphereon.wallet.history.WalletRecordCredential
import com.sphereon.wallet.history.WalletRecordOutcome
import com.sphereon.wallet.history.WalletSharedCard

/**
 * Projects a card's versions and instances from its records. The records are the only source, so
 * a deleted card is drawn from the same data as a held one.
 */
object WalletCardHistoryProjector {
    /** @param records every record of the card, in chain order (oldest first). */
    fun project(
        walletUnitId: String,
        credentialRecordId: String,
        records: List<WalletInteractionRecord>,
    ): WalletCardHistory? {
        if (records.isEmpty()) return null
        val versions = mutableListOf<VersionBuilder>()
        val instanceVersion = mutableMapOf<String, VersionBuilder>()
        var deletedRecord: WalletInteractionRecord? = null
        var latest: WalletRecordCredential? = null
        var issuer: WalletInteractionRecord? = null

        for (record in records) {
            val credential = record.credentials.firstOrNull { it.credentialRecordId == credentialRecordId } ?: continue
            if (credential.face != null) latest = credential
            when (record.kind) {
                WalletInteractionRecordKind.RECEIVED, WalletInteractionRecordKind.REFRESHED -> {
                    if (credential.instances.isEmpty() && record.kind == WalletInteractionRecordKind.RECEIVED && versions.isNotEmpty()) continue
                    versions.lastOrNull()?.replacedBy = record.recordId
                    val version = VersionBuilder(record, credential, versions.size + 1)
                    versions += version
                    credential.instances.forEach { instanceVersion[it.instanceId] = version }
                    if (issuer == null) issuer = record
                }
                WalletInteractionRecordKind.FAILED -> {
                    if (record.deliveryOutcome == WalletRecordOutcome.REFUSED || record.deliveryOutcome == WalletRecordOutcome.UNCONFIRMED) {
                        credential.instances.forEach { instance ->
                            instanceVersion[instance.instanceId]?.possiblyUsed?.add(instance.instanceId)
                        }
                    }
                }
                WalletInteractionRecordKind.SHARED, WalletInteractionRecordKind.SIGN_IN -> {
                    credential.instances.forEach { presented ->
                        val version = instanceVersion[presented.instanceId] ?: return@forEach
                        version.presentations.getOrPut(presented.instanceId) { mutableListOf() } +=
                            WalletCardInstancePresentation(
                                recordId = record.recordId,
                                presentedAtEpochSeconds = record.occurredAtEpochSeconds,
                                counterpartyIdentifier = record.counterparty?.identifier ?: "unknown",
                                partyId = record.partyId,
                                counterpartyName = record.counterparty?.displayName,
                            )
                    }
                }
                WalletInteractionRecordKind.STATUS_CHANGED -> {
                    val change = record.statusChange ?: continue
                    targetVersions(versions, instanceVersion, credential).forEach { it.status = change.to }
                }
                WalletInteractionRecordKind.EXPIRED -> targetVersions(versions, instanceVersion, credential).forEach { it.expired = true }
                WalletInteractionRecordKind.DELETED -> deletedRecord = record
                else -> Unit
            }
        }

        val deleted = deletedRecord != null
        val built =
            versions.mapIndexed { index, version ->
                val current = index == versions.lastIndex
                version.build(
                    state =
                        when {
                            deleted -> WalletCardVersionState.DELETED
                            current -> WalletCardVersionState.CURRENT
                            else -> WalletCardVersionState.REPLACED
                        },
                    replaced = !current,
                    deleted = deleted,
                )
            }
        val relyingParties =
            built
                .flatMap { version -> version.instances.flatMap { instance -> instance.presentations.map { Triple(version, instance, it) } } }
                .groupBy { (_, _, presentation) -> presentation.partyId ?: presentation.counterpartyIdentifier }
                .map { (_, entries) ->
                    val (version, instance, last) = entries.maxBy { it.third.presentedAtEpochSeconds }
                    WalletCardRelyingParty(
                        counterpartyIdentifier = last.counterpartyIdentifier,
                        partyId = last.partyId,
                        counterpartyName = last.counterpartyName,
                        versionId = version.versionId,
                        instanceId = instance.instanceId,
                        lastPresentedAtEpochSeconds = last.presentedAtEpochSeconds,
                        lastRecordId = last.recordId,
                        presentationCount = entries.size,
                    )
                }.sortedByDescending { it.lastPresentedAtEpochSeconds }
        val snapshot = latest ?: records.firstNotNullOfOrNull { record -> record.credentials.firstOrNull { it.credentialRecordId == credentialRecordId } }
        return WalletCardHistory(
            walletUnitId = walletUnitId,
            credentialRecordId = credentialRecordId,
            deleted = deleted,
            deletedRecordId = deletedRecord?.recordId,
            issuerPartyId = issuer?.partyId,
            issuerIdentifier = issuer?.counterparty?.identifier,
            face = snapshot?.face,
            format = snapshot?.format,
            claims = snapshot?.claims?.claims.orEmpty(),
            versions = built.reversed(),
            relyingParties = relyingParties,
            recordIds = records.map { it.recordId }.reversed(),
        )
    }

    /** Which card instance went to a relying party, newest first, over the records that involve the party. */
    fun sharedWith(
        partyId: String,
        records: List<WalletInteractionRecord>,
        versionOf: (credentialRecordId: String, instanceId: String) -> String?,
    ): List<WalletSharedCard> =
        records
            .filter { it.partyId == partyId && (it.kind == WalletInteractionRecordKind.SHARED || it.kind == WalletInteractionRecordKind.SIGN_IN) }
            .flatMap { record ->
                record.credentials.flatMap { credential ->
                    credential.instances.map { instance ->
                        WalletSharedCard(
                            credentialRecordId = credential.credentialRecordId,
                            versionId = versionOf(credential.credentialRecordId, instance.instanceId),
                            instanceId = instance.instanceId,
                            presentedAtEpochSeconds = record.occurredAtEpochSeconds,
                            recordId = record.recordId,
                            face = credential.face,
                        )
                    }
                }
            }.sortedByDescending { it.presentedAtEpochSeconds }

    private fun targetVersions(
        versions: List<VersionBuilder>,
        instanceVersion: Map<String, VersionBuilder>,
        credential: WalletRecordCredential,
    ): List<VersionBuilder> =
        credential.instances.mapNotNull { instanceVersion[it.instanceId] }.distinct().ifEmpty { listOfNotNull(versions.lastOrNull()) }

    private class VersionBuilder(
        val record: WalletInteractionRecord,
        val credential: WalletRecordCredential,
        val number: Int,
    ) {
        var replacedBy: String? = null
        var status: WalletCredentialStatusValue = WalletCredentialStatusValue.VALID
        var expired: Boolean = false
        val possiblyUsed = mutableSetOf<String>()
        val presentations = mutableMapOf<String, MutableList<WalletCardInstancePresentation>>()

        fun build(
            state: WalletCardVersionState,
            replaced: Boolean,
            deleted: Boolean,
        ): WalletCardVersion =
            WalletCardVersion(
                versionId = record.recordId,
                number = number,
                state = state,
                status = status,
                expired = expired,
                issuedAtEpochSeconds = credential.instances.mapNotNull { it.issuedAtEpochSeconds }.minOrNull() ?: record.occurredAtEpochSeconds,
                validUntilEpochSeconds = credential.instances.mapNotNull { it.validUntilEpochSeconds }.maxOrNull(),
                replacedByVersionId = replacedBy,
                face = credential.face,
                instances =
                    credential.instances.map { instance ->
                        val presented = presentations[instance.instanceId].orEmpty()
                        WalletCardInstance(
                            instanceId = instance.instanceId,
                            state =
                                when {
                                    deleted -> WalletCardInstanceState.DELETED
                                    presented.isNotEmpty() || instance.instanceId in possiblyUsed -> WalletCardInstanceState.USED
                                    replaced -> WalletCardInstanceState.DISCARDED
                                    else -> WalletCardInstanceState.AVAILABLE
                                },
                            issuedAtEpochSeconds = instance.issuedAtEpochSeconds,
                            validUntilEpochSeconds = instance.validUntilEpochSeconds,
                            presentations = presented.sortedByDescending { it.presentedAtEpochSeconds },
                        )
                    },
            )
    }
}
