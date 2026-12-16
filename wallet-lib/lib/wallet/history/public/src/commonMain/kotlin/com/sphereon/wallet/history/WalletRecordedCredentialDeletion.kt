/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.di.context.IdentityConstants
import com.sphereon.di.context.PrincipalType
import com.sphereon.wallet.credential.CredentialRecord
import com.sphereon.wallet.credential.WalletCredentialStore
import kotlinx.coroutines.CancellationException
import kotlin.time.Clock
import kotlin.uuid.ExperimentalUuidApi
import kotlin.uuid.Uuid

/**
 * The one way a credential leaves a wallet: every command that deletes a credential goes through
 * here, so each real deletion is approved by the holder and leaves a sealed DELETED record with the
 * card's last snapshot.
 *
 * Order: the user's permission for the unit is checked; the holder's approval is checked and
 * consumed; the deletion claims the card's slot in the durable outbox (the last snapshot, the
 * approver and a deletion id of its own); the credential is deleted; the record is sealed and the
 * deletion clears its own entry. A seal that fails after the credential is gone stays in the outbox
 * and is completed by [sealPending] on the next deletion or scheduled run, so the record is never
 * lost. A DELETED record is sealed only once the store confirms the card is gone, and its record id
 * is fixed per card, so a card never gets two.
 *
 * The approver is the authenticated person of the session that runs the deletion, never a value the
 * caller supplies.
 */
class WalletRecordedCredentialDeletion(
    private val credentialStore: WalletCredentialStore,
    private val recorder: WalletCredentialLifecycleRecorder,
    private val records: WalletInteractionRecordStore,
    private val authorizer: WalletCredentialDeletionAuthorizer,
    private val permission: WalletCredentialDeletionPermission,
    private val pending: WalletPendingDeletionStore,
    private val clock: Clock = Clock.System,
    private val deletionIds: () -> String = ::randomDeletionId,
) {
    /** A durable claim takes precedence over a held envelope until its writer settles. */
    suspend fun removalState(walletUnitId: String, id: String): IdkResult<WalletCredentialRemovalState, IdkError> {
        permission.check(walletUnitId).getOrElse { error ->
            if (error.code == WalletCredentialDeletionPermission.PERMISSION_DENIED) {
                return Ok(WalletCredentialRemovalState.DENIED)
            }
            return Err(error)
        }
        val record = credentialStore.getCredentialEnvelope(walletUnitId, id).getOrElse { return Err(it) }
            ?: return Ok(WalletCredentialRemovalState.ABSENT)
        if (record.walletUnitId != walletUnitId || record.id != id) {
            return Err(IdkError.FORBIDDEN_ERROR(message = "wallet_history_selection_ownership_mismatch"))
        }
        val claims = pending.list(walletUnitId).getOrElse { return Err(it) }
        return Ok(if (claims.any { it.credentialRecordId == id }) WalletCredentialRemovalState.PENDING else WalletCredentialRemovalState.HELD)
    }

    suspend fun delete(
        execution: SessionExecution,
        walletUnitId: String,
        credentialRecordId: String,
        approval: WalletCredentialDeletionApproval?,
    ): IdkResult<DeleteWalletCredentialResult, IdkError> {
        val approver = sessionApprover(execution).getOrElse { return Err(it) }
        permission.check(walletUnitId).getOrElse { return Err(it) }
        // Earlier deletions whose record could not be sealed are completed first.
        sealPending(walletUnitId)
        val envelope =
            credentialStore.getCredentialEnvelope(walletUnitId, credentialRecordId).getOrElse { return Err(it) }
                ?: return Err(notFound(credentialRecordId))
        // Another deletion of this card is under way: refuse before the approval is spent.
        if (pending.list(walletUnitId).getOrElse { return Err(it) }.any { it.credentialRecordId == credentialRecordId }) {
            return Err(WalletPendingDeletionStore.claimed(credentialRecordId))
        }
        authorizer.authorize(walletUnitId, credentialRecordId, approval).getOrElse { return Err(it) }
        return deleteAuthorized(walletUnitId, credentialRecordId, envelope, approver)
    }

    /** Whether the authorizer verifies an exact managed selection. */
    val supportsSelection: Boolean get() = authorizer.supportsSelection

    /** Freeze and check every envelope before spending one decision. Only this call holds the authorized records. */
    suspend fun deleteSelection(
        execution: SessionExecution,
        args: DeleteWalletCredentialsArgs,
    ): IdkResult<DeleteWalletCredentialsResult, IdkError> {
        val unit = args.walletUnitId
        val approver = sessionApprover(execution).getOrElse { return Err(it) }
        permission.check(unit).getOrElse { return Err(it) }
        val selection = WalletCredentialDeletionSelection(args.selection.credentialRecordIds.toList())
        val outcomes = linkedMapOf<String, WalletCredentialDeletionStatus>()
        val held = linkedMapOf<String, CredentialRecord>()
        for (id in selection.credentialRecordIds) {
            val read = credentialStore.getCredentialEnvelope(unit, id)
            if (read.isErr) {
                outcomes[id] = if (read.error.code == WalletCredentialDeletionPermission.PERMISSION_DENIED) {
                    WalletCredentialDeletionStatus.DENIED
                } else {
                    WalletCredentialDeletionStatus.FAILED
                }
                continue
            }
            val envelope = read.value
            when {
                envelope == null -> outcomes[id] = WalletCredentialDeletionStatus.ALREADY_ABSENT
                envelope.walletUnitId != unit || envelope.id != id ->
                    return Err(IdkError.FORBIDDEN_ERROR(message = "wallet_history_selection_ownership_mismatch"))
                else -> held[id] = envelope
            }
        }
        // Nothing held means nothing to delete, so the one-shot approval is not spent.
        if (held.isEmpty()) {
            return Ok(DeleteWalletCredentialsResult(outcomes, args.approval.nonce))
        }
        sealPending(unit).getOrElse { return Err(it) }
        authorizer.authorizeSelection(unit, selection, args.approval).getOrElse { return Err(it) }
        for ((id, envelope) in held) {
            val deleted = deleteAuthorized(unit, id, envelope, approver)
            outcomes[id] = when {
                deleted.isOk -> WalletCredentialDeletionStatus.REMOVED
                deleted.error.code == WalletPendingDeletionStore.CLAIMED -> WalletCredentialDeletionStatus.PENDING
                deleted.error.code == WalletCredentialDeletionPermission.PERMISSION_DENIED -> WalletCredentialDeletionStatus.DENIED
                else -> settleDeletion(unit, id)
            }
        }
        return Ok(DeleteWalletCredentialsResult(outcomes, args.approval.nonce))
    }

    private suspend fun settleDeletion(unit: String, id: String): WalletCredentialDeletionStatus {
        val held = credentialStore.getCredentialEnvelope(unit, id).getOrElse { return WalletCredentialDeletionStatus.PENDING }
        if (held == null) {
            return WalletCredentialDeletionStatus.ALREADY_ABSENT
        }
        val entries = pending.list(unit).getOrElse { return WalletCredentialDeletionStatus.PENDING }
        return if (entries.any { it.credentialRecordId == id }) {
            WalletCredentialDeletionStatus.PENDING
        } else {
            WalletCredentialDeletionStatus.FAILED
        }
    }

    private suspend fun deleteAuthorized(
        walletUnitId: String,
        credentialRecordId: String,
        envelope: CredentialRecord,
        approver: WalletRecordApprover,
    ): IdkResult<DeleteWalletCredentialResult, IdkError> {
        val entry = WalletPendingDeletion(walletUnitId, credentialRecordId, envelope, approver, clock.now().epochSeconds, deletionIds())
        // Only one deletion holds the card's slot; a concurrent one loses here and deletes nothing.
        pending.claim(entry).getOrElse { return Err(it) }
        val deleted =
            credentialStore.deleteCredential(walletUnitId, credentialRecordId).getOrElse { error ->
                // The store may have deleted before it failed. Settle it from what the store holds now.
                reconcile(entry)
                return Err(error)
            }
        if (!deleted) {
            pending.release(entry)
            return Err(notFound(credentialRecordId))
        }
        val record = seal(entry, attempts = SEAL_ATTEMPTS)
        return Ok(DeleteWalletCredentialResult(record = record, recordPending = record == null))
    }

    /**
     * Seals the DELETED records of deletions that completed without one. A record is sealed only when
     * the store confirms the credential is gone; a failed read leaves the entry for a later run. An
     * entry whose credential is still held (the deletion never happened) is dropped once it is older
     * than a running deletion could be, so no record ever claims a deletion that did not take place.
     */
    suspend fun sealPending(walletUnitId: String): IdkResult<Int, IdkError> {
        val entries = pending.list(walletUnitId).getOrElse { return Err(it) }
        var sealed = 0
        for (entry in entries) {
            val held = credentialStore.getCredentialEnvelope(entry.walletUnitId, entry.credentialRecordId)
            if (held.isErr) continue
            if (held.value != null) {
                if (entry.deletedAtEpochSeconds < clock.now().epochSeconds - IN_FLIGHT_SECONDS) pending.release(entry)
                continue
            }
            if (seal(entry, attempts = 1) != null) sealed++
        }
        return Ok(sealed)
    }

    /** After a failed delete: drop the entry if the card is still held, seal if it is gone, else keep it. */
    private suspend fun reconcile(entry: WalletPendingDeletion) {
        val held = credentialStore.getCredentialEnvelope(entry.walletUnitId, entry.credentialRecordId)
        if (held.isErr) return
        if (held.value != null) pending.release(entry) else seal(entry, attempts = 1)
    }

    /**
     * Seals the record of [entry] and clears that entry from the outbox; null when every attempt
     * failed. A record that already exists (another run sealed it) is returned as it is.
     */
    private suspend fun seal(
        entry: WalletPendingDeletion,
        attempts: Int,
    ): WalletSealedInteractionRecord? {
        repeat(attempts) {
            val result =
                try {
                    recorder.recordDeletion(entry.envelope, entry.approver, entry.deletedAtEpochSeconds)
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (failure: Exception) {
                    Err(IdkError.INVALID_STATE(message = "wallet_history_delete_seal_failed", throwable = failure))
                }
            if (result.isOk) {
                pending.release(entry)
                return result.value
            }
            // The record id is fixed per credential: an existing DELETED record means it was sealed.
            if (result.error.code == "ALREADY_EXISTS_ERROR") {
                val existing = records.get(entry.walletUnitId, deletedRecordId(entry.credentialRecordId)).getOrNull()
                if (existing != null) {
                    pending.release(entry)
                    return existing
                }
            }
        }
        return null
    }

    companion object {
        private const val SEAL_ATTEMPTS = 3

        /** The record id of a credential's DELETED record: one per card. */
        fun deletedRecordId(credentialRecordId: String): String = "deleted:$credentialRecordId"

        /** How long a pending entry may belong to a deletion that is still running. */
        private const val IN_FLIGHT_SECONDS = 300L

        private fun notFound(credentialRecordId: String): IdkError =
            IdkError.NOT_FOUND_ERROR(resource = "wallet_credential:$credentialRecordId", message = "wallet_history_delete_not_found")

        /**
         * The approver of an action run in [execution]: the authenticated user of the session. Any
         * other caller (anonymous, a workload, another service) cannot approve a deletion.
         */
        fun sessionApprover(execution: SessionExecution): IdkResult<WalletRecordApprover, IdkError> {
            val context = execution.sessionContext.context
            if (context.principalType != PrincipalType.USER) {
                return Err(IdkError.FORBIDDEN_ERROR(message = "wallet_history_delete_requires_user"))
            }
            val principal =
                context.principal?.toString()?.takeIf { it.isNotBlank() && it != IdentityConstants.ANONYMOUS_PRINCIPAL_ID }
                    ?: return Err(IdkError.FORBIDDEN_ERROR(message = "wallet_history_delete_requires_user"))
            return Ok(WalletRecordApprover(principal = principal))
        }
    }
}

@OptIn(ExperimentalUuidApi::class)
private fun randomDeletionId(): String = Uuid.random().toString()
