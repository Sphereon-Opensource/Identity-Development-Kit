/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.wallet.credential.CredentialRecord
import com.sphereon.wallet.interaction.WalletInteractionState
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement

/**
 * Writes the sealed record of an interaction when it reaches its final state.
 *
 * Session stores call this once per interaction, on the save that makes the state terminal. The
 * record id is derived from the session id, so a repeated call for the same session returns the
 * existing record instead of writing a second one.
 */
interface WalletInteractionRecordWriter {
    /** Returns null when the final state does not describe an interaction worth recording, such as an unsupported entry point. */
    suspend fun interactionEnded(state: WalletInteractionState): IdkResult<WalletSealedInteractionRecord?, IdkError>
}

/**
 * Writes records for credential lifecycle events the wallet observes outside an interaction:
 * status changes found by a status check, expiry, a refresh to a new version, and deletion.
 */
interface WalletCredentialLifecycleRecorder {
    suspend fun recordStatusChange(
        walletUnitId: String,
        credentialRecordId: String,
        change: WalletRecordStatusChange,
        instanceIds: List<String> = emptyList(),
    ): IdkResult<WalletSealedInteractionRecord, IdkError>

    suspend fun recordExpiry(
        walletUnitId: String,
        credentialRecordId: String,
        expiredAtEpochSeconds: Long,
        instanceIds: List<String> = emptyList(),
    ): IdkResult<WalletSealedInteractionRecord, IdkError>

    /** A new version arrived without an interaction, for example through a refresh token. */
    suspend fun recordRefresh(
        walletUnitId: String,
        credentialRecordId: String,
        newInstanceIds: List<String>,
        refreshedAtEpochSeconds: Long,
    ): IdkResult<WalletSealedInteractionRecord, IdkError>

    /**
     * Records a deletion from the record envelope read just before the delete, so the card can
     * later be drawn from its last snapshot.
     */
    suspend fun recordDeletion(
        envelope: CredentialRecord,
        approver: WalletRecordApprover,
        deletedAtEpochSeconds: Long,
    ): IdkResult<WalletSealedInteractionRecord, IdkError>
}

/**
 * Reads claim values of a held credential instance so a record can seal them. Implementations
 * return null when the values cannot be read at this moment (for example a body that needs the
 * holder's authorization); the record then keeps only the claim names.
 */
interface WalletRecordClaimValueSource {
    /**
     * Values keyed by claim path: segments joined with `/`, with `~` written as `~0` and `/` as
     * `~1` inside a segment, so a claim name that contains `.` or `/` keeps its own path.
     */
    suspend fun claimValues(
        walletUnitId: String,
        credentialRecordId: String,
        instanceId: String?,
    ): Map<String, JsonElement>?

    companion object {
        val none: WalletRecordClaimValueSource =
            object : WalletRecordClaimValueSource {
                override suspend fun claimValues(
                    walletUnitId: String,
                    credentialRecordId: String,
                    instanceId: String?,
                ): Map<String, JsonElement>? = null
            }
    }
}

/** The opened claim values of one credential in a record. */
@Serializable
data class WalletRecordRevealedClaims(
    val recordId: String,
    val credentialRecordId: String,
    /**
     * Values keyed by claim path: segments joined with `/`, with `~` written as `~0` and `/` as
     * `~1` inside a segment, so a claim name that contains `.` or `/` keeps its own path.
     */
    val values: Map<String, JsonElement>,
)
