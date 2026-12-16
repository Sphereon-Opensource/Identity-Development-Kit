/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history

import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.encodeToHex
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.wallet.credential.CredentialRecord
import com.sphereon.wallet.interaction.WalletSecurityAssurance
import com.sphereon.wallet.interaction.WalletSecurityGate
import com.sphereon.wallet.interaction.WalletSecurityGateRequest
import com.sphereon.wallet.interaction.WalletSecurityGateResult
import com.sphereon.wallet.interaction.WalletSecurityOperation
import kotlinx.serialization.Serializable

/**
 * The holder's approval of one credential deletion, as it travels with the delete command. It
 * names the single-use activation decision the holder approved (with its nonce and audience); the
 * operation it is bound to is never taken from the caller but derived from the addressed record
 * ([operationHash]). The approval is checked and consumed by the [WalletCredentialDeletionAuthorizer]
 * of the wallet that runs the deletion, so a routed call is checked where the credential lives.
 */
@Serializable
data class WalletCredentialDeletionApproval(
    val activationDecisionId: String,
    val nonce: String,
    val audience: String,
) {
    init {
        require(activationDecisionId.isNotBlank()) { "wallet_credential_deletion_decision_blank" }
        require(nonce.isNotBlank()) { "wallet_credential_deletion_nonce_blank" }
        require(audience.isNotBlank()) { "wallet_credential_deletion_audience_blank" }
    }

    companion object {
        /** Operation type of a deletion approval; also the domain separator of [operationHash]. */
        const val OPERATION_TYPE: String = "wallet.credentials.delete"

        /**
         * Tenant configuration key of the one audience deletion approvals are bound to on a server.
         * The server checks approvals against it and hands the same value to its managed clients.
         */
        const val AUDIENCE_CONFIG_KEY: String = "wallet.credentials.delete.audience"

        /** Error code of an approval the holder cancelled (the unlock or passkey prompt was dismissed). */
        const val APPROVAL_CANCELLED: String = "APPROVAL_CANCELLED"

        /** Error code of an approval that failed or was refused; nothing was deleted. */
        const val APPROVAL_REFUSED: String = "APPROVAL_REFUSED"

        /**
         * Canonical operation hash of deleting [credentialRecordId]: `sha256:` and the lowercase hex
         * SHA-256 of `wallet.credentials.delete:<credentialRecordId>`. An approval for one credential
         * can therefore never delete another.
         */
        fun operationHash(credentialRecordId: String): String =
            "sha256:" + hash("$OPERATION_TYPE:$credentialRecordId".encodeToByteArray(), DigestAlg.SHA256).encodeToHex()
    }
}

/**
 * Checks and consumes the holder's approval before anything is deleted. A server checks the
 * [WalletCredentialDeletionApproval] the managed client collected (its passkey ceremony) through its
 * activation-decision policy; a device asks its own user authentication (unlock, PIN, biometric or
 * passkey) and needs no approval from the caller. Anything but a confirmed approval is an error and
 * nothing is deleted.
 */
fun interface WalletCredentialDeletionAuthorizer {
    suspend fun authorize(
        walletUnitId: String,
        credentialRecordId: String,
        approval: WalletCredentialDeletionApproval?,
    ): IdkResult<Unit, IdkError>

    /** Whether [authorizeSelection] verifies an exact managed selection. False for an authorizer that cannot. */
    val supportsSelection: Boolean get() = false

    /** Only an authorizer that verifies an exact managed selection can authorize this command. */
    suspend fun authorizeSelection(
        walletUnitId: String,
        selection: WalletCredentialDeletionSelection,
        approval: WalletCredentialDeletionApproval,
    ): IdkResult<Unit, IdkError> =
        Err(IdkError.UNSUPPORTED_OPERATION_ERROR(DeleteWalletCredentialsCommand.COMMAND_ID, "Selection approval unavailable"))
}

/**
 * Whether the session's user may delete credentials of a wallet unit. A person's own wallet
 * (personal, professional, on the device) always allows it; a business wallet unit allows it only
 * to members holding the `credential.delete` permission (administrators hold it). Checked before the
 * approval, so a refusal is [PERMISSION_DENIED] and never mistaken for a refused approval.
 */
fun interface WalletCredentialDeletionPermission {
    suspend fun check(walletUnitId: String): IdkResult<Unit, IdkError>

    companion object {
        /** Error code of a deletion the user is not permitted to make. */
        const val PERMISSION_DENIED: String = "PERMISSION_DENIED"

        /** A person's own wallet: deleting their own cards is always allowed. */
        val ownWallet: WalletCredentialDeletionPermission = WalletCredentialDeletionPermission { Ok(Unit) }

        /** A refusal the caller can act on (403), never a server fault: the user lacks the permission. */
        fun denied(walletUnitId: String): IdkError =
            IdkError.fromString(
                code = PERMISSION_DENIED,
                message = "wallet_credential_delete_permission_denied:$walletUnitId",
                category = ErrorCategory.FORBIDDEN,
                severity = IdkError.Severity.WARNING,
            )
    }
}

/**
 * A deletion whose DELETED record is not sealed yet. It is written before the credential is
 * deleted, so a seal that fails afterwards (or a crash in between) is completed later from it.
 */
@Serializable
data class WalletPendingDeletion(
    val walletUnitId: String,
    val credentialRecordId: String,
    /** The credential envelope (no bodies) as read just before the deletion: the card's last snapshot. */
    val envelope: CredentialRecord,
    val approver: WalletRecordApprover,
    val deletedAtEpochSeconds: Long,
    /** Unique per deletion attempt: only the deletion that wrote the entry may clear it. */
    val deletionId: String,
) {
    init {
        require(walletUnitId.isNotBlank() && credentialRecordId.isNotBlank()) { "wallet_pending_deletion_key_blank" }
        require(deletionId.isNotBlank()) { "wallet_pending_deletion_id_blank" }
    }
}

/**
 * Durable outbox of [WalletPendingDeletion]s, at most one per credential. A deletion claims the
 * credential's slot before it deletes, so two deletions of one card never run together, and it can
 * only clear its own entry: an entry written by another deletion (another [WalletPendingDeletion.deletionId])
 * stays where it is.
 */
interface WalletPendingDeletionStore {
    /** Writes [pending] if the credential has no entry; [CLAIMED] when another deletion holds it. */
    suspend fun claim(pending: WalletPendingDeletion): IdkResult<Unit, IdkError>

    suspend fun list(walletUnitId: String): IdkResult<List<WalletPendingDeletion>, IdkError>

    /** Removes the credential's entry only if it is still [pending] (same deletion id); a no-op otherwise. */
    suspend fun release(pending: WalletPendingDeletion): IdkResult<Unit, IdkError>

    companion object {
        /** Error code of a claim on a credential whose slot another deletion holds. */
        const val CLAIMED: String = "WALLET_PENDING_DELETION_CLAIMED"

        fun claimed(credentialRecordId: String): IdkError =
            IdkError.fromString(
                code = CLAIMED,
                message = "wallet_history_delete_in_progress:$credentialRecordId",
                category = ErrorCategory.CONFLICT,
                severity = IdkError.Severity.WARNING,
            )
    }
}

/**
 * Checks a deletion approval with the session's [WalletSecurityGate]: the activation decision must be
 * bound to this wallet unit, the deletion operation type, the operation hash derived from the
 * addressed record, the approval's nonce and an audience this deployment accepts, and the gate
 * consumes it once. Only an authorized outcome lets the deletion run.
 */
class SecurityGateWalletCredentialDeletionAuthorizer(
    private val gate: WalletSecurityGate,
    /** The audience deletions are approved for on this wallet; a different audience is refused before the gate. */
    private val audience: suspend () -> IdkResult<String, IdkError>,
    /** The wallet account the unit's activation decisions are bound to, when the gate needs it. */
    private val walletAccountId: suspend (walletUnitId: String) -> IdkResult<String?, IdkError> = { Ok(null) },
) : WalletCredentialDeletionAuthorizer {
    override suspend fun authorize(
        walletUnitId: String,
        credentialRecordId: String,
        approval: WalletCredentialDeletionApproval?,
    ): IdkResult<Unit, IdkError> {
        if (approval == null) return Err(refused("wallet_credential_delete_approval_missing"))
        return authorizeBinding(walletUnitId, credentialRecordId, WalletCredentialDeletionApproval.operationHash(credentialRecordId), approval)
    }

    override val supportsSelection: Boolean get() = true

    override suspend fun authorizeSelection(
        walletUnitId: String,
        selection: WalletCredentialDeletionSelection,
        approval: WalletCredentialDeletionApproval,
    ): IdkResult<Unit, IdkError> =
        authorizeBinding(walletUnitId, approval.nonce, selection.operationHash(), approval, requireAccount = true)

    private suspend fun authorizeBinding(
        walletUnitId: String,
        reference: String,
        operationHash: String,
        approval: WalletCredentialDeletionApproval,
        requireAccount: Boolean = false,
    ): IdkResult<Unit, IdkError> {
        val expectedAudience = audience().getOrElse { return Err(it) }
        if (approval.audience != expectedAudience) return Err(refused("wallet_credential_delete_audience_mismatch"))
        val account = walletAccountId(walletUnitId).getOrElse { return Err(it) }
        if (requireAccount && account.isNullOrBlank()) {
            return Err(refused("wallet_credential_delete_account_missing"))
        }
        val outcome =
            gate.authorize(
                WalletSecurityGateRequest(
                    operationId = "${WalletCredentialDeletionApproval.OPERATION_TYPE}/$walletUnitId/$reference",
                    operation = WalletSecurityOperation.CREDENTIAL_STORAGE,
                    audience = expectedAudience,
                    walletUnitId = walletUnitId,
                    walletAccountId = account,
                    activationDecisionId = approval.activationDecisionId,
                    operationType = WalletCredentialDeletionApproval.OPERATION_TYPE,
                    operationBinding = operationHash,
                    operationHash = operationHash,
                    nonce = approval.nonce,
                    requiredAssurance = WalletSecurityAssurance.USER_PRESENT,
                ),
            )
        return if (outcome is WalletSecurityGateResult.Authorized) Ok(Unit) else Err(refused("wallet_credential_delete_activation_refused"))
    }

    private fun refused(message: String): IdkError = IdkError.FORBIDDEN_ERROR(message = message)
}
