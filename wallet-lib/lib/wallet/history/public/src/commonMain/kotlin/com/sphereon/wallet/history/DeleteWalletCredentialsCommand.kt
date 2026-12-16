/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history

import com.sphereon.core.api.encodeToHex
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.ActionType
import com.sphereon.core.api.service.ServiceCommand
import com.sphereon.core.api.validation.validateOrThrow
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import io.konform.validation.Validation
import kotlinx.serialization.Serializable

/** Distinct records in display order. A singleton uses [DeleteWalletCredentialCommand]. */
@Serializable
data class WalletCredentialDeletionSelection(val credentialRecordIds: List<String>) {
    init {
        validateOrThrow(validation)
    }

    /** Sorted, UTF-8 byte-length-prefixed identifiers under a separate versioned hash domain. */
    fun operationHash(): String {
        val encoded = buildString {
            append("wallet.credentials.delete-selection:v1:")
            append(credentialRecordIds.size).append(':')
            for (id in credentialRecordIds.sorted()) {
                append(id.encodeToByteArray().size).append(':').append(id)
            }
        }
        return "sha256:" + hash(encoded.encodeToByteArray(), DigestAlg.SHA256).encodeToHex()
    }

    companion object {
        const val MAX_CARDS = 100

        fun validId(id: String): Boolean =
            id.isNotBlank() && id.none { it.isISOControl() } && id.encodeToByteArray().decodeToString() == id

        private val validation = Validation<WalletCredentialDeletionSelection> {
            constrain("Expected 2 to $MAX_CARDS distinct credential records") {
                val ids = it.credentialRecordIds
                ids.size in 2..MAX_CARDS && ids.toSet().size == ids.size && ids.all(::validId)
            }
        }
    }
}

/** One decision for this unit and the entire selection. The server recomputes the binding. */
@Serializable
data class DeleteWalletCredentialsArgs(
    val walletUnitId: String,
    val selection: WalletCredentialDeletionSelection,
    val approval: WalletCredentialDeletionApproval,
) {
    init {
        validateOrThrow(validation)
    }

    companion object {
        private val validation = Validation<DeleteWalletCredentialsArgs> {
            constrain("A wallet unit is required") { it.walletUnitId.isNotBlank() }
        }
    }
}

/** A confirmed removal remains confirmed while its history seal is repaired. */
@Serializable
enum class WalletCredentialDeletionStatus {
    REMOVED,
    ALREADY_ABSENT,
    DENIED,
    /** Recheck authoritative storage before offering another removal. */
    PENDING,
    FAILED,
    ;

    companion object {
        fun fromValue(value: String): WalletCredentialDeletionStatus =
            entries.firstOrNull { it.name.equals(value, ignoreCase = true) }
                ?: throw IllegalArgumentException("Unknown credential deletion status: $value")
    }
}

@Serializable
data class DeleteWalletCredentialsResult(
    val outcomes: Map<String, WalletCredentialDeletionStatus>,
    /** The nonce identifies the approved action without returning an activation credential. */
    val nonce: String,
)

interface DeleteWalletCredentialsCommand : ServiceCommand<DeleteWalletCredentialsArgs, DeleteWalletCredentialsResult, IdkError> {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.DELETE

    companion object {
        const val COMMAND_ID = "wallet.history.delete-credentials"
    }
}
