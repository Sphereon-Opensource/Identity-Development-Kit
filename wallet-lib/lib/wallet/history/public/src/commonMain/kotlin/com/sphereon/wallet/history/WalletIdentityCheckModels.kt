/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.wallet.credential.CredentialInstance
import com.sphereon.wallet.credential.CredentialRecord
import com.sphereon.wallet.interaction.WalletCounterpartyRole
import kotlinx.serialization.Serializable

/** Checks a contact's identity view can run on an identifier. */
@Serializable
enum class WalletIdentityCheckKind {
    /**
     * Show the certificate (subject, issuer, validity, names, key usage, fingerprint, path) with the
     * result of the wallet's trust evaluation for it.
     */
    CERTIFICATE_VIEW,

    /**
     * The certificate's current standing in the wallet's trust evaluation: whether, and through which
     * trusted list, federation or trust domain, it is trusted now. Revocation is whatever that
     * evaluation applies; the wallet runs no certificate status request of its own.
     */
    CERTIFICATE_STATUS,

    /** Resolve and verify the OpenID Federation trust chain of an entity. */
    FEDERATION_TRUST_CHAIN,

    /** Resolve a DID to its document. */
    DID_RESOLUTION,
}

@Serializable
enum class WalletIdentityCheckVerdict {
    PASSED,
    WARNING,
    FAILED,

    /** The check could not run, for example because no checker is configured or the network failed. */
    UNAVAILABLE,
}

/** A labelled row. [label] is a stable key such as `subject.organization`; views translate it. */
@Serializable
data class WalletIdentityCheckRow(
    val label: String,
    val value: String,
)

@Serializable
data class WalletIdentityCheckSection(
    /** Stable key such as `trust`, `subject`, `issuer`, `validity`. */
    val title: String,
    val rows: List<WalletIdentityCheckRow>,
)

/** One element of a walked path, leaf first. */
@Serializable
data class WalletIdentityCheckPathElement(
    val name: String,
    val detail: String? = null,
)

@Serializable
data class WalletIdentityCheckRequest(
    val walletUnitId: String,
    val kind: WalletIdentityCheckKind,
    /** Party store identifier type, see [WalletPartyIdentifierTypes]. */
    val identifierType: String,
    val identifier: String,
    val partyId: String? = null,
    /** Base64 DER certificates, leaf first, for the certificate checks. */
    val certificateChain: List<String> = emptyList(),
    /**
     * The roles the contact had when the wallet met it under this identifier, such as issuer or verifier. A trust check
     * evaluates the identifier in that role: an issuer is trusted as a credential issuer, not as a verifier.
     */
    val roles: Set<WalletCounterpartyRole> = emptySet(),
) {
    init {
        require(walletUnitId.isNotBlank()) { "wallet_identity_check_wallet_unit_blank" }
        require(identifierType.isNotBlank() && identifier.isNotBlank()) { "wallet_identity_check_identifier_blank" }
    }
}

/** The last result of one check; stored so views can show it with its time. */
@Serializable
data class WalletIdentityCheckResult(
    val walletUnitId: String,
    val kind: WalletIdentityCheckKind,
    val identifierType: String,
    val identifier: String,
    val partyId: String? = null,
    val verdict: WalletIdentityCheckVerdict,
    /** Stable key for the verdict line, such as `certificate.status.good`. */
    val summary: String,
    val sections: List<WalletIdentityCheckSection> = emptyList(),
    val path: List<WalletIdentityCheckPathElement> = emptyList(),
    val checkedAtEpochSeconds: Long,
    val errorCode: String? = null,
)

/** Runs one kind of identity check. Hosts add executors as a set; the first that supports an identifier runs. */
interface WalletIdentityCheckExecutor {
    val kind: WalletIdentityCheckKind

    fun supports(request: WalletIdentityCheckRequest): Boolean

    suspend fun run(request: WalletIdentityCheckRequest): IdkResult<WalletIdentityCheckResult, IdkError>
}

/** Keeps the last result of each check. */
interface WalletIdentityCheckResultStore {
    suspend fun put(result: WalletIdentityCheckResult): IdkResult<WalletIdentityCheckResult, IdkError>

    suspend fun latest(
        walletUnitId: String,
        identifier: String,
        kind: WalletIdentityCheckKind,
    ): IdkResult<WalletIdentityCheckResult?, IdkError>

    /** Latest results of every identifier of [partyId]. */
    suspend fun listForParty(
        walletUnitId: String,
        partyId: String,
    ): IdkResult<List<WalletIdentityCheckResult>, IdkError>
}

/** What a credential status check observed for one instance. */
@Serializable
data class WalletCredentialStatusObservation(
    val status: WalletCredentialStatusValue,
    val statusReference: String? = null,
    val statusIndex: Long? = null,
)

/**
 * Resolves the current status of a held credential instance, for example through its token status
 * list. Returns null when the credential has no status reference.
 */
interface WalletCredentialStatusResolver {
    suspend fun resolve(
        record: CredentialRecord,
        instance: CredentialInstance,
    ): IdkResult<WalletCredentialStatusObservation?, IdkError>
}

/** Outcome of one run of a scheduled check over a wallet unit. */
@Serializable
data class WalletScheduledCheckRun(
    val checkId: String,
    val walletUnitId: String,
    val startedAtEpochSeconds: Long,
    val finishedAtEpochSeconds: Long,
    val examined: Int,
    val recordIds: List<String> = emptyList(),
    val failures: List<String> = emptyList(),
)

/**
 * Background work a host runs on a schedule. Today only the credential status check is scheduled;
 * identity checks run when a view opens or on demand. New scheduled checks implement this
 * interface and join the same set.
 */
interface WalletScheduledCheck {
    val checkId: String

    /** Suggested interval between runs for one wallet unit. */
    val intervalSeconds: Long

    suspend fun run(walletUnitId: String): IdkResult<WalletScheduledCheckRun, IdkError>
}
