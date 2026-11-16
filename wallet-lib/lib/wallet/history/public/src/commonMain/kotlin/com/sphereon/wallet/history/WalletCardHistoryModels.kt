/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history

import com.sphereon.wallet.interaction.WalletCounterpartyRole
import kotlinx.serialization.Serializable

/**
 * State of one batch-issued instance. Each relying party is meant to get its own instance, so an
 * instance that was presented is [USED].
 */
@Serializable
enum class WalletCardInstanceState {
    AVAILABLE,
    USED,

    /** Unused when a newer version replaced its version. */
    DISCARDED,

    /** The card was deleted. */
    DELETED,
}

/** One presentation of an instance to a relying party. */
@Serializable
data class WalletCardInstancePresentation(
    val recordId: String,
    val presentedAtEpochSeconds: Long,
    val counterpartyIdentifier: String,
    val partyId: String? = null,
    val counterpartyName: String? = null,
)

@Serializable
data class WalletCardInstance(
    val instanceId: String,
    val state: WalletCardInstanceState,
    val issuedAtEpochSeconds: Long? = null,
    val validUntilEpochSeconds: Long? = null,
    val presentations: List<WalletCardInstancePresentation> = emptyList(),
)

@Serializable
enum class WalletCardVersionState {
    CURRENT,
    REPLACED,
    DELETED,
}

/** One version of a card: the instances delivered by one receive or refresh. */
@Serializable
data class WalletCardVersion(
    /** The id of the record that delivered this version. */
    val versionId: String,
    /** 1 for the first version, counting up with every refresh. */
    val number: Int,
    val state: WalletCardVersionState,
    /** The credential status the wallet last observed for this version. */
    val status: WalletCredentialStatusValue,
    val expired: Boolean,
    val issuedAtEpochSeconds: Long,
    val validUntilEpochSeconds: Long? = null,
    val replacedByVersionId: String? = null,
    val face: WalletRecordCardFace? = null,
    val instances: List<WalletCardInstance> = emptyList(),
)

/** A relying party that received an instance of the card. */
@Serializable
data class WalletCardRelyingParty(
    val counterpartyIdentifier: String,
    val partyId: String? = null,
    val counterpartyName: String? = null,
    val role: WalletCounterpartyRole = WalletCounterpartyRole.VERIFIER,
    val versionId: String,
    val instanceId: String,
    val lastPresentedAtEpochSeconds: Long,
    val lastRecordId: String,
    val presentationCount: Int,
)

/**
 * A card as its records describe it: versions newest first, instances, and who received what.
 * A deleted card is drawn from its last snapshot.
 */
@Serializable
data class WalletCardHistory(
    val walletUnitId: String,
    val credentialRecordId: String,
    val deleted: Boolean,
    val deletedRecordId: String? = null,
    val issuerPartyId: String? = null,
    val issuerIdentifier: String? = null,
    val face: WalletRecordCardFace? = null,
    val format: String? = null,
    val claims: List<WalletRecordClaim> = emptyList(),
    val versions: List<WalletCardVersion> = emptyList(),
    val relyingParties: List<WalletCardRelyingParty> = emptyList(),
    /** Ids of every record of the card, newest first. */
    val recordIds: List<String> = emptyList(),
)

/** One card instance that went to a given relying party. */
@Serializable
data class WalletSharedCard(
    val credentialRecordId: String,
    val versionId: String?,
    val instanceId: String,
    val presentedAtEpochSeconds: Long,
    val recordId: String,
    val face: WalletRecordCardFace? = null,
)
