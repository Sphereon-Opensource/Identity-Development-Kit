/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import kotlinx.serialization.Serializable

@Serializable
enum class WalletRecordOrder {
    NEWEST_FIRST,
    OLDEST_FIRST,
}

/** Filters for listing the records of one wallet unit. All set filters must match. */
@Serializable
data class WalletInteractionRecordQuery(
    val walletUnitId: String,
    val kinds: Set<WalletInteractionRecordKind> = emptySet(),
    val partyId: String? = null,
    val credentialRecordId: String? = null,
    val instanceId: String? = null,
    val sessionId: String? = null,
    /** Records about a version of the card line with this [WalletRecordCredential.lineage]. */
    val lineage: String? = null,
    /** Inclusive lower bound on [WalletInteractionRecord.occurredAtEpochSeconds]. */
    val fromEpochSeconds: Long? = null,
    /** Exclusive upper bound on [WalletInteractionRecord.occurredAtEpochSeconds]. */
    val toEpochSeconds: Long? = null,
    /** Opaque cursor from a previous page. */
    val cursor: String? = null,
    val limit: Int = 50,
    val order: WalletRecordOrder = WalletRecordOrder.NEWEST_FIRST,
) {
    init {
        require(walletUnitId.isNotBlank()) { "wallet_record_query_wallet_unit_blank" }
        require(limit in 1..500) { "wallet_record_query_limit_invalid" }
        require(fromEpochSeconds == null || toEpochSeconds == null || fromEpochSeconds < toEpochSeconds) {
            "wallet_record_query_time_range_invalid"
        }
    }

    fun matches(record: WalletInteractionRecord): Boolean =
        record.walletUnitId == walletUnitId &&
            (kinds.isEmpty() || record.kind in kinds) &&
            (partyId == null || record.partyId == partyId) &&
            (credentialRecordId == null || record.credentials.any { it.credentialRecordId == credentialRecordId }) &&
            (instanceId == null || record.credentials.any { credential -> credential.instances.any { it.instanceId == instanceId } }) &&
            (sessionId == null || record.technical.sessionId == sessionId) &&
            (lineage == null || record.credentials.any { it.lineage == lineage }) &&
            (fromEpochSeconds == null || record.occurredAtEpochSeconds >= fromEpochSeconds) &&
            (toEpochSeconds == null || record.occurredAtEpochSeconds < toEpochSeconds)
}

@Serializable
data class WalletInteractionRecordPage(
    val records: List<WalletSealedInteractionRecord>,
    /** Cursor for the next page, absent on the last page. */
    val nextCursor: String? = null,
)

@Serializable
enum class WalletRecordChainProblemKind {
    /** A sequence number is missing from the chain. */
    MISSING,

    /** The stored record does not match its hash. */
    HASH_MISMATCH,

    /** The record does not point at the hash of its predecessor. */
    BROKEN_LINK,

    /** The chain head does not match the last stored record. */
    HEAD_MISMATCH,

    /**
     * The chain is shorter than the separately kept commitment says, or ends in a different
     * record: records at the end were removed and the head was rewound.
     */
    TRUNCATED,

    /** The chain has records but its separately kept commitment is gone, so its length cannot be confirmed. */
    COMMITMENT_MISSING,
}

@Serializable
data class WalletRecordChainProblem(
    val sequence: Long,
    val kind: WalletRecordChainProblemKind,
    val recordId: String? = null,
)

/** Result of recomputing the hash chain of one wallet unit. */
@Serializable
data class WalletRecordChainVerification(
    val walletUnitId: String,
    val intact: Boolean,
    val recordCount: Long,
    val headSequence: Long,
    val headHash: String,
    val problems: List<WalletRecordChainProblem> = emptyList(),
    val verifiedAtEpochSeconds: Long,
)

/**
 * Append-only store of sealed interaction records, one hash chain per wallet unit.
 *
 * There is no update and no delete. [append] is idempotent on the record id: appending a record
 * whose id already exists with identical content returns the existing seal; different content
 * under an existing id is refused.
 */
interface WalletInteractionRecordStore {
    suspend fun append(record: WalletInteractionRecord): IdkResult<WalletSealedInteractionRecord, IdkError>

    suspend fun get(
        walletUnitId: String,
        recordId: String,
    ): IdkResult<WalletSealedInteractionRecord?, IdkError>

    suspend fun list(query: WalletInteractionRecordQuery): IdkResult<WalletInteractionRecordPage, IdkError>

    suspend fun verify(walletUnitId: String): IdkResult<WalletRecordChainVerification, IdkError>

    companion object {
        /** Genesis previous-hash of every chain: 64 zero hex digits. */
        const val GENESIS_HASH: String = "0000000000000000000000000000000000000000000000000000000000000000"
    }
}
