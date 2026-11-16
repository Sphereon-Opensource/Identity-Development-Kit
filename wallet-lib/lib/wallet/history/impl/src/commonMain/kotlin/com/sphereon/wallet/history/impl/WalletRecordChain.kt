/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history.impl

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.encodeToHex
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.wallet.history.WalletInteractionRecord
import com.sphereon.wallet.history.WalletInteractionRecordPage
import com.sphereon.wallet.history.WalletInteractionRecordQuery
import com.sphereon.wallet.history.WalletInteractionRecordStore
import com.sphereon.wallet.history.WalletRecordChainProblem
import com.sphereon.wallet.history.WalletRecordChainProblemKind
import com.sphereon.wallet.history.WalletRecordChainVerification
import com.sphereon.wallet.history.WalletRecordOrder
import com.sphereon.wallet.history.WalletRecordSeal
import com.sphereon.wallet.history.WalletSealedInteractionRecord
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlin.time.Clock

/**
 * Canonical encoding and hashing of the per-unit record chain. Every store implementation, local or
 * managed, must seal with this hasher so a chain verifies the same everywhere.
 */
object WalletRecordChainHasher {
    /** Deterministic JSON: declaration order, defaults written, nulls omitted. */
    val canonicalJson: Json =
        Json {
            encodeDefaults = true
            explicitNulls = false
            ignoreUnknownKeys = false
            prettyPrint = false
        }

    fun canonical(record: WalletInteractionRecord): String = canonicalJson.encodeToString(WalletInteractionRecord.serializer(), record)

    fun decode(recordJson: String): WalletInteractionRecord = canonicalJson.decodeFromString(WalletInteractionRecord.serializer(), recordJson)

    /** Hex SHA-256 over `sequence`, `previousHash` and the canonical record, separated by line feeds. */
    fun hash(
        sequence: Long,
        previousHash: String,
        recordJson: String,
    ): String = hash("$sequence\n$previousHash\n$recordJson".encodeToByteArray(), DigestAlg.SHA256).encodeToHex()
}

/** One stored link of a wallet unit's chain. [recordJson] is the exact hashed content. */
@Serializable
data class WalletRecordChainEntry(
    val walletUnitId: String,
    val sequence: Long,
    val recordId: String,
    val previousHash: String,
    val recordHash: String,
    val recordJson: String,
    val sealedAtEpochSeconds: Long,
) {
    fun sealed(): WalletSealedInteractionRecord =
        WalletSealedInteractionRecord(
            record = WalletRecordChainHasher.decode(recordJson),
            seal = WalletRecordSeal(sequence, previousHash, recordHash, sealedAtEpochSeconds),
        )
}

/**
 * The length and last hash of a unit's chain, kept apart from the chain itself. It only moves
 * forward, so removing records from the end and rewinding the head no longer verifies as intact.
 */
@Serializable
data class WalletRecordChainCommitment(
    val walletUnitId: String,
    val sequence: Long,
    val recordHash: String,
)

/**
 * Chain logic shared by the record stores. Subclasses provide an atomic head swap, plain entry
 * storage and the separately kept commitment; this class seals, appends, lists and verifies.
 */
abstract class ChainedWalletInteractionRecordStore(
    private val clock: Clock = Clock.System,
) : WalletInteractionRecordStore {
    /** The last sealed entry of the unit, or null for an empty chain. */
    protected abstract suspend fun head(walletUnitId: String): IdkResult<ChainHead?, IdkError>

    /** Replaces [expected] by [entry] as the unit's head; false when another append won. */
    protected abstract suspend fun swapHead(
        expected: ChainHead?,
        entry: WalletRecordChainEntry,
    ): IdkResult<Boolean, IdkError>

    /** Stores an entry under its sequence and record id. Writing the same entry again is harmless. */
    protected abstract suspend fun putEntry(entry: WalletRecordChainEntry): IdkResult<Unit, IdkError>

    protected abstract suspend fun entryByRecordId(
        walletUnitId: String,
        recordId: String,
    ): IdkResult<WalletRecordChainEntry?, IdkError>

    /** Every stored entry of the unit, in any order. */
    protected abstract suspend fun entries(walletUnitId: String): IdkResult<List<WalletRecordChainEntry>, IdkError>

    /** The unit's commitment, or null when none was written. */
    protected abstract suspend fun commitment(walletUnitId: String): IdkResult<WalletRecordChainCommitment?, IdkError>

    /** Moves the commitment to [entry] unless it already points at the same or a later sequence. */
    protected abstract suspend fun advanceCommitment(entry: WalletRecordChainEntry): IdkResult<Unit, IdkError>

    /** The head with the opaque version token the subclass needs for its compare-and-swap. */
    data class ChainHead(
        val entry: WalletRecordChainEntry,
        val version: String?,
    )

    override suspend fun append(record: WalletInteractionRecord): IdkResult<WalletSealedInteractionRecord, IdkError> {
        val recordJson =
            try {
                WalletRecordChainHasher.canonical(record)
            } catch (failure: IllegalArgumentException) {
                return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "wallet_record_not_encodable", throwable = failure))
            }
        repeat(MAX_APPEND_ATTEMPTS) {
            val head = head(record.walletUnitId).getOrElse { return Err(it) }
            // A head swap that won but whose entry or commitment write was interrupted is completed here.
            head?.let {
                putEntry(it.entry).getOrElse { error -> return Err(error) }
                advanceCommitment(it.entry).getOrElse { error -> return Err(error) }
            }
            entryByRecordId(record.walletUnitId, record.recordId).getOrElse { return Err(it) }?.let { existing ->
                return if (existing.recordJson == recordJson) {
                    Ok(existing.sealed())
                } else {
                    Err(IdkError.ALREADY_EXISTS_ERROR(resource = "wallet_record:${record.recordId}", message = "wallet_record_id_taken"))
                }
            }
            val sequence = (head?.entry?.sequence ?: 0L) + 1L
            val previousHash = head?.entry?.recordHash ?: WalletInteractionRecordStore.GENESIS_HASH
            val entry =
                WalletRecordChainEntry(
                    walletUnitId = record.walletUnitId,
                    sequence = sequence,
                    recordId = record.recordId,
                    previousHash = previousHash,
                    recordHash = WalletRecordChainHasher.hash(sequence, previousHash, recordJson),
                    recordJson = recordJson,
                    sealedAtEpochSeconds = clock.now().epochSeconds,
                )
            if (swapHead(head, entry).getOrElse { return Err(it) }) {
                putEntry(entry).getOrElse { return Err(it) }
                advanceCommitment(entry).getOrElse { return Err(it) }
                return Ok(entry.sealed())
            }
        }
        return Err(IdkError.INVALID_STATE(message = "wallet_record_append_conflict"))
    }

    override suspend fun get(
        walletUnitId: String,
        recordId: String,
    ): IdkResult<WalletSealedInteractionRecord?, IdkError> {
        val entry = entryByRecordId(walletUnitId, recordId).getOrElse { return Err(it) } ?: return Ok(null)
        return try {
            Ok(entry.sealed())
        } catch (failure: IllegalArgumentException) {
            Err(IdkError.INVALID_STATE(message = "wallet_record_undecodable:${entry.sequence}", throwable = failure))
        }
    }

    override suspend fun list(query: WalletInteractionRecordQuery): IdkResult<WalletInteractionRecordPage, IdkError> {
        val after =
            query.cursor?.let { cursor ->
                cursor.toLongOrNull() ?: return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "wallet_record_cursor_invalid"))
            }
        val all = materializedEntries(query.walletUnitId).getOrElse { return Err(it) }
        val ordered =
            when (query.order) {
                WalletRecordOrder.NEWEST_FIRST -> all.sortedByDescending { it.sequence }.filter { after == null || it.sequence < after }
                WalletRecordOrder.OLDEST_FIRST -> all.sortedBy { it.sequence }.filter { after == null || it.sequence > after }
            }
        val matching = mutableListOf<WalletSealedInteractionRecord>()
        var more = false
        for (entry in ordered) {
            // A record that no longer decodes is a damaged chain, reported as such instead of a crash.
            val sealed =
                try {
                    entry.sealed()
                } catch (failure: IllegalArgumentException) {
                    return Err(IdkError.INVALID_STATE(message = "wallet_record_undecodable:${entry.sequence}", throwable = failure))
                }
            if (!query.matches(sealed.record)) continue
            if (matching.size == query.limit) {
                more = true
                break
            }
            matching += sealed
        }
        return Ok(
            WalletInteractionRecordPage(
                records = matching,
                nextCursor = if (more) matching.last().seal.sequence.toString() else null,
            ),
        )
    }

    override suspend fun verify(walletUnitId: String): IdkResult<WalletRecordChainVerification, IdkError> {
        val head = head(walletUnitId).getOrElse { return Err(it) }
        val bySequence = entries(walletUnitId).getOrElse { return Err(it) }.associateBy { it.sequence }.toMutableMap()
        head?.let { bySequence.getOrPut(it.entry.sequence) { it.entry } }
        val headSequence = head?.entry?.sequence ?: 0L
        val problems = mutableListOf<WalletRecordChainProblem>()
        var previousHash = WalletInteractionRecordStore.GENESIS_HASH
        for (sequence in 1L..headSequence) {
            val entry = bySequence[sequence]
            if (entry == null) {
                problems += WalletRecordChainProblem(sequence, WalletRecordChainProblemKind.MISSING)
                previousHash = ""
                continue
            }
            val decodes = runCatching { WalletRecordChainHasher.decode(entry.recordJson) }.getOrNull()
            val recomputed = WalletRecordChainHasher.hash(entry.sequence, entry.previousHash, entry.recordJson)
            if (decodes == null || decodes.recordId != entry.recordId || decodes.walletUnitId != walletUnitId || recomputed != entry.recordHash) {
                problems += WalletRecordChainProblem(sequence, WalletRecordChainProblemKind.HASH_MISMATCH, entry.recordId)
            }
            if (previousHash.isNotEmpty() && entry.previousHash != previousHash) {
                problems += WalletRecordChainProblem(sequence, WalletRecordChainProblemKind.BROKEN_LINK, entry.recordId)
            }
            previousHash = entry.recordHash
        }
        bySequence.keys.filter { it > headSequence }.sorted().forEach { sequence ->
            problems += WalletRecordChainProblem(sequence, WalletRecordChainProblemKind.HEAD_MISMATCH, bySequence[sequence]?.recordId)
        }
        if (head != null && bySequence[headSequence]?.recordHash != head.entry.recordHash) {
            problems += WalletRecordChainProblem(headSequence, WalletRecordChainProblemKind.HEAD_MISMATCH, head.entry.recordId)
        }
        problems += commitmentProblems(walletUnitId, headSequence, bySequence)
        return Ok(
            WalletRecordChainVerification(
                walletUnitId = walletUnitId,
                intact = problems.isEmpty(),
                recordCount = bySequence.count { it.key in 1L..headSequence }.toLong(),
                headSequence = headSequence,
                headHash = head?.entry?.recordHash ?: WalletInteractionRecordStore.GENESIS_HASH,
                problems = problems,
                verifiedAtEpochSeconds = clock.now().epochSeconds,
            ),
        )
    }

    /**
     * Compares the chain with its commitment. The commitment may trail the head by the append that
     * is still writing it, but it must point at a record the chain still holds unchanged.
     */
    private suspend fun commitmentProblems(
        walletUnitId: String,
        headSequence: Long,
        bySequence: Map<Long, WalletRecordChainEntry>,
    ): List<WalletRecordChainProblem> {
        val committed = commitment(walletUnitId).getOrElse { return listOf(WalletRecordChainProblem(headSequence, WalletRecordChainProblemKind.COMMITMENT_MISSING)) }
        if (committed == null) {
            return if (headSequence == 0L) emptyList() else listOf(WalletRecordChainProblem(headSequence, WalletRecordChainProblemKind.COMMITMENT_MISSING))
        }
        if (committed.sequence > headSequence) {
            return listOf(WalletRecordChainProblem(committed.sequence, WalletRecordChainProblemKind.TRUNCATED))
        }
        val atCommitment = bySequence[committed.sequence]
        if (atCommitment == null || atCommitment.recordHash != committed.recordHash) {
            return listOf(WalletRecordChainProblem(committed.sequence, WalletRecordChainProblemKind.TRUNCATED, atCommitment?.recordId))
        }
        return emptyList()
    }

    private suspend fun materializedEntries(walletUnitId: String): IdkResult<List<WalletRecordChainEntry>, IdkError> {
        val head = head(walletUnitId).getOrElse { return Err(it) }
        val stored = entries(walletUnitId).getOrElse { return Err(it) }
        if (head == null || stored.any { it.sequence == head.entry.sequence }) return Ok(stored)
        putEntry(head.entry).getOrElse { return Err(it) }
        return Ok(stored + head.entry)
    }

    private companion object {
        const val MAX_APPEND_ATTEMPTS = 32
    }
}
