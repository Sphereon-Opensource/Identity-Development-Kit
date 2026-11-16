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
import com.sphereon.data.store.kv.KotlinxSerializationJsonKvCodec
import com.sphereon.data.store.kv.KvNamespace
import com.sphereon.data.store.kv.KvStore
import com.sphereon.data.store.kv.KvStoreListing
import com.sphereon.data.store.kv.KvStoreVersioning
import com.sphereon.data.store.kv.KvVersionAppendResult
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.Serializable
import kotlin.time.Clock
import kotlin.time.Duration

/** Process-local record store for tests and previews. Production graphs bind a durable store. */
class InMemoryWalletInteractionRecordStore(
    clock: Clock = Clock.System,
) : ChainedWalletInteractionRecordStore(clock) {
    private val mutex = Mutex()
    private val heads = mutableMapOf<String, WalletRecordChainEntry>()
    private val bySequence = mutableMapOf<String, MutableMap<Long, WalletRecordChainEntry>>()
    private val commitments = mutableMapOf<String, WalletRecordChainCommitment>()

    override suspend fun head(walletUnitId: String): IdkResult<ChainHead?, IdkError> =
        mutex.withLock { Ok(heads[walletUnitId]?.let { ChainHead(it, it.sequence.toString()) }) }

    override suspend fun swapHead(
        expected: ChainHead?,
        entry: WalletRecordChainEntry,
    ): IdkResult<Boolean, IdkError> =
        mutex.withLock {
            val current = heads[entry.walletUnitId]
            if (current?.sequence != expected?.entry?.sequence) return@withLock Ok(false)
            heads[entry.walletUnitId] = entry
            Ok(true)
        }

    override suspend fun putEntry(entry: WalletRecordChainEntry): IdkResult<Unit, IdkError> =
        mutex.withLock {
            bySequence.getOrPut(entry.walletUnitId) { mutableMapOf() }[entry.sequence] = entry
            Ok(Unit)
        }

    override suspend fun entryByRecordId(
        walletUnitId: String,
        recordId: String,
    ): IdkResult<WalletRecordChainEntry?, IdkError> =
        mutex.withLock { Ok(bySequence[walletUnitId]?.values?.firstOrNull { it.recordId == recordId }) }

    override suspend fun entries(walletUnitId: String): IdkResult<List<WalletRecordChainEntry>, IdkError> =
        mutex.withLock { Ok(bySequence[walletUnitId]?.values?.toList().orEmpty()) }

    override suspend fun commitment(walletUnitId: String): IdkResult<WalletRecordChainCommitment?, IdkError> = mutex.withLock { Ok(commitments[walletUnitId]) }

    override suspend fun advanceCommitment(entry: WalletRecordChainEntry): IdkResult<Unit, IdkError> =
        mutex.withLock {
            val current = commitments[entry.walletUnitId]
            if (current == null || current.sequence < entry.sequence) {
                commitments[entry.walletUnitId] = WalletRecordChainCommitment(entry.walletUnitId, entry.sequence, entry.recordHash)
            }
            Ok(Unit)
        }
}

/**
 * Record store on the wallet's key-value store. On the edge wallet the KV store is SQLite (Kottage
 * on JVM, Node and iOS; SQLite directly on Android). The head of each unit's chain is a versioned
 * key, so concurrent appends are serialized by compare-and-swap; entries and the record id index
 * are plain keys that are never rewritten with different content.
 *
 * The chain commitment lives in [commitmentKv], a versioned key that only moves forward. A host
 * that has a store apart from the record store (such as platform secure storage) passes it here,
 * so removing the chain's tail also requires rewriting that other store.
 */
class KvWalletInteractionRecordStore(
    private val kv: KvStore,
    clock: Clock = Clock.System,
    private val commitmentKv: KvStore = kv,
) : ChainedWalletInteractionRecordStore(clock) {
    private val headNamespace = KvNamespace(HEAD_NAMESPACE, KotlinxSerializationJsonKvCodec(storeJson, WalletRecordChainEntry.serializer()))
    private val entryNamespace = KvNamespace(ENTRY_NAMESPACE, KotlinxSerializationJsonKvCodec(storeJson, WalletRecordChainEntry.serializer()))
    private val indexNamespace = KvNamespace(INDEX_NAMESPACE, KotlinxSerializationJsonKvCodec(storeJson, KvRecordIndex.serializer()))
    private val commitmentNamespace =
        KvNamespace(COMMITMENT_NAMESPACE, KotlinxSerializationJsonKvCodec(storeJson, WalletRecordChainCommitment.serializer()))

    private val commitmentVersioning: KvStoreVersioning
        get() = commitmentKv as? KvStoreVersioning ?: error("wallet_record_commitment_versioning_unavailable")

    private val versioning: KvStoreVersioning
        get() = kv as? KvStoreVersioning ?: error("wallet_record_store_versioning_unavailable")

    private val listing: KvStoreListing
        get() = kv as? KvStoreListing ?: error("wallet_record_store_listing_unavailable")

    override suspend fun head(walletUnitId: String): IdkResult<ChainHead?, IdkError> =
        versioning.getHead(headNamespace, unitKey(walletUnitId)).map { head -> head?.let { ChainHead(it.value, it.versionId) } }

    override suspend fun swapHead(
        expected: ChainHead?,
        entry: WalletRecordChainEntry,
    ): IdkResult<Boolean, IdkError> =
        versioning
            .append(
                namespace = headNamespace,
                key = unitKey(entry.walletUnitId),
                expectedPreviousVersionId = expected?.version,
                value = entry,
                ttl = Duration.INFINITE,
            ).map { it is KvVersionAppendResult.Applied }

    override suspend fun putEntry(entry: WalletRecordChainEntry): IdkResult<Unit, IdkError> {
        val key = entryKey(entry.walletUnitId, entry.sequence)
        val existing = kv.get(entryNamespace, key).getOrElse { return Err(it) }
        if (existing == null) kv.put(entryNamespace, key, entry, Duration.INFINITE).getOrElse { return Err(it) }
        val indexKey = indexKey(entry.walletUnitId, entry.recordId)
        if (kv.get(indexNamespace, indexKey).getOrElse { return Err(it) } == null) {
            kv.put(indexNamespace, indexKey, KvRecordIndex(entry.sequence), Duration.INFINITE).getOrElse { return Err(it) }
        }
        return Ok(Unit)
    }

    override suspend fun entryByRecordId(
        walletUnitId: String,
        recordId: String,
    ): IdkResult<WalletRecordChainEntry?, IdkError> {
        val index = kv.get(indexNamespace, indexKey(walletUnitId, recordId)).getOrElse { return Err(it) } ?: return Ok(null)
        return kv.get(entryNamespace, entryKey(walletUnitId, index.sequence))
    }

    override suspend fun entries(walletUnitId: String): IdkResult<List<WalletRecordChainEntry>, IdkError> {
        val prefix = unitKey(walletUnitId) + ":"
        val keys = listing.listKeys(entryNamespace).getOrElse { return Err(it) }.filter { it.startsWith(prefix) }
        val entries = ArrayList<WalletRecordChainEntry>(keys.size)
        for (key in keys) {
            kv.get(entryNamespace, key).getOrElse { return Err(it) }?.let(entries::add)
        }
        return Ok(entries)
    }

    override suspend fun commitment(walletUnitId: String): IdkResult<WalletRecordChainCommitment?, IdkError> =
        commitmentVersioning.getHead(commitmentNamespace, unitKey(walletUnitId)).map { it?.value }

    override suspend fun advanceCommitment(entry: WalletRecordChainEntry): IdkResult<Unit, IdkError> {
        val key = unitKey(entry.walletUnitId)
        repeat(MAX_COMMITMENT_ATTEMPTS) {
            val current = commitmentVersioning.getHead(commitmentNamespace, key).getOrElse { return Err(it) }
            if (current != null && current.value.sequence >= entry.sequence) return Ok(Unit)
            val applied =
                commitmentVersioning
                    .append(
                        namespace = commitmentNamespace,
                        key = key,
                        expectedPreviousVersionId = current?.versionId,
                        value = WalletRecordChainCommitment(entry.walletUnitId, entry.sequence, entry.recordHash),
                        ttl = Duration.INFINITE,
                    ).getOrElse { return Err(it) }
            if (applied is KvVersionAppendResult.Applied) return Ok(Unit)
        }
        return Err(IdkError.INVALID_STATE(message = "wallet_record_commitment_conflict"))
    }

    private fun unitKey(walletUnitId: String): String = walletUnitId.encodeToByteArray().encodeToHex()

    private fun entryKey(
        walletUnitId: String,
        sequence: Long,
    ): String = unitKey(walletUnitId) + ":" + sequence.toString().padStart(SEQUENCE_DIGITS, '0')

    private fun indexKey(
        walletUnitId: String,
        recordId: String,
    ): String = unitKey(walletUnitId) + ":" + recordId

    private companion object {
        const val HEAD_NAMESPACE = "wallet-history-chain-head"
        const val ENTRY_NAMESPACE = "wallet-history-chain-entry"
        const val INDEX_NAMESPACE = "wallet-history-record-index"
        const val COMMITMENT_NAMESPACE = "wallet-history-chain-commitment"
        const val MAX_COMMITMENT_ATTEMPTS = 32
        const val SEQUENCE_DIGITS = 19
    }
}

@Serializable
private data class KvRecordIndex(
    val sequence: Long,
)
