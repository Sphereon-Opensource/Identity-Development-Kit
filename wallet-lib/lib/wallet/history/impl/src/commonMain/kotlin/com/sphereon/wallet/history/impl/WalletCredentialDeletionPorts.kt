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
import com.sphereon.wallet.history.WalletPendingDeletion
import com.sphereon.wallet.history.WalletPendingDeletionStore
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.time.Duration

/**
 * Pending deletions on the wallet's key-value store, one key per credential. The store has no
 * conditional write, so claim and release are serialized in this process: an on-device wallet runs
 * its deletions in one process.
 */
class KvWalletPendingDeletionStore(
    private val kv: KvStore,
) : WalletPendingDeletionStore {
    private val mutex = Mutex()

    private val namespace = KvNamespace(NAMESPACE, KotlinxSerializationJsonKvCodec(storeJson, WalletPendingDeletion.serializer()))

    private val listing: KvStoreListing
        get() = kv as? KvStoreListing ?: error("wallet_pending_deletion_listing_unavailable")

    override suspend fun claim(pending: WalletPendingDeletion): IdkResult<Unit, IdkError> =
        mutex.withLock {
            val key = key(pending.walletUnitId, pending.credentialRecordId)
            if (kv.get(namespace, key).getOrElse { return@withLock Err(it) } != null) {
                return@withLock Err(WalletPendingDeletionStore.claimed(pending.credentialRecordId))
            }
            kv.put(namespace, key, pending, Duration.INFINITE).map { }
        }

    override suspend fun list(walletUnitId: String): IdkResult<List<WalletPendingDeletion>, IdkError> {
        val prefix = unitKey(walletUnitId) + ":"
        val keys = listing.listKeys(namespace).getOrElse { return Err(it) }.filter { it.startsWith(prefix) }
        val out = ArrayList<WalletPendingDeletion>(keys.size)
        for (key in keys) kv.get(namespace, key).getOrElse { return Err(it) }?.let(out::add)
        return Ok(out)
    }

    override suspend fun release(pending: WalletPendingDeletion): IdkResult<Unit, IdkError> =
        mutex.withLock {
            val key = key(pending.walletUnitId, pending.credentialRecordId)
            val current = kv.get(namespace, key).getOrElse { return@withLock Err(it) }
            if (current?.deletionId != pending.deletionId) return@withLock Ok(Unit)
            kv.delete(namespace, key).map { }
        }

    private fun unitKey(walletUnitId: String): String = walletUnitId.encodeToByteArray().encodeToHex()

    private fun key(
        walletUnitId: String,
        credentialRecordId: String,
    ): String = unitKey(walletUnitId) + ":" + credentialRecordId.encodeToByteArray().encodeToHex()

    private companion object {
        const val NAMESPACE = "wallet-history-pending-deletion"
    }
}

/** Process-local pending deletions for tests and previews. */
class InMemoryWalletPendingDeletionStore : WalletPendingDeletionStore {
    private val mutex = Mutex()
    private val entries = linkedMapOf<Pair<String, String>, WalletPendingDeletion>()

    override suspend fun claim(pending: WalletPendingDeletion): IdkResult<Unit, IdkError> =
        mutex.withLock {
            val key = pending.walletUnitId to pending.credentialRecordId
            if (key in entries) return@withLock Err(WalletPendingDeletionStore.claimed(pending.credentialRecordId))
            entries[key] = pending
            Ok(Unit)
        }

    override suspend fun list(walletUnitId: String): IdkResult<List<WalletPendingDeletion>, IdkError> =
        mutex.withLock { Ok(entries.values.filter { it.walletUnitId == walletUnitId }) }

    override suspend fun release(pending: WalletPendingDeletion): IdkResult<Unit, IdkError> =
        mutex.withLock {
            val key = pending.walletUnitId to pending.credentialRecordId
            if (entries[key]?.deletionId == pending.deletionId) entries.remove(key)
            Ok(Unit)
        }
}
