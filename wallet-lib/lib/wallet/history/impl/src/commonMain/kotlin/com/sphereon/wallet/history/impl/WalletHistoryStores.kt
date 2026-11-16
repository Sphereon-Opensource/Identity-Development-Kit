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
import com.sphereon.wallet.history.WalletIdentityCheckKind
import com.sphereon.wallet.history.WalletIdentityCheckResult
import com.sphereon.wallet.history.WalletIdentityCheckResultStore
import com.sphereon.wallet.history.WalletPartyIdentifierRecord
import com.sphereon.wallet.history.WalletPartyObservation
import com.sphereon.wallet.history.WalletPartySourceRecord
import com.sphereon.wallet.history.WalletPartySourceStore
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import kotlin.time.Duration

internal val storeJson: Json =
    Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        explicitNulls = false
    }

/** Folds one observation into the current contact record: sources replace their earlier read, identifiers accumulate. */
fun WalletPartySourceRecord?.merge(observation: WalletPartyObservation): WalletPartySourceRecord {
    val at = observation.observedAtEpochSeconds
    val identifiers = this?.identifiers.orEmpty().toMutableList()
    for (observed in observation.identifiers) {
        val index = identifiers.indexOfFirst { it.type == observed.type && it.value == observed.value }
        if (index < 0) {
            identifiers +=
                WalletPartyIdentifierRecord(
                    type = observed.type,
                    value = observed.value,
                    role = observation.role,
                    primary = observed.primary && identifiers.none { it.primary },
                    firstSeenAtEpochSeconds = at,
                    lastSeenAtEpochSeconds = at,
                )
        } else {
            val existing = identifiers[index]
            identifiers[index] = existing.copy(lastSeenAtEpochSeconds = maxOf(existing.lastSeenAtEpochSeconds, at))
        }
    }
    val replaced = observation.sources.map { it.sourceKey }.toSet()
    return WalletPartySourceRecord(
        walletUnitId = observation.walletUnitId,
        partyId = observation.partyId,
        roles = this?.roles.orEmpty() + observation.role,
        identifiers = identifiers,
        sources = this?.sources.orEmpty().filterNot { it.sourceKey in replaced } + observation.sources,
        firstSeenAtEpochSeconds = this?.firstSeenAtEpochSeconds?.let { minOf(it, at) } ?: at,
        updatedAtEpochSeconds = maxOf(this?.updatedAtEpochSeconds ?: at, at),
    )
}

class InMemoryWalletPartySourceStore : WalletPartySourceStore {
    private val mutex = Mutex()
    private val records = mutableMapOf<Pair<String, String>, WalletPartySourceRecord>()

    override suspend fun record(observation: WalletPartyObservation): IdkResult<WalletPartySourceRecord, IdkError> =
        mutex.withLock {
            val key = observation.walletUnitId to observation.partyId
            val merged = records[key].merge(observation)
            records[key] = merged
            Ok(merged)
        }

    override suspend fun get(
        walletUnitId: String,
        partyId: String,
    ): IdkResult<WalletPartySourceRecord?, IdkError> = mutex.withLock { Ok(records[walletUnitId to partyId]) }

    override suspend fun list(walletUnitId: String): IdkResult<List<WalletPartySourceRecord>, IdkError> =
        mutex.withLock { Ok(records.values.filter { it.walletUnitId == walletUnitId }) }
}

/** Contact source records on the wallet's key-value store (SQLite on the edge wallet). */
class KvWalletPartySourceStore(
    private val kv: KvStore,
) : WalletPartySourceStore {
    private val namespace = KvNamespace(NAMESPACE, KotlinxSerializationJsonKvCodec(storeJson, WalletPartySourceRecord.serializer()))
    private val mutex = Mutex()

    override suspend fun record(observation: WalletPartyObservation): IdkResult<WalletPartySourceRecord, IdkError> =
        mutex.withLock {
            val key = key(observation.walletUnitId, observation.partyId)
            val merged = kv.get(namespace, key).getOrElse { return@withLock Err(it) }.merge(observation)
            kv.put(namespace, key, merged, Duration.INFINITE).map { merged }
        }

    override suspend fun get(
        walletUnitId: String,
        partyId: String,
    ): IdkResult<WalletPartySourceRecord?, IdkError> = kv.get(namespace, key(walletUnitId, partyId))

    override suspend fun list(walletUnitId: String): IdkResult<List<WalletPartySourceRecord>, IdkError> {
        val listing = kv as? KvStoreListing ?: return Err(IdkError.INVALID_STATE(message = "wallet_party_source_listing_unavailable"))
        val prefix = hex(walletUnitId) + ":"
        val result = mutableListOf<WalletPartySourceRecord>()
        for (key in listing.listKeys(namespace).getOrElse { return Err(it) }.filter { it.startsWith(prefix) }) {
            kv.get(namespace, key).getOrElse { return Err(it) }?.let(result::add)
        }
        return Ok(result)
    }

    private fun key(
        walletUnitId: String,
        partyId: String,
    ): String = hex(walletUnitId) + ":" + partyId

    private companion object {
        const val NAMESPACE = "wallet-history-party-sources"
    }
}

class InMemoryWalletIdentityCheckResultStore : WalletIdentityCheckResultStore {
    private val mutex = Mutex()
    private val results = mutableMapOf<Triple<String, String, WalletIdentityCheckKind>, WalletIdentityCheckResult>()

    override suspend fun put(result: WalletIdentityCheckResult): IdkResult<WalletIdentityCheckResult, IdkError> =
        mutex.withLock {
            results[Triple(result.walletUnitId, result.identifier, result.kind)] = result
            Ok(result)
        }

    override suspend fun latest(
        walletUnitId: String,
        identifier: String,
        kind: WalletIdentityCheckKind,
    ): IdkResult<WalletIdentityCheckResult?, IdkError> = mutex.withLock { Ok(results[Triple(walletUnitId, identifier, kind)]) }

    override suspend fun listForParty(
        walletUnitId: String,
        partyId: String,
    ): IdkResult<List<WalletIdentityCheckResult>, IdkError> =
        mutex.withLock { Ok(results.values.filter { it.walletUnitId == walletUnitId && it.partyId == partyId }) }
}

/** Last identity check results on the wallet's key-value store. */
class KvWalletIdentityCheckResultStore(
    private val kv: KvStore,
) : WalletIdentityCheckResultStore {
    private val namespace = KvNamespace(NAMESPACE, KotlinxSerializationJsonKvCodec(storeJson, WalletIdentityCheckResult.serializer()))

    override suspend fun put(result: WalletIdentityCheckResult): IdkResult<WalletIdentityCheckResult, IdkError> =
        kv.put(namespace, key(result.walletUnitId, result.identifier, result.kind), result, Duration.INFINITE).map { result }

    override suspend fun latest(
        walletUnitId: String,
        identifier: String,
        kind: WalletIdentityCheckKind,
    ): IdkResult<WalletIdentityCheckResult?, IdkError> = kv.get(namespace, key(walletUnitId, identifier, kind))

    override suspend fun listForParty(
        walletUnitId: String,
        partyId: String,
    ): IdkResult<List<WalletIdentityCheckResult>, IdkError> {
        val listing = kv as? KvStoreListing ?: return Err(IdkError.INVALID_STATE(message = "wallet_identity_check_listing_unavailable"))
        val prefix = hex(walletUnitId) + ":"
        val result = mutableListOf<WalletIdentityCheckResult>()
        for (key in listing.listKeys(namespace).getOrElse { return Err(it) }.filter { it.startsWith(prefix) }) {
            kv.get(namespace, key).getOrElse { return Err(it) }?.takeIf { it.partyId == partyId }?.let(result::add)
        }
        return Ok(result)
    }

    private fun key(
        walletUnitId: String,
        identifier: String,
        kind: WalletIdentityCheckKind,
    ): String = hex(walletUnitId) + ":" + kind.name + ":" + hex(identifier)

    private companion object {
        const val NAMESPACE = "wallet-history-identity-checks"
    }
}

internal fun hex(value: String): String = value.encodeToByteArray().encodeToHex()
