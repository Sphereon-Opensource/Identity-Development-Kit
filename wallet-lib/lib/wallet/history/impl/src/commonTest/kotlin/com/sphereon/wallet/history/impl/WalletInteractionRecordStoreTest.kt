/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history.impl

import com.sphereon.core.api.encodeToHex
import com.sphereon.data.store.kv.KotlinxSerializationJsonKvCodec
import com.sphereon.data.store.kv.KvNamespace
import com.sphereon.data.store.kv.KvStoreListing
import com.sphereon.data.store.kv.KvStoreVersioning
import com.sphereon.data.store.kv.memory.InMemoryKvBackingStorageImpl
import com.sphereon.wallet.history.WalletInteractionRecord
import com.sphereon.wallet.history.WalletInteractionRecordKind
import com.sphereon.wallet.history.WalletInteractionRecordQuery
import com.sphereon.wallet.history.WalletInteractionRecordStore
import com.sphereon.wallet.history.WalletRecordChainProblemKind
import com.sphereon.wallet.history.WalletRecordCounterparty
import com.sphereon.wallet.history.WalletRecordCredential
import com.sphereon.wallet.history.WalletRecordCredentialInstance
import com.sphereon.wallet.history.WalletRecordOrder
import com.sphereon.wallet.history.WalletRecordOutcome
import com.sphereon.wallet.history.WalletRecordReferences
import com.sphereon.wallet.interaction.WalletCounterpartyRole
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration

class WalletInteractionRecordStoreTest {
    @Test
    fun inMemoryStoreChainsAppendsAndVerifies() = runTest { chainsAppendsAndVerifies(InMemoryWalletInteractionRecordStore(SteppingClock())) }

    @Test
    fun kvStoreChainsAppendsAndVerifies() = runTest { chainsAppendsAndVerifies(KvWalletInteractionRecordStore(memoryKv(), SteppingClock())) }

    @Test
    fun inMemoryStoreFiltersAndPages() = runTest { filtersAndPages(InMemoryWalletInteractionRecordStore(SteppingClock())) }

    @Test
    fun kvStoreFiltersAndPages() = runTest { filtersAndPages(KvWalletInteractionRecordStore(memoryKv(), SteppingClock())) }

    @Test
    fun appendIsIdempotentOnTheRecordIdAndRefusesOtherContent() =
        runTest {
            val store = KvWalletInteractionRecordStore(memoryKv(), SteppingClock())
            val first = store.append(record("r1", WalletInteractionRecordKind.RECEIVED, 10)).getOrThrow()
            val again = store.append(record("r1", WalletInteractionRecordKind.RECEIVED, 10)).getOrThrow()
            val other = store.append(record("r1", WalletInteractionRecordKind.SHARED, 11))

            assertEquals(first.seal, again.seal)
            assertTrue(other.isErr)
            assertEquals("ALREADY_EXISTS_ERROR", other.error.code)
            assertEquals(1, store.verify(UNIT).getOrThrow().recordCount)
        }

    @Test
    fun concurrentAppendsOnSeparateStoreInstancesShareOneChain() =
        runTest {
            val backing = InMemoryKvBackingStorageImpl()
            val stores = List(4) { KvWalletInteractionRecordStore(memoryKv(backing), SteppingClock()) }
            stores
                .mapIndexed { index, store -> async { store.append(record("r$index", WalletInteractionRecordKind.RECEIVED, 10L + index)).getOrThrow() } }
                .awaitAll()

            val verification = stores.first().verify(UNIT).getOrThrow()
            assertTrue(verification.intact, verification.problems.toString())
            assertEquals(4, verification.recordCount)
            assertEquals(listOf(1L, 2L, 3L, 4L), stores.last().list(WalletInteractionRecordQuery(UNIT, order = WalletRecordOrder.OLDEST_FIRST)).getOrThrow().records.map { it.seal.sequence })
        }

    @Test
    fun verifyDetectsAChangedRecord() =
        runTest {
            val kv = memoryKv()
            val store = KvWalletInteractionRecordStore(kv, SteppingClock())
            store.append(record("r1", WalletInteractionRecordKind.RECEIVED, 10)).getOrThrow()
            store.append(record("r2", WalletInteractionRecordKind.SHARED, 20)).getOrThrow()
            store.append(record("r3", WalletInteractionRecordKind.DECLINED, 30)).getOrThrow()

            // Tamper with the stored second record, as someone editing the database would.
            val namespace =
                KvNamespace("wallet-history-chain-entry", KotlinxSerializationJsonKvCodec(Json { ignoreUnknownKeys = true }, WalletRecordChainEntry.serializer()))
            val key = (kv as KvStoreListing).listKeys(namespace).getOrThrow().sorted()[1]
            val stored = kv.get(namespace, key).getOrThrow()!!
            kv.put(namespace, key, stored.copy(recordJson = stored.recordJson.replace("\"SHARED\"", "\"DECLINED\"")), Duration.INFINITE).getOrThrow()

            val verification = store.verify(UNIT).getOrThrow()
            assertFalse(verification.intact)
            assertEquals(listOf(2L to WalletRecordChainProblemKind.HASH_MISMATCH), verification.problems.map { it.sequence to it.kind })
        }

    @Test
    fun verifyDetectsARemovedTailWithARewoundHead() =
        runTest {
            val kv = memoryKv()
            val commitments = memoryKv()
            val store = KvWalletInteractionRecordStore(kv, SteppingClock(), commitmentKv = commitments)
            store.append(record("r1", WalletInteractionRecordKind.RECEIVED, 10)).getOrThrow()
            store.append(record("r2", WalletInteractionRecordKind.SHARED, 20)).getOrThrow()
            store.append(record("r3", WalletInteractionRecordKind.DECLINED, 30)).getOrThrow()
            assertTrue(store.verify(UNIT).getOrThrow().intact)

            // Remove the last record and point the head back at the second, as someone editing the record database would.
            val codec = KotlinxSerializationJsonKvCodec(Json { ignoreUnknownKeys = true }, WalletRecordChainEntry.serializer())
            val entries = KvNamespace("wallet-history-chain-entry", codec)
            val heads = KvNamespace("wallet-history-chain-head", codec)
            val keys = (kv as KvStoreListing).listKeys(entries).getOrThrow().sorted()
            val second = kv.get(entries, keys[1]).getOrThrow()!!
            kv.delete(entries, keys[2]).getOrThrow()
            val headKey = UNIT.encodeToByteArray().encodeToHex()
            val head = (kv as KvStoreVersioning).getHead(heads, headKey).getOrThrow()!!
            (kv as KvStoreVersioning).append(heads, headKey, head.versionId, second, Duration.INFINITE).getOrThrow()

            val verification = store.verify(UNIT).getOrThrow()
            assertFalse(verification.intact)
            assertEquals(2L, verification.recordCount)
            assertEquals(listOf(3L to WalletRecordChainProblemKind.TRUNCATED), verification.problems.map { it.sequence to it.kind })
        }

    @Test
    fun verifyReportsAMissingCommitment() =
        runTest {
            val commitments = memoryKv()
            val store = KvWalletInteractionRecordStore(memoryKv(), SteppingClock(), commitmentKv = commitments)
            store.append(record("r1", WalletInteractionRecordKind.RECEIVED, 10)).getOrThrow()

            val namespace = KvNamespace("wallet-history-chain-commitment", KotlinxSerializationJsonKvCodec(Json, WalletRecordChainCommitment.serializer()))
            assertTrue((commitments as KvStoreVersioning).deleteVersioned(namespace, UNIT.encodeToByteArray().encodeToHex()).getOrThrow())

            val verification = store.verify(UNIT).getOrThrow()
            assertFalse(verification.intact)
            assertEquals(listOf(WalletRecordChainProblemKind.COMMITMENT_MISSING), verification.problems.map { it.kind })
        }

    private suspend fun chainsAppendsAndVerifies(store: WalletInteractionRecordStore) {
        val first = store.append(record("r1", WalletInteractionRecordKind.RECEIVED, 10)).getOrThrow()
        val second = store.append(record("r2", WalletInteractionRecordKind.SHARED, 20)).getOrThrow()
        store.append(record("other", WalletInteractionRecordKind.RECEIVED, 30, unit = "wallet-unit-b")).getOrThrow()

        assertEquals(1L, first.seal.sequence)
        assertEquals(WalletInteractionRecordStore.GENESIS_HASH, first.seal.previousHash)
        assertEquals(2L, second.seal.sequence)
        assertEquals(first.seal.recordHash, second.seal.previousHash)
        assertEquals(
            WalletRecordChainHasher.hash(2, first.seal.recordHash, WalletRecordChainHasher.canonical(second.record)),
            second.seal.recordHash,
        )
        assertEquals(second, store.get(UNIT, "r2").getOrThrow())
        assertNull(store.get(UNIT, "other").getOrThrow())

        val verification = store.verify(UNIT).getOrThrow()
        assertTrue(verification.intact)
        assertEquals(2, verification.recordCount)
        assertEquals(second.seal.recordHash, verification.headHash)
        assertEquals(1L, store.verify("wallet-unit-b").getOrThrow().headSequence)
    }

    private suspend fun filtersAndPages(store: WalletInteractionRecordStore) {
        store.append(record("r1", WalletInteractionRecordKind.RECEIVED, 10, party = "kw1c", credential = "adl", instance = "adl-1")).getOrThrow()
        store.append(record("r2", WalletInteractionRecordKind.SHARED, 20, party = "bz", credential = "adl", instance = "adl-1")).getOrThrow()
        store.append(record("r3", WalletInteractionRecordKind.SHARED, 30, party = "bz", credential = "emp", instance = "emp-1")).getOrThrow()
        store.append(record("r4", WalletInteractionRecordKind.DECLINED, 40, party = "summa")).getOrThrow()

        assertEquals(listOf("r4", "r3", "r2", "r1"), store.list(WalletInteractionRecordQuery(UNIT)).getOrThrow().records.map { it.record.recordId })
        assertEquals(listOf("r3", "r2"), store.list(WalletInteractionRecordQuery(UNIT, partyId = "bz")).getOrThrow().records.map { it.record.recordId })
        assertEquals(listOf("r2", "r1"), store.list(WalletInteractionRecordQuery(UNIT, credentialRecordId = "adl")).getOrThrow().records.map { it.record.recordId })
        assertEquals(listOf("r2", "r1"), store.list(WalletInteractionRecordQuery(UNIT, instanceId = "adl-1")).getOrThrow().records.map { it.record.recordId })
        assertEquals(
            listOf("r3", "r2"),
            store.list(WalletInteractionRecordQuery(UNIT, kinds = setOf(WalletInteractionRecordKind.SHARED))).getOrThrow().records.map { it.record.recordId },
        )
        assertEquals(
            listOf("r2", "r3"),
            store
                .list(WalletInteractionRecordQuery(UNIT, fromEpochSeconds = 20, toEpochSeconds = 40, order = WalletRecordOrder.OLDEST_FIRST))
                .getOrThrow()
                .records
                .map { it.record.recordId },
        )

        val firstPage = store.list(WalletInteractionRecordQuery(UNIT, limit = 3)).getOrThrow()
        assertEquals(listOf("r4", "r3", "r2"), firstPage.records.map { it.record.recordId })
        assertEquals("2", firstPage.nextCursor)
        val secondPage = store.list(WalletInteractionRecordQuery(UNIT, limit = 3, cursor = firstPage.nextCursor)).getOrThrow()
        assertEquals(listOf("r1"), secondPage.records.map { it.record.recordId })
        assertNull(secondPage.nextCursor)
    }

    private fun record(
        id: String,
        kind: WalletInteractionRecordKind,
        at: Long,
        unit: String = UNIT,
        party: String? = null,
        credential: String? = null,
        instance: String? = null,
    ): WalletInteractionRecord =
        WalletInteractionRecord(
            recordId = id,
            walletUnitId = unit,
            kind = kind,
            occurredAtEpochSeconds = at,
            outcome = if (kind == WalletInteractionRecordKind.DECLINED) WalletRecordOutcome.DECLINED else WalletRecordOutcome.STORED,
            counterparty = party?.let { WalletRecordCounterparty(WalletCounterpartyRole.VERIFIER, "https://$it.example", partyId = it) },
            credentials =
                listOfNotNull(
                    credential?.let { WalletRecordCredential(it, instances = listOfNotNull(instance?.let(::WalletRecordCredentialInstance))) },
                ),
            references = WalletRecordReferences(partyId = party),
        )
}
