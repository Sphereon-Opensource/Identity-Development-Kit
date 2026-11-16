/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.memory

import com.sphereon.data.store.blob.*
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.yield
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class InMemoryAtomicBatchTest {
    @Test
    fun concurrentFactoryPartitionLookupsShareOneReservationLock() = runTest {
        val backing = InMemoryBlobBackingStorageImpl()
        val key = InMemoryBlobPartitionKey(storeId = "test", tenantId = "tenant")
        val partitions = coroutineScope {
            (0 until 64).map { async(Dispatchers.Default) { backing.getPartition(key) } }.awaitAll()
        }
        assertTrue(partitions.all { it === partitions.first() })
        val stores = partitions.map(::InMemoryBlobStore)
        val attempts = coroutineScope {
            stores.mapIndexed { index, store -> async(Dispatchers.Default) {
                store.atomicBatch(listOf(
                    BlobBatchOperation.Put(BlobInfo(storeId = "test", path = "design-$index"), byteArrayOf(index.toByte()), PutOptions.NO_OVERWRITE),
                    BlobBatchOperation.Put(BlobInfo(storeId = "test", path = "reservation"), byteArrayOf(index.toByte()), PutOptions.NO_OVERWRITE),
                ))
            } }.awaitAll()
        }
        assertEquals(1, attempts.count { it.isOk })
        val visible = stores.first()
        assertEquals(1, (0 until stores.size).count { visible.get(BlobInfo(storeId = "test", path = "design-$it")).isOk })
    }

    @Test
    fun removingContentKeepsLivePartitionIdentityAndRevisionHighWater() = runTest {
        val backing = InMemoryBlobBackingStorageImpl()
        val key = InMemoryBlobPartitionKey(storeId = "test", tenantId = "tenant")
        val partition = backing.getPartition(key)
        val oldStore = InMemoryBlobStore(partition)
        val target = BlobInfo(storeId = "test", path = "reservation")
        val first = oldStore.put(target, byteArrayOf(1), PutOptions.NO_OVERWRITE).value

        partition.mutex.lock()
        val removing = async(start = CoroutineStart.UNDISPATCHED) { backing.removePartition(key) }
        try {
            assertFalse(removing.isCompleted)
        } finally {
            partition.mutex.unlock()
        }
        assertTrue(removing.await())
        val afterRemove = InMemoryBlobStore(backing.getPartition(key))
        assertTrue(backing.getPartition(key) === partition)
        assertTrue(afterRemove.put(target, byteArrayOf(2), PutOptions(expectedRevision = first.revision)).isErr)
        val recreated = afterRemove.put(target, byteArrayOf(2), PutOptions.NO_OVERWRITE).value
        assertTrue(recreated.revision!! > first.revision!!)
        assertTrue(oldStore.get(target).value.data.contentEquals(byteArrayOf(2)))
        assertTrue(oldStore.put(target, byteArrayOf(3), PutOptions(expectedRevision = first.revision)).isErr)

        partition.mutex.lock()
        val clearing = async(start = CoroutineStart.UNDISPATCHED) { backing.clearAll() }
        try {
            assertFalse(clearing.isCompleted)
        } finally {
            partition.mutex.unlock()
        }
        clearing.await()
        val afterClear = InMemoryBlobStore(backing.getPartition(key))
        assertTrue(afterRemove.put(target.copy(path = "clear-race"), byteArrayOf(4), PutOptions.NO_OVERWRITE).isOk)
        assertTrue(afterClear.get(BlobInfo(storeId = "test", path = "clear-race")).isOk)
        val beforeClearRevision = afterClear.put(BlobInfo(storeId = "test", path = "clear-revision"), byteArrayOf(5), PutOptions.NO_OVERWRITE).value.revision!!
        backing.clearAll()
        val afterClearRevision = afterClear.put(BlobInfo(storeId = "test", path = "clear-revision"), byteArrayOf(6), PutOptions.NO_OVERWRITE).value.revision!!
        assertTrue(afterClearRevision > beforeClearRevision)
    }

    @Test
    fun mixedNullableAndLiteralDefaultTenantsAreRejectedWithoutWrites() = runTest {
        val store = InMemoryBlobStore(
            InMemoryBlobBackingStorageImpl().getPartition(InMemoryBlobPartitionKey(storeId = "test")),
        )
        val result = store.atomicBatch(
            listOf(
                BlobBatchOperation.Put(BlobInfo(storeId = "test", path = "tenantless"), byteArrayOf(1)),
                BlobBatchOperation.Put(BlobInfo(storeId = "test", path = "default-tenant", tenantId = "default"), byteArrayOf(2)),
            ),
        )

        assertTrue(result.isErr)
        assertTrue(store.get(BlobInfo(storeId = "test", path = "tenantless")).isErr)
        assertTrue(store.get(BlobInfo(storeId = "test", path = "default-tenant", tenantId = "default")).isErr)
    }

    @Test
    fun competingReservationsHaveOneWinnerAndFailedBatchRollsBack() = runTest {
        val partition = InMemoryBlobBackingStorageImpl().getPartition(InMemoryBlobPartitionKey(storeId = "test", tenantId = "tenant"))
        val first = InMemoryBlobStore(partition)
        val second = InMemoryBlobStore(partition)
        val attempts = coroutineScope {
            listOf(first, second).mapIndexed { i, store -> async(Dispatchers.Default) {
                store.atomicBatch(listOf(
                    BlobBatchOperation.Put(BlobInfo(storeId = "test", path = "design-$i"), byteArrayOf(i.toByte()), PutOptions.NO_OVERWRITE),
                    BlobBatchOperation.Put(BlobInfo(storeId = "test", path = "reservation"), byteArrayOf(i.toByte()), PutOptions.NO_OVERWRITE),
                ))
            } }.awaitAll()
        }
        assertEquals(1, attempts.count { it.isOk })
        val winner = attempts.indexOfFirst { it.isOk }
        assertTrue(first.get(BlobInfo(storeId = "test", path = "design-$winner")).isOk)
        assertTrue(first.get(BlobInfo(storeId = "test", path = "design-${1 - winner}")).isErr)
        val before = first.stat(BlobInfo(storeId = "test", path = "reservation")).value
        val rejected = first.atomicBatch(listOf(
            BlobBatchOperation.Put(BlobInfo(storeId = "test", path = "extra"), byteArrayOf(3), PutOptions.NO_OVERWRITE),
            BlobBatchOperation.Delete(BlobInfo(storeId = "test", path = "reservation"), DeleteOptions(expectedRevision = before.revision!! + 1)),
        ))
        assertTrue(rejected.isErr)
        assertTrue(first.get(BlobInfo(storeId = "test", path = "extra")).isErr)
        assertEquals(before.revision, first.stat(BlobInfo(storeId = "test", path = "reservation")).value.revision)
        val unsupported = first.atomicBatch(listOf(BlobBatchOperation.Put(BlobInfo(storeId = "test", path = "unsupported", metadata = mapOf("policy" to "retained")), byteArrayOf(1))))
        assertTrue(unsupported.isErr)
        assertTrue(first.get(BlobInfo(storeId = "test", path = "unsupported")).isErr)
        assertTrue(first.delete(BlobInfo(storeId = "test", path = "reservation")).value)
        val recreated = first.put(BlobInfo(storeId = "test", path = "reservation"), byteArrayOf(4), PutOptions.NO_OVERWRITE).value
        assertTrue(recreated.revision!! > before.revision!!)
        assertTrue(second.atomicBatch(listOf(BlobBatchOperation.Put(BlobInfo(storeId = "test", path = "reservation"), byteArrayOf(5), PutOptions(expectedRevision = before.revision)))).isErr)
        partition.mutex.lock()
        try {
            val cancelled = async { first.atomicBatch(listOf(BlobBatchOperation.Put(BlobInfo(storeId = "test", path = "cancelled"), byteArrayOf(1)))) }
            yield()
            cancelled.cancelAndJoin()
        } finally { partition.mutex.unlock() }
        assertTrue(first.get(BlobInfo(storeId = "test", path = "cancelled")).isErr)
    }
}
