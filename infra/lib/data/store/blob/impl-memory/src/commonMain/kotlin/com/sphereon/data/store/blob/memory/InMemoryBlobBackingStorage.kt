/*
 * Copyright 2023-2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.sphereon.data.store.blob.memory

import com.sphereon.data.store.blob.BlobMetadata
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import kotlinx.coroutines.sync.Mutex
import kotlinx.atomicfu.locks.SynchronizedObject
import kotlinx.atomicfu.locks.synchronized
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName
import kotlinx.coroutines.sync.withLock

data class InMemoryBlobPartitionKey(
    val storeId: String,
    val tenantId: String? = null,
)

data class InMemoryStoredBlob(
    val data: ByteArray,
    val metadata: BlobMetadata,
    val createdAtEpochMillis: Long,
    val lastModifiedAtEpochMillis: Long,
    val revision: Long,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) {
            return true
        }
        if (other !is InMemoryStoredBlob) {
            return false
        }
        return data.contentEquals(other.data) && metadata == other.metadata &&
            createdAtEpochMillis == other.createdAtEpochMillis &&
            lastModifiedAtEpochMillis == other.lastModifiedAtEpochMillis &&
            revision == other.revision
    }

    override fun hashCode(): Int {
        var result = data.contentHashCode()
        result = 31 * result + metadata.hashCode()
        result = 31 * result + createdAtEpochMillis.hashCode()
        result = 31 * result + lastModifiedAtEpochMillis.hashCode()
        result = 31 * result + revision.hashCode()
        return result
    }
}

data class InMemoryBlobPartition(
    internal val mutex: Mutex = Mutex(),
    internal val blobs: MutableMap<String, InMemoryStoredBlob> = mutableMapOf(),
    internal val revisions: MutableMap<String, Long> = mutableMapOf(),
)

@OptIn(ExperimentalObjCName::class)
@ObjCName("InMemoryBlobBackingStorage", exact = true)
interface InMemoryBlobBackingStorage {
    fun getPartition(partitionKey: InMemoryBlobPartitionKey): InMemoryBlobPartition

    suspend fun removePartition(partitionKey: InMemoryBlobPartitionKey): Boolean

    suspend fun clearAll()
}

@Inject
@SingleIn(AppScope::class)
@ContributesBinding(AppScope::class)
@OptIn(ExperimentalObjCName::class)
@ObjCName("InMemoryBlobBackingStorageImpl", exact = true)
class InMemoryBlobBackingStorageImpl : InMemoryBlobBackingStorage {
    private val partitionLock = SynchronizedObject()
    private val partitions = mutableMapOf<InMemoryBlobPartitionKey, InMemoryBlobPartition>()

    override fun getPartition(partitionKey: InMemoryBlobPartitionKey): InMemoryBlobPartition = synchronized(partitionLock) {
        partitions.getOrPut(partitionKey) { InMemoryBlobPartition() }
    }

    /** Removes stored blobs but retains the partition object and revision high-water for live store references. */
    override suspend fun removePartition(partitionKey: InMemoryBlobPartitionKey): Boolean {
        val partition = synchronized(partitionLock) { partitions[partitionKey] } ?: return false
        partition.mutex.withLock {
            partition.blobs.clear()
            // Keep per-path revisions so a stale conditional write cannot succeed after removal/recreation.
        }
        return true
    }

    /**
     * Clears each partition present in the registry snapshot, one partition lock at a time.
     * Operations on other partitions may proceed between clears, so this is not a global atomic barrier.
     * Partition identities and revision high-water marks are retained.
     */
    override suspend fun clearAll() {
        val snapshot = synchronized(partitionLock) { partitions.values.toList() }
        for (partition in snapshot) {
            partition.mutex.withLock {
                partition.blobs.clear()
                // Keep high-water revisions for existing store references and future lookups.
            }
        }
    }
}
