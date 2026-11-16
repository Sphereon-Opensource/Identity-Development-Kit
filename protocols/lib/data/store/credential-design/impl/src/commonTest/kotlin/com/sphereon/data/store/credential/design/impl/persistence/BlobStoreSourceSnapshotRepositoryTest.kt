@file:OptIn(kotlin.uuid.ExperimentalUuidApi::class)

package com.sphereon.data.store.credential.design.impl.persistence

import com.sphereon.data.store.blob.BlobInfo
import com.sphereon.data.store.blob.BlobStoreIdResolver
import com.sphereon.data.store.credential.design.model.DesignSourceType
import com.sphereon.data.store.credential.design.model.SourceSnapshotRecord
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.time.Clock
import kotlin.uuid.Uuid

class BlobStoreSourceSnapshotRepositoryTest {
    @Test
    fun contentReferenceIsReboundToTheConfiguredStoreOnRead() =
        runTest {
            val blobs = BlobCredentialDesignOwnerTest.MemoryBlobService()
            val repository = BlobStoreSourceSnapshotRepository(blobs, testDesignStoreIds)
            val id = Uuid.random()
            val record =
                SourceSnapshotRecord(
                    id = id,
                    tenantId = "tenant",
                    sourceType = DesignSourceType.entries.first(),
                    fetchedAt = Clock.System.now(),
                    contentBlob = BlobInfo(storeId = "elsewhere", path = "vc-designs/tenant/snapshots/$id/content", tenantId = "tenant"),
                )
            repository.create(record)

            val found = assertNotNull(repository.findById("tenant", id))
            assertEquals("test", found.contentBlob.storeId)
            assertEquals(record.contentBlob.path, found.contentBlob.path)
        }

    @Test
    fun recordWrittenWithoutAStoreIdStillDecodes() =
        runTest {
            val blobs = BlobCredentialDesignOwnerTest.MemoryBlobService()
            val id = Uuid.random()
            val record =
                SourceSnapshotRecord(
                    id = id,
                    tenantId = "tenant",
                    sourceType = DesignSourceType.entries.first(),
                    fetchedAt = Clock.System.now(),
                    contentBlob = BlobInfo(storeId = "test", path = "vc-designs/tenant/snapshots/$id/content", tenantId = "tenant"),
                )
            val encoded = BlobStoreJson.encodeToJsonElement(SourceSnapshotRecord.serializer(), record).jsonObject
            val storeless = JsonObject(encoded + ("contentBlob" to JsonObject(encoded.getValue("contentBlob").jsonObject - "storeId")))
            blobs.storeBlob(
                BlobInfo(storeId = "test", path = "vc-designs/_meta/snapshots/_by-id/$id/record.json", tenantId = "tenant"),
                storeless.toString().encodeToByteArray(),
            )

            val found = assertNotNull(BlobStoreSourceSnapshotRepository(blobs, BlobStoreIdResolver { "test" }).findById("tenant", id))
            assertEquals("test", found.contentBlob.storeId)
            assertEquals(record.contentBlob.path, found.contentBlob.path)
        }
}
