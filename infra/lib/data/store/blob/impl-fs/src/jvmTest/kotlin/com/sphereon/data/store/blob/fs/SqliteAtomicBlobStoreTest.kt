/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.fs

import com.sphereon.data.store.blob.BlobByteSource
import com.sphereon.data.store.blob.BlobBatchOperation
import com.sphereon.core.api.Ok
import com.sphereon.data.store.blob.DeleteOptions
import com.sphereon.data.store.blob.BlobInfo
import com.sphereon.data.store.blob.FileSystemAtomicLayoutRef
import com.sphereon.data.store.blob.ListOptions
import com.sphereon.data.store.blob.FileSystemBlobStoreConfig
import com.sphereon.data.store.blob.PutOptions
import kotlinx.coroutines.test.runTest
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class SqliteAtomicBlobStoreTest {
    @Test
    fun legacyAndNewBodiesShareCasAuthorityAndPagedMetadata() = runTest {
        val parent = Files.createTempDirectory("atomic-sqlite-store")
        try {
            val legacy = Files.createDirectory(parent.resolve("legacy")).toRealPath()
            val atomic = Files.createDirectory(parent.resolve("atomic")).toRealPath()
            val original = "protected".encodeToByteArray()
            Files.write(legacy.resolve("old"), original)
            val receipt = FileSystemAtomicLayoutRef(legacy.toString(), atomic.toString(), "migration", "a".repeat(64))
            JvmAtomicBlobDatabase(atomic.resolve("blobs.sqlite").toString()).use { db ->
                db.initialize(AtomicBlobLayout(receipt.legacyRootDir, receipt.atomicRootDir, receipt.migrationId, receipt.manifestSha256), listOf(AtomicBlobSeed("old", 3, null, original.size.toLong(), legacy.resolve("old").toString())))
            }
            assertFailsWith<IllegalArgumentException> {
                FileSystemBlobStoreFactoryImpl().create(FileSystemBlobStoreConfig(rootDir = legacy.toString(), atomicLayout = receipt.copy(manifestSha256 = "b".repeat(64))))
            }
            val store = SqliteAtomicBlobStore(receipt)
            assertContentEquals(original, store.get(BlobInfo(storeId = "test", path = "old")).value.data)
            assertEquals(4L, store.put(BlobInfo(storeId = "test", path = "old"), "new".encodeToByteArray(), PutOptions(expectedRevision = 3)).value.revision)
            assertTrue(store.put(BlobInfo(storeId = "test", path = "old"), byteArrayOf(1), PutOptions(expectedRevision = 3)).isErr)
            assertTrue(store.put(BlobInfo(storeId = "test", path = "other"), byteArrayOf(1)).isOk)
            val duplicate = store.put(BlobInfo(storeId = "test", path = "other"), byteArrayOf(2), PutOptions.NO_OVERWRITE)
            assertTrue(duplicate.isErr)
            assertEquals("BLOB_ALREADY_EXISTS", duplicate.error.code)
            val first = store.list(BlobInfo(storeId = "test"), ListOptions(recursive = true, maxResults = 1)).value
            val second = store.list(BlobInfo(storeId = "test"), ListOptions(recursive = true, maxResults = 1, pageToken = first.nextPageToken)).value
            assertEquals(listOf("old", "other"), (first.descriptors + second.descriptors).map { it.path })
            assertTrue(store.delete(BlobInfo(storeId = "test", path = "old")).value)
            assertTrue(store.get(BlobInfo(storeId = "test", path = "old")).isErr)
            assertContentEquals(original, Files.readAllBytes(legacy.resolve("old")))
            assertTrue(store.get(BlobInfo(storeId = "test", path = "../outside")).isErr)
        } finally { Files.walk(parent).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } } }
    }
    @Test
    fun batchRollsBackEarlierMutationWhenReservationConflicts() = runTest {
        val parent = Files.createTempDirectory("atomic-batch")
        try {
            val legacy = Files.createDirectory(parent.resolve("legacy")).toRealPath()
            val atomic = Files.createDirectory(parent.resolve("atomic")).toRealPath()
            val receipt = FileSystemAtomicLayoutRef(legacy.toString(), atomic.toString(), "batch", "a".repeat(64))
            JvmAtomicBlobDatabase(atomic.resolve("blobs.sqlite").toString()).use { it.initialize(AtomicBlobLayout(receipt.legacyRootDir, receipt.atomicRootDir, receipt.migrationId, receipt.manifestSha256), emptyList()) }
            val store = SqliteAtomicBlobStore(receipt)
            store.put(BlobInfo(storeId = "test", path = "reservation"), byteArrayOf(9))
            val result = store.atomicBatch(listOf(
                BlobBatchOperation.Put(BlobInfo(storeId = "test", path = "design"), byteArrayOf(1), PutOptions.NO_OVERWRITE),
                BlobBatchOperation.Put(BlobInfo(storeId = "test", path = "reservation"), byteArrayOf(2), PutOptions.NO_OVERWRITE),
            ))
            assertTrue(result.isErr)
            assertEquals("BLOB_ALREADY_EXISTS", result.error.code)
            assertTrue(store.get(BlobInfo(storeId = "test", path = "design")).isErr)
            assertContentEquals(byteArrayOf(9), store.get(BlobInfo(storeId = "test", path = "reservation")).value.data)
            val revision = store.stat(BlobInfo(storeId = "test", path = "reservation")).value.revision!!
            val invalidDelete = store.atomicBatch(listOf(
                BlobBatchOperation.Put(BlobInfo(storeId = "test", path = "design"), byteArrayOf(3), PutOptions.NO_OVERWRITE),
                BlobBatchOperation.Delete(BlobInfo(storeId = "test", path = "reservation"), DeleteOptions(expectedRevision = revision + 1)),
            ))
            assertTrue(invalidDelete.isErr)
            assertEquals("BLOB_PRECONDITION_FAILED", invalidDelete.error.code)
            assertTrue(store.get(BlobInfo(storeId = "test", path = "design")).isErr)
            assertTrue(store.atomicBatch(listOf(
                BlobBatchOperation.Put(BlobInfo(storeId = "test", path = "design"), byteArrayOf(3), PutOptions.NO_OVERWRITE),
                BlobBatchOperation.Delete(BlobInfo(storeId = "test", path = "reservation"), DeleteOptions(expectedRevision = revision)),
            )).isOk)
            assertTrue(store.get(BlobInfo(storeId = "test", path = "reservation")).isErr)
            assertContentEquals(byteArrayOf(3), store.get(BlobInfo(storeId = "test", path = "design")).value.data)
        } finally { Files.walk(parent).use { it.sorted(Comparator.reverseOrder()).forEach { path -> Files.delete(path) } } }
    }

    @Test
    fun streamRejectsChangedRevisionAndPreservesCommittedTimestamps() = runTest {
        val parent = Files.createTempDirectory("atomic-stream-revision")
        try {
            val legacy = Files.createDirectory(parent.resolve("legacy")).toRealPath()
            val atomic = Files.createDirectory(parent.resolve("atomic")).toRealPath()
            val receipt = FileSystemAtomicLayoutRef(legacy.toString(), atomic.toString(), "stream", "a".repeat(64))
            JvmAtomicBlobDatabase(atomic.resolve("blobs.sqlite").toString()).use { it.initialize(AtomicBlobLayout(receipt.legacyRootDir, receipt.atomicRootDir, receipt.migrationId, receipt.manifestSha256), emptyList()) }
            val store = SqliteAtomicBlobStore(receipt)
            val target = BlobInfo(storeId = "test", path = "record")
            val first = store.put(target, byteArrayOf(1, 2, 3)).value
            assertTrue(first.createdAt != null && first.lastModified != null)
            val stream = store.openRead(target).value.source
            assertContentEquals(byteArrayOf(1), stream.read(1).value)
            val second = store.put(target, byteArrayOf(4), PutOptions(expectedRevision = first.revision)).value
            assertEquals(first.createdAt, second.createdAt)
            assertTrue(second.lastModified != null)
            assertTrue(stream.read(1).isErr)
            stream.close()
        } finally { Files.walk(parent).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } } }
    }

    @Test
    fun streamExceedingAdvertisedLimitIsClosedAndNotPublished() = runTest {
        val parent = Files.createTempDirectory("atomic-stream-limit")
        try {
            val legacy = Files.createDirectory(parent.resolve("legacy")).toRealPath()
            val atomic = Files.createDirectory(parent.resolve("atomic")).toRealPath()
            val receipt = FileSystemAtomicLayoutRef(legacy.toString(), atomic.toString(), "limit", "a".repeat(64))
            JvmAtomicBlobDatabase(atomic.resolve("blobs.sqlite").toString()).use { it.initialize(AtomicBlobLayout(receipt.legacyRootDir, receipt.atomicRootDir, receipt.migrationId, receipt.manifestSha256), emptyList()) }
            val store = SqliteAtomicBlobStore(receipt)
            assertEquals(64L * 1024 * 1024, store.capabilities.maxBlobSizeBytes)
            val source = object : BlobByteSource {
                var chunks = 0
                var closed = false
                override suspend fun read(maxBytes: Int): com.sphereon.core.api.IdkResult<ByteArray?, com.sphereon.core.api.error.IdkError> = Ok(if (chunks++ < 1025) ByteArray(64 * 1024) else null)
                override suspend fun close() { closed = true }
            }
            assertTrue(store.putStream(BlobInfo(storeId = "test", path = "too-large"), source).isErr)
            assertTrue(source.closed)
            assertTrue(store.get(BlobInfo(storeId = "test", path = "too-large")).isErr)
            assertTrue(store.put(BlobInfo(storeId = "test", path = "too-large-array"), ByteArray(64 * 1024 * 1024 + 1)).isErr)
            assertTrue(store.get(BlobInfo(storeId = "test", path = "too-large-array")).isErr)
        } finally { Files.walk(parent).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } } }
    }

}
