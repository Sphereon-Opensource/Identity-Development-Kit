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

package com.sphereon.data.store.blob.fs

import com.sphereon.data.store.blob.BlobInfo
import com.sphereon.data.store.blob.BlobStore
import com.sphereon.data.store.blob.ByteArrayBlobSource
import com.sphereon.data.store.blob.ListOptions
import com.sphereon.data.store.blob.PutOptions
import com.sphereon.data.store.blob.testing.BlobStoreContract
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import okio.Path.Companion.toPath
import okio.fakefilesystem.FakeFileSystem
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

@OptIn(kotlin.time.ExperimentalTime::class)
class FileSystemBlobStoreTest {
    private lateinit var root: java.nio.file.Path
    private lateinit var receipt: com.sphereon.data.store.blob.FileSystemAtomicLayoutRef
    private lateinit var store: BlobStore

    @BeforeTest
    fun setup() {
        root = Files.createTempDirectory("prepared-blob-suite")
        val legacy = Files.createDirectory(root.resolve("legacy")).toRealPath()
        val atomic = Files.createDirectory(root.resolve("atomic")).toRealPath()
        receipt = com.sphereon.data.store.blob.FileSystemAtomicLayoutRef(legacy.toString(), atomic.toString(), "test", "a".repeat(64))
        JvmAtomicBlobDatabase(atomic.resolve("blobs.sqlite").toString()).use {
            it.initialize(AtomicBlobLayout(receipt.legacyRootDir, receipt.atomicRootDir, receipt.migrationId, receipt.manifestSha256), emptyList())
        }
        store = SqliteAtomicBlobStore(receipt)
    }

    @AfterTest
    fun teardown() {
        Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } }
    }

    private fun info(path: String) = BlobInfo(storeId = "filesystem", path = path)

    @Test
    fun putAndGetRoundtrip() =
        runTest {
            val data = "hello fs".encodeToByteArray()
            val r = info("test/hello.txt").copy(contentType = "text/plain")
            val putResult = store.put(r, data)
            assertTrue(putResult.isOk, "put should succeed")

            val getResult = store.get(r)
            assertTrue(getResult.isOk, "get should succeed")
            assertTrue(data.contentEquals(getResult.value.data))
        }

    @Test
    fun legacyReadAndMutationFencePreserveSeededBytes() = runTest {
        val fs = FakeFileSystem()
        fs.createDirectories("/legacy".toPath())
        fs.write("/legacy/credential".toPath()) { writeUtf8("original") }
        fs.write("/legacy/credential.meta.json".toPath()) { writeUtf8("{\"contentType\":\"text/plain\",\"revision\":1}") }
        // An atomic migration owns this root once it has claimed it.
        fs.write("/legacy$LEGACY_MIGRATION_CLAIM_SUFFIX".toPath()) { writeUtf8("v1\nmigration-1\n/atomic\n") }
        val legacy = FileSystemBlobStore("/legacy", fileSystem = fs)
        val target = info("credential")
        assertEquals("original", legacy.get(target).value.data.decodeToString())
        assertEquals("text/plain", legacy.stat(target).value.contentType)
        val refused = legacy.put(target, byteArrayOf(1))
        assertTrue(refused.isErr)
        assertEquals("BLOB_UNSUPPORTED", refused.error.code)
        assertTrue(legacy.putStream(info("other"), ByteArrayBlobSource(byteArrayOf(1))).isErr)
        assertTrue(legacy.delete(target).isErr)
        assertTrue(legacy.copy(target, info("copy")).isErr)
        assertTrue(legacy.move(target, info("moved")).isErr)
        assertTrue(legacy.deletePrefix(info("credential")).isErr)
        assertEquals("original", fs.read("/legacy/credential".toPath()) { readUtf8() })
        assertEquals(listOf("credential", "credential.meta.json"), fs.list("/legacy".toPath()).map { it.name }.sorted())
        assertFalse(legacy.capabilities.supportsConditionalWrites)
        fs.checkNoOpenFiles()
    }

    @Test
    fun unclaimedLegacyRootStaysWritableAndReservesClaimNames() = runTest {
        val fs = FakeFileSystem()
        fs.createDirectories("/legacy".toPath())
        val legacy = FileSystemBlobStore("/legacy", fileSystem = fs)
        val target = info("nested/credential")
        assertTrue(legacy.put(target.copy(contentType = "text/plain"), "value".encodeToByteArray()).isOk)
        assertEquals("value", legacy.get(target).value.data.decodeToString())
        assertTrue(legacy.put(info("nested/child$LEGACY_MIGRATION_CLAIM_SUFFIX"), byteArrayOf(1)).isErr)
        fs.write("/legacy/nested/peer$LEGACY_MIGRATION_CLAIM_SUFFIX".toPath()) { writeUtf8("v1\npeer\n/peer-atomic\n") }
        val listed = legacy.list(info(""), ListOptions(recursive = true)).value.descriptors.map { it.path }
        assertEquals(listOf("nested/credential"), listed)
        assertTrue(legacy.delete(target).value)
        fs.checkNoOpenFiles()
    }

    @Test
    fun explicitMigrationRetainsOriginalPayloadAndIsIdempotent() = runTest {
        val root = Files.createTempDirectory("fs-blob-prepare-")
        try {
            val legacy = Files.createDirectory(root.resolve("legacy"))
            val target = root.resolve("atomic")
            val original = "protected signed bytes".encodeToByteArray()
            Files.write(legacy.resolve("record"), original)
            Files.writeString(legacy.resolve("record.meta.json"), """{"contentType":"application/octet-stream","revision":4}""")
            val migration = SqliteFileSystemAtomicMigration()
            val first = migration.prepare(legacy.toString(), target.toString(), "migration-1")
            assertTrue(first.isOk)
            assertTrue(original.contentEquals(Files.readAllBytes(legacy.resolve("record"))))
            assertEquals(64, first.value.manifestSha256.length)
            val restarted = SqliteFileSystemAtomicMigration().prepare(legacy.toString(), target.toString(), "migration-1")
            assertTrue(restarted.isOk)
            assertEquals(first.value, restarted.value)
            assertTrue(migration.verify(first.value).isOk)
            val migrated = SqliteAtomicBlobStore(first.value).stat(info("record")).value
            assertEquals(Files.getLastModifiedTime(legacy.resolve("record")).toMillis(), migrated.lastModified?.toEpochMilliseconds())
            val wrongDigest = if (first.value.manifestSha256 == "0".repeat(64)) "1".repeat(64) else "0".repeat(64)
            assertTrue(migration.verify(first.value.copy(manifestSha256 = wrongDigest)).isErr)
        } finally {
            Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } }
        }
    }

    @Test
    fun explicitMigrationRejectsOccupiedTargetWithoutTouchingSource() = runTest {
        val root = Files.createTempDirectory("fs-blob-collision-")
        try {
            val legacy = Files.createDirectory(root.resolve("legacy"))
            val target = Files.createDirectory(root.resolve("atomic"))
            Files.writeString(legacy.resolve("record"), "source")
            Files.writeString(legacy.resolve("record.meta.json"), """{"revision":1}""")
            Files.writeString(target.resolve("existing"), "do not replace")
            val result = SqliteFileSystemAtomicMigration().prepare(legacy.toString(), target.toString(), "migration-1")
            assertTrue(result.isErr)
            assertEquals("source", Files.readString(legacy.resolve("record")))
            assertEquals("do not replace", Files.readString(target.resolve("existing")))
        } finally {
            Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } }
        }
    }

    @Test
    fun explicitMigrationRejectsMalformedLegacyMetadata() = runTest {
        val root = Files.createTempDirectory("fs-blob-bad-meta-")
        try {
            val legacy = Files.createDirectory(root.resolve("legacy"))
            Files.writeString(legacy.resolve("record"), "source")
            Files.writeString(legacy.resolve("record.meta.json"), "invalid metadata")
            val result = SqliteFileSystemAtomicMigration().prepare(legacy.toString(), root.resolve("atomic").toString(), "migration-1")
            assertTrue(result.isErr)
            assertEquals("source", Files.readString(legacy.resolve("record")))
        } finally {
            Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } }
        }
    }

    @Test
    fun legacyRawPayloadCanUpgradeToAtomicRevisionWithoutChangingLogicalBytes() = runTest {
        val root = Files.createTempDirectory("fs-blob-legacy-")
        try {
            val legacy = Files.createDirectory(root.resolve("legacy-dir"))
            val original = "arbitrary legacy payload".encodeToByteArray()
            Files.write(legacy.resolve("legacy"), original)
            Files.writeString(legacy.resolve("legacy.meta.json"), """{"contentType":"text/plain","revision":1}""")
            val receipt = SqliteFileSystemAtomicMigration().prepare(legacy.toString(), root.resolve("atomic").toString(), "migration-1").value
            val persistent = SqliteAtomicBlobStore(receipt)
            val target = info("legacy")
            val before = persistent.get(target)
            assertTrue(before.isOk)
            assertTrue(original.contentEquals(before.value.data))
            val upgraded = persistent.put(target, "replacement".encodeToByteArray(), PutOptions(expectedRevision = 1))
            assertTrue(upgraded.isOk)
            assertEquals(2L, upgraded.value.revision)
            assertEquals("replacement", persistent.get(target).value.data.decodeToString())
            assertTrue(original.contentEquals(Files.readAllBytes(legacy.resolve("legacy"))))
            assertTrue(persistent.put(target, "stale".encodeToByteArray(), PutOptions(expectedRevision = 1)).isErr)
        } finally {
            Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } }
        }
    }

    @Test
    fun pathsCannotEscapeTheConfiguredRoot() = runTest {
        for (path in listOf("../outside", "a/../../outside", "/outside", "C:/outside", "a\\..\\outside")) {
            assertTrue(store.put(info(path), byteArrayOf(1)).isErr, path)
            assertTrue(store.get(info(path)).isErr, path)
            assertTrue(store.list(info(""), ListOptions(prefix = path, recursive = true)).isErr, path)
        }
    }

    @Test
    fun pathsCannotTraverseAnExistingSymlink() = runTest {
        val fakeFs = FakeFileSystem().apply { allowSymlinks = true }
        fakeFs.createDirectories("/blob-test".toPath())
        fakeFs.createDirectories("/outside".toPath())
        fakeFs.createSymlink("/blob-test/link".toPath(), "/outside".toPath())
        val legacy = FileSystemBlobStore("/blob-test", fileSystem = fakeFs)
        assertTrue(legacy.get(info("link/escaped")).isErr)
        assertTrue(legacy.put(info("link/escaped"), byteArrayOf(1)).isErr)
        assertFalse(fakeFs.exists("/outside/escaped".toPath()))
        fakeFs.checkNoOpenFiles()
    }

    @Test
    fun recursiveListingReturnsEveryPathAcrossStablePages() = runTest {
        repeat(1001) { index -> assertTrue(store.put(info("credentials/$index/record"), byteArrayOf(1)).isOk) }
        val paths = mutableListOf<String>()
        var token: String? = null
        do {
            val page = store.list(info("credentials"), ListOptions(prefix = "credentials/", recursive = true, maxResults = 100, pageToken = token))
            assertTrue(page.isOk)
            paths.addAll(page.value.descriptors.map { it.path })
            token = page.value.nextPageToken
        } while (token != null)
        assertEquals(1001, paths.size)
        assertEquals(1001, paths.toSet().size)
        assertEquals(paths.sorted(), paths)
    }

    @Test
    fun preparedCapabilitiesAdvertiseSupportedOperations() = runTest {
        assertTrue(store.capabilities.supportsRevisions)
        assertTrue(store.capabilities.supportsConditionalWrites)
        assertTrue(store.capabilities.supportsAtomicBatch)
        assertTrue(store.capabilities.supportsStreamingRead)
        assertTrue(store.capabilities.supportsStreamingWrite)
        assertTrue(store.capabilities.supportsRangeReads)
        assertTrue(store.capabilities.supportsCopy)
        assertTrue(store.capabilities.supportsMove)
        assertTrue(store.capabilities.supportsBulkDelete)
        assertFalse(store.capabilities.supportsMetadata)
    }

    @Test
    fun streamWriteAndBoundedReadRoundtrip() = runTest {
        val target = info("stream/large.bin")
        val data = ByteArray(300_000) { (it % 251).toByte() }
        assertTrue(store.putStream(target, ByteArrayBlobSource(data)).isOk)
        val stream = store.openReadRange(target, com.sphereon.data.store.blob.BlobReadRange(100, 220_000)).value.source
        val chunks = mutableListOf<ByteArray>()
        try { while (true) { val chunk = stream.read(11_000).value ?: break; assertTrue(chunk.size <= 11_000); chunks += chunk } }
        finally { stream.close() }
        assertTrue(chunks.size > 1)
        val result = chunks.fold(ByteArray(0)) { a, b -> a + b }
        assertTrue(result.contentEquals(data.copyOfRange(100, 220_000)))
    }

    @Test
    fun storesOverOneRootShareTheConditionalWriteLock() = runTest {
        val target = info("shared/manifest.json")
        val initial = store.put(target, "rev-1".encodeToByteArray()).value
        val stores = List(8) { SqliteAtomicBlobStore(receipt) }
        val results = withContext(Dispatchers.Default) {
            stores.mapIndexed { index, other -> async { other.put(target, "writer-$index".encodeToByteArray(), PutOptions(expectedRevision = initial.revision)) } }.awaitAll()
        }
        assertEquals(1, results.count { it.isOk })
        assertEquals(2L, store.get(target).value.descriptor.revision)
    }

    @Test
    fun separateStoreInstancesUseOneSqliteRevisionAuthority() = runTest {
        // Independent JVM process CAS, rollback and reservation tests live in JvmAtomicBlobProcessTest.
        val a = SqliteAtomicBlobStore(receipt)
        val b = SqliteAtomicBlobStore(receipt)
        val target = info("shared/manifest.json")
        val revision = a.put(target, byteArrayOf(1)).value.revision
        assertTrue(b.put(target, byteArrayOf(2), PutOptions(expectedRevision = revision)).isOk)
        assertTrue(a.put(target, byteArrayOf(3), PutOptions(expectedRevision = revision)).isErr)
    }

    @Test
    fun conditionalWriteUsesRevisionAndRejectsStaleUpdates() =
        runTest {
            val target = info("conditional.txt")
            val initial = store.put(target, "original".encodeToByteArray()).value

            val result = store.put(target, "changed".encodeToByteArray(), PutOptions(expectedRevision = initial.revision))

            assertTrue(result.isOk)
            assertEquals(2L, result.value.revision)
            val stale = store.put(target, "stale".encodeToByteArray(), PutOptions(expectedRevision = initial.revision))
            assertTrue(stale.isErr)
            assertEquals("BLOB_PRECONDITION_FAILED", stale.error.code)
            assertEquals(
                "changed",
                store
                    .get(target)
                    .value.data
                    .decodeToString(),
            )
        }

    @Test
    fun getNotFoundReturnsError() =
        runTest {
            val result = store.get(info("nonexistent.txt"))
            assertTrue(result.isErr)
        }

    @Test
    fun deleteExistingReturnsTrue() =
        runTest {
            val r = info("delete-me.txt")
            store.put(r, "data".encodeToByteArray())

            val result = store.delete(r)
            assertTrue(result.isOk && result.value)

            val exists = store.exists(r)
            assertTrue(exists.isOk && !exists.value)
        }

    @Test
    fun existsWorks() =
        runTest {
            val r = info("exists.txt")
            store.put(r, "data".encodeToByteArray())

            assertTrue(store.exists(r).let { it.isOk && it.value })
            assertTrue(store.exists(info("nope.txt")).let { it.isOk && !it.value })
        }

    @Test
    fun statReturnsDescriptor() =
        runTest {
            val data = "stat data".encodeToByteArray()
            val r = info("stat.json")
            store.put(r.copy(contentType = "application/json"), data)

            val result = store.stat(r)
            assertTrue(result.isOk)
            assertEquals(data.size.toLong(), result.value.sizeBytes)
            assertEquals("application/json", result.value.contentType)
        }

    @Test
    fun sqliteRecordStoresContentType() = runTest {
        val target = info("content-type.json").copy(contentType = "application/json")
        assertTrue(store.put(target, byteArrayOf(1)).isOk)
        assertEquals("application/json", store.stat(target).value.contentType)
        assertFalse(Files.exists(root.resolve("legacy/content-type.json.meta.json")))
    }

    @Test
    fun deletionTombstonesRecord() = runTest {
        val target = info("deleted.txt")
        assertTrue(store.put(target, byteArrayOf(1)).isOk)
        assertTrue(store.delete(target).value)
        assertTrue(store.get(target).isErr)
        assertFalse(Files.exists(root.resolve("legacy/deleted.txt")))
    }

    @Test
    fun putNoOverwriteFails() =
        runTest {
            val r = info("no-ow.txt")
            store.put(r, "first".encodeToByteArray())

            val result = store.put(r, "second".encodeToByteArray(), options = PutOptions.NO_OVERWRITE)
            assertTrue(result.isErr)
        }

    @Test
    fun copyWorks() = runTest {
        val src = info("copy-src.txt"); val dst = info("copy-dst.txt")
        assertTrue(store.put(src, byteArrayOf(1)).isOk)
        assertTrue(store.put(dst, byteArrayOf(9)).isOk)
        assertTrue(store.copy(src, dst).isOk)
        assertTrue(store.exists(src).value); assertTrue(store.exists(dst).value)
        assertTrue(store.get(dst).value.data.contentEquals(byteArrayOf(1)))
    }

    @Test
    fun moveWorks() = runTest {
        val src = info("move-src.txt"); val dst = info("move-dst.txt")
        assertTrue(store.put(src, byteArrayOf(1)).isOk)
        assertTrue(store.move(src, dst).isOk)
        assertFalse(store.exists(src).value); assertTrue(store.exists(dst).value)
        assertTrue(store.get(dst).value.data.contentEquals(byteArrayOf(1)))
    }

    @Test
    fun autoCreateDirectories() = runTest {
        val target = info("deep/nested/file.txt")
        assertTrue(store.put(target, byteArrayOf(1)).isOk)
        assertTrue(store.get(target).isOk)
        assertFalse(Files.exists(root.resolve("legacy/deep")))
    }

    @Test
    fun putIfAbsentSucceedsForNewBlob() =
        runTest {
            val r = info("put-if-absent-new.txt")
            val result = store.putIfAbsent(r, "data".encodeToByteArray())
            assertTrue(result.isOk, "putIfAbsent should succeed for new blob")

            val getResult = store.get(r)
            assertTrue(getResult.isOk)
            assertEquals("data", getResult.value.data.decodeToString())
        }

    @Test
    fun putIfAbsentFailsForExistingBlob() =
        runTest {
            val r = info("put-if-absent-existing.txt")
            store.put(r, "original".encodeToByteArray())

            val result = store.putIfAbsent(r, "duplicate".encodeToByteArray())
            assertTrue(result.isErr, "putIfAbsent should fail when blob already exists")

            val getResult = store.get(r)
            assertTrue(getResult.isOk)
            assertEquals("original", getResult.value.data.decodeToString())
        }

    @Test
    fun deletePrefixRemovesMatchingFiles() = runTest {
        assertTrue(store.put(info("prefix/a"), byteArrayOf(1)).isOk)
        assertTrue(store.put(info("prefix/b"), byteArrayOf(2)).isOk)
        repeat(260) { assertTrue(store.put(info("prefix-other/$it"), byteArrayOf(3)).isOk) }
        assertEquals(2, store.deletePrefix(info("prefix")).value)
        assertFalse(store.exists(info("prefix/a")).value)
        assertTrue(store.exists(info("prefix-other/0")).value)
    }

    @Test
    fun deletePrefixReturnsZeroForNoMatches() = runTest {
        assertEquals(0, store.deletePrefix(info("missing")).value)
    }

    @Test
    fun listWithEmptyStoreReturnsEmptyList() =
        runTest {
            val result = store.list(BlobInfo(storeId = "test"))
            assertTrue(result.isOk)
            assertTrue(result.value.descriptors.isEmpty())
        }

    @Test
    fun statForNonExistentReturnsError() =
        runTest {
            val result = store.stat(info("does-not-exist.txt"))
            assertTrue(result.isErr, "stat on non-existent blob should return error")
        }

    @Test
    fun copyFromNonExistentReturnsError() =
        runTest {
            val result = store.copy(info("no-source.txt"), info("dst.txt"))
            assertTrue(result.isErr, "copy from non-existent source should return error")
        }

    @Test
    fun moveFromNonExistentReturnsError() =
        runTest {
            val result = store.move(info("no-source.txt"), info("dst.txt"))
            assertTrue(result.isErr, "move from non-existent source should return error")
        }

    @Test
    fun copyPreservesContentType() = runTest {
        val src = info("copy.json").copy(contentType = "application/json")
        assertTrue(store.put(src, byteArrayOf(1)).isOk)
        assertTrue(store.copy(src, info("copy-target.json")).isOk)
        assertEquals("application/json", store.stat(info("copy-target.json")).value.contentType)
    }

    @Test
    fun binaryDataIntegrity() =
        runTest {
            val r = info("binary-test.png")
            // Simulate PNG-like header bytes
            val data =
                byteArrayOf(
                    0x89.toByte(),
                    0x50,
                    0x4E,
                    0x47,
                    0x0D,
                    0x0A,
                    0x1A,
                    0x0A,
                    0x00,
                    0xFF.toByte(),
                    0xFE.toByte(),
                    0x01,
                    0x7F,
                    0x80.toByte(),
                )

            val putResult = store.put(r, data)
            assertTrue(putResult.isOk)

            val getResult = store.get(r)
            assertTrue(getResult.isOk)
            assertTrue(data.contentEquals(getResult.value.data), "binary data should survive roundtrip")
        }

    @Test
    fun nestedDirectoryCreationOnCopy() = runTest {
        val src = info("flat.txt"); val dst = info("deep/nested/copy.txt")
        assertTrue(store.put(src, byteArrayOf(1)).isOk)
        assertTrue(store.copy(src, dst).isOk)
        assertTrue(store.exists(dst).value)
    }

    @Test
    fun putWithoutContentTypePersistsRevision() = runTest {
        val target = info("record")
        assertEquals(1L, store.put(target, byteArrayOf(1)).value.revision)
        assertEquals(1L, store.stat(target).value.revision)
        assertFalse(Files.exists(root.resolve("legacy/record.meta.json")))
    }

    @Test
    fun overwriteExistingBlobChangesContent() =
        runTest {
            val r = info("overwrite-test.txt")
            store.put(r, "first".encodeToByteArray())

            val overwriteResult = store.put(r, "second".encodeToByteArray())
            assertTrue(overwriteResult.isOk)

            val getResult = store.get(r)
            assertTrue(getResult.isOk)
            assertEquals("second", getResult.value.data.decodeToString())
        }

    @Test
    fun emptyByteArrayPutAndGet() =
        runTest {
            val r = info("empty.bin")
            val data = ByteArray(0)

            val putResult = store.put(r, data)
            assertTrue(putResult.isOk)

            val getResult = store.get(r)
            assertTrue(getResult.isOk)
            assertEquals(0, getResult.value.data.size)
        }
}

class FileSystemBlobStoreContractTest : BlobStoreContract() {
    private var root: java.nio.file.Path? = null
    override fun createStore(): BlobStore {
        val directory = Files.createTempDirectory("prepared-blob-contract")
        root = directory
        val legacy = Files.createDirectory(directory.resolve("legacy")).toRealPath()
        val atomic = Files.createDirectory(directory.resolve("atomic")).toRealPath()
        val receipt = com.sphereon.data.store.blob.FileSystemAtomicLayoutRef(legacy.toString(), atomic.toString(), "contract", "a".repeat(64))
        JvmAtomicBlobDatabase(atomic.resolve("blobs.sqlite").toString()).use {
            it.initialize(AtomicBlobLayout(receipt.legacyRootDir, receipt.atomicRootDir, receipt.migrationId, receipt.manifestSha256), emptyList())
        }
        return SqliteAtomicBlobStore(receipt)
    }
    @AfterTest fun cleanupPreparedContract() {
        root?.let { directory -> Files.walk(directory).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } } }
    }
}
