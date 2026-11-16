/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.fs

import com.sphereon.data.store.blob.BlobInfo
import com.sphereon.data.store.blob.FileSystemAtomicPreparation
import com.sphereon.data.store.blob.FileSystemBlobStoreConfig
import com.sphereon.data.store.blob.FileSystemOwnershipReviewRequiredException
import kotlinx.coroutines.test.runTest
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class GenericFileSystemPreparationTest {
    @Test
    fun verifiedFreshReceiptReopensWithoutRecreatingMissingSource() = runTest {
        val parent = Files.createTempDirectory("generic-fs-fresh")
        try {
            val source = parent.resolve("new-source")
            val config = FileSystemBlobStoreConfig(id = "new", rootDir = source.toString(), atomicPreparation = FileSystemAtomicPreparation(
                targetRootDir = parent.resolve("target").toString(), ownerJournalPath = parent.resolve("owner.sqlite").toString(),
                migrationId = "new-v1", allowCreateEmpty = true,
            ))
            val factory = FileSystemBlobStoreFactoryImpl()
            assertTrue(factory.prepare(config).put(BlobInfo(storeId = "test", path = "record"), byteArrayOf(1)).isOk)
            Files.delete(source)
            assertContentEquals(byteArrayOf(1), factory.prepare(config).get(BlobInfo(storeId = "test", path = "record")).value.data)
            assertTrue(!Files.exists(source))
        } finally { Files.walk(parent).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } } }
    }

    @Test
    fun ambiguousLegacySourceRequiresReviewAndInventoryNeverChangesBytes() = runTest {
        val parent = Files.createTempDirectory("generic-fs-review")
        try {
            val ambiguous = Files.createDirectory(parent.resolve("legacy"))
            val original = "unclassified".encodeToByteArray()
            Files.write(ambiguous.resolve("data"), original)
            val config = FileSystemBlobStoreConfig(id = "new", rootDir = parent.resolve("new-source").toString(), atomicPreparation = FileSystemAtomicPreparation(
                targetRootDir = parent.resolve("new-target").toString(), ownerJournalPath = parent.resolve("owner.sqlite").toString(),
                migrationId = "new-v1", allowCreateEmpty = true, legacyReviewPaths = listOf(ambiguous.toString()),
            ))
            val inventory = inspectFileSystemLegacyRoots(listOf(ambiguous.toString())).single()
            assertEquals(1L, inventory.regularFiles)
            val review = assertFailsWith<FileSystemOwnershipReviewRequiredException> { FileSystemBlobStoreFactoryImpl().prepare(config) }
            assertEquals("FILESYSTEM_OWNERSHIP_REVIEW_REQUIRED", review.code)
            assertEquals(listOf(ambiguous.toString()), review.paths)
            assertTrue(!Files.exists(parent.resolve("new-source")))
            assertContentEquals(original, Files.readAllBytes(ambiguous.resolve("data")))
        } finally { Files.walk(parent).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } } }
    }

    @Test
    fun explicitOwnerExcludesNestedStoreAndReopensWritableParent() = runTest {
        val parent = Files.createTempDirectory("generic-fs-owner")
        try {
            val source = Files.createDirectory(parent.resolve("source"))
            val child = Files.createDirectory(source.resolve("child"))
            val protected = "child-owned".encodeToByteArray()
            Files.write(child.resolve("protected"), protected) // no parent-store sidecar
            Files.writeString(source.resolve("old"), "legacy")
            Files.writeString(source.resolve("old.meta.json"), """{"revision":1}""")
            val config = FileSystemBlobStoreConfig(id = "parent", rootDir = source.toString(), atomicPreparation = FileSystemAtomicPreparation(
                targetRootDir = parent.resolve("parent-target").toString(),
                ownerJournalPath = parent.resolve("parent-owner.sqlite").toString(),
                migrationId = "parent-v1", excludedPrefixes = listOf("child"),
            ))
            val factory = FileSystemBlobStoreFactoryImpl()
            val first = factory.prepare(config)
            assertTrue(first.put(BlobInfo(storeId = "test", path = "new"), "new-value".encodeToByteArray()).isOk)
            assertTrue(first.put(BlobInfo(storeId = "test", path = "child/other"), byteArrayOf(1)).isErr)
            val reopened = factory.prepare(config)
            assertEquals("new-value", reopened.get(BlobInfo(storeId = "test", path = "new")).value.data.decodeToString())
            assertContentEquals(protected, Files.readAllBytes(child.resolve("protected")))
            assertEquals("legacy", reopened.get(BlobInfo(storeId = "test", path = "old")).value.data.decodeToString())
        } finally { Files.walk(parent).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } } }
    }
}
