/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.fs

import kotlinx.coroutines.test.runTest
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class SqliteFileSystemAtomicMigrationTest {
    @Test
    fun orphanBlobSidecarIsPreservedWithoutCreatingDatabase() = runTest {
        val parent = Files.createTempDirectory("sqlite-orphan")
        try {
            val legacy = Files.createDirectory(parent.resolve("legacy"))
            val target = Files.createDirectory(parent.resolve("target"))
            val sidecar = target.resolve("blobs.sqlite-journal")
            Files.writeString(sidecar, "foreign journal")
            assertTrue(SqliteFileSystemAtomicMigration().prepare(legacy.toString(), target.toString(), "migration-a").isErr)
            assertTrue(Files.notExists(target.resolve("blobs.sqlite")))
            assertEquals("foreign journal", Files.readString(sidecar))
        } finally { Files.walk(parent).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } } }
    }

    @Test
    fun unknownExistingDatabaseIsNotOverwritten() = runTest {
        val parent = Files.createTempDirectory("sqlite-unknown")
        try {
            val legacy = Files.createDirectory(parent.resolve("legacy"))
            val target = Files.createDirectory(parent.resolve("target"))
            val unknown = "not a sqlite database".encodeToByteArray()
            Files.write(target.resolve("blobs.sqlite"), unknown)
            assertTrue(SqliteFileSystemAtomicMigration().prepare(legacy.toString(), target.toString(), "migration-a").isErr)
            assertContentEquals(unknown, Files.readAllBytes(target.resolve("blobs.sqlite")))
        } finally { Files.walk(parent).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } } }
    }

    @Test
    fun emptyCandidateRequiresOwnerPendingCallbackToResume() = runTest {
        val parent = Files.createTempDirectory("sqlite-pending")
        try {
            val legacy = Files.createDirectory(parent.resolve("legacy"))
            val target = Files.createDirectory(parent.resolve("target"))
            Files.createFile(target.resolve("blobs.sqlite"))
            val migration = SqliteFileSystemAtomicMigration()
            assertTrue(migration.prepare(legacy.toString(), target.toString(), "migration-a").isErr)
            assertTrue(migration.prepareForPendingOwner(legacy.toString(), target.toString(), "migration-a", verifyPendingOwner = { false }).isErr)
            assertTrue(migration.prepareForPendingOwner(legacy.toString(), target.toString(), "migration-a", verifyPendingOwner = { true }).isOk)
        } finally { Files.walk(parent).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } } }
    }

    @Test
    fun importsLegacyMetadataWithoutChangingProtectedPayloadAndResumesSameIdentity() = runTest {
        val parent = Files.createTempDirectory("sqlite-legacy")
        try {
            val legacy = Files.createDirectory(parent.resolve("legacy"))
            val body = "protected original".encodeToByteArray()
            Files.write(legacy.resolve("record"), body)
            Files.writeString(legacy.resolve("record.meta.json"), """{"revision":4,"contentType":"application/octet-stream"}""")
            val target = parent.resolve("atomic")
            val migration = SqliteFileSystemAtomicMigration()
            val first = migration.prepare(legacy.toString(), target.toString(), "migration-a")
            assertTrue(first.isOk)
            val again = migration.prepare(legacy.toString(), target.toString(), "migration-a")
            assertTrue(again.isOk)
            assertEquals(first.value, again.value)
            assertContentEquals(body, Files.readAllBytes(legacy.resolve("record")))
            JvmAtomicBlobDatabase(target.resolve("blobs.sqlite").toString()).use { db ->
                assertEquals(4L, db.stat("record")?.revision)
                assertEquals(legacy.resolve("record").toString(), db.stat("record")?.legacyPath)
                assertEquals(null, db.stat("record")?.body)
            }
            assertTrue(migration.prepare(legacy.toString(), target.toString(), "migration-b").isErr)
        } finally { Files.walk(parent).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } } }
    }
}
