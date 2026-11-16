/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.fs

import com.sphereon.data.store.blob.BlobInfo
import com.sphereon.data.store.blob.FileSystemAtomicPreparation
import com.sphereon.data.store.blob.FileSystemBlobStoreConfig
import com.sphereon.data.store.blob.PutOptions
import kotlinx.coroutines.test.runTest
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * The legacy filesystem layout and its cutover to the SQLite authority: a fresh store starts in the
 * new layout, an existing legacy store keeps working until it is migrated, the migration holds the
 * legacy files read-only, an interrupted migration resumes without losing data, and every write after
 * the cutover lands in the new store.
 */
class LegacyLayoutMigrationTest {
    private fun withParent(name: String, block: suspend (Path) -> Unit) = runTest {
        val parent = Files.createTempDirectory(name).toRealPath()
        try { block(parent) } finally { Files.walk(parent).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } } }
    }

    private fun config(parent: Path, allowCreateEmpty: Boolean = false) =
        FileSystemBlobStoreConfig(
            id = "credentials",
            rootDir = parent.resolve("credentials").toString(),
            atomicPreparation = FileSystemAtomicPreparation(
                targetRootDir = parent.resolve("credentials.atomic").toString(),
                ownerJournalPath = parent.resolve("credentials-layout.sqlite").toString(),
                migrationId = "credentials-v1",
                allowCreateEmpty = allowCreateEmpty,
            ),
        )

    private fun legacyFiles(root: Path): List<String> =
        Files.walk(root).use { paths -> paths.filter(Files::isRegularFile).map { root.relativize(it).toString().replace('\\', '/') }.sorted().toList() }

    @Test
    fun freshInstallUsesTheAtomicStoreFromTheFirstWrite() = withParent("legacy-fresh") { parent ->
        val store = FileSystemBlobStoreFactoryImpl().prepare(config(parent, allowCreateEmpty = true))

        assertIs<SqliteAtomicBlobStore>(store)
        assertTrue(store.put(BlobInfo(storeId = "test", path = "profiles/wu-personal"), "profile".encodeToByteArray()).isOk)
        assertEquals("profile", store.get(BlobInfo(storeId = "test", path = "profiles/wu-personal")).value.data.decodeToString())
        assertEquals(emptyList(), legacyFiles(parent.resolve("credentials")), "a fresh store never writes the legacy layout")
        assertTrue(Files.isRegularFile(parent.resolve("credentials.atomic/blobs.sqlite")))
    }

    @Test
    fun existingLegacyDataMigratesAndLaterWritesGoToTheAtomicStore() = withParent("legacy-migrate") { parent ->
        val legacyRoot = parent.resolve("credentials")
        val unprepared = FileSystemBlobStoreFactoryImpl().create(FileSystemBlobStoreConfig(id = "credentials", rootDir = legacyRoot.toString()))
        assertIs<FileSystemBlobStore>(unprepared)
        assertTrue(unprepared.put(BlobInfo(storeId = "test", path = "units/wu-personal", contentType = "application/json"), "legacy-profile".encodeToByteArray()).isOk,
            "an unclaimed legacy root is writable")
        assertTrue(unprepared.put(BlobInfo(storeId = "test", path = "records/one"), "legacy-record".encodeToByteArray()).isOk)
        val before = legacyFiles(legacyRoot)

        val migrated = FileSystemBlobStoreFactoryImpl().prepare(config(parent))

        assertIs<SqliteAtomicBlobStore>(migrated)
        val profile = migrated.get(BlobInfo(storeId = "test", path = "units/wu-personal")).value
        assertEquals("legacy-profile", profile.data.decodeToString())
        assertEquals("application/json", profile.descriptor.contentType)
        assertEquals("legacy-record", migrated.get(BlobInfo(storeId = "test", path = "records/one")).value.data.decodeToString())

        assertTrue(migrated.put(BlobInfo(storeId = "test", path = "units/wu-personal"), "new-profile".encodeToByteArray(), PutOptions(expectedRevision = profile.descriptor.revision)).isOk)
        assertTrue(migrated.put(BlobInfo(storeId = "test", path = "keys/holder"), "holder-key".encodeToByteArray()).isOk)
        assertTrue(migrated.delete(BlobInfo(storeId = "test", path = "records/one")).value)

        assertEquals(before, legacyFiles(legacyRoot), "writes after the cutover never touch the legacy layout")
        assertEquals("legacy-profile", Files.readString(legacyRoot.resolve("units/wu-personal")))
        val refused = unprepared.put(BlobInfo(storeId = "test", path = "units/wu-personal"), "late-legacy-write".encodeToByteArray())
        assertTrue(refused.isErr, "the migrated legacy root is owned by the migration")
        assertEquals("BLOB_UNSUPPORTED", refused.error.code)
        assertTrue(unprepared.delete(BlobInfo(storeId = "test", path = "records/one")).isErr)
        assertEquals("legacy-record", Files.readString(legacyRoot.resolve("records/one")))

        val reopened = FileSystemBlobStoreFactoryImpl().prepare(config(parent))
        assertEquals("new-profile", reopened.get(BlobInfo(storeId = "test", path = "units/wu-personal")).value.data.decodeToString())
        assertEquals("holder-key", reopened.get(BlobInfo(storeId = "test", path = "keys/holder")).value.data.decodeToString())
        assertTrue(reopened.get(BlobInfo(storeId = "test", path = "records/one")).isErr)
    }

    @Test
    fun interruptedMigrationKeepsTheLegacyLayoutReadOnlyAndResumesWithoutLoss() = withParent("legacy-resume") { parent ->
        val legacyRoot = parent.resolve("credentials")
        val legacy = FileSystemBlobStore(legacyRoot.toString())
        assertTrue(legacy.put(BlobInfo(storeId = "test", path = "records/one", contentType = "text/plain"), "first".encodeToByteArray()).isOk)
        assertTrue(legacy.put(BlobInfo(storeId = "test", path = "records/two"), "second".encodeToByteArray()).isOk)
        // A damaged sidecar stops the first run after it claimed the root and recorded its pending journal.
        val sidecar = legacyRoot.resolve("records/two.meta.json")
        val intactSidecar = Files.readString(sidecar)
        Files.writeString(sidecar, "interrupted")

        assertFailsWith<IllegalStateException> { FileSystemBlobStoreFactoryImpl().prepare(config(parent)) }

        assertTrue(Files.exists(parent.resolve("credentials-layout.sqlite")), "the pending migration is journaled")
        assertTrue(legacy.put(BlobInfo(storeId = "test", path = "records/three"), byteArrayOf(3)).isErr, "the legacy layout is read-only while the migration is pending")
        assertTrue(legacy.delete(BlobInfo(storeId = "test", path = "records/one")).isErr)
        assertEquals("first", legacy.get(BlobInfo(storeId = "test", path = "records/one")).value.data.decodeToString(), "reads keep working during the migration")
        // The run also stopped after reserving its SQLite file and before committing it.
        Files.createDirectories(parent.resolve("credentials.atomic"))
        Files.createFile(parent.resolve("credentials.atomic/blobs.sqlite"))

        Files.writeString(sidecar, intactSidecar)
        val resumed = FileSystemBlobStoreFactoryImpl().prepare(config(parent))

        assertIs<SqliteAtomicBlobStore>(resumed)
        assertEquals("first", resumed.get(BlobInfo(storeId = "test", path = "records/one")).value.data.decodeToString())
        assertEquals("second", resumed.get(BlobInfo(storeId = "test", path = "records/two")).value.data.decodeToString())
        assertTrue(resumed.get(BlobInfo(storeId = "test", path = "records/three")).isErr)
        assertTrue(resumed.put(BlobInfo(storeId = "test", path = "records/three"), byteArrayOf(3)).isOk)
        assertContentEquals(byteArrayOf(3), FileSystemBlobStoreFactoryImpl().prepare(config(parent)).get(BlobInfo(storeId = "test", path = "records/three")).value.data)
        assertFalse(Files.exists(legacyRoot.resolve("records/three")))
    }

    @Test
    fun aRootClaimedByAnotherMigrationIsNotImportedTwice() = withParent("legacy-foreign-claim") { parent ->
        val legacyRoot = Files.createDirectory(parent.resolve("credentials"))
        Files.writeString(parent.resolve("credentials$LEGACY_MIGRATION_CLAIM_SUFFIX"), "v1\nother-migration\n/elsewhere\n")

        assertFailsWith<IllegalStateException> { FileSystemBlobStoreFactoryImpl().prepare(config(parent)) }
        assertFalse(Files.exists(parent.resolve("credentials.atomic/blobs.sqlite")))
        assertEquals(emptyList(), legacyFiles(legacyRoot))
    }
}
