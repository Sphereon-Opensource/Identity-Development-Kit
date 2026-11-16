/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.fs

import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class JvmAtomicBlobDatabaseTest {
    @Test
    fun legacySeedImportIsAtomicAndIdentityBoundWithoutOpeningBody() {
        val directory = Files.createTempDirectory("atomic-blob-seed")
        try {
            val path = directory.resolve("blobs.db").toString()
            val layout = AtomicBlobLayout("legacy", "atomic", "migration", "a".repeat(64))
            val seed = AtomicBlobSeed("record", 7, "application/octet-stream", 42, "legacy/protected", 1234L, 2345L)
            JvmAtomicBlobDatabase(path).use { db ->
                assertFailsWith<Exception> { db.initialize(layout, listOf(seed, seed)) }
                assertFailsWith<IllegalArgumentException> { db.verify(layout) }
                db.initialize(layout, listOf(seed))
                assertEquals(7L, db.stat("record")?.revision)
                assertEquals("legacy/protected", db.stat("record")?.legacyPath)
                assertEquals(1234L, db.stat("record")?.createdAtMillis)
                assertEquals(2345L, db.stat("record")?.modifiedAtMillis)
                db.initialize(layout, listOf(seed))
                assertFailsWith<IllegalArgumentException> { db.initialize(layout.copy(migrationId = "other"), listOf(seed)) }
            }
        } finally { Files.walk(directory).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } } }
    }

    @Test
    fun failedOpenClosesDatabaseHandlesBeforeRetry() {
        val directory = Files.createTempDirectory("atomic-blob-bad-open")
        try {
            val path = directory.resolve("bad.db")
            Files.writeString(path, "invalid database")
            repeat(3) { assertFailsWith<Exception> { JvmAtomicBlobDatabase(path.toString()) } }
            Files.delete(path)
            JvmAtomicBlobDatabase(path.toString()).use { db ->
                db.initialize(AtomicBlobLayout("legacy", "atomic", "migration", "a".repeat(64)), emptyList())
            }
        } finally { Files.walk(directory).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } } }
    }

    @Test
    fun simultaneousFirstOpensInitializeOnlyOnce() {
        val directory = Files.createTempDirectory("atomic-blob-init")
        val executor = Executors.newFixedThreadPool(2)
        try {
            val path = directory.resolve("new.db").toString()
            val start = CountDownLatch(1)
            val opens = List(2) { executor.submit<Boolean> {
                start.await()
                JvmAtomicBlobDatabase(path).use { db -> db.initialize(AtomicBlobLayout("legacy", "atomic", "migration", "a".repeat(64)), emptyList()); true }
            } }
            start.countDown()
            assertTrue(opens.all { it.get() })
        } finally {
            executor.shutdown()
            Files.walk(directory).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } }
        }
    }

    @Test
    fun independentConnectionsUseSqlConditionalUpdateAndRetainValueAfterReopen() {
        val directory = Files.createTempDirectory("atomic-blob-sqlite")
        try {
            val path = directory.resolve("blobs.db").toString()
            JvmAtomicBlobDatabase(path).use { first ->
                assertEquals("delete" to 3, first.durabilityMode())
                first.initialize(AtomicBlobLayout("legacy", "atomic", "migration", "a".repeat(64)), emptyList())
                assertTrue(first.put("credentials/one", "first".encodeToByteArray(), null, null))
                JvmAtomicBlobDatabase(path).use { second ->
                    val start = CountDownLatch(1)
                    val executor = Executors.newFixedThreadPool(2)
                    try {
                        val updates = listOf(first, second).mapIndexed { index, database ->
                            executor.submit<Boolean> { start.await(); database.put("credentials/one", "writer-$index".encodeToByteArray(), null, 1) }
                        }
                        start.countDown()
                        assertEquals(1, updates.count { it.get() })
                    } finally { executor.shutdown() }
                }
            }
            JvmAtomicBlobDatabase(path).use { reopened ->
                val row = requireNotNull(reopened.get("credentials/one"))
                assertEquals(2L, row.revision)
                assertTrue(row.body!!.decodeToString() in setOf("writer-0", "writer-1"))
                assertEquals(listOf("credentials/one"), reopened.list("credentials/", 10).map { it.path })
                assertTrue(reopened.delete(row.path, row.revision))
                assertEquals(emptyList(), reopened.list("", 10))
                assertTrue(reopened.put(row.path, "restored".encodeToByteArray(), null, 3))
                assertContentEquals("restored".encodeToByteArray(), reopened.get(row.path)?.body)
            }
        } finally { Files.walk(directory).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } } }
    }
    @Test
    fun independentConnectionsCommitOnlyOneCompetingReservationBatch() {
        val directory = Files.createTempDirectory("atomic-reservation")
        val executor = Executors.newFixedThreadPool(2)
        try {
            val path = directory.resolve("blobs.db").toString()
            JvmAtomicBlobDatabase(path).use { it.initialize(AtomicBlobLayout("legacy", "atomic", "migration", "a".repeat(64)), emptyList()) }
            val start = CountDownLatch(1)
            val writes = (0..1).map { index -> executor.submit<Boolean> {
                JvmAtomicBlobDatabase(path).use { db ->
                    start.await()
                    try {
                        db.batch {
                            check(put("design-$index", byteArrayOf(index.toByte()), null, null))
                            check(put("reservation", byteArrayOf(index.toByte()), null, null))
                        }
                        true
                    } catch (_: IllegalStateException) { false }
                }
            } }
            start.countDown()
            assertEquals(1, writes.count { it.get() })
            JvmAtomicBlobDatabase(path).use { reopened ->
                assertEquals(1, (0..1).count { reopened.get("design-$it") != null })
                assertTrue(reopened.get("reservation") != null)
            }
        } finally {
            executor.shutdown()
            Files.walk(directory).use { it.sorted(Comparator.reverseOrder()).forEach { path -> Files.delete(path) } }
        }
    }

    @Test
    fun versionOneUpgradeRequiresMatchingOwnerAndPreservesUnknownTimestamps() {
        val directory = Files.createTempDirectory("atomic-schema-upgrade")
        try {
            val path = directory.resolve("blobs.db").toString()
            val layout = AtomicBlobLayout("legacy", "atomic", "migration", "a".repeat(64))
            java.sql.DriverManager.getConnection("jdbc:sqlite:$path").use { db ->
                db.createStatement().use { sql ->
                    sql.execute(AtomicBlobSql.CREATE_BLOB.replace("created_at_ms INTEGER, modified_at_ms INTEGER, ", ""))
                    sql.execute(AtomicBlobSql.CREATE_LAYOUT)
                    sql.execute("INSERT INTO filesystem_layout VALUES(1,1,'legacy','atomic','migration','${"a".repeat(64)}','[]')")
                    sql.execute("INSERT INTO filesystem_blob(path,revision,size_bytes,body,tombstone) VALUES('record',1,1,x'01',0)")
                    sql.execute("PRAGMA user_version=1")
                }
            }
            JvmAtomicBlobDatabase(path).use { db ->
                assertFailsWith<IllegalArgumentException> { db.verify(layout.copy(migrationId = "wrong")) }
                db.verify(layout)
                val record = requireNotNull(db.stat("record"))
                assertEquals(null, record.createdAtMillis)
                assertEquals(null, record.modifiedAtMillis)
                assertTrue(db.put("record", byteArrayOf(2), null, 1))
                assertTrue(db.stat("record")!!.modifiedAtMillis != null)
            }
        } finally { Files.walk(directory).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } } }
    }

}
