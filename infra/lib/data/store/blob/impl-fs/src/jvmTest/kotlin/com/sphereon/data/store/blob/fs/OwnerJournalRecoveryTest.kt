/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.fs

import java.io.File
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class OwnerJournalRecoveryTest {
    @Test
    fun orphanSidecarsPreventFreshJournalCreationWithoutMutation() {
        val root = Files.createTempDirectory("owner-orphan-sidecar")
        try {
            for (suffix in listOf("-journal", "-wal", "-shm")) {
                val db = root.resolve("owner${suffix.replace("-", "")}.sqlite")
                val sidecar = Path.of(db.toString() + suffix)
                Files.writeString(sidecar, "foreign-$suffix")
                assertFailsWith<IllegalArgumentException> { FileSystemOwnerJournal(db.toString(), true).write("owner") }
                assertTrue(Files.notExists(db))
                assertEquals("foreign-$suffix", Files.readString(sidecar))
            }
        } finally { Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } } }
    }

    @Test
    fun walSidecarsAreRejectedWithoutTouchingOwnerDatabase() {
        val root = Files.createTempDirectory("owner-wal-reject")
        try {
            val db = root.resolve("owner.sqlite")
            FileSystemOwnerJournal(db.toString(), true).write("owner")
            val original = Files.readAllBytes(db)
            val wal = Path.of(db.toString() + "-wal")
            Files.writeString(wal, "unsupported")
            assertFailsWith<IllegalArgumentException> { readVerifiedFileSystemOwnerJournal(db.toString()) { it == "owner" } }
            assertContentEquals(original, Files.readAllBytes(db))
            assertEquals("unsupported", Files.readString(wal))
        } finally { Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } } }
    }

    @Test
    fun forgedSuperJournalCannotTouchOutsideSentinel() {
        val root = Files.createTempDirectory("owner-superjournal")
        try {
            val db = root.resolve("owner.sqlite")
            FileSystemOwnerJournal(db.toString(), true).write("owner")
            val original = Files.readAllBytes(db)
            val sentinel = root.resolve("outside-sentinel")
            val sentinelBytes = "do not touch".encodeToByteArray()
            Files.write(sentinel, sentinelBytes)
            val name = sentinel.toString().encodeToByteArray()
            val checksum = name.fold(0) { sum, byte -> sum + (byte.toInt() and 255) }
            val magic = byteArrayOf(0xd9.toByte(), 0xd5.toByte(), 0x05, 0xf9.toByte(), 0x20, 0xa1.toByte(), 0x63, 0xd7.toByte())
            val trailer = ByteBuffer.allocate(name.size + 16).put(name).putInt(name.size).putInt(checksum).put(magic).array()
            Files.write(Path.of(db.toString() + "-journal"), ByteArray(512) + trailer)
            assertFailsWith<IllegalArgumentException> { readVerifiedFileSystemOwnerJournal(db.toString()) { it == "owner" } }
            assertContentEquals(sentinelBytes, Files.readAllBytes(sentinel))
            assertContentEquals(original, Files.readAllBytes(db))
        } finally { Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } } }
    }

    @Test
    fun killedWriterHotJournalRecoversOnlyAfterCopyIdentityCheck() {
        val root = Files.createTempDirectory("owner-hot-journal")
        try {
            val db = root.resolve("owner.sqlite")
            val original = "owner-identity:" + "a".repeat(500_000)
            FileSystemOwnerJournal(db.toString(), true).write(original)
            val source = root.resolve("OwnerCrash.java")
            Files.writeString(source, """
                import java.sql.*;
                public class OwnerCrash {
                  public static void main(String[] args) throws Exception {
                    try (Connection db = DriverManager.getConnection("jdbc:sqlite:" + args[0]); Statement st = db.createStatement()) {
                      st.execute("PRAGMA synchronous=EXTRA"); st.execute("PRAGMA cache_size=1"); st.execute("BEGIN IMMEDIATE");
                      st.execute("UPDATE filesystem_owner SET payload=replace(payload,'a','b') WHERE singleton=1");
                      Runtime.getRuntime().halt(17);
                    }
                  }
                }
            """.trimIndent())
            val windows = System.getProperty("os.name").startsWith("Windows", true)
            val java = Path.of(System.getProperty("java.home"), "bin", if (windows) "javaw.exe" else "java").toString()
            val classpath = listOf(Class.forName("org.sqlite.JDBC"), Class.forName("org.slf4j.LoggerFactory"))
                .map { Path.of(it.protectionDomain.codeSource.location.toURI()).toString() }.distinct().joinToString(File.pathSeparator)
            val child = ProcessBuilder(java, "-cp", classpath, source.toString(), db.toString())
                .redirectOutput(root.resolve("child.out").toFile()).redirectError(root.resolve("child.err").toFile()).start()
            try {
                assertTrue(child.waitFor(40, TimeUnit.SECONDS), "child did not finish")
                assertEquals(17, child.exitValue(), Files.readString(root.resolve("child.err")))
                assertTrue(Files.exists(Path.of(db.toString() + "-journal")), "child did not leave a rollback journal")
                val before = Files.readAllBytes(db)
                val journalPath = Path.of(db.toString() + "-journal")
                val beforeJournal = Files.readAllBytes(journalPath)
                val hotMagic = byteArrayOf(0xd9.toByte(), 0xd5.toByte(), 0x05, 0xf9.toByte(), 0x20, 0xa1.toByte(), 0x63, 0xd7.toByte())
                assertTrue(beforeJournal.size >= 512 && beforeJournal.copyOfRange(0, 8).contentEquals(hotMagic), "fixture did not produce a hot SQLite journal")
                assertFailsWith<IllegalArgumentException> { readVerifiedFileSystemOwnerJournal(db.toString()) { false } }
                assertContentEquals(before, Files.readAllBytes(db))
                assertContentEquals(beforeJournal, Files.readAllBytes(journalPath))
                assertEquals(original, readVerifiedFileSystemOwnerJournal(db.toString()) { it == original })
            } finally {
                if (child.isAlive) { child.destroy(); if (!child.waitFor(5, TimeUnit.SECONDS)) { child.destroyForcibly(); child.waitFor(5, TimeUnit.SECONDS) } }
            }
        } finally { Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } } }
    }
}
