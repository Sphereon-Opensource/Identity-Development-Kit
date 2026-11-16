/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.fs

import com.sphereon.data.store.blob.FileSystemAtomicLayoutRef
import kotlinx.coroutines.test.runTest
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class JvmAtomicBlobProcessTest {
    @Test
    fun independentProcessesCompeteForOneRevisionAndInterruptedTransactionRollsBack() = runTest {
        val root = Files.createTempDirectory("sqlite-blob-process")
        try {
            val legacy = Files.createDirectory(root.resolve("legacy")).toRealPath()
            val atomic = Files.createDirectory(root.resolve("atomic")).toRealPath()
            val database = atomic.resolve("blobs.sqlite")
            val receipt = FileSystemAtomicLayoutRef(legacy.toString(), atomic.toString(), "migration", "a".repeat(64))
            JvmAtomicBlobDatabase(database.toString()).use {
                it.initialize(AtomicBlobLayout(receipt.legacyRootDir, receipt.atomicRootDir, receipt.migrationId, receipt.manifestSha256), emptyList())
                assertTrue(it.put("record", "original".encodeToByteArray(), null, null))
            }
            val source = root.resolve("BlobProcess.java")
            Files.writeString(source, """
                import java.nio.file.*;
                import java.sql.*;
                public class BlobProcess {
                  public static void main(String[] args) throws Exception {
                    Path start = Path.of(args[1]);
                    long deadline = System.nanoTime() + 20_000_000_000L;
                    while (!Files.exists(start) && System.nanoTime() < deadline) Thread.sleep(10);
                    if (!Files.exists(start)) System.exit(8);
                    if (args[3].equals("crash")) {
                      try (Connection db = DriverManager.getConnection("jdbc:sqlite:" + args[0]); Statement st = db.createStatement()) {
                        st.execute("PRAGMA synchronous=EXTRA"); st.execute("PRAGMA cache_size=1"); st.execute("BEGIN IMMEDIATE");
                        st.execute("UPDATE filesystem_blob SET revision=revision+1,body=zeroblob(500000),size_bytes=500000 WHERE path='record'");
                        Runtime.getRuntime().halt(17);
                      }
                    } else {
                      Class<?> type = Class.forName("com.sphereon.data.store.blob.fs.JvmAtomicBlobDatabase");
                      var ctor = type.getDeclaredConstructor(String.class); ctor.setAccessible(true);
                      Object db = ctor.newInstance(args[0]);
                      try {
                        boolean success;
                        if (args[3].startsWith("batch")) {
                          var batch = type.getDeclaredMethod("batch", kotlin.jvm.functions.Function1.class);
                          batch.setAccessible(true);
                          kotlin.jvm.functions.Function1<Object, Object> action = tx -> {
                            try {
                              var put = tx.getClass().getDeclaredMethod("put", String.class, byte[].class, String.class, Long.class);
                              put.setAccessible(true);
                              if (!(Boolean) put.invoke(tx, "design-" + args[3], args[3].getBytes(java.nio.charset.StandardCharsets.UTF_8), null, null)) throw new IllegalStateException();
                              if (!(Boolean) put.invoke(tx, "reservation", args[3].getBytes(java.nio.charset.StandardCharsets.UTF_8), null, null)) throw new IllegalStateException();
                              return kotlin.Unit.INSTANCE;
                            } catch (ReflectiveOperationException e) { throw new RuntimeException(e); }
                          };
                          try { batch.invoke(db, action); success = true; }
                          catch (java.lang.reflect.InvocationTargetException e) {
                            if (!(e.getCause() instanceof IllegalStateException)) throw e;
                            success = false;
                          }
                        } else {
                          var method = type.getDeclaredMethod("put", String.class, byte[].class, String.class, Long.class);
                          method.setAccessible(true);
                          success = (Boolean) method.invoke(db, "record", args[3].getBytes(java.nio.charset.StandardCharsets.UTF_8), null, Long.valueOf(1));
                        }
                        Files.writeString(Path.of(args[2]), Boolean.toString(success));
                      } finally { ((AutoCloseable)db).close(); }
                    }
                  }
                }
            """.trimIndent())
            val javaHome = Path.of(System.getProperty("java.home"), "bin")
            val windows = System.getProperty("os.name").startsWith("Windows", ignoreCase = true)
            // javaw is the non-console JVM on Windows; outputs are redirected and no shell is launched.
            val java = javaHome.resolve(if (windows) "javaw.exe" else "java").toString()
            val classpath = listOf(
                JvmAtomicBlobDatabase::class.java,
                AtomicBlobDatabase::class.java,
                kotlin.Unit::class.java,
                Class.forName("org.sqlite.JDBC"),
                Class.forName("org.slf4j.LoggerFactory"),
            ).map { Path.of(it.protectionDomain.codeSource.location.toURI()).toString() }.distinct().joinToString(File.pathSeparator)
            val start = root.resolve("start")
            fun child(name: String, mode: String): Process = ProcessBuilder(java, "-cp", classpath, source.toString(), database.toString(), start.toString(), root.resolve("$name.result").toString(), mode)
                .redirectOutput(root.resolve("$name.out").toFile()).redirectError(root.resolve("$name.err").toFile()).start()
            val first = child("first", "first")
            val second = child("second", "second")
            val children = mutableListOf(first, second)
            try {
                Files.writeString(start, "go")
                for (process in children) assertTrue(process.waitFor(40, TimeUnit.SECONDS), "child did not finish")
                assertEquals(listOf(0, 0), children.map(Process::exitValue), Files.readString(root.resolve("first.err")) + Files.readString(root.resolve("second.err")))
                assertEquals(1, listOf("first", "second").count { Files.readString(root.resolve("$it.result")) == "true" })
                val batchFirst = child("batch-first", "batch-first")
                val batchSecond = child("batch-second", "batch-second")
                children += listOf(batchFirst, batchSecond)
                for (process in listOf(batchFirst, batchSecond)) assertTrue(process.waitFor(40, TimeUnit.SECONDS), "batch child did not finish")
                assertEquals(listOf(0, 0), listOf(batchFirst, batchSecond).map(Process::exitValue), Files.readString(root.resolve("batch-first.err")) + Files.readString(root.resolve("batch-second.err")))
                assertEquals(1, listOf("batch-first", "batch-second").count { Files.readString(root.resolve("$it.result")) == "true" })
                JvmAtomicBlobDatabase(database.toString()).use { reopened ->
                    assertEquals(1, listOf("batch-first", "batch-second").count { reopened.get("design-$it") != null })
                    assertTrue(reopened.get("reservation") != null)
                }
                val winner = JvmAtomicBlobDatabase(database.toString()).use { requireNotNull(it.get("record")) }
                assertEquals(2L, winner.revision)
                val crashed = child("crash", "crash")
                children += crashed
                assertTrue(crashed.waitFor(40, TimeUnit.SECONDS), "crash child did not finish")
                assertEquals(17, crashed.exitValue(), Files.readString(root.resolve("crash.err")))
                val journal = Files.readAllBytes(Path.of(database.toString() + "-journal"))
                val hotMagic = byteArrayOf(0xd9.toByte(), 0xd5.toByte(), 0x05, 0xf9.toByte(), 0x20, 0xa1.toByte(), 0x63, 0xd7.toByte())
                assertTrue(journal.size >= 512 && journal.copyOfRange(0, 8).contentEquals(hotMagic), "fixture did not produce a hot SQLite journal")
                val before = Files.readAllBytes(database)
                val migration = SqliteFileSystemAtomicMigration()
                assertTrue(migration.verifyForOwner(receipt) { false }.isErr)
                assertContentEquals(before, Files.readAllBytes(database))
                assertContentEquals(journal, Files.readAllBytes(Path.of(database.toString() + "-journal")))
                assertTrue(migration.verifyForOwner(receipt) { true }.isOk)
                JvmAtomicBlobDatabase(database.toString()).use { reopened ->
                    val after = requireNotNull(reopened.get("record"))
                    assertEquals(winner.revision, after.revision)
                    assertContentEquals(winner.body, after.body)
                }
            } finally {
                for (process in children) if (process.isAlive) {
                    process.destroy()
                    if (!process.waitFor(5, TimeUnit.SECONDS)) { process.destroyForcibly(); process.waitFor(5, TimeUnit.SECONDS) }
                }
            }
        } finally { Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } } }
    }
}
