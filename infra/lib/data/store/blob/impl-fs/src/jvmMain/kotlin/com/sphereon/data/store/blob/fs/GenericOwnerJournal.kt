/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.fs

import java.nio.file.Files
import java.sql.DriverManager

/** Dedicated filesystem layout journal; schema and first pending record commit together. */
actual class FileSystemOwnerJournal actual constructor(path: String, private val create: Boolean) {
    private val path = java.nio.file.Paths.get(path)
    actual fun read(): String? {
        require(Files.isRegularFile(path, java.nio.file.LinkOption.NOFOLLOW_LINKS))
        if (Files.size(path) == 0L) throw UnownedFileSystemJournalException(path.toString())
        requireSafeSqliteRollbackSidecars(path.toString())
        return open(configure = false).use { db ->
            val version = db.createStatement().use { it.executeQuery("PRAGMA user_version").use { rows -> rows.next(); rows.getInt(1) } }
            if (version != 1) throw UnownedFileSystemJournalException(path.toString())
            db.createStatement().use { it.executeQuery(GenericOwnerJournalSql.READ).use { rows -> if (rows.next()) rows.getString(1) else null } }
        }
    }
    internal actual fun recoverAndRead(): String? {
        requireSafeSqliteRollbackSidecars(path.toString())
        return open(configure = true).use { db ->
        val version = db.createStatement().use { it.executeQuery("PRAGMA user_version").use { rows -> rows.next(); rows.getInt(1) } }
        require(version == 1) { "Unowned filesystem layout journal" }
        db.createStatement().use { it.executeQuery(GenericOwnerJournalSql.READ).use { rows -> if (rows.next()) rows.getString(1) else null } }
        }
    }
    actual fun write(payload: String) {
        val existed = Files.exists(path, java.nio.file.LinkOption.NOFOLLOW_LINKS)
        if (!existed) {
            require(create)
            requireNoSqliteSidecars(path.toString())
            Files.createFile(path)
            requireNoSqliteSidecars(path.toString())
        } else {
            require(Files.isRegularFile(path, java.nio.file.LinkOption.NOFOLLOW_LINKS))
            require(read() != null) { "Unowned filesystem layout journal" }
        }
        open(configure = true).use { db ->
            db.createStatement().use { it.execute("BEGIN IMMEDIATE") }
            try {
                val version = db.createStatement().use { it.executeQuery("PRAGMA user_version").use { rows -> rows.next(); rows.getInt(1) } }
                if (!existed) {
                    require(version == 0)
                    db.createStatement().use { it.execute(GenericOwnerJournalSql.CREATE); it.execute("PRAGMA user_version=1") }
                } else require(version == 1) { "Unowned filesystem layout journal" }
                db.prepareStatement(GenericOwnerJournalSql.WRITE).use { it.setString(1, payload); it.executeUpdate() }
                db.createStatement().use { it.execute("COMMIT") }
            } catch (failure: Throwable) {
                runCatching { db.createStatement().use { it.execute("ROLLBACK") } }
                throw failure
            }
        }
    }
    private fun open(configure: Boolean) = DriverManager.getConnection(if (configure) "jdbc:sqlite:$path" else "jdbc:sqlite:${path.toFile().toURI()}?mode=ro").also { db ->
        try {
        if (configure) db.createStatement().use { statement ->
            statement.execute("PRAGMA busy_timeout=10000")
            val journal = statement.executeQuery("PRAGMA journal_mode=DELETE").use { it.next(); it.getString(1) }
            require(journal.equals("delete", true))
            statement.execute("PRAGMA synchronous=EXTRA")
            require(statement.executeQuery("PRAGMA synchronous").use { it.next(); it.getInt(1) } == 3)
        }
        } catch (failure: Throwable) {
            try { db.close() } catch (close: Throwable) { failure.addSuppressed(close) }
            throw failure
        }
    }
}
