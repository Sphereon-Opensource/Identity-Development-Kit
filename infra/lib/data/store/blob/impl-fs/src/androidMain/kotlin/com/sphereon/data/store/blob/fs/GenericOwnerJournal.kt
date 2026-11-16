/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.fs

import android.database.sqlite.SQLiteDatabase
import java.nio.file.Files
import java.nio.file.LinkOption

actual class FileSystemOwnerJournal actual constructor(path: String, private val create: Boolean) {
    private val path = java.nio.file.Paths.get(path)
    actual fun read(): String? {
        require(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
        if (Files.size(path) == 0L) throw UnownedFileSystemJournalException(path.toString())
        requireSafeSqliteRollbackSidecars(path.toString())
        return open(configure = false).use { db ->
            val version = db.rawQuery("PRAGMA user_version", null).use { it.moveToFirst(); it.getInt(0) }
            if (version != 1) throw UnownedFileSystemJournalException(path.toString())
            db.rawQuery(GenericOwnerJournalSql.READ, null).use { if (it.moveToFirst()) it.getString(0) else null }
        }
    }
    internal actual fun recoverAndRead(): String? {
        requireSafeSqliteRollbackSidecars(path.toString())
        return open(configure = true).use { db ->
        val version = db.rawQuery("PRAGMA user_version", null).use { it.moveToFirst(); it.getInt(0) }
        require(version == 1) { "Unowned filesystem layout journal" }
        db.rawQuery(GenericOwnerJournalSql.READ, null).use { if (it.moveToFirst()) it.getString(0) else null }
        }
    }
    actual fun write(payload: String) {
        val existed = Files.exists(path, LinkOption.NOFOLLOW_LINKS)
        if (!existed) { require(create); requireNoSqliteSidecars(path.toString()); Files.createFile(path); requireNoSqliteSidecars(path.toString()) } else {
            require(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
            require(read() != null) { "Unowned filesystem layout journal" }
        }
        open(configure = true).use { db ->
            db.beginTransaction()
            try {
                val version = db.rawQuery("PRAGMA user_version", null).use { it.moveToFirst(); it.getInt(0) }
                if (!existed) {
                    require(version == 0)
                    db.execSQL(GenericOwnerJournalSql.CREATE)
                    db.execSQL("PRAGMA user_version=1")
                } else require(version == 1) { "Unowned filesystem layout journal" }
                db.execSQL(GenericOwnerJournalSql.WRITE, arrayOf(payload))
                db.setTransactionSuccessful()
            } finally { db.endTransaction() }
        }
    }
    private fun open(configure: Boolean) = SQLiteDatabase.openDatabase(path.toString(), null, if (configure) SQLiteDatabase.OPEN_READWRITE else SQLiteDatabase.OPEN_READONLY).also { db ->
        try {
        if (configure) {
        // busy_timeout reports the timeout it set as a row, and Android's execSQL refuses row-returning statements.
        require(db.rawQuery("PRAGMA busy_timeout=10000", null).use { it.moveToFirst(); it.getInt(0) } == 10000) { "SQLite busy timeout is unavailable" }
        val journal = db.rawQuery("PRAGMA journal_mode=DELETE", null).use { it.moveToFirst(); it.getString(0) }
        require(journal.equals("delete", true))
        db.execSQL("PRAGMA synchronous=EXTRA")
        require(db.rawQuery("PRAGMA synchronous", null).use { it.moveToFirst(); it.getInt(0) } == 3)
        }
        } catch (failure: Throwable) {
            try { db.close() } catch (close: Throwable) { failure.addSuppressed(close) }
            throw failure
        }
    }
}
