/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.fs

import android.database.sqlite.SQLiteDatabase
import java.io.File

/** Android transactional primitive; SQLite, not an in-process mutex, serializes writers. */
internal class AndroidAtomicBlobDatabase(path: String) : AtomicBlobDatabase, AutoCloseable {
    private val database = SQLiteDatabase.openOrCreateDatabase(File(path), null)

    init {
        try {
        // busy_timeout reports the timeout it set as a row, and Android's execSQL refuses row-returning statements.
        require(database.rawQuery("PRAGMA busy_timeout=10000", null).use { it.moveToFirst(); it.getInt(0) } == 10000) { "SQLite busy timeout is unavailable" }
        val journal = database.rawQuery("PRAGMA journal_mode=DELETE", null).use { it.moveToFirst(); it.getString(0) }
        require(journal.equals("delete", ignoreCase = true)) { "SQLite delete journal mode is unavailable" }
        database.execSQL("PRAGMA synchronous=EXTRA")
        val synchronous = database.rawQuery("PRAGMA synchronous", null).use { it.moveToFirst(); it.getInt(0) }
        require(synchronous == 3) { "SQLite EXTRA synchronous mode is unavailable" }
        } catch (failure: Throwable) {
            try { database.close() } catch (close: Throwable) { failure.addSuppressed(close) }
            throw failure
        }
    }

    override fun initialize(layout: AtomicBlobLayout, seeds: List<AtomicBlobSeed>) = transaction {
        val version = database.rawQuery("PRAGMA user_version", null).use { it.moveToFirst(); it.getInt(0) }
        require(version in 0..2) { "Unsupported atomic blob schema $version" }
        if (version == 0) {
            database.execSQL(AtomicBlobSql.CREATE_BLOB)
            database.execSQL(AtomicBlobSql.CREATE_LAYOUT)
            database.execSQL("PRAGMA user_version=2")
        }
        if (version == 1) upgradeV1()
        val existing = database.rawQuery(AtomicBlobSql.GET_LAYOUT, null).use { cursor ->
            if (!cursor.moveToFirst()) null else AtomicBlobLayout(cursor.getString(0), cursor.getString(1), cursor.getString(2), cursor.getString(3), cursor.getString(4))
        }
        if (existing != null) {
            require(existing == layout) { "Atomic layout identity mismatch" }
        } else {
            val count = database.rawQuery(AtomicBlobSql.COUNT, null).use { it.moveToFirst(); it.getLong(0) }
            require(count == 0L) { "Unowned atomic blob data" }
            database.compileStatement(AtomicBlobSql.CREATE_SEED).use { sql ->
                for (seed in seeds) {
                    require(seed.revision > 0 && seed.size >= 0)
                    sql.bindString(1, seed.path); sql.bindLong(2, seed.revision)
                    if (seed.contentType == null) sql.bindNull(3) else sql.bindString(3, seed.contentType)
                    sql.bindLong(4, seed.size); sql.bindString(5, seed.legacyPath)
                    if (seed.createdAtMillis == null) sql.bindNull(6) else sql.bindLong(6, seed.createdAtMillis)
                    if (seed.modifiedAtMillis == null) sql.bindNull(7) else sql.bindLong(7, seed.modifiedAtMillis)
                    sql.executeInsert()
                }
            }
            database.compileStatement(AtomicBlobSql.CREATE_LAYOUT_ROW).use { sql ->
                sql.bindString(1, layout.legacyRoot); sql.bindString(2, layout.atomicRoot)
                sql.bindString(3, layout.migrationId); sql.bindString(4, layout.manifestSha256); sql.bindString(5, layout.excludedPrefixesJson); sql.executeInsert()
            }
        }
        Unit
    }

    private fun upgradeV1() {
        database.execSQL("ALTER TABLE filesystem_blob ADD COLUMN created_at_ms INTEGER")
        database.execSQL("ALTER TABLE filesystem_blob ADD COLUMN modified_at_ms INTEGER")
        database.execSQL("PRAGMA user_version=2")
    }

    override fun verify(layout: AtomicBlobLayout) {
        val version = database.rawQuery("PRAGMA user_version", null).use { it.moveToFirst(); it.getInt(0) }
        require(version == 1 || version == 2) { "Atomic blob authority is not initialized" }
        val existing = database.rawQuery(AtomicBlobSql.GET_LAYOUT, null).use { cursor ->
            if (!cursor.moveToFirst()) null else AtomicBlobLayout(cursor.getString(0), cursor.getString(1), cursor.getString(2), cursor.getString(3), cursor.getString(4))
        }
        require(existing == layout) { "Atomic layout receipt mismatch" }
        if (version == 1) transaction {
            val current = database.rawQuery("PRAGMA user_version", null).use { it.moveToFirst(); it.getInt(0) }
            if (current == 1) upgradeV1() else require(current == 2)
        }
    }

    override fun get(path: String): SqliteBlobRow? = database.rawQuery(AtomicBlobSql.GET, arrayOf(path)).use { cursor ->
        if (!cursor.moveToFirst()) null else SqliteBlobRow(cursor.getString(0), cursor.getLong(1), cursor.getString(2), cursor.getLong(3), cursor.getBlob(4), cursor.getString(5), cursor.getInt(6) != 0, if (cursor.isNull(7)) null else cursor.getLong(7), if (cursor.isNull(8)) null else cursor.getLong(8))
    }

    override fun stat(path: String): SqliteBlobRow? = database.rawQuery(AtomicBlobSql.STAT, arrayOf(path)).use { cursor ->
        if (!cursor.moveToFirst()) null else SqliteBlobRow(cursor.getString(0), cursor.getLong(1), cursor.getString(2), cursor.getLong(3), null, cursor.getString(4), cursor.getInt(5) != 0, if (cursor.isNull(6)) null else cursor.getLong(6), if (cursor.isNull(7)) null else cursor.getLong(7))
    }

    override fun readRange(path: String, revision: Long, offset: Long, length: Int): ByteArray? =
        database.rawQuery(AtomicBlobSql.RANGE, arrayOf((offset + 1).toString(), length.toString(), path, revision.toString())).use { cursor ->
            if (cursor.moveToFirst()) cursor.getBlob(0) else null
        }

    override fun put(path: String, data: ByteArray, contentType: String?, expectedRevision: Long?): Boolean = transaction { putRaw(path, data, contentType, expectedRevision) }

    private fun putRaw(path: String, data: ByteArray, contentType: String?, expectedRevision: Long?): Boolean {
        return if (expectedRevision == null) {
            database.compileStatement(AtomicBlobSql.CREATE).use {
                it.bindString(1, path)
                if (contentType == null) it.bindNull(2) else it.bindString(2, contentType)
                it.bindLong(3, data.size.toLong())
                it.bindBlob(4, data)
                it.executeInsert() != -1L
            }
        } else {
            val sql = database.compileStatement(AtomicBlobSql.REPLACE)
            sql.use {
                if (contentType == null) it.bindNull(1) else it.bindString(1, contentType)
                it.bindLong(2, data.size.toLong()); it.bindBlob(3, data); it.bindString(4, path); it.bindLong(5, expectedRevision)
                it.executeUpdateDelete() == 1
            }
        }
    }

    override fun delete(path: String, expectedRevision: Long): Boolean = transaction { deleteRaw(path, expectedRevision) }

    private fun deleteRaw(path: String, expectedRevision: Long): Boolean {
        return database.compileStatement(AtomicBlobSql.DELETE).use {
            it.bindString(1, path); it.bindLong(2, expectedRevision); it.executeUpdateDelete() == 1
        }
    }

    override fun <T> batch(action: AtomicBlobBatch.() -> T): T = transaction {
        action(object : AtomicBlobBatch {
            override fun get(path: String) = this@AndroidAtomicBlobDatabase.get(path)
            override fun list(from: String, limit: Int) = this@AndroidAtomicBlobDatabase.list(from, limit)
            override fun stat(path: String) = this@AndroidAtomicBlobDatabase.stat(path)
            override fun put(path: String, data: ByteArray, contentType: String?, expectedRevision: Long?) = putRaw(path, data, contentType, expectedRevision)
            override fun delete(path: String, expectedRevision: Long) = deleteRaw(path, expectedRevision)
        })
    }

    override fun list(from: String, limit: Int): List<SqliteBlobRow> = database.rawQuery(AtomicBlobSql.LIST, arrayOf(from, limit.toString())).use { cursor ->
        buildList { while (cursor.moveToNext()) add(SqliteBlobRow(cursor.getString(0), cursor.getLong(1), cursor.getString(2), cursor.getLong(3), null, cursor.getString(4), false, if (cursor.isNull(5)) null else cursor.getLong(5), if (cursor.isNull(6)) null else cursor.getLong(6))) }
    }

    private fun <T> transaction(action: () -> T): T {
        database.beginTransaction()
        return try { action().also { database.setTransactionSuccessful() } } finally { database.endTransaction() }
    }

    override fun close() = database.close()
}

internal actual fun openAtomicBlobDatabase(path: String): AtomicBlobDatabase = AndroidAtomicBlobDatabase(path)

internal actual fun readAtomicBlobLayoutReadOnly(path: String): AtomicBlobLayout? =
    SQLiteDatabase.openDatabase(path, null, SQLiteDatabase.OPEN_READONLY).use { db ->
        val version = db.rawQuery("PRAGMA user_version", null).use { it.moveToFirst(); it.getInt(0) }
        if (version == 0) {
            val count = db.rawQuery("SELECT count(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'", null).use { it.moveToFirst(); it.getLong(0) }
            require(count == 0L) { "Unowned SQLite objects in candidate" }
            null
        } else {
            require(version == 1 || version == 2) { "Unsupported atomic blob schema" }
            db.rawQuery(AtomicBlobSql.GET_LAYOUT, null).use { cursor ->
                require(cursor.moveToFirst()) { "SQLite layout is missing" }
                AtomicBlobLayout(cursor.getString(0), cursor.getString(1), cursor.getString(2), cursor.getString(3), cursor.getString(4))
            }
        }
    }
