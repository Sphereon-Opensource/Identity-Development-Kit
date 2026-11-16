/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.fs

import java.sql.Connection
import java.sql.DriverManager
import org.sqlite.SQLiteErrorCode
import org.sqlite.SQLiteException

/** JVM SQLite transactional primitive. Connections are independent; SQL owns the write fence. */
internal class JvmAtomicBlobDatabase(path: String) : AtomicBlobDatabase, AutoCloseable {
    private val connection: Connection = DriverManager.getConnection("jdbc:sqlite:$path")

    init {
        try {
        connection.createStatement().use { statement ->
            statement.execute("PRAGMA busy_timeout=10000")
            val journal = statement.executeQuery("PRAGMA journal_mode=DELETE").use { it.next(); it.getString(1) }
            require(journal.equals("delete", ignoreCase = true)) { "SQLite delete journal mode is unavailable" }
            statement.execute("PRAGMA synchronous=EXTRA")
            val synchronous = statement.executeQuery("PRAGMA synchronous").use { it.next(); it.getInt(1) }
            require(synchronous == 3) { "SQLite EXTRA synchronous mode is unavailable" }

        }
        } catch (failure: Throwable) {
            try { connection.close() } catch (close: Throwable) { failure.addSuppressed(close) }
            throw failure
        }
    }


    @Synchronized
    internal fun durabilityMode(): Pair<String, Int> = connection.createStatement().use { statement ->
        val journal = statement.executeQuery("PRAGMA journal_mode").use { it.next(); it.getString(1) }
        val synchronous = statement.executeQuery("PRAGMA synchronous").use { it.next(); it.getInt(1) }
        journal to synchronous
    }

    @Synchronized
    override fun initialize(layout: AtomicBlobLayout, seeds: List<AtomicBlobSeed>) = transaction {
        val version = connection.createStatement().use { statement -> statement.executeQuery("PRAGMA user_version").use { it.next(); it.getInt(1) } }
        require(version in 0..2) { "Unsupported atomic blob schema $version" }
        if (version == 0) {
            connection.createStatement().use { statement ->
                statement.execute(AtomicBlobSql.CREATE_BLOB)
                statement.execute(AtomicBlobSql.CREATE_LAYOUT)
                statement.execute("PRAGMA user_version=2")
            }
        }
        if (version == 1) upgradeV1()
        val existing = connection.createStatement().use { statement ->
            statement.executeQuery(AtomicBlobSql.GET_LAYOUT).use { rows ->
                if (!rows.next()) null else AtomicBlobLayout(rows.getString(1), rows.getString(2), rows.getString(3), rows.getString(4), rows.getString(5))
            }
        }
        if (existing != null) {
            require(existing == layout) { "Atomic layout identity mismatch" }
        } else {
            val count = connection.createStatement().use { statement -> statement.executeQuery(AtomicBlobSql.COUNT).use { it.next(); it.getLong(1) } }
            require(count == 0L) { "Unowned atomic blob data" }
            connection.prepareStatement(AtomicBlobSql.CREATE_SEED).use { sql ->
                for (seed in seeds) {
                    require(seed.revision > 0 && seed.size >= 0)
                    sql.setString(1, seed.path); sql.setLong(2, seed.revision); sql.setString(3, seed.contentType)
                    sql.setLong(4, seed.size); sql.setString(5, seed.legacyPath)
                    if (seed.createdAtMillis == null) sql.setNull(6, java.sql.Types.BIGINT) else sql.setLong(6, seed.createdAtMillis)
                    if (seed.modifiedAtMillis == null) sql.setNull(7, java.sql.Types.BIGINT) else sql.setLong(7, seed.modifiedAtMillis)
                    sql.executeUpdate()
                }
            }
            connection.prepareStatement(AtomicBlobSql.CREATE_LAYOUT_ROW).use { sql ->
                sql.setString(1, layout.legacyRoot); sql.setString(2, layout.atomicRoot); sql.setString(3, layout.migrationId); sql.setString(4, layout.manifestSha256); sql.setString(5, layout.excludedPrefixesJson)
                sql.executeUpdate()
            }
        }
        Unit
    }

    private fun upgradeV1() {
        connection.createStatement().use { statement ->
            statement.execute("ALTER TABLE filesystem_blob ADD COLUMN created_at_ms INTEGER")
            statement.execute("ALTER TABLE filesystem_blob ADD COLUMN modified_at_ms INTEGER")
            statement.execute("PRAGMA user_version=2")
        }
    }

    @Synchronized
    override fun verify(layout: AtomicBlobLayout) {
        val version = connection.createStatement().use { statement -> statement.executeQuery("PRAGMA user_version").use { it.next(); it.getInt(1) } }
        require(version == 1 || version == 2) { "Atomic blob authority is not initialized" }
        val existing = connection.createStatement().use { statement -> statement.executeQuery(AtomicBlobSql.GET_LAYOUT).use { rows ->
            if (!rows.next()) null else AtomicBlobLayout(rows.getString(1), rows.getString(2), rows.getString(3), rows.getString(4), rows.getString(5))
        } }
        require(existing == layout) { "Atomic layout receipt mismatch" }
        if (version == 1) transaction {
            val current = connection.createStatement().use { it.executeQuery("PRAGMA user_version").use { rows -> rows.next(); rows.getInt(1) } }
            if (current == 1) upgradeV1() else require(current == 2)
        }
    }

    @Synchronized
    override fun get(path: String): SqliteBlobRow? = connection.prepareStatement(AtomicBlobSql.GET).use { query ->
        query.setString(1, path)
        query.executeQuery().use { rows ->
            if (!rows.next()) null else SqliteBlobRow(rows.getString(1), rows.getLong(2), rows.getString(3), rows.getLong(4), rows.getBytes(5), rows.getString(6), rows.getInt(7) != 0, rows.getObject(8)?.let { (it as Number).toLong() }, rows.getObject(9)?.let { (it as Number).toLong() })
        }
    }

    @Synchronized
    override fun stat(path: String): SqliteBlobRow? = connection.prepareStatement(AtomicBlobSql.STAT).use { query ->
        query.setString(1, path)
        query.executeQuery().use { rows ->
            if (!rows.next()) null else SqliteBlobRow(rows.getString(1), rows.getLong(2), rows.getString(3), rows.getLong(4), null, rows.getString(5), rows.getInt(6) != 0, rows.getObject(7)?.let { (it as Number).toLong() }, rows.getObject(8)?.let { (it as Number).toLong() })
        }
    }

    @Synchronized
    override fun readRange(path: String, revision: Long, offset: Long, length: Int): ByteArray? = connection.prepareStatement(AtomicBlobSql.RANGE).use { query ->
        query.setLong(1, offset + 1); query.setInt(2, length); query.setString(3, path); query.setLong(4, revision)
        query.executeQuery().use { rows -> if (rows.next()) rows.getBytes(1) else null }
    }

    @Synchronized
    override fun put(path: String, data: ByteArray, contentType: String?, expectedRevision: Long?): Boolean = transaction { putRaw(path, data, contentType, expectedRevision) }

    private fun putRaw(path: String, data: ByteArray, contentType: String?, expectedRevision: Long?): Boolean {
        return if (expectedRevision == null) {
            connection.prepareStatement(AtomicBlobSql.CREATE).use { sql ->
                sql.setString(1, path); sql.setString(2, contentType); sql.setLong(3, data.size.toLong()); sql.setBytes(4, data)
                sql.executeUpdate() == 1
            }
        } else {
            connection.prepareStatement(AtomicBlobSql.REPLACE).use { sql ->
                sql.setString(1, contentType); sql.setLong(2, data.size.toLong()); sql.setBytes(3, data); sql.setString(4, path); sql.setLong(5, expectedRevision)
                sql.executeUpdate() == 1
            }
        }
    }

    @Synchronized
    override fun delete(path: String, expectedRevision: Long): Boolean = transaction { deleteRaw(path, expectedRevision) }

    private fun deleteRaw(path: String, expectedRevision: Long): Boolean {
        return connection.prepareStatement(AtomicBlobSql.DELETE).use { sql ->
            sql.setString(1, path); sql.setLong(2, expectedRevision); sql.executeUpdate() == 1
        }
    }

    @Synchronized
    override fun <T> batch(action: AtomicBlobBatch.() -> T): T = transaction {
        action(object : AtomicBlobBatch {
            override fun get(path: String) = this@JvmAtomicBlobDatabase.get(path)
            override fun list(from: String, limit: Int) = this@JvmAtomicBlobDatabase.list(from, limit)
            override fun stat(path: String) = this@JvmAtomicBlobDatabase.stat(path)
            override fun put(path: String, data: ByteArray, contentType: String?, expectedRevision: Long?) = putRaw(path, data, contentType, expectedRevision)
            override fun delete(path: String, expectedRevision: Long) = deleteRaw(path, expectedRevision)
        })
    }

    @Synchronized
    override fun list(from: String, limit: Int): List<SqliteBlobRow> = connection.prepareStatement(AtomicBlobSql.LIST).use { query ->
        query.setString(1, from); query.setInt(2, limit)
        query.executeQuery().use { rows -> buildList { while (rows.next()) add(SqliteBlobRow(rows.getString(1), rows.getLong(2), rows.getString(3), rows.getLong(4), null, rows.getString(5), false, rows.getObject(6)?.let { (it as Number).toLong() }, rows.getObject(7)?.let { (it as Number).toLong() })) } }
    }

    private fun <T> transaction(action: () -> T): T {
        connection.createStatement().use { it.execute("BEGIN IMMEDIATE") }
        return try {
            val result = action()
            connection.createStatement().use { it.execute("COMMIT") }
            result
        } catch (failure: Throwable) {
            runCatching { connection.createStatement().use { it.execute("ROLLBACK") } }
            throw failure
        }
    }

    override fun close() = connection.close()
}

internal actual fun openAtomicBlobDatabase(path: String): AtomicBlobDatabase = JvmAtomicBlobDatabase(path)

internal actual fun readAtomicBlobLayoutReadOnly(path: String): AtomicBlobLayout? = try {
    DriverManager.getConnection("jdbc:sqlite:${java.io.File(path).toURI()}?mode=ro").use { db ->
        db.createStatement().use { statement ->
            val version = statement.executeQuery("PRAGMA user_version").use { it.next(); it.getInt(1) }
            if (version == 0) {
                val count = statement.executeQuery("SELECT count(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").use { it.next(); it.getLong(1) }
                require(count == 0L) { "Unowned SQLite objects in candidate" }
                null
            } else {
                require(version == 1 || version == 2) { "Unsupported atomic blob schema" }
                statement.executeQuery(AtomicBlobSql.GET_LAYOUT).use { rows ->
                require(rows.next()) { "SQLite layout is missing" }
                AtomicBlobLayout(rows.getString(1), rows.getString(2), rows.getString(3), rows.getString(4), rows.getString(5))
                }
            }
        }
    }
} catch (failure: SQLiteException) {
    if (failure.resultCode == SQLiteErrorCode.SQLITE_READONLY_ROLLBACK) {
        throw SqliteOwnerRecoveryRequiredException(
            sqliteCode = failure.resultCode.name,
            message = "SQLite hot rollback journal requires owner-authorized recovery: ${failure.message.orEmpty().take(256)}",
        )
    }
    throw failure
}
