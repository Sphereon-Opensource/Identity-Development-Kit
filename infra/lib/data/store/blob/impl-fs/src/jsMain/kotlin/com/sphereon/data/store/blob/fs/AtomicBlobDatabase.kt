/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
@file:Suppress("UnsafeCastFromDynamic")
package com.sphereon.data.store.blob.fs

private fun layoutFrom(db: dynamic): AtomicBlobLayout? {
    val row = db.prepare(AtomicBlobSql.GET_LAYOUT).get()
    if (row == null) return null
    return AtomicBlobLayout(row.legacy_root as String, row.atomic_root as String, row.migration_id as String, row.manifest_sha256 as String, row.excluded_prefixes as String)
}
private fun rowFrom(row: dynamic, body: Boolean): SqliteBlobRow {
    val content: ByteArray? = if (body && row.body != null) nodeByteArray(row.body) else null
    return SqliteBlobRow(row.path as String, nodeLong(row.revision), row.content_type as String?, nodeLong(row.size_bytes), content, row.legacy_path as String?, (row.tombstone as Number).toInt() != 0,
        if (row.created_at_ms == null) null else nodeInteger(row.created_at_ms), if (row.modified_at_ms == null) null else nodeInteger(row.modified_at_ms))
}
private class NodeAtomicBlobDatabase(path: String) : AtomicBlobDatabase {
    private val db = nodeOpenSqlite(path, false)
    private fun <T> transaction(block: () -> T): T {
        db.exec("BEGIN IMMEDIATE")
        try { val result = block(); db.exec("COMMIT"); return result }
        catch (failure: Throwable) { try { db.exec("ROLLBACK") } catch (_: Throwable) {}; throw failure }
    }
    private fun version(): Int = (db.pragma("user_version", js("({simple:true})")) as Number).toInt()
    private fun upgradeV1() {
        db.exec("ALTER TABLE filesystem_blob ADD COLUMN created_at_ms INTEGER")
        db.exec("ALTER TABLE filesystem_blob ADD COLUMN modified_at_ms INTEGER")
        db.pragma("user_version = 2")
    }
    override fun initialize(layout: AtomicBlobLayout, seeds: List<AtomicBlobSeed>) = transaction {
        val current = version()
        require(current in 0..2)
        if (current == 0) { db.exec(AtomicBlobSql.CREATE_BLOB); db.exec(AtomicBlobSql.CREATE_LAYOUT); db.pragma("user_version = 2") }
        if (current == 1) upgradeV1()
        val existing = layoutFrom(db)
        if (existing != null) require(existing == layout) else {
            val count = db.prepare(AtomicBlobSql.COUNT).get()
            require(nodeLong(count["count(*)"]) == 0L)
            val statement = db.prepare(AtomicBlobSql.CREATE_SEED)
            for (seed in seeds) {
                require(seed.revision > 0 && seed.size >= 0)
                statement.run(seed.path, nodeNumber(seed.revision), seed.contentType, nodeNumber(seed.size), seed.legacyPath,
                    seed.createdAtMillis?.let(::nodeNumber), seed.modifiedAtMillis?.let(::nodeNumber))
            }
            db.prepare(AtomicBlobSql.CREATE_LAYOUT_ROW).run(layout.legacyRoot, layout.atomicRoot, layout.migrationId, layout.manifestSha256, layout.excludedPrefixesJson)
        }
        Unit
    }
    override fun verify(layout: AtomicBlobLayout) {
        val current = version()
        require(current == 1 || current == 2)
        require(layoutFrom(db) == layout) { "Atomic layout receipt mismatch" }
        if (current == 1) transaction { val v = version(); if (v == 1) upgradeV1() else require(v == 2) }
    }
    override fun get(path: String): SqliteBlobRow? {
        val row = db.prepare(AtomicBlobSql.GET).get(path)
        return if (row == null) null else rowFrom(row, true)
    }
    override fun stat(path: String): SqliteBlobRow? {
        val row = db.prepare(AtomicBlobSql.STAT).get(path)
        return if (row == null) null else rowFrom(row, false)
    }
    override fun readRange(path: String, revision: Long, offset: Long, length: Int): ByteArray? {
        val row = db.prepare(AtomicBlobSql.RANGE).get(nodeNumber(offset + 1), length, path, nodeNumber(revision))
        return if (row == null) null else nodeByteArray(row["substr(body,?,?)"])
    }
    private fun putRaw(path: String, data: ByteArray, contentType: String?, revision: Long?): Boolean {
        require(revision == null || revision < 9007199254740991L) { "Node blob revision exhausted" }
        val result = if (revision == null) db.prepare(AtomicBlobSql.CREATE).run(path, contentType, data.size, nodeBuffer(data))
        else db.prepare(AtomicBlobSql.REPLACE).run(contentType, data.size, nodeBuffer(data), path, nodeNumber(revision))
        return (result.changes as Number).toInt() == 1
    }
    private fun deleteRaw(path: String, revision: Long): Boolean {
        require(revision < 9007199254740991L) { "Node blob revision exhausted" }
        return (db.prepare(AtomicBlobSql.DELETE).run(path, nodeNumber(revision)).changes as Number).toInt() == 1
    }
    override fun put(path: String, data: ByteArray, contentType: String?, expectedRevision: Long?): Boolean = transaction { putRaw(path, data, contentType, expectedRevision) }
    override fun delete(path: String, expectedRevision: Long): Boolean = transaction { deleteRaw(path, expectedRevision) }
    override fun <T> batch(action: AtomicBlobBatch.() -> T): T = transaction {
        action(object : AtomicBlobBatch {
            override fun get(path: String) = this@NodeAtomicBlobDatabase.get(path)
            override fun stat(path: String) = this@NodeAtomicBlobDatabase.stat(path)
            override fun list(from: String, limit: Int) = this@NodeAtomicBlobDatabase.list(from, limit)
            override fun put(path: String, data: ByteArray, contentType: String?, expectedRevision: Long?) = putRaw(path, data, contentType, expectedRevision)
            override fun delete(path: String, expectedRevision: Long) = deleteRaw(path, expectedRevision)
        })
    }
    override fun list(from: String, limit: Int): List<SqliteBlobRow> {
        val rows: dynamic = db.prepare(AtomicBlobSql.LIST).all(from, limit)
        return (0 until (rows.length as Int)).map { i ->
            val row = rows[i]
            SqliteBlobRow(row.path as String, nodeLong(row.revision), row.content_type as String?, nodeLong(row.size_bytes), null, row.legacy_path as String?, false,
                if (row.created_at_ms == null) null else nodeInteger(row.created_at_ms), if (row.modified_at_ms == null) null else nodeInteger(row.modified_at_ms))
        }
    }
    override fun close() { db.close() }
}
internal actual fun openAtomicBlobDatabase(path: String): AtomicBlobDatabase = NodeAtomicBlobDatabase(path)
internal actual fun readAtomicBlobLayoutReadOnly(path: String): AtomicBlobLayout? {
    // better-sqlite3 raises native JS SqliteError values, which are not Kotlin
    // Exception instances and would bypass the common owner's verified recovery
    // gate. Translate only this read-only boundary; callers still need the exact
    // owner journal and safe rollback sidecar checks before any writable reopen.
    val inspect: dynamic = js("""(function(ctor, path) {
      let db;
      try {
        db = new ctor(path, { readonly: true, fileMustExist: true });
        db.pragma('busy_timeout = 10000');
        const version = db.pragma('user_version', { simple: true });
        if (version === 0) {
          const row = db.prepare("SELECT count(*) AS count FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").get();
          return { ok: true, version: 0, schemaObjects: row.count };
        }
        if (version !== 1 && version !== 2) return { ok: true, version: version };
        const row = db.prepare('SELECT legacy_root,atomic_root,migration_id,manifest_sha256,excluded_prefixes FROM filesystem_layout WHERE singleton=1').get();
        return { ok: true, version: version, row: row || null };
      } catch (failure) {
        return {
          ok: false,
          name: String(failure && failure.name || 'Error'),
          code: String(failure && failure.code || ''),
          message: String(failure && failure.message || failure)
        };
      } finally {
        if (db) { try { db.close(); } catch (_) {} }
      }
    })""")
    val result: dynamic = inspect(nodeRequire("better-sqlite3"), path)
    if (result.ok != true) {
        val name = result.name as? String ?: "Error"
        val code = result.code as? String ?: ""
        val message = (result.message as? String).orEmpty().take(256)
        if (code == "SQLITE_READONLY_ROLLBACK") {
            throw SqliteOwnerRecoveryRequiredException(
                sqliteCode = code,
                message = "SQLite hot rollback journal requires owner-authorized recovery: $name $message",
            )
        }
        throw IllegalStateException("SQLite layout read-only verification failed: $name $code $message")
    }
    val version = (result.version as Number).toInt()
    if (version == 0) {
        require(nodeLong(result.schemaObjects) == 0L)
        return null
    }
    require(version == 1 || version == 2)
    val row = result.row
    require(row != null)
    return AtomicBlobLayout(
        row.legacy_root as String,
        row.atomic_root as String,
        row.migration_id as String,
        row.manifest_sha256 as String,
        row.excluded_prefixes as String,
    )
}
