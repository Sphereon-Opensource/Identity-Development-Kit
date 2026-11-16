/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
@file:Suppress("UnsafeCastFromDynamic")
package com.sphereon.data.store.blob.fs

import kotlinx.coroutines.delay
import okio.FileSystem
import okio.Path.Companion.toPath

private const val NODE_LOCK_APPLICATION_ID = 1397771340
private const val NODE_LOCK_SCHEMA = "CREATE TABLE filesystem_owner_lock(singleton INTEGER PRIMARY KEY CHECK(singleton=1), path TEXT NOT NULL)"
internal actual fun supportsPlatformFileLock(): Boolean = nodeSqliteAvailable()

/** SQLite's OS-owned write lock fences processes. The lock file contains no wallet data. */
internal actual suspend fun <T> withPlatformFileLock(path: String, block: suspend () -> T): T {
    check(nodeSqliteAvailable()) { "Node SQLite backend was not installed" }
    suspend fun openLock(readOnly: Boolean): dynamic {
        repeat(400) {
            try { return nodeOpenSqlite(path, readOnly, nonblocking = true) }
            catch (failure: Throwable) {
                val code = failure.asDynamic().code as? String
                if (code != "SQLITE_BUSY" && code != "SQLITE_LOCKED") throw failure
                delay(25)
            }
        }
        error("Node SQLite owner lock open timed out")
    }
    val fs = defaultFileSystem()
    val prior = fs.metadataOrNull(path.toPath())
    if (prior == null) {
        requireNoSqliteSidecars(path)
        nodeCreateExclusive(path)
        requireNoSqliteSidecars(path)
    } else {
        require(prior.isRegularFile && prior.symlinkTarget == null && prior.size != 0L) { "Unowned Node owner lock; preserve it for review" }
        requireSafeSqliteRollbackSidecars(path)
        val inspect = openLock(true)
        try {
            require((inspect.pragma("application_id", js("({simple:true})")) as Number).toInt() == NODE_LOCK_APPLICATION_ID) { "Unowned Node owner lock" }
            require((inspect.pragma("user_version", js("({simple:true})")) as Number).toInt() == 1)
            val schemas = inspect.prepare("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").all()
            require((schemas.length as Int) == 1 && schemas[0].name == "filesystem_owner_lock" &&
                schemas[0].sql == NODE_LOCK_SCHEMA) { "Unowned Node owner lock schema" }
            val row = inspect.prepare("SELECT path FROM filesystem_owner_lock WHERE singleton=1").get()
            require(row != null && row.path == path) { "Node owner lock identity mismatch" }
        } catch (failure: Throwable) {
            throw IllegalArgumentException("Unowned Node owner lock; preserve it for review", failure)
        } finally { inspect.close() }
    }
    val db = openLock(false)
    try {
        db.pragma("busy_timeout = 0")
        suspend fun acquire() {
            repeat(400) {
                try { db.exec("BEGIN IMMEDIATE"); return }
                catch (failure: Throwable) {
                    val code = failure.asDynamic().code as? String
                    if (code != "SQLITE_BUSY" && code != "SQLITE_LOCKED") throw failure
                    delay(25)
                }
            }
            error("Node SQLite owner lock timed out")
        }
        acquire()
        try {
            if (prior == null) {
                require((db.pragma("user_version", js("({simple:true})")) as Number).toInt() == 0)
                db.exec(NODE_LOCK_SCHEMA)
                db.prepare("INSERT INTO filesystem_owner_lock(singleton,path) VALUES(1,?)").run(path)
                db.pragma("application_id = $NODE_LOCK_APPLICATION_ID")
                db.pragma("user_version = 1")
                db.exec("COMMIT")
                acquire()
            }
            val value = block()
            db.exec("COMMIT")
            return value
        } catch (failure: Throwable) { try { db.exec("ROLLBACK") } catch (_: Throwable) {}; throw failure }
    } finally { db.close() }
}
internal actual fun syncPlatformFileAndDirectory(file: String, directory: String): Unit =
    error("File-record durability is unavailable on Node; use the SQLite owner")
internal actual fun syncPlatformDirectory(directory: String): Unit =
    error("File-record durability is unavailable on Node; use the SQLite owner")
