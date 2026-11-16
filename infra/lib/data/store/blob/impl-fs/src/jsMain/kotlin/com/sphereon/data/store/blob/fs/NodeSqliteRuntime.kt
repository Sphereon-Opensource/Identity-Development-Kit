/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
@file:Suppress("UnsafeCastFromDynamic")
package com.sphereon.data.store.blob.fs

/** Explicitly installed by the Node host before any store is prepared. Browser JS stays inert. */
private var nodeSqliteInstalled = false
private var nodeSqliteConstructor: dynamic = null
private var nodeFsModule: dynamic = null
fun installNodeSqliteBlobBackend() {
    val available: Boolean = js("typeof globalThis.process === 'object' && !!globalThis.process && !!globalThis.process.versions && !!globalThis.process.versions.node && typeof globalThis.require === 'function'")
    require(available) { "Node SQLite requires the host's createRequire bridge" }
    val loader: dynamic = js("globalThis.require")
    val ctor = loader("better-sqlite3")
    require(ctor != null) { "Node SQLite driver unavailable" }
    val fs = loader("node:fs")
    if (nodeSqliteInstalled) {
        require(ctor === nodeSqliteConstructor && fs === nodeFsModule) { "Node SQLite backend cannot be replaced" }
        return
    }
    nodeSqliteConstructor = ctor
    nodeFsModule = fs
    nodeSqliteInstalled = true
}
internal fun nodeSqliteAvailable(): Boolean = nodeSqliteInstalled
internal fun nodeRequire(name: String): dynamic {
    check(nodeSqliteInstalled) { "Node SQLite backend was not installed" }
    return when (name) {
        "better-sqlite3" -> nodeSqliteConstructor
        "node:fs" -> nodeFsModule
        else -> error("Unsupported Node backend module")
    }
}
internal fun nodeOpenSqlite(path: String, readOnly: Boolean, nonblocking: Boolean = false): dynamic {
    val options: dynamic = js("({})")
    options.readonly = readOnly
    options.fileMustExist = true
    val constructor = nodeRequire("better-sqlite3")
    val create: dynamic = js("(function(ctor, name, options) { return new ctor(name, options); })")
    val db = create(constructor, path, options)
    try {
        db.pragma(if (nonblocking) "busy_timeout = 0" else "busy_timeout = 10000")
        if (!readOnly) {
            val journalPragma = if (nonblocking) "journal_mode" else "journal_mode = DELETE"
            require((db.pragma(journalPragma, js("({simple:true})")) as String).equals("delete", true))
            db.pragma("synchronous = EXTRA")
            require((db.pragma("synchronous", js("({simple:true})")) as Number).toInt() == 3)
        }
        return db
    } catch (failure: Throwable) { try { db.close() } catch (close: Throwable) { failure.addSuppressed(close) }; throw failure }
}
internal fun nodeCreateExclusive(path: String) {
    val fs = nodeRequire("node:fs")
    val fd = fs.openSync(path, "wx")
    fs.closeSync(fd)
}
internal fun nodeByteArray(value: dynamic): ByteArray {
    val copy: dynamic = js("(function(value) { return Int8Array.from(value); })")
    return copy(value).unsafeCast<ByteArray>()
}
internal fun nodeBuffer(value: ByteArray): dynamic {
    val buffer: dynamic = js("globalThis.Buffer")
    return buffer.from(value.asDynamic())
}
internal fun nodeInteger(value: dynamic): Long {
    val number = (value as Number).toDouble()
    require(number.isFinite() && number >= -9007199254740991.0 && number <= 9007199254740991.0 && number % 1.0 == 0.0) { "Unsafe SQLite integer" }
    return number.toLong()
}
internal fun nodeLong(value: dynamic): Long = nodeInteger(value).also { require(it >= 0) }
internal fun nodeNumber(value: Long): Double {
    require(value >= -9007199254740991L && value <= 9007199254740991L) { "Unsafe SQLite integer" }
    return value.toDouble()
}
