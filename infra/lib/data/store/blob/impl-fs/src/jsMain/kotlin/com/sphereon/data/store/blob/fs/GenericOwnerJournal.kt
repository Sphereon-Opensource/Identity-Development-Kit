/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
@file:Suppress("UnsafeCastFromDynamic")
package com.sphereon.data.store.blob.fs

import okio.FileSystem
import okio.Path.Companion.toPath

actual class FileSystemOwnerJournal actual constructor(private val path: String, private val create: Boolean) {
    actual fun read(): String? {
        val meta = defaultFileSystem().metadata(path.toPath())
        require(meta.isRegularFile && meta.symlinkTarget == null)
        if (meta.size == 0L) throw UnownedFileSystemJournalException(path)
        requireSafeSqliteRollbackSidecars(path)
        val db = nodeOpenSqlite(path, true)
        try {
            if ((db.pragma("user_version", js("({simple:true})")) as Number).toInt() != 1) throw UnownedFileSystemJournalException(path)
            val row = db.prepare(GenericOwnerJournalSql.READ).get()
            return if (row == null) null else row.payload as String
        } finally { db.close() }
    }
    internal actual fun recoverAndRead(): String? {
        requireSafeSqliteRollbackSidecars(path)
        val db = nodeOpenSqlite(path, false)
        try {
            require((db.pragma("user_version", js("({simple:true})")) as Number).toInt() == 1)
            val row = db.prepare(GenericOwnerJournalSql.READ).get()
            return if (row == null) null else row.payload as String
        } finally { db.close() }
    }
    actual fun write(payload: String) {
        val fs = defaultFileSystem()
        val existing = fs.metadataOrNull(path.toPath())
        if (existing == null) { require(create); requireNoSqliteSidecars(path); nodeCreateExclusive(path); requireNoSqliteSidecars(path) }
        else { require(existing.isRegularFile && existing.symlinkTarget == null); require(read() != null) }
        val db = nodeOpenSqlite(path, false)
        try {
            db.exec("BEGIN IMMEDIATE")
            try {
                val version = (db.pragma("user_version", js("({simple:true})")) as Number).toInt()
                if (existing == null) { require(version == 0); db.exec(GenericOwnerJournalSql.CREATE); db.pragma("user_version = 1") }
                else require(version == 1)
                db.prepare(GenericOwnerJournalSql.WRITE).run(payload)
                db.exec("COMMIT")
            } catch (failure: Throwable) { try { db.exec("ROLLBACK") } catch (_: Throwable) {}; throw failure }
        } finally { db.close() }
    }
}
