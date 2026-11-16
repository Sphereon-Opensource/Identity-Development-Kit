/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.fs

internal data class SqliteBlobRow(val path: String, val revision: Long, val contentType: String?, val size: Long, val body: ByteArray?, val legacyPath: String?, val tombstone: Boolean, val createdAtMillis: Long? = null, val modifiedAtMillis: Long? = null)

internal data class AtomicBlobLayout(val legacyRoot: String, val atomicRoot: String, val migrationId: String, val manifestSha256: String, val excludedPrefixesJson: String = "[]")
internal const val SQLITE_OWNER_RECOVERY_REQUIRED_CODE = "FILESYSTEM_SQLITE_OWNER_RECOVERY_REQUIRED"

/** Raised only by a platform adapter for an identified SQLite rollback-recovery condition. */
internal class SqliteOwnerRecoveryRequiredException(
    val sqliteCode: String,
    message: String,
) : IllegalStateException(message)

internal data class AtomicBlobSeed(val path: String, val revision: Long, val contentType: String?, val size: Long, val legacyPath: String, val createdAtMillis: Long? = null, val modifiedAtMillis: Long? = null)

internal interface AtomicBlobDatabase {
    fun initialize(layout: AtomicBlobLayout, seeds: List<AtomicBlobSeed>)
    fun verify(layout: AtomicBlobLayout)
    fun get(path: String): SqliteBlobRow?
    fun stat(path: String): SqliteBlobRow?
    fun readRange(path: String, revision: Long, offset: Long, length: Int): ByteArray?
    fun put(path: String, data: ByteArray, contentType: String?, expectedRevision: Long?): Boolean
    fun delete(path: String, expectedRevision: Long): Boolean
    fun putAndStat(path: String, data: ByteArray, contentType: String?, expectedRevision: Long?): SqliteBlobRow? =
        batch { if (put(path, data, contentType, expectedRevision)) stat(path) else null }
    fun <T> batch(action: AtomicBlobBatch.() -> T): T
    fun list(from: String, limit: Int): List<SqliteBlobRow>
    fun close()
}

internal interface AtomicBlobBatch {
    fun get(path: String): SqliteBlobRow?
    fun list(from: String, limit: Int): List<SqliteBlobRow>
    fun stat(path: String): SqliteBlobRow?
    fun put(path: String, data: ByteArray, contentType: String?, expectedRevision: Long?): Boolean
    fun delete(path: String, expectedRevision: Long): Boolean
}

internal expect fun openAtomicBlobDatabase(path: String): AtomicBlobDatabase

/** Inspect identity without creating or mutating a pre-existing database. */
internal expect fun readAtomicBlobLayoutReadOnly(path: String): AtomicBlobLayout?
