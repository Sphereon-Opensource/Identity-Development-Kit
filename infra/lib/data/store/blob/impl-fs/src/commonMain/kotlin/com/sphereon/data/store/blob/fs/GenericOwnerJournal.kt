/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.fs

/** Per-store journal. The caller holds the configured owner lock while reading or writing. */
expect class FileSystemOwnerJournal(path: String, create: Boolean) {
    fun read(): String?
    /** Caller must have verified owner identity and excluded unsafe sidecars. */
    internal fun recoverAndRead(): String?
    fun write(payload: String)
}

internal object GenericOwnerJournalSql {
    const val CREATE = "CREATE TABLE filesystem_owner(singleton INTEGER PRIMARY KEY CHECK(singleton=1), payload TEXT NOT NULL)"
    const val READ = "SELECT payload FROM filesystem_owner WHERE singleton=1"
    const val WRITE = "INSERT OR REPLACE INTO filesystem_owner(singleton,payload) VALUES(1,?)"
}

/** An uninitialized candidate cannot be attributed to this owner without separate evidence. */
class UnownedFileSystemJournalException(val journalPath: String) : IllegalStateException(
    "FILESYSTEM_OWNER_JOURNAL_REVIEW_REQUIRED: preserve the candidate and obtain owner recovery guidance",
)
