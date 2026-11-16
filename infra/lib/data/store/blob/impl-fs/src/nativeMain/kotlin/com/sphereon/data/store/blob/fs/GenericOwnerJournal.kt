/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.fs
actual class FileSystemOwnerJournal actual constructor(path: String, create: Boolean) {
    actual fun read(): String? = throw UnsupportedOperationException("SQLite owner journal unavailable")
    internal actual fun recoverAndRead(): String? = throw UnsupportedOperationException("SQLite owner journal unavailable")
    actual fun write(payload: String) { throw UnsupportedOperationException("SQLite owner journal unavailable") }
}
