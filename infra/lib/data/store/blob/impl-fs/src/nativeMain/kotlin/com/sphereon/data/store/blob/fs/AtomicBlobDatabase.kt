/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.fs

internal actual fun openAtomicBlobDatabase(path: String): AtomicBlobDatabase =
    throw UnsupportedOperationException("Atomic SQLite blob storage is unavailable on this platform")

internal actual fun readAtomicBlobLayoutReadOnly(path: String): AtomicBlobLayout? =
    throw UnsupportedOperationException("Atomic SQLite blob storage is unavailable on this platform")
