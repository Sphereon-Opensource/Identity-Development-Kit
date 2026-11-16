/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */

package com.sphereon.data.store.blob.fs

internal actual fun supportsPlatformFileLock(): Boolean = false

internal actual suspend fun <T> withPlatformFileLock(path: String, block: suspend () -> T): T =
    error("OS-owned filesystem locks are unavailable on this target")

internal actual fun syncPlatformFileAndDirectory(file: String, directory: String): Unit =
    error("Durable filesystem sync is unavailable on this target")

internal actual fun syncPlatformDirectory(directory: String): Unit =
    error("Durable filesystem directory sync is unavailable on this target")
