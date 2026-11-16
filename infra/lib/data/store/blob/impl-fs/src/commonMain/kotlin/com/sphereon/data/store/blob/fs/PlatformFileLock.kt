/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */

package com.sphereon.data.store.blob.fs

/** True only where an OS-owned lock is released by the operating system on process exit. */
internal expect fun supportsPlatformFileLock(): Boolean

internal expect suspend fun <T> withPlatformFileLock(path: String, block: suspend () -> T): T

/** Fail if the platform cannot durably flush both the file and its containing directory. */
internal expect fun syncPlatformFileAndDirectory(file: String, directory: String)

internal expect fun syncPlatformDirectory(directory: String)
