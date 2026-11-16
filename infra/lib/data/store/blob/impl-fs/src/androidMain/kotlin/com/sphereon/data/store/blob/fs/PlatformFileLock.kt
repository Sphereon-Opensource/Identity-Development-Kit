/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */

package com.sphereon.data.store.blob.fs

import java.io.RandomAccessFile
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.concurrent.ConcurrentHashMap

internal actual fun supportsPlatformFileLock(): Boolean = android.os.Build.VERSION.SDK_INT >= 26

private val processLocks = ConcurrentHashMap<String, Mutex>()

internal actual suspend fun <T> withPlatformFileLock(path: String, block: suspend () -> T): T =
    processLocks.computeIfAbsent(java.io.File(path).canonicalPath) { Mutex() }.withLock {
        RandomAccessFile(path, "rw").use { file ->
            file.channel.lock().use { block() }
        }
    }

internal actual fun syncPlatformFileAndDirectory(file: String, directory: String) {
    RandomAccessFile(file, "rw").use { it.fd.sync() }
    java.nio.channels.FileChannel.open(java.nio.file.Paths.get(directory), java.nio.file.StandardOpenOption.READ).use { it.force(true) }
}

internal actual fun syncPlatformDirectory(directory: String) {
    java.nio.channels.FileChannel.open(java.nio.file.Paths.get(directory), java.nio.file.StandardOpenOption.READ).use { it.force(true) }
}
