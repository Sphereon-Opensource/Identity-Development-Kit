/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.fs

import kotlinx.serialization.Serializable
import okio.FileSystem
import okio.Path.Companion.toPath

@Serializable
data class FileSystemLegacyInventory(val root: String, val exists: Boolean, val regularFiles: Long, val bytes: Long, val symbolicLinks: Long)

/** Non-destructive metadata inventory; it never opens or classifies blob contents. */
fun inspectFileSystemLegacyRoots(roots: List<String>): List<FileSystemLegacyInventory> {
    val fs = defaultFileSystem()
    return roots.distinct().map { raw ->
        val root = raw.toPath()
        require(root.isAbsolute) { "Inventory roots must be absolute" }
        val metadata = fs.metadataOrNull(root)
        if (metadata == null) FileSystemLegacyInventory(raw, false, 0, 0, 0)
        else {
            var files = if (metadata.isRegularFile) 1L else 0L
            var bytes = if (metadata.isRegularFile) metadata.size ?: 0L else 0L
            var links = if (metadata.symlinkTarget != null) 1L else 0L
            if (metadata.isDirectory && metadata.symlinkTarget == null) for (path in fs.listRecursively(root)) {
                val item = fs.metadata(path)
                if (item.symlinkTarget != null) links++
                else if (item.isRegularFile) { files++; bytes += item.size ?: 0L }
            }
            FileSystemLegacyInventory(raw, true, files, bytes, links)
        }
    }
}
