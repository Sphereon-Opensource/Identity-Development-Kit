/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.fs

import okio.use
import okio.FileSystem
import okio.Path.Companion.toPath
import okio.buffer
import kotlin.uuid.ExperimentalUuidApi
import kotlin.uuid.Uuid

/**
 * Read one owner journal under its owner lock. A rollback journal is recovered first in an
 * isolated bounded metadata-only copy. The original is opened writable only after [matchesOwner]
 * verifies the recovered exact owner identity. Old writers must already be quiescent.
 */
@OptIn(ExperimentalUuidApi::class)
fun readVerifiedFileSystemOwnerJournal(path: String, matchesOwner: (String) -> Boolean): String? {
    val fs = defaultFileSystem()
    val database = path.toPath()
    val rollback = (path + "-journal").toPath()
    val wal = (path + "-wal").toPath()
    val shm = (path + "-shm").toPath()
    require(fs.metadataOrNull(wal) == null && fs.metadataOrNull(shm) == null) { "WAL owner recovery is unsupported" }
    fun checkedFile(file: okio.Path, max: Long) {
        val metadata = fs.metadata(file)
        require(metadata.isRegularFile && metadata.symlinkTarget == null && (metadata.size ?: Long.MAX_VALUE) <= max) { "Unsafe or oversized owner journal file" }
    }
    checkedFile(database, 1_048_576)
    if (fs.metadataOrNull(rollback) == null) {
        val value = FileSystemOwnerJournal(path, false).read() ?: return null
        require(matchesOwner(value)) { "Filesystem owner identity mismatch" }
        return value
    }
    checkedFile(rollback, 8_388_608)
    requireSafeSqliteRollbackSidecars(path)
    val parent = requireNotNull(database.parent)
    val temporary = parent / (".owner-recovery-" + Uuid.random().toString())
    fs.createDirectory(temporary, mustCreate = true)
    val copiedDb = temporary / "owner.sqlite"
    val copiedJournal = temporary / "owner.sqlite-journal"
    try {
        fs.copy(database, copiedDb)
        fs.copy(rollback, copiedJournal)
        val recovered = FileSystemOwnerJournal(copiedDb.toString(), false).recoverAndRead()
            ?: error("Recovered owner journal has no identity")
        require(matchesOwner(recovered)) { "Recovered filesystem owner identity mismatch" }
        val original = FileSystemOwnerJournal(path, false).recoverAndRead()
            ?: error("Recovered original owner journal has no identity")
        require(matchesOwner(original) && original == recovered) { "Original owner journal changed during recovery" }
        return original
    } finally {
        if (fs.metadataOrNull(copiedJournal) != null) fs.delete(copiedJournal)
        if (fs.metadataOrNull(copiedDb) != null) fs.delete(copiedDb)
        fs.delete(temporary)
    }
}

/** A fresh authority cannot own rollback or WAL files that predate its exclusive main file. */
internal fun requireNoSqliteSidecars(path: String) {
    val fs = defaultFileSystem()
    for (suffix in listOf("-journal", "-wal", "-shm")) {
        require(fs.metadataOrNull((path + suffix).toPath()) == null) { "Unowned SQLite sidecar requires review" }
    }
}

/** Reject WAL/SHM and any super-journal trailer before allowing SQLite recovery. */
internal fun requireSafeSqliteRollbackSidecars(path: String) {
    val fs = defaultFileSystem()
    require(fs.metadataOrNull((path + "-wal").toPath()) == null && fs.metadataOrNull((path + "-shm").toPath()) == null) { "WAL recovery is unsupported" }
    val rollback = (path + "-journal").toPath()
    val metadata = fs.metadataOrNull(rollback) ?: return
    require(metadata.isRegularFile && metadata.symlinkTarget == null) { "Unsafe SQLite rollback journal" }
    val size = requireNotNull(metadata.size)
    if (size < 16) return
    val trailer = fs.openReadOnly(rollback).use { handle ->
        handle.source(size - 16).buffer().use { source -> source.readByteArray(16) }
    }
    // SQLite pager recognizes a super-journal name only with this trailing magic and a
    // non-zero name length. Reject that form regardless of checksum; SQLite itself rolls back.
    val magic = byteArrayOf(0xd9.toByte(), 0xd5.toByte(), 0x05, 0xf9.toByte(), 0x20, 0xa1.toByte(), 0x63, 0xd7.toByte())
    if (trailer.copyOfRange(8, 16).contentEquals(magic)) {
        val length = (0 until 4).fold(0L) { value, index -> (value shl 8) or (trailer[index].toLong() and 255) }
        require(length == 0L) { "SQLite super-journal recovery is unsupported" }
    }
}
