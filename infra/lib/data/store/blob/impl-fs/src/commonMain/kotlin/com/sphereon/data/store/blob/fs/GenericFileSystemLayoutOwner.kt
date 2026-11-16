/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.fs

import com.sphereon.data.store.blob.FileSystemAtomicLayoutRef
import com.sphereon.data.store.blob.FileSystemAtomicPreparation
import com.sphereon.data.store.blob.FileSystemOwnershipReviewRequiredException
import kotlinx.serialization.Serializable
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import okio.FileSystem
import okio.Path.Companion.toPath

@Serializable
private data class GenericLayoutJournalRecord(
    val version: Int = 1,
    val source: String,
    val target: String,
    val journal: String,
    val migrationId: String,
    val excludedPrefixes: List<String>,
    val receipt: FileSystemAtomicLayoutRef? = null,
)

/** One explicit journal for one configured store; caller supplies all locations and identity. */
class GenericFileSystemLayoutOwner {
    private val fs = defaultFileSystem()
    private val json = Json { encodeDefaults = true }

    suspend fun prepare(sourceRoot: String, input: FileSystemAtomicPreparation): FileSystemAtomicLayoutRef {
        require(supportsPlatformFileLock()) { "SQLite filesystem preparation is unavailable on this platform" }
        val sourceRequested = sourceRoot.toPath()
        val targetRequested = input.targetRootDir.toPath()
        val journalRequested = input.ownerJournalPath.toPath()
        require(sourceRequested.isAbsolute && targetRequested.isAbsolute && journalRequested.isAbsolute)
        fun rejectLinks(path: okio.Path) {
            var cursor = requireNotNull(path.root)
            for (segment in path.segments) {
                cursor /= segment
                require(fs.metadataOrNull(cursor)?.symlinkTarget == null) { "Filesystem owner paths must not traverse symbolic links" }
            }
        }
        rejectLinks(sourceRequested)
        rejectLinks(targetRequested)
        rejectLinks(journalRequested)
        val sourceParent = fs.canonicalize(requireNotNull(sourceRequested.parent))
        val targetParent = fs.canonicalize(requireNotNull(targetRequested.parent))
        val journalParent = fs.canonicalize(requireNotNull(journalRequested.parent))
        val source = sourceParent / sourceRequested.name
        val target = targetParent / targetRequested.name
        val journal = journalParent / journalRequested.name
        val lock = (journal.toString() + ".lock").toPath()
        require(fs.metadataOrNull(lock)?.symlinkTarget == null && fs.metadataOrNull(journal)?.symlinkTarget == null)
        fun inside(a: String, b: String) = a == b || a.startsWith("$b/") || a.startsWith("$b\\")
        require(!inside(journal.toString(), source.toString()) && !inside(journal.toString(), target.toString())) { "Owner journal must be outside the source and target" }
        val normalizedExclusions = input.excludedPrefixes.sorted()
        val expected = GenericLayoutJournalRecord(source = source.toString(), target = target.toString(), journal = journal.toString(), migrationId = input.migrationId, excludedPrefixes = normalizedExclusions)
        return withPlatformFileLock(lock.toString()) {
            val existing = fs.metadataOrNull(journal)
            if (existing == null) {
                val reviewPaths = input.legacyReviewPaths.filter { path ->
                    val candidate = path.toPath()
                    require(candidate.isAbsolute) { "Legacy review paths must be absolute" }
                    fs.metadataOrNull(candidate) != null
                }
                if (reviewPaths.isNotEmpty()) throw FileSystemOwnershipReviewRequiredException(reviewPaths)
            }
            val current = if (existing == null) null else {
                require(existing.isRegularFile && existing.symlinkTarget == null)
                val value = requireNotNull(readVerifiedFileSystemOwnerJournal(journal.toString()) { raw ->
                    val record = runCatching { json.decodeFromString<GenericLayoutJournalRecord>(raw) }.getOrNull()
                    record != null && record.version == 1 && record.copy(receipt = null) == expected
                })
                json.decodeFromString<GenericLayoutJournalRecord>(value)
            }
            val migration = SqliteFileSystemAtomicMigration()
            if (fs.metadataOrNull(source) == null) {
                if (existing == null) {
                    require(input.allowCreateEmpty && fs.metadataOrNull(target) == null) { "Filesystem source is missing" }
                    fs.createDirectories(source)
                } else {
                    // A completed migration may remove its now-empty legacy source directory.
                    // Only reopen that layout when the locked owner journal contains the exact
                    // verified receipt; a pending, corrupt, or unrelated target still fails closed.
                    val receipt = requireNotNull(current?.receipt) { "Filesystem source is missing" }
                    require(receipt.legacyRootDir == expected.source && receipt.atomicRootDir == expected.target &&
                        receipt.migrationId == expected.migrationId && receipt.excludedPrefixes == expected.excludedPrefixes)
                    val verified = migration.verifyForOwner(receipt) {
                        val latest = FileSystemOwnerJournal(journal.toString(), false).read()
                        latest != null && json.decodeFromString<GenericLayoutJournalRecord>(latest) == current
                    }
                    if (verified.isErr) error("Filesystem receipt verification failed: ${verified.error.message}")
                    return@withPlatformFileLock receipt
                }
            }
            require(fs.metadata(source).isDirectory && fs.metadata(source).symlinkTarget == null && fs.canonicalize(source) == source)
            val owned = current ?: run {
                require(fs.metadataOrNull(target) == null) { "Atomic target is not owned by this journal" }
                FileSystemOwnerJournal(journal.toString(), true).write(json.encodeToString(expected))
                expected
            }
            require(owned.version == 1 && owned.copy(receipt = null) == expected) { "Filesystem owner identity mismatch" }
            val receipt = owned.receipt ?: run {
                val result = migration.prepareForPendingOwner(owned.source, owned.target, owned.migrationId, {
                    val latest = FileSystemOwnerJournal(journal.toString(), false).read()
                    latest != null && json.decodeFromString<GenericLayoutJournalRecord>(latest) == owned && owned.receipt == null
                }, owned.excludedPrefixes)
                if (result.isErr) error("Filesystem preparation failed: ${result.error.message}")
                result.value
            }
            require(receipt.legacyRootDir == owned.source && receipt.atomicRootDir == owned.target && receipt.migrationId == owned.migrationId && receipt.excludedPrefixes == owned.excludedPrefixes)
            val verified = migration.verifyForOwner(receipt) {
                val latest = FileSystemOwnerJournal(journal.toString(), false).read()
                latest != null && json.decodeFromString<GenericLayoutJournalRecord>(latest) == owned
            }
            if (verified.isErr) error("Filesystem receipt verification failed: ${verified.error.message}")
            if (owned.receipt == null) FileSystemOwnerJournal(journal.toString(), false).write(json.encodeToString(owned.copy(receipt = receipt)))
            receipt
        }
    }
}
