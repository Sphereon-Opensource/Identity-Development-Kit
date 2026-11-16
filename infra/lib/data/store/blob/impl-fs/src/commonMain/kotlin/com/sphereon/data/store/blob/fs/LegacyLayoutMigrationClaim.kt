/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.fs

import okio.FileSystem
import okio.IOException
import okio.Path
import okio.buffer
import okio.use

/**
 * Suffix of the claim file that sits beside a legacy filesystem root (`<root>.atomic-migration-claim`).
 *
 * An atomic migration writes the claim before it reads the legacy layout. From then on the legacy
 * files belong to that migration: while it runs it imports them, and once it has committed the
 * SQLite authority keeps reading the original bodies by reference. The legacy [FileSystemBlobStore]
 * therefore refuses every mutation of a claimed root, and only of a claimed root. An unclaimed
 * legacy root stays writable, so a store that has not been prepared yet keeps working and its data
 * is migrated by the first preparation.
 *
 * The claim lives outside the root so a completed migration can still remove an empty legacy
 * directory. Names ending in this suffix are reserved: the legacy store never reads, writes or lists
 * them, and the migration does not import them, so a nested store's claim is never mistaken for a blob.
 */
internal const val LEGACY_MIGRATION_CLAIM_SUFFIX: String = ".atomic-migration-claim"

internal fun isLegacyMigrationClaimName(name: String): Boolean = name.endsWith(LEGACY_MIGRATION_CLAIM_SUFFIX)

/**
 * The identity of a legacy root: its canonical path when it (or its parent) exists, so that a
 * configured spelling and the migration's canonical spelling resolve to the same claim and lock.
 */
internal fun legacyRootIdentity(fileSystem: FileSystem, root: Path): Path {
    if (fileSystem.metadataOrNull(root) != null) return fileSystem.canonicalize(root)
    val parent = root.parent ?: return root.normalized()
    return if (fileSystem.metadataOrNull(parent) != null) fileSystem.canonicalize(parent) / root.name else root.normalized()
}

internal fun legacyMigrationClaimPath(fileSystem: FileSystem, root: Path): Path {
    val identity = legacyRootIdentity(fileSystem, root)
    val parent = requireNotNull(identity.parent) { "A legacy filesystem root must have a parent directory" }
    return parent / (identity.name + LEGACY_MIGRATION_CLAIM_SUFFIX)
}

internal fun isLegacyLayoutClaimed(fileSystem: FileSystem, root: Path): Boolean =
    fileSystem.metadataOrNull(legacyMigrationClaimPath(fileSystem, root)) != null

/**
 * Records that [migrationId] targeting [atomicRootDir] owns the legacy root [legacyRoot]. Repeating
 * the same claim is a no-op and completes a claim that an interrupted run left partially written. A
 * claim by a different migration is refused, so two migrations never import the same legacy files.
 */
internal fun claimLegacyLayout(
    fileSystem: FileSystem,
    legacyRoot: Path,
    migrationId: String,
    atomicRootDir: String,
) {
    val claim = legacyMigrationClaimPath(fileSystem, legacyRoot)
    val expected = "v1\n$migrationId\n$atomicRootDir\n"
    fun current(): String? {
        val metadata = fileSystem.metadataOrNull(claim) ?: return null
        require(metadata.symlinkTarget == null && metadata.isRegularFile && (metadata.size ?: 0L) <= 4096L) {
            "Legacy migration claim is not a regular file"
        }
        return fileSystem.source(claim).buffer().use { it.readUtf8() }
    }
    fun accept(existing: String): Boolean {
        if (existing == expected) return true
        // Only this migration's own interrupted write can leave a strict prefix of its claim.
        require(expected.startsWith(existing)) { "Legacy filesystem source is claimed by another migration" }
        fileSystem.sink(claim).buffer().use { it.writeUtf8(expected) }
        return true
    }
    current()?.let { if (accept(it)) return }
    try {
        fileSystem.sink(claim, mustCreate = true).buffer().use { it.writeUtf8(expected) }
    } catch (raced: IOException) {
        val existing = current() ?: throw raced
        accept(existing)
    }
}
