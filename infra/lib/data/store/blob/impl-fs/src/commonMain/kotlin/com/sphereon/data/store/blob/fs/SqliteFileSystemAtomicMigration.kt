/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.fs

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.data.store.blob.FileSystemAtomicLayoutRef
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.encodeToString
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import okio.use
import okio.ByteString.Companion.toByteString
import okio.FileSystem
import okio.Path.Companion.toPath
import okio.buffer

/** Explicit metadata-only legacy import into a SQLite transaction; no legacy body is opened. */
class SqliteFileSystemAtomicMigration {
    private val fs = defaultFileSystem()
    private val json = Json { encodeDefaults = true }
    private fun hash(bytes: ByteArray) = bytes.toByteString().sha256().hex()

    suspend fun prepare(legacyRoot: String, targetRoot: String, migrationId: String): IdkResult<FileSystemAtomicLayoutRef, IdkError> =
        prepareInternal(legacyRoot, targetRoot, migrationId, emptyList(), null)

    /** The callback must re-read the owning journal under its lock and attest the exact pending identity. */
    suspend fun prepareForPendingOwner(legacyRoot: String, targetRoot: String, migrationId: String, verifyPendingOwner: suspend () -> Boolean, excludedPrefixes: List<String> = emptyList()): IdkResult<FileSystemAtomicLayoutRef, IdkError> =
        prepareInternal(legacyRoot, targetRoot, migrationId, excludedPrefixes, verifyPendingOwner)

    suspend fun verify(receipt: FileSystemAtomicLayoutRef): IdkResult<Unit, IdkError> = try {
        val root = receipt.atomicRootDir.toPath()
        require(fs.metadata(root).isDirectory && fs.metadata(root).symlinkTarget == null && fs.canonicalize(root).toString() == receipt.atomicRootDir)
        val file = root / "blobs.sqlite"
        require(fs.metadata(file).isRegularFile && fs.metadata(file).symlinkTarget == null)
        requireSafeSqliteRollbackSidecars(file.toString())
        require(readAtomicBlobLayoutReadOnly(file.toString()) == AtomicBlobLayout(receipt.legacyRootDir, receipt.atomicRootDir, receipt.migrationId, receipt.manifestSha256, json.encodeToString(receipt.excludedPrefixes)))
        Ok(Unit)
    } catch (failure: SqliteOwnerRecoveryRequiredException) {
        Err(IdkError.fromString(code = SQLITE_OWNER_RECOVERY_REQUIRED_CODE, message = "SQLite owner recovery is required (${failure.sqliteCode})", exception = failure))
    } catch (cancelled: CancellationException) { throw cancelled } catch (failure: Exception) {
        Err(IdkError.fromString(code = "FILESYSTEM_ATOMIC_RECEIPT_MISMATCH", message = "SQLite blob receipt verification failed: ${failure.message}", exception = failure))
    }

    /** Recover the blob DB only after the durable owner journal re-confirms this receipt. */
    suspend fun verifyForOwner(receipt: FileSystemAtomicLayoutRef, verifyOwner: suspend () -> Boolean): IdkResult<Unit, IdkError> {
        val direct = verify(receipt)
        if (direct.isOk) return claimCommittedLegacyRoot(receipt)
        // A generic verification failure never authorizes a writable open. The JS
        // adapter must identify the specific rollback-recovery SQLite code first.
        if (direct.error.code != SQLITE_OWNER_RECOVERY_REQUIRED_CODE) return direct
        return try {
            require(verifyOwner()) { "Filesystem owner receipt is not verified" }
            val path = (receipt.atomicRootDir.toPath() / "blobs.sqlite").toString()
            require(fs.metadataOrNull((path + "-journal").toPath()) != null) { "No recoverable rollback journal" }
            requireSafeSqliteRollbackSidecars(path)
            val database = openAtomicBlobDatabase(path)
            try { database.verify(AtomicBlobLayout(receipt.legacyRootDir, receipt.atomicRootDir, receipt.migrationId, receipt.manifestSha256, json.encodeToString(receipt.excludedPrefixes))) }
            finally { database.close() }
            val recovered = verify(receipt)
            if (recovered.isOk) claimCommittedLegacyRoot(receipt) else recovered
        } catch (cancelled: CancellationException) { throw cancelled } catch (failure: Exception) {
            Err(IdkError.fromString(code = "FILESYSTEM_ATOMIC_RECEIPT_MISMATCH", message = "SQLite owner recovery failed: ${failure.message}", exception = failure))
        }
    }

    /**
     * A receipt committed before claims existed leaves its legacy root unclaimed. The owner re-verified
     * the receipt, so it records the claim now; the SQLite rows reference those bodies, and a legacy
     * writer must never change them. A removed legacy root needs no claim.
     */
    private suspend fun claimCommittedLegacyRoot(receipt: FileSystemAtomicLayoutRef): IdkResult<Unit, IdkError> = try {
        val legacy = receipt.legacyRootDir.toPath()
        if (fs.metadataOrNull(legacy) != null) {
            FileSystemBlobStore.withLegacyRootLock(legacyRootIdentity(fs, legacy)) {
                claimLegacyLayout(fs, legacy, receipt.migrationId, receipt.atomicRootDir)
            }
        }
        Ok(Unit)
    } catch (cancelled: CancellationException) { throw cancelled } catch (failure: Exception) {
        Err(IdkError.fromString(code = "FILESYSTEM_ATOMIC_RECEIPT_MISMATCH", message = "Legacy filesystem claim failed: ${failure.message}", exception = failure))
    }

    private suspend fun prepareInternal(legacyRoot: String, targetRoot: String, migrationId: String, excludedPrefixes: List<String>, verifyPendingOwner: (suspend () -> Boolean)?): IdkResult<FileSystemAtomicLayoutRef, IdkError> {
        return try {
        require(supportsPlatformFileLock()) { "Atomic SQLite filesystem backend is unavailable on this platform" }
        require(migrationId.matches(Regex("[A-Za-z0-9_-]{1,128}")))
        val legacy = fs.canonicalize(legacyRoot.toPath())
        val requested = targetRoot.toPath()
        require(requested.isAbsolute)
        val parent = fs.canonicalize(requireNotNull(requested.parent))
        val target = parent / requested.name
        require(fs.metadataOrNull(target)?.symlinkTarget == null)
        val a = legacy.toString().trimEnd('/', '\\')
        val b = target.toString().trimEnd('/', '\\')
        require(a != b && !a.startsWith("$b/") && !b.startsWith("$a/") && !a.startsWith("$b\\") && !b.startsWith("$a\\"))
        if (fs.metadataOrNull(target) == null) fs.createDirectories(target)
        require(fs.metadata(target).isDirectory && fs.canonicalize(target).toString() == target.toString())
        val allowed = setOf("blobs.sqlite", "blobs.sqlite-journal", "blobs.sqlite-wal", "blobs.sqlite-shm")
        val targetContents = fs.list(target)
        require(targetContents.all { it.name in allowed && fs.metadata(it).symlinkTarget == null && fs.metadata(it).isRegularFile }) { "Atomic target contains unrelated files" }
        require(targetContents.any { it.name == "blobs.sqlite" } || targetContents.isEmpty()) { "Atomic target contains orphaned SQLite sidecars" }
        require(excludedPrefixes == excludedPrefixes.distinct().sorted()) { "Exclusions must be unique and sorted" }
        for (prefix in excludedPrefixes) require(prefix.isNotBlank() && !prefix.startsWith('/') && !prefix.contains('\\') && !prefix.contains(':') && !prefix.contains('\u0000') && prefix.split('/').all { it.isNotBlank() && it != "." && it != ".." })
        // Claim the legacy root before reading it: from here on the legacy store refuses writes, so
        // the manifest below and the bodies the SQLite rows reference cannot change underneath us.
        FileSystemBlobStore.withLegacyRootLock(legacyRootIdentity(fs, legacy)) { claimLegacyLayout(fs, legacy, migrationId, b) }
        fun excluded(path: String) = excludedPrefixes.any { path == it || path.startsWith("$it/") }
        val files = mutableListOf<Pair<String, okio.Path>>()
        fun walk(dir: okio.Path, prefix: String) {
            for (entry in fs.list(dir).sortedBy { it.name }) {
                val relative = if (prefix.isEmpty()) entry.name else "$prefix/${entry.name}"
                if (excluded(relative)) continue
                // A nested store's own claim is that store's ownership record, never a blob of this one.
                if (isLegacyMigrationClaimName(entry.name) && fs.metadata(entry).isRegularFile) continue
                require(relative.isNotBlank() && !relative.startsWith('/') && !relative.contains('\\') && !relative.contains(':') && !relative.contains('\u0000') && relative.split('/').all { it.isNotBlank() && it != "." && it != ".." })
                val metadata = fs.metadata(entry)
                require(metadata.symlinkTarget == null) { "Legacy source contains a symbolic link" }
                if (metadata.isDirectory) walk(entry, relative)
                else if (metadata.isRegularFile) {
                    require(!entry.name.endsWith(".tmp") && !entry.name.endsWith(".write-lock"))
                    if (entry.name.endsWith(".meta.json")) {
                        require(!entry.name.endsWith(".meta.json.meta.json"))
                        require(fs.metadataOrNull(entry.toString().removeSuffix(".meta.json").toPath())?.isRegularFile == true)
                    } else files += relative to entry
                }
            }
        }
        walk(legacy, "")
        val records = linkedMapOf<String, String>()
        val paths = linkedMapOf<String, String>()
        val seeds = mutableListOf<AtomicBlobSeed>()
        for ((path, payload) in files) {
            val sidecarPath = (payload.toString() + ".meta.json").toPath()
            val sidecarMeta = fs.metadata(sidecarPath)
            require(sidecarMeta.isRegularFile && sidecarMeta.symlinkTarget == null)
            val sidecarBytes = fs.source(sidecarPath).buffer().use { it.readByteArray() }
            val sidecar = json.decodeFromString<SidecarMetadata>(sidecarBytes.decodeToString())
            val payloadMetadata = fs.metadata(payload)
            val size = requireNotNull(payloadMetadata.size)
            require(sidecar.revision > 0 && size >= 0)
            val seed = AtomicLegacyEntry(path, payload.toString(), sidecar.revision, size, sidecar.contentType, hash(sidecarBytes))
            val id = hash(path.encodeToByteArray())
            require(records.put(id, hash(json.encodeToString(seed).encodeToByteArray())) == null)
            paths[id] = path
            seeds += AtomicBlobSeed(path, seed.revision, seed.contentType, seed.sizeBytes, seed.legacyPath, payloadMetadata.createdAtMillis, payloadMetadata.lastModifiedAtMillis)
        }
        val manifest = AtomicLayoutManifest(legacyRootDir = a, atomicRootDir = b, migrationId = migrationId, records = records, paths = paths, excludedPrefixes = excludedPrefixes)
        val digest = hash(json.encodeToString(manifest).encodeToByteArray())
        val receipt = FileSystemAtomicLayoutRef(a, b, migrationId, digest, excludedPrefixes)
        val databasePath = target / "blobs.sqlite"
        val existed = fs.metadataOrNull(databasePath) != null
        val expected = AtomicBlobLayout(a, b, migrationId, digest, json.encodeToString(excludedPrefixes))
        if (existed) {
            requireSafeSqliteRollbackSidecars(databasePath.toString())
            val existing = if (fs.metadata(databasePath).size == 0L) null else try {
                readAtomicBlobLayoutReadOnly(databasePath.toString())
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: SqliteOwnerRecoveryRequiredException) {
                require(verifyPendingOwner?.invoke() == true) { "Existing target has no owner-pending proof" }
                require(fs.metadataOrNull((databasePath.toString() + "-journal").toPath()) != null) { "Existing target is not recoverable" }
                requireSafeSqliteRollbackSidecars(databasePath.toString())
                val recovering = openAtomicBlobDatabase(databasePath.toString())
                try { recovering.verify(expected) } finally { recovering.close() }
                expected
            }
            if (existing != null) require(existing == expected) { "Existing target has a different authority" }
            else {
                require(verifyPendingOwner?.invoke() == true) { "Existing target has no owner-pending proof" }
                val database = openAtomicBlobDatabase(databasePath.toString())
                try { database.initialize(expected, seeds) } finally { database.close() }
            }
        } else {
            // Exclusively reserve the candidate; a crash before the SQLite commit leaves an
            // unowned file that generic preparation refuses on retry.
            requireNoSqliteSidecars(databasePath.toString())
            fs.sink(databasePath, mustCreate = true).buffer().use { }
            requireNoSqliteSidecars(databasePath.toString())
            val database = openAtomicBlobDatabase(databasePath.toString())
            try { database.initialize(expected, seeds) } finally { database.close() }
        }
        Ok(receipt)
    } catch (cancelled: CancellationException) { throw cancelled } catch (failure: Exception) {
        Err(IdkError.fromString(code = "FILESYSTEM_ATOMIC_MIGRATION_FAILED", message = "SQLite blob migration failed: ${failure.message}", exception = failure))
        }
    }
}
