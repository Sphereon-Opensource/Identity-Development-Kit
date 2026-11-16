/*
 * Copyright 2023-2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.sphereon.data.store.blob.fs

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.data.store.blob.BlobByteSource
import com.sphereon.data.store.blob.BlobDescriptor
import com.sphereon.data.store.blob.BlobInfo
import com.sphereon.data.store.blob.BlobMetadata
import com.sphereon.data.store.blob.BlobReadRange
import com.sphereon.data.store.blob.BlobReadStream
import com.sphereon.data.store.blob.BlobStore
import com.sphereon.data.store.blob.BlobStoreCapabilities
import com.sphereon.data.store.blob.BlobStoreError
import com.sphereon.data.store.blob.BlobStoreSchemes
import com.sphereon.data.store.blob.DEFAULT_BLOB_STREAM_CHUNK_SIZE
import com.sphereon.data.store.blob.ListOptions
import com.sphereon.data.store.blob.ListResult
import com.sphereon.data.store.blob.PutOptions
import com.sphereon.data.store.blob.ResolvedBlobInfo
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okio.Buffer
import okio.BufferedSource
import okio.FileSystem
import okio.Path
import okio.Path.Companion.toPath
import okio.buffer
import okio.use
import kotlin.time.Clock
import kotlin.time.Instant
import kotlin.uuid.ExperimentalUuidApi
import kotlin.uuid.Uuid

/**
 * Filesystem-backed blob store using okio for KMP filesystem access.
 *
 * Stores tier 1 metadata (contentType) as a `.meta.json` sidecar file.
 * Tier 2 application metadata is handled by [BlobMetadataIndex] (KvStore), not by the filesystem.
 *
 * This is the legacy layout. A configured atomic receipt selects [SqliteAtomicBlobStore] instead. Once
 * an atomic migration has claimed this root (see [LEGACY_MIGRATION_CLAIM_SUFFIX]) the files belong to
 * that migration, and every mutation here is refused so no write can land beside or under the
 * imported bodies. An unclaimed root is an ordinary writable store.
 */
class FileSystemBlobStore(
    private val rootDir: String,
    private val autoCreateDirs: Boolean = true,
    private val fileSystem: FileSystem = defaultFileSystem(),
) : BlobStore {
    /**
     * The lock for this store's root directory. The factory creates a store per session, so the lock is
     * shared by every instance over the same root in this process; a per-instance lock would let two
     * sessions pass the same conditional-write check and both commit.
     */
    private suspend fun rootLock(): Mutex = lockFor(legacyRootIdentity(fileSystem, rootDir.toPath()).toString())

    /** Refuses a mutation of a root that an atomic migration has claimed; called under [rootLock]. */
    private fun claimedRootRefusal(): IdkError? =
        if (isLegacyLayoutClaimed(fileSystem, rootDir.toPath())) {
            BlobStoreError.Unsupported("legacy filesystem layout is owned by an atomic migration and is read-only").toIdkError()
        } else {
            null
        }

    override val schemeId: String = BlobStoreSchemes.FILESYSTEM

    override val capabilities: BlobStoreCapabilities =
        BlobStoreCapabilities.SIMPLE.copy(
            supportsEtag = false,
            supportsRevisions = false,
            supportsConditionalWrites = false,
            supportsStreamingRead = true,
            supportsStreamingWrite = false,
            supportsCopy = false,
            supportsMove = false,
            supportsBulkDelete = false,
            supportsRangeReads = true,
            supportsIntegrityVerification = true,
        )

    private fun confinedPath(raw: String): Path {
        val value = raw.trimEnd('/')
        require(value.isNotEmpty() && !value.startsWith('/') && !value.contains('\\') && !value.contains(':') && !value.contains('\u0000')) { "Blob path must be relative" }
        val segments = value.split('/')
        require(segments.all { it.isNotEmpty() && it != "." && it != ".." }) { "Blob path contains an invalid segment" }
        require(segments.none(::isLegacyMigrationClaimName)) { "Blob path uses a reserved migration claim name" }
        var current = rootDir.toPath()
        for (segment in segments) {
            current /= segment
            require(fileSystem.metadataOrNull(current)?.symlinkTarget == null) { "Blob path must not traverse symbolic links" }
        }
        return current
    }

    private fun resolvePath(info: BlobInfo): Path = confinedPath(requireNotNull(info.path) { "BlobInfo.path must not be null" })

    private fun metaPath(blobPath: Path): Path = (blobPath.toString() + ".meta.json").toPath()

    override suspend fun putIfAbsent(
        target: BlobInfo,
        data: ByteArray,
    ): IdkResult<BlobDescriptor, IdkError> = put(target, data, PutOptions.NO_OVERWRITE)

    @OptIn(ExperimentalUuidApi::class)
    override suspend fun put(
        target: BlobInfo,
        data: ByteArray,
        options: PutOptions,
    ): IdkResult<BlobDescriptor, IdkError> =
        rootLock().withLock {
            var writeLock: Path? = null
            try {
                claimedRootRefusal()?.let { return@withLock Err(it) }
                val effectiveInfo =
                    if (target.path == null) {
                        target.copy(path = Uuid.random().toString())
                    } else {
                        target
                    }
                val path = resolvePath(effectiveInfo)
                writeLock = acquireWriteLock(path, options)
                val currentRevision = validateConditionalPut(path, options)
                val nextRevision = if (currentRevision == null) 1L else currentRevision + 1L

                if (!options.overwrite && fileSystem.exists(path)) {
                    return@withLock Err(BlobStoreError.AlreadyExists(effectiveInfo.path!!).toIdkError())
                }

                if (autoCreateDirs) {
                    path.parent?.let { parent ->
                        fileSystem.createDirectories(parent)
                    }
                }

                // Written beside the blob and moved over it, so no reader in any process sees a partial blob.
                val temporary = (path.toString() + ".put-${Uuid.random()}.tmp").toPath()
                try {
                    fileSystem.sink(temporary).buffer().use { sink -> sink.write(data) }
                    fileSystem.atomicMove(temporary, path)
                } finally {
                    if (fileSystem.exists(temporary)) fileSystem.delete(temporary)
                }

                val metadata = effectiveInfo.toBlobMetadata()
                writeSidecarMetadata(path, SidecarMetadata(contentType = metadata.contentType, revision = nextRevision))

                val fsMetadata = fileSystem.metadata(path)
                Ok(toDescriptor(effectiveInfo.path!!, fsMetadata, readSidecarMetadata(path), metadata))
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: ConditionalWritePreconditionFailed) {
                Err(BlobStoreError.PreconditionFailed("conditional filesystem write precondition failed").toIdkError())
            } catch (expected: Exception) {
                Err(IdkError.fromString(message = "Failed to put blob '${target.path}': ${expected.message}", exception = expected, code = "BLOB_PUT_FAILED"))
            } finally {
                writeLock?.let(::releaseWriteLock)
            }
        }

    @OptIn(ExperimentalUuidApi::class)
    override suspend fun putStream(
        target: BlobInfo,
        source: BlobByteSource,
        options: PutOptions,
    ): IdkResult<BlobDescriptor, IdkError> =
        rootLock().withLock {
            var temporaryPath: Path? = null
            var writeLock: Path? = null
            try {
                claimedRootRefusal()?.let { return@withLock Err(it) }
                val effectiveInfo = target.copy(path = target.path ?: Uuid.random().toString())
                val path = resolvePath(effectiveInfo)
                writeLock = acquireWriteLock(path, options)
                val currentRevision = validateConditionalPut(path, options)
                val nextRevision = if (currentRevision == null) 1L else currentRevision + 1L
                if (!options.overwrite && fileSystem.exists(path)) {
                    return@withLock Err(BlobStoreError.AlreadyExists(effectiveInfo.path!!).toIdkError())
                }
                if (autoCreateDirs) {
                    path.parent?.let { fileSystem.createDirectories(it) }
                }

                val temp = (path.toString() + ".upload-${Uuid.random()}.tmp").toPath()
                temporaryPath = temp
                var totalSize = 0L
                fileSystem.sink(temp).buffer().use { sink ->
                    while (true) {
                        val readResult = source.read(DEFAULT_BLOB_STREAM_CHUNK_SIZE)
                        if (readResult.isErr) {
                            return@withLock Err(readResult.error)
                        }
                        val chunk = readResult.value ?: break
                        if (chunk.isEmpty()) {
                            return@withLock Err(BlobStoreError.BackendError("Blob stream returned an empty chunk before EOF").toIdkError())
                        }
                        totalSize += chunk.size
                        if (totalSize > capabilities.maxBlobSizeBytes) {
                            return@withLock Err(BlobStoreError.QuotaExceeded("Blob stream exceeds max size ${capabilities.maxBlobSizeBytes}").toIdkError())
                        }
                        sink.write(chunk)
                    }
                }
                fileSystem.atomicMove(temp, path)
                temporaryPath = null

                val metadata = effectiveInfo.toBlobMetadata()
                writeSidecarMetadata(path, SidecarMetadata(contentType = metadata.contentType, revision = nextRevision))
                val fsMetadata = fileSystem.metadata(path)
                Ok(toDescriptor(effectiveInfo.path!!, fsMetadata, readSidecarMetadata(path), metadata))
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: ConditionalWritePreconditionFailed) {
                Err(BlobStoreError.PreconditionFailed("conditional filesystem stream write precondition failed").toIdkError())
            } catch (expected: Exception) {
                Err(
                    IdkError.fromString(
                        message = "Failed to stream blob '${target.path}': ${expected.message}",
                        exception = expected,
                        code = "BLOB_PUT_FAILED",
                    ),
                )
            } finally {
                writeLock?.let(::releaseWriteLock)
                try {
                    source.close()
                } catch (_: Exception) {
                    // The operation result is authoritative; close failures must not hide it.
                }
                temporaryPath?.let { temp ->
                    if (fileSystem.exists(temp)) {
                        fileSystem.delete(temp)
                    }
                }
            }
        }

    override suspend fun get(info: BlobInfo): IdkResult<ResolvedBlobInfo, IdkError> =
        rootLock().withLock {
            try {
                val path = resolvePath(info)
                if (!fileSystem.exists(path)) {
                    return@withLock Err(BlobStoreError.NotFound(info.path!!).toIdkError())
                }

                val data =
                    fileSystem.source(path).buffer().use { source ->
                        source.readByteArray()
                    }

                val sidecar = readSidecarMetadata(path)
                val fsMetadata = fileSystem.metadata(path)
                val descriptor = toDescriptor(info.path!!, fsMetadata, sidecar)

                Ok(ResolvedBlobInfo.fromContent(info, data, descriptor))
            } catch (expected: Exception) {
                Err(IdkError.fromString(message = "Failed to get blob '${info.path}': ${expected.message}", exception = expected, code = "BLOB_GET_FAILED"))
            }
        }

    override suspend fun openRead(info: BlobInfo): IdkResult<BlobReadStream, IdkError> =
        rootLock().withLock {
            try {
                val path = resolvePath(info)
                if (!fileSystem.exists(path)) {
                    return@withLock Err(BlobStoreError.NotFound(info.path!!).toIdkError())
                }
                val descriptor = toDescriptor(info.path!!, fileSystem.metadata(path), readSidecarMetadata(path))
                Ok(
                    BlobReadStream(
                        descriptor = descriptor,
                        source = OkioBlobByteSource(fileSystem.source(path).buffer()),
                    ),
                )
            } catch (expected: Exception) {
                Err(IdkError.fromString(message = "Failed to open blob '${info.path}': ${expected.message}", exception = expected, code = "BLOB_GET_FAILED"))
            }
        }

    override suspend fun openReadRange(
        info: BlobInfo,
        range: BlobReadRange,
    ): IdkResult<BlobReadStream, IdkError> =
        rootLock().withLock {
            try {
                val path = resolvePath(info)
                if (!fileSystem.exists(path)) return@withLock Err(BlobStoreError.NotFound(info.path!!).toIdkError())
                val metadata = fileSystem.metadata(path)
                val size = metadata.size ?: 0L
                if (range.startInclusive > size) {
                    return@withLock Err(BlobStoreError.PreconditionFailed("Range starts beyond end of blob: ${info.path}").toIdkError())
                }
                val source = fileSystem.source(path).buffer()
                source.skip(range.startInclusive)
                val length = (range.endExclusive?.coerceAtMost(size) ?: size) - range.startInclusive
                Ok(
                    BlobReadStream(
                        descriptor = toDescriptor(info.path!!, metadata, readSidecarMetadata(path)),
                        source = OkioBlobByteSource(source, length),
                    ),
                )
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (expected: Exception) {
                Err(IdkError.fromString(message = "Failed to open blob range '${info.path}': ${expected.message}", exception = expected, code = "BLOB_GET_FAILED"))
            }
        }

    override suspend fun delete(info: BlobInfo): IdkResult<Boolean, IdkError> =
        rootLock().withLock {
            try {
                claimedRootRefusal()?.let { return@withLock Err(it) }
                val path = resolvePath(info)
                if (!fileSystem.exists(path)) {
                    return@withLock Ok(false)
                }
                fileSystem.delete(path)
                val meta = metaPath(path)
                if (fileSystem.exists(meta)) {
                    fileSystem.delete(meta)
                }
                Ok(true)
            } catch (expected: Exception) {
                Err(IdkError.fromString(message = "Failed to delete blob '${info.path}': ${expected.message}", exception = expected, code = "BLOB_DELETE_FAILED"))
            }
        }

    override suspend fun exists(info: BlobInfo): IdkResult<Boolean, IdkError> =
        rootLock().withLock {
            try {
                Ok(fileSystem.exists(resolvePath(info)))
            } catch (expected: Exception) {
                Err(IdkError.fromString(message = "Failed to check existence of blob '${info.path}': ${expected.message}", exception = expected, code = "BLOB_EXISTS_FAILED"))
            }
        }

    override suspend fun stat(info: BlobInfo): IdkResult<BlobDescriptor, IdkError> =
        rootLock().withLock {
            try {
                val path = resolvePath(info)
                if (!fileSystem.exists(path)) {
                    return@withLock Err(BlobStoreError.NotFound(info.path!!).toIdkError())
                }

                val fsMetadata = fileSystem.metadata(path)
                val sidecar = readSidecarMetadata(path)

                Ok(toDescriptor(info.path!!, fsMetadata, sidecar))
            } catch (expected: Exception) {
                Err(IdkError.fromString(message = "Failed to stat blob '${info.path}': ${expected.message}", exception = expected, code = "BLOB_STAT_FAILED"))
            }
        }

    override suspend fun list(
        info: BlobInfo,
        options: ListOptions,
    ): IdkResult<ListResult, IdkError> =
        rootLock().withLock {
            try {
                val basePath = rootDir.toPath()
                val optPrefix = options.prefix ?: info.path ?: ""
                val prefixPath =
                    if (optPrefix.isNotEmpty()) {
                        confinedPath(optPrefix)
                    } else {
                        basePath
                    }

                if (!fileSystem.exists(prefixPath) && optPrefix.isNotEmpty()) {
                    return@withLock Ok(ListResult(descriptors = emptyList()))
                }

                val searchDir =
                    if (fileSystem.metadata(prefixPath).isDirectory) {
                        prefixPath
                    } else {
                        prefixPath.parent ?: basePath
                    }

                val entries =
                    if (options.recursive) {
                        fileSystem.listRecursively(searchDir).toList()
                    } else {
                        fileSystem.list(searchDir)
                    }

                require(options.maxResults > 0) { "maxResults must be positive" }
                val pageToken = options.pageToken
                val matching = entries
                    .filter { path ->
                        !path.name.endsWith(".meta.json") && !path.name.endsWith(WRITE_LOCK_SUFFIX) && !path.name.endsWith(".tmp") &&
                            !isLegacyMigrationClaimName(path.name) &&
                            fileSystem.metadata(path).isRegularFile &&
                            (optPrefix.isEmpty() || relativePathString(path, basePath).startsWith(optPrefix))
                    }
                    .map { path -> relativePathString(path, basePath) to path }
                    .filter { (relative, _) -> pageToken == null || relative >= pageToken }
                    .sortedBy { it.first }
                val descriptors = matching.take(options.maxResults).map { (relative, path) ->
                    toDescriptor(relative, fileSystem.metadata(path), readSidecarMetadata(path))
                }
                val next = matching.getOrNull(options.maxResults)?.first
                Ok(ListResult(descriptors = descriptors, nextPageToken = next))
            } catch (expected: Exception) {
                Err(IdkError.fromString(message = "Failed to list blobs: ${expected.message}", exception = expected, code = "BLOB_LIST_FAILED"))
            }
        }

    override suspend fun copy(
        source: BlobInfo,
        destination: BlobInfo,
    ): IdkResult<BlobDescriptor, IdkError> =
        rootLock().withLock {
            try {
                claimedRootRefusal()?.let { return@withLock Err(it) }
                val srcPath = resolvePath(source)
                val dstPath = resolvePath(destination)

                if (!fileSystem.exists(srcPath)) {
                    return@withLock Err(BlobStoreError.NotFound(source.path!!).toIdkError())
                }

                if (autoCreateDirs) {
                    dstPath.parent?.let { fileSystem.createDirectories(it) }
                }

                fileSystem.copy(srcPath, dstPath)

                val srcMeta = metaPath(srcPath)
                if (fileSystem.exists(srcMeta)) {
                    fileSystem.copy(srcMeta, metaPath(dstPath))
                }

                Ok(toDescriptor(destination.path!!, fileSystem.metadata(dstPath), readSidecarMetadata(dstPath)))
            } catch (expected: Exception) {
                Err(IdkError.fromString(message = "Failed to copy blob: ${expected.message}", exception = expected, code = "BLOB_COPY_FAILED"))
            }
        }

    override suspend fun move(
        source: BlobInfo,
        destination: BlobInfo,
    ): IdkResult<BlobDescriptor, IdkError> =
        rootLock().withLock {
            try {
                claimedRootRefusal()?.let { return@withLock Err(it) }
                val srcPath = resolvePath(source)
                val dstPath = resolvePath(destination)

                if (!fileSystem.exists(srcPath)) {
                    return@withLock Err(BlobStoreError.NotFound(source.path!!).toIdkError())
                }

                if (autoCreateDirs) {
                    dstPath.parent?.let { fileSystem.createDirectories(it) }
                }

                fileSystem.atomicMove(srcPath, dstPath)

                val srcMeta = metaPath(srcPath)
                if (fileSystem.exists(srcMeta)) {
                    fileSystem.atomicMove(srcMeta, metaPath(dstPath))
                }

                Ok(toDescriptor(destination.path!!, fileSystem.metadata(dstPath), readSidecarMetadata(dstPath)))
            } catch (expected: Exception) {
                Err(IdkError.fromString(message = "Failed to move blob: ${expected.message}", exception = expected, code = "BLOB_MOVE_FAILED"))
            }
        }

    override suspend fun deletePrefix(info: BlobInfo): IdkResult<Int, IdkError> =
        rootLock().withLock {
            try {
                claimedRootRefusal()?.let { return@withLock Err(it) }
                val prefix =
                    info.path ?: return@withLock Err(
                        IdkError.fromString(message = "deletePrefix requires a path", code = "BLOB_DELETE_PREFIX_FAILED"),
                    )
                val basePath = rootDir.toPath()
                val prefixPath = confinedPath(prefix)

                if (!fileSystem.exists(prefixPath)) {
                    return@withLock Ok(0)
                }

                var count = 0
                fileSystem
                    .listRecursively(prefixPath)
                    .toList()
                    .sortedByDescending { it.toString().length }
                    .forEach { path ->
                        if (fileSystem.metadata(path).isRegularFile) {
                            fileSystem.delete(path)
                            count++
                        }
                    }

                Ok(count)
            } catch (expected: Exception) {
                Err(IdkError.fromString(message = "Failed to delete prefix '${info.path}': ${expected.message}", exception = expected, code = "BLOB_DELETE_PREFIX_FAILED"))
            }
        }

    private fun readSidecarMetadata(blobPath: Path): SidecarMetadata? {
        val meta = metaPath(blobPath)
        if (!fileSystem.exists(meta)) {
            return null
        }
        return try {
            val content = fileSystem.source(meta).buffer().use { it.readUtf8() }
            json.decodeFromString(SidecarMetadata.serializer(), content)
        } catch (_: Exception) {
            // Ignored: sidecar metadata file could not be parsed
            null
        }
    }

    private fun writeSidecarMetadata(
        blobPath: Path,
        metadata: SidecarMetadata,
    ) {
        val metaJson = json.encodeToString(SidecarMetadata.serializer(), metadata)
        val temporary = (metaPath(blobPath).toString() + ".tmp-${Uuid.random()}").toPath()
        fileSystem.sink(temporary).buffer().use { sink ->
            sink.writeUtf8(metaJson)
        }
        fileSystem.atomicMove(temporary, metaPath(blobPath))
    }

    /**
     * Takes the cross-process lock for a conditional write of [path]: a lock file beside the blob, created
     * exclusively, so two processes over one directory (a shared volume) never both pass the same check. The
     * process-wide root lock already orders writers inside this process. A lock older than [WRITE_LOCK_STALE_MILLIS]
     * is from a process that died mid-write and is broken. After [WRITE_LOCK_WAIT_MILLIS] the write is refused as a
     * failed precondition, which callers already retry. Unconditional writes take no lock.
     */
    @OptIn(ExperimentalUuidApi::class)
    private suspend fun acquireWriteLock(path: Path, options: PutOptions): Path? {
        if (options.ifMatch == null && options.ifNoneMatch == null && options.expectedRevision == null) return null
        val lock = (path.toString() + WRITE_LOCK_SUFFIX).toPath()
        path.parent?.let { if (autoCreateDirs) fileSystem.createDirectories(it) }
        val deadline = Clock.System.now().toEpochMilliseconds() + WRITE_LOCK_WAIT_MILLIS
        var pause = 5L
        while (true) {
            try {
                fileSystem.sink(lock, mustCreate = true).buffer().use { it.writeUtf8(Uuid.random().toString()) }
                return lock
            } catch (_: okio.IOException) {
                val now = Clock.System.now().toEpochMilliseconds()
                val held = runCatching { fileSystem.metadataOrNull(lock)?.lastModifiedAtMillis }.getOrNull()
                if (held != null && now - held > WRITE_LOCK_STALE_MILLIS) {
                    runCatching { fileSystem.delete(lock) }
                    continue
                }
                if (now >= deadline) throw ConditionalWritePreconditionFailed()
                delay(pause)
                pause = (pause * 2).coerceAtMost(100L)
            }
        }
    }

    private fun releaseWriteLock(lock: Path) {
        runCatching { fileSystem.delete(lock) }
    }

    /**
     * Checks all conditional preconditions while holding the root directory's lock and returns the
     * current revision for an existing blob. Every store over one root in this process shares that lock;
     * the atomic move of the sidecar makes the revision update indivisible for readers.
     */
    private fun validateConditionalPut(
        path: Path,
        options: PutOptions,
    ): Long? {
        val exists = fileSystem.exists(path)
        val currentRevision = if (exists) (readSidecarMetadata(path)?.revision ?: 1L) else null
        val currentEtag = currentRevision?.let { "\"$it\"" }
        options.ifMatch?.let { expected ->
            if (expected == "*") {
                if (!exists) throw ConditionalWritePreconditionFailed()
            } else if (!exists || expected != currentEtag) {
                throw ConditionalWritePreconditionFailed()
            }
        }
        options.ifNoneMatch?.let { expected ->
            if (expected == "*" && exists) throw ConditionalWritePreconditionFailed()
            if (expected != "*" && exists && expected == currentEtag) throw ConditionalWritePreconditionFailed()
        }
        options.expectedRevision?.let { expected ->
            if (!exists || currentRevision != expected) throw ConditionalWritePreconditionFailed()
        }
        return currentRevision
    }

    private fun toDescriptor(
        path: String,
        fsMetadata: okio.FileMetadata,
        sidecar: SidecarMetadata?,
        metadata: BlobMetadata? = null,
    ): BlobDescriptor {
        val effectiveMetadata = metadata ?: BlobMetadata(contentType = sidecar?.contentType)
        return BlobDescriptor(
            path = path,
            storeId = schemeId,
            sizeBytes = fsMetadata.size ?: 0L,
            contentType = sidecar?.contentType ?: effectiveMetadata.contentType,
            filename = path.substringAfterLast('/'),
            etag = sidecar?.revision?.let { "\"$it\"" },
            revision = sidecar?.revision ?: 1L,
            createdAt = fsMetadata.createdAtMillis?.let { Instant.fromEpochMilliseconds(it) },
            lastModified = fsMetadata.lastModifiedAtMillis?.let { Instant.fromEpochMilliseconds(it) },
            metadata = effectiveMetadata,
        )
    }

    private fun relativePathString(
        path: Path,
        base: Path,
    ): String {
        val baseStr = base.toString().replace('\\', '/')
        val pathStr = path.toString().replace('\\', '/')
        return pathStr.removePrefix(baseStr).removePrefix("/")
    }

    companion object {
        private val json = Json { ignoreUnknownKeys = true }

        private const val WRITE_LOCK_SUFFIX = ".write-lock"
        private const val WRITE_LOCK_STALE_MILLIS = 30_000L
        private const val WRITE_LOCK_WAIT_MILLIS = 10_000L

        /** One lock per root identity ([legacyRootIdentity]), shared by every store instance in this process. */
        private val rootLocks = mutableMapOf<String, Mutex>()
        private val rootLocksGuard = Mutex()

        private suspend fun lockFor(identity: String): Mutex = rootLocksGuard.withLock { rootLocks.getOrPut(identity) { Mutex() } }

        /**
         * Runs [block] under the in-process lock of the legacy root [identity]. A migration claims the
         * root under this lock, so a write already running in this process finishes before the claim
         * and every later write sees it.
         */
        internal suspend fun <T> withLegacyRootLock(identity: Path, block: () -> T): T = lockFor(identity.toString()).withLock { block() }
    }
}

@Serializable
internal data class SidecarMetadata(
    val contentType: String? = null,
    val revision: Long = 1L,
)

private class ConditionalWritePreconditionFailed : IllegalStateException("conditional filesystem write precondition failed")

private class OkioBlobByteSource(
    private val source: BufferedSource,
    private var remaining: Long? = null,
) : BlobByteSource {
    override suspend fun read(maxBytes: Int): IdkResult<ByteArray?, IdkError> {
        require(maxBytes > 0) { "maxBytes must be greater than zero" }
        return try {
            if (remaining == 0L) return Ok(null)
            val buffer = Buffer()
            val requested = remaining?.let { minOf(it, maxBytes.toLong()) } ?: maxBytes.toLong()
            val count = source.read(buffer, requested)
            if (count == -1L) {
                Ok(null)
            } else {
                remaining = remaining?.minus(count)
                Ok(buffer.readByteArray())
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (expected: Exception) {
            Err(
                IdkError.fromString(
                    message = "Failed to read filesystem blob stream: ${expected.message}",
                    exception = expected,
                    code = "BLOB_GET_FAILED",
                ),
            )
        }
    }

    override suspend fun close() {
        source.close()
    }
}
