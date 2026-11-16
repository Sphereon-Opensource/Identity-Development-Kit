/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.fs

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.data.store.blob.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import okio.use
import okio.Buffer
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import okio.FileSystem
import okio.Path.Companion.toPath
import okio.buffer

/** SQLite is the only authority for each value and its revision. Legacy bytes are immutable references. */
@OptIn(kotlin.time.ExperimentalTime::class)
internal class SqliteAtomicBlobStore(private val receipt: FileSystemAtomicLayoutRef) : BlobStore {
    override val schemeId = BlobStoreSchemes.FILESYSTEM
    override val capabilities = BlobStoreCapabilities(supportsEtag = true, supportsRevisions = true, supportsConditionalWrites = true, supportsConditionalDelete = true, supportsAtomicBatch = true, supportsProtectedOwnerAccess = true, supportsStreamingRead = true, supportsStreamingWrite = true, supportsRangeReads = true, supportsIntegrityVerification = true, supportsCopy = true, supportsMove = true, supportsBulkDelete = true, supportsMetadata = false, maxBlobSizeBytes = 64L * 1024 * 1024)
    private val fs = defaultFileSystem()
    private val root = receipt.atomicRootDir.toPath()
    private val layout = AtomicBlobLayout(receipt.legacyRootDir, receipt.atomicRootDir, receipt.migrationId, receipt.manifestSha256, Json.encodeToString(receipt.excludedPrefixes))

    private fun path(info: BlobInfo): String = requireNotNull(info.path).also { value ->
        require(value.isNotEmpty() && !value.startsWith('/') && !value.contains('\\') && !value.contains(':') && !value.contains('\u0000'))
        require(value.split('/').all { it.isNotBlank() && it != "." && it != ".." })
        require(receipt.excludedPrefixes.none { value == it || value.startsWith("$it/") }) { "Blob path belongs to another configured store" }
    }
    private fun descriptor(row: SqliteBlobRow) = BlobDescriptor(path = row.path, storeId = schemeId, sizeBytes = row.size, contentType = row.contentType, filename = row.path.substringAfterLast('/'), etag = "\"${row.revision}\"", revision = row.revision, createdAt = row.createdAtMillis?.let { kotlin.time.Instant.fromEpochMilliseconds(it) }, lastModified = row.modifiedAtMillis?.let { kotlin.time.Instant.fromEpochMilliseconds(it) })
    private fun legacyPath(row: SqliteBlobRow): okio.Path {
        var cursor = receipt.legacyRootDir.toPath()
        require(fs.metadata(cursor).symlinkTarget == null && fs.metadata(cursor).isDirectory)
        for (segment in row.path.split('/')) {
            cursor /= segment
            require(fs.metadata(cursor).symlinkTarget == null)
        }
        require(row.legacyPath == cursor.toString() && fs.metadata(cursor).isRegularFile)
        return cursor
    }
    private fun legacy(row: SqliteBlobRow): ByteArray = fs.source(legacyPath(row)).buffer().use { it.readByteArray() }
    private suspend fun <T> access(action: (AtomicBlobDatabase) -> IdkResult<T, IdkError>): IdkResult<T, IdkError> = try {
        require(fs.metadata(root).isDirectory && fs.metadata(root).symlinkTarget == null && fs.canonicalize(root).toString() == receipt.atomicRootDir)
        val path = root / "blobs.sqlite"
        require(fs.metadata(path).isRegularFile && fs.metadata(path).symlinkTarget == null)
        requireSafeSqliteRollbackSidecars(path.toString())
        require(readAtomicBlobLayoutReadOnly(path.toString()) == layout) { "SQLite blob receipt mismatch" }
        val database = openAtomicBlobDatabase(path.toString())
        try { database.verify(layout); action(database) } finally { database.close() }
    } catch (cancelled: CancellationException) { throw cancelled } catch (failure: Exception) {
        Err(IdkError.fromString(code = "BLOB_IO_ERROR", message = "SQLite blob operation failed: ${failure.message}", exception = failure))
    }

    private class BatchRejected(val error: IdkError) : RuntimeException()

    override suspend fun atomicBatch(operations: List<BlobBatchOperation>): IdkResult<List<BlobDescriptor>, IdkError> = access { db ->
        require(operations.isNotEmpty())
        require(operations.map { it.target.tenantId ?: "default" }.distinct().size == 1 && operations.map { it.target.storeId }.distinct().size == 1) { "Blob batch must use one tenant and store" }
        if (operations.any { it is BlobBatchOperation.Put && it.data.size.toLong() > capabilities.maxBlobSizeBytes })
            return@access Err(BlobStoreError.QuotaExceeded("Blob exceeds SQLite store size limit").toIdkError())
        if (operations.any { it.target.metadata.isNotEmpty() || it.target.opts.isNotEmpty() || (it is BlobBatchOperation.Put && it.options.digestAlgorithm != null) })
            return@access Err(BlobStoreError.Unsupported("atomicBatch metadata or digest").toIdkError())
        val paths = operations.map { path(it.target) }
        require(paths.distinct().size == paths.size) { "Duplicate blob batch path" }
        try {
            val descriptors = db.batch {
                val output = mutableListOf<BlobDescriptor>()
                operations.zip(paths).forEach { (operation, p) ->
                    val old = stat(p)
                    val live = old?.takeUnless { it.tombstone }
                    val etag = live?.let { "\"${it.revision}\"" }
                    when (operation) {
                        is BlobBatchOperation.Put -> {
                            val options = operation.options
                            if (!options.overwrite && live != null) throw BatchRejected(BlobStoreError.AlreadyExists(p).toIdkError())
                            if ((options.ifNoneMatch != null && live != null && (options.ifNoneMatch == "*" || options.ifNoneMatch == etag)) ||
                                (options.ifMatch != null && (live == null || (options.ifMatch != "*" && options.ifMatch != etag))) ||
                                (options.expectedRevision != null && options.expectedRevision != live?.revision))
                                throw BatchRejected(BlobStoreError.PreconditionFailed("SQLite blob batch precondition failed").toIdkError())
                            check(put(p, operation.data, operation.target.contentType, old?.revision))
                            output += descriptor(requireNotNull(stat(p)))
                        }
                        is BlobBatchOperation.Delete -> {
                            val options = operation.options
                            if (live == null || (options.ifMatch != null && options.ifMatch != "*" && options.ifMatch != etag) ||
                                (options.expectedRevision != null && options.expectedRevision != live.revision))
                                throw BatchRejected(BlobStoreError.PreconditionFailed("SQLite blob batch delete precondition failed").toIdkError())
                            check(delete(p, live.revision))
                        }
                    }
                }
                output
            }
            Ok(descriptors)
        } catch (failure: BatchRejected) { Err(failure.error) }
    }

    override suspend fun get(info: BlobInfo): IdkResult<ResolvedBlobInfo, IdkError> = access { db ->
        val p = path(info)
        val row = db.get(p)?.takeUnless { it.tombstone } ?: return@access Err(BlobStoreError.NotFound(p).toIdkError())
        val data = row.body ?: legacy(row)
        require(data.size.toLong() == row.size)
        Ok(ResolvedBlobInfo.fromContent(info, data, descriptor(row)))
    }
    override suspend fun openRead(info: BlobInfo): IdkResult<BlobReadStream, IdkError> = openReadRange(info, BlobReadRange.ALL)

    override suspend fun openReadRange(info: BlobInfo, range: BlobReadRange): IdkResult<BlobReadStream, IdkError> = access { db ->
        val p = path(info)
        val row = db.stat(p)?.takeUnless { it.tombstone } ?: return@access Err(BlobStoreError.NotFound(p).toIdkError())
        val end = minOf(range.endExclusive ?: row.size, row.size)
        var position = minOf(range.startInclusive, end)
        val source = object : BlobByteSource {
            override suspend fun read(maxBytes: Int): IdkResult<ByteArray?, IdkError> {
                require(maxBytes > 0)
                if (position >= end) return Ok(null)
                return access { current ->
                    val currentRow = current.stat(p)
                    if (currentRow == null || currentRow.tombstone || currentRow.revision != row.revision)
                        return@access Err(BlobStoreError.PreconditionFailed("Blob changed while streaming").toIdkError())
                    val count = minOf(maxBytes.toLong(), end - position).toInt()
                    val bytes = if (row.legacyPath != null) {
                        fs.openReadOnly(legacyPath(row)).use { handle -> handle.source(position).buffer().use { it.readByteArray(count.toLong()) } }
                    } else current.readRange(p, row.revision, position, count)
                    if (bytes == null || bytes.size != count) return@access Err(BlobStoreError.BackendError("Blob range unavailable").toIdkError())
                    position += bytes.size
                    Ok(bytes)
                }
            }
        }
        Ok(BlobReadStream(descriptor(row), source))
    }

    override suspend fun stat(info: BlobInfo): IdkResult<BlobDescriptor, IdkError> = access { db ->
        val p = path(info)
        val row = db.stat(p)?.takeUnless { it.tombstone } ?: return@access Err(BlobStoreError.NotFound(p).toIdkError())
        Ok(descriptor(row))
    }
    override suspend fun put(target: BlobInfo, data: ByteArray, options: PutOptions): IdkResult<BlobDescriptor, IdkError> = access { db ->
        val p = path(target)
        if (data.size.toLong() > capabilities.maxBlobSizeBytes) return@access Err(BlobStoreError.QuotaExceeded("Blob exceeds SQLite store size limit").toIdkError())
        repeat(8) {
            val old = db.stat(p)
            val live = old?.takeUnless { it.tombstone }
            val etag = live?.let { "\"${it.revision}\"" }
            if (!options.overwrite && live != null) return@access Err(BlobStoreError.AlreadyExists(p).toIdkError())
            if ((options.ifNoneMatch != null && live != null && (options.ifNoneMatch == "*" || options.ifNoneMatch == etag)) || (options.ifMatch != null && (live == null || (options.ifMatch != "*" && options.ifMatch != etag))) || (options.expectedRevision != null && options.expectedRevision != live?.revision)) {
                return@access Err(BlobStoreError.PreconditionFailed("SQLite blob precondition failed").toIdkError())
            }
            val written = db.putAndStat(p, data, target.contentType, old?.revision)
            if (written != null) return@access Ok(descriptor(written).copy(metadata = target.toBlobMetadata()))
            if ((options.ifMatch != null && options.ifMatch != "*") || options.expectedRevision != null) return@access Err(BlobStoreError.PreconditionFailed("SQLite blob precondition changed").toIdkError())
        }
        Err(BlobStoreError.PreconditionFailed("SQLite blob update contention").toIdkError())
    }
    /** SQLite requires one body value; buffer a bounded stream before its atomic transaction. */
    override suspend fun putStream(target: BlobInfo, source: BlobByteSource, options: PutOptions): IdkResult<BlobDescriptor, IdkError> {
        val buffer = Buffer()
        try {
            while (true) {
                val next = source.read(DEFAULT_BLOB_STREAM_CHUNK_SIZE)
                if (next.isErr) return Err(next.error)
                val chunk = next.value ?: break
                if (chunk.isEmpty()) return Err(BlobStoreError.BackendError("Blob stream returned an empty chunk before EOF").toIdkError())
                if (buffer.size + chunk.size > capabilities.maxBlobSizeBytes) return Err(BlobStoreError.QuotaExceeded("Blob stream exceeds SQLite store size limit").toIdkError())
                buffer.write(chunk)
            }
        } finally {
            withContext(NonCancellable) { source.close() }
        }
        return put(target, buffer.readByteArray(), options)
    }

    override suspend fun deleteConditional(info: BlobInfo, options: DeleteOptions): IdkResult<Boolean, IdkError> {
        val result = atomicBatch(listOf(BlobBatchOperation.Delete(info, options)))
        return if (result.isErr) Err(result.error) else Ok(true)
    }

    override suspend fun delete(info: BlobInfo): IdkResult<Boolean, IdkError> = access { db ->
        val p = path(info)
        repeat(8) {
            val row = db.stat(p)?.takeUnless { it.tombstone } ?: return@access Ok(false)
            if (db.delete(p, row.revision)) return@access Ok(true)
        }
        Err(BlobStoreError.PreconditionFailed("SQLite blob delete contention").toIdkError())
    }
    private suspend fun transfer(source: BlobInfo, destination: BlobInfo, move: Boolean): IdkResult<BlobDescriptor, IdkError> = access { db ->
        val src = path(source); val dst = path(destination)
        if (src == dst) return@access Err(BlobStoreError.PreconditionFailed("Source and destination must differ").toIdkError())
        try {
            Ok(db.batch {
                val row = get(src)?.takeUnless { it.tombstone } ?: throw BatchRejected(BlobStoreError.NotFound(src).toIdkError())
                if (row.size > capabilities.maxBlobSizeBytes) throw BatchRejected(BlobStoreError.QuotaExceeded("Blob exceeds SQLite store size limit").toIdkError())
                val target = stat(dst)
                val body = row.body ?: legacy(row)
                require(body.size.toLong() == row.size)
                check(put(dst, body, row.contentType, target?.revision))
                if (move) check(delete(src, row.revision))
                descriptor(requireNotNull(stat(dst)))
            })
        } catch (failure: BatchRejected) { Err(failure.error) }
    }
    override suspend fun copy(source: BlobInfo, destination: BlobInfo): IdkResult<BlobDescriptor, IdkError> = transfer(source, destination, false)
    override suspend fun move(source: BlobInfo, destination: BlobInfo): IdkResult<BlobDescriptor, IdkError> = transfer(source, destination, true)

    override suspend fun deletePrefix(info: BlobInfo): IdkResult<Int, IdkError> = access { db ->
        val prefix = path(info.copy(path = info.path?.trimEnd('/')))
        Ok(db.batch {
            var count = 0
            val exact = stat(prefix)?.takeUnless { it.tombstone }
            if (exact != null) { check(delete(prefix, exact.revision)); count++ }
            val descendantPrefix = "$prefix/"
            var cursor = descendantPrefix
            while (true) {
                val rows = list(cursor, 256).takeWhile { it.path.startsWith(descendantPrefix) }
                if (rows.isEmpty()) break
                for (row in rows) { check(delete(row.path, row.revision)); count++ }
                cursor = rows.last().path
                if (rows.size < 256) break
            }
            count
        })
    }

    override suspend fun list(info: BlobInfo, options: ListOptions): IdkResult<ListResult, IdkError> = access { db ->
        require(options.maxResults > 0)
        val prefix = options.prefix ?: info.path ?: ""
        if (prefix.isNotEmpty()) path(BlobInfo(storeId = info.storeId, path = prefix.trimEnd('/')))
        val pageToken = options.pageToken
        if (pageToken != null) require(pageToken.startsWith(prefix)) { "Invalid page token" }
        var cursor = pageToken ?: prefix
        var prior: String? = null
        val rows = mutableListOf<SqliteBlobRow>()
        var exhausted = false
        while (!exhausted && rows.size <= options.maxResults) {
            val page = db.list(cursor, 256)
            if (page.isEmpty()) break
            val candidates = if (prior == null) page else page.dropWhile { it.path == prior }
            if (candidates.isEmpty()) break
            for (row in candidates) {
                path(BlobInfo(storeId = info.storeId, path = row.path))
                if (!row.path.startsWith(prefix)) { exhausted = true; break }
                if (options.recursive || !row.path.removePrefix(prefix).trimStart('/').contains('/')) rows += row
                if (rows.size > options.maxResults) break
            }
            cursor = page.last().path
            prior = cursor
            if (page.size < 256) exhausted = true
        }
        Ok(ListResult(rows.take(options.maxResults).map(::descriptor), rows.getOrNull(options.maxResults)?.path))
    }
}
