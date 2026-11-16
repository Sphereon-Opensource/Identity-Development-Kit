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

import com.sphereon.core.api.context.SessionExecution
import com.sphereon.data.store.blob.BlobStore
import com.sphereon.data.store.blob.BlobStoreBackends
import com.sphereon.data.store.blob.BlobStoreConfigBase
import com.sphereon.data.store.blob.BlobStoreFactory
import com.sphereon.data.store.blob.FileSystemBlobStoreConfig
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.ContributesIntoSet
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import okio.Path.Companion.toPath
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName

@Inject
@SingleIn(AppScope::class)
@ContributesIntoSet(AppScope::class, binding = binding<BlobStoreFactory>())
@OptIn(ExperimentalObjCName::class)
@ObjCName("FileSystemBlobStoreFactoryImpl", exact = true)
class FileSystemBlobStoreFactoryImpl : BlobStoreFactory {
    override val backendId: String = BlobStoreBackends.FILESYSTEM

    override suspend fun prepare(config: BlobStoreConfigBase, execution: SessionExecution?): BlobStore {
        val typed = config as? FileSystemBlobStoreConfig
            ?: throw IllegalArgumentException("Filesystem storage requires typed configuration")
        require(typed.atomicLayout == null || typed.atomicPreparation == null) { "Specify either a committed receipt or preparation inputs" }
        val receipt = typed.atomicLayout ?: typed.atomicPreparation?.let { GenericFileSystemLayoutOwner().prepare(typed.rootDir, it) }
        if (receipt != null) {
            val verified = SqliteFileSystemAtomicMigration().verify(receipt)
            require(verified.isOk) { "Filesystem layout receipt verification failed" }
        }
        return create(typed.copy(atomicLayout = receipt, atomicPreparation = null), execution)
    }

    override fun create(
        config: BlobStoreConfigBase,
        execution: SessionExecution?,
    ): BlobStore {
        require(config.backendId.equals(backendId, ignoreCase = true)) {
            "FileSystemBlobStoreFactory cannot create backend '${config.backendId}'. Supported: '$backendId'"
        }
        val typedConfig =
            config as? FileSystemBlobStoreConfig
                ?: throw IllegalArgumentException(
                    "FileSystem blob store requires FileSystemBlobStoreConfig, got ${config::class.simpleName}. " +
                        "Ensure 'blob.stores.${config.id}.type=filesystem' is set in config.",
                )
        require(typedConfig.rootDir.isNotBlank()) {
            "Filesystem blob store config '${config.id}' must have a non-blank 'rootDir'"
        }
        require(typedConfig.atomicPreparation == null) { "Filesystem preparation must run before factory create" }
        typedConfig.atomicLayout?.let { receipt ->
            require(supportsPlatformFileLock()) { "Atomic SQLite filesystem storage is unavailable on this platform" }
            val target = receipt.atomicRootDir.toPath()
            val fs = defaultFileSystem()
            val legacyRoot = typedConfig.rootDir.toPath()
            val canonicalLegacyRoot = if (fs.metadataOrNull(legacyRoot) != null) {
                fs.canonicalize(legacyRoot).toString()
            } else {
                // A completed migration can remove its empty legacy directory. Reopen only
                // when the configured path still resolves to the exact recorded location;
                // never create a missing source as a side effect of receipt reuse.
                val parent = requireNotNull(legacyRoot.parent) { "Atomic layout legacy root must have a parent" }
                (fs.canonicalize(parent) / legacyRoot.name).toString()
            }
            require(canonicalLegacyRoot == receipt.legacyRootDir) {
                "Atomic layout legacy root does not match configured root"
            }
            require(fs.metadata(target).isDirectory && fs.metadata(target).symlinkTarget == null && fs.canonicalize(target).toString() == receipt.atomicRootDir)
            val database = target / "blobs.sqlite"
            require(fs.metadata(database).isRegularFile && fs.metadata(database).symlinkTarget == null)
            requireSafeSqliteRollbackSidecars(database.toString())
            require(readAtomicBlobLayoutReadOnly(database.toString()) == AtomicBlobLayout(receipt.legacyRootDir, receipt.atomicRootDir, receipt.migrationId, receipt.manifestSha256, Json.encodeToString(receipt.excludedPrefixes))) {
                "Atomic layout receipt does not match its authority"
            }
            return SqliteAtomicBlobStore(receipt)
        }
        return FileSystemBlobStore(
            rootDir = typedConfig.rootDir,
            autoCreateDirs = typedConfig.autoCreateDirs,
        )
    }
}
