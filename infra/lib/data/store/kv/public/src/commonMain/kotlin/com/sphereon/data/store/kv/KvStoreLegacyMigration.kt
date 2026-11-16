/*
 * Copyright 2026 Sphereon International B.V.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.sphereon.data.store.kv

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import kotlin.time.Instant

/**
 * Optional owner-only capability for an explicit, coordinated migration of legacy mutable KV
 * entries into an immutable versioned owner. This is deliberately separate from [KvStore] and
 * [KvStoreVersioning]: normal mutable and versioned streams remain independent.
 *
 * Implementations without an owner-native archive/fence must fail closed. This capability is not
 * a runtime fallback for ordinary reads or writes and is not exported to JavaScript.
 */
interface KvStoreLegacyMigration {
    /**
     * Permanently fences mutable writes for this store partition and namespace. The operation is
     * idempotent. Deployments must drain old logical writers before invoking it.
     */
    suspend fun beginLegacyMigration(namespace: KvNamespaceId): IdkResult<Unit, IdkError> = unavailable()

    /**
     * Returns a bounded, key-ordered page of source rows, including expired rows. [rawValue] is
     * present only when its size is no greater than [maxRawValueBytes]; its SHA-256 and exact owner
     * metadata are still returned for larger values so those rows can be archived as unavailable.
     */
    suspend fun listLegacyEntries(
        namespace: KvNamespaceId,
        afterKey: String? = null,
        limit: Int = 64,
        maxRawValueBytes: Int = 1_048_576,
    ): IdkResult<KvLegacyEntryPage, IdkError> = unavailable()

    /** A permanent owner disposition, including archive-only tombstones. */
    suspend fun getLegacyDisposition(
        namespace: KvNamespaceId,
        key: String,
    ): IdkResult<KvLegacyMigrationDisposition?, IdkError> = unavailable()

    /**
     * Atomically verifies the source snapshot, archives its original bytes and metadata, optionally
     * creates one versioned root, and removes the mutable row. A stale snapshot is a conflict.
     */
    suspend fun <V : Any> migrateLegacyEntry(
        namespace: KvNamespace<V>,
        snapshot: KvLegacyEntrySnapshot,
        outcome: KvLegacyMigrationOutcome<V>,
    ): IdkResult<KvLegacyMigrationDisposition, IdkError> = unavailable()

    private fun <T> unavailable(): IdkResult<T, IdkError> = Err(
        IdkError.UNSUPPORTED_OPERATION_ERROR(
            "kv.legacy-migration",
            "This KV owner does not support fenced legacy migration",
        ),
    )
}

/** Owner-bound snapshot metadata; [rawValue] is omitted for oversized source rows. */
data class KvLegacyEntrySnapshot(
    val id: String,
    val storeId: String,
    val tenantId: String,
    val principalId: String?,
    val sessionId: String?,
    val namespace: String,
    val key: String,
    val rawValue: ByteArray?,
    val rawValueLength: Long,
    /** Lowercase SHA-256 over the exact source BYTEA. This is a CAS token, not a secret. */
    val sourceSha256: String,
    val expiresAt: Instant?,
    val createdAt: Instant,
    val updatedAt: Instant,
)

data class KvLegacyEntryPage(
    val entries: List<KvLegacyEntrySnapshot>,
    /** Null when the page reached the end of this namespace. */
    val nextAfterKey: String?,
)

sealed interface KvLegacyMigrationDisposition {
    /** A preserved source row was atomically replaced by this immutable root. */
    data class Versioned(val versionId: String) : KvLegacyMigrationDisposition

    /** The source was archived but deliberately not made available as a versioned value. */
    data object ArchiveOnly : KvLegacyMigrationDisposition
}

sealed interface KvLegacyMigrationOutcome<out V : Any> {
    /** Preserve undecodable, oversized, expired, ambiguous, or otherwise unsafe source bytes. */
    data object ArchiveOnly : KvLegacyMigrationOutcome<Nothing>

    /** Replace with a decoded, validated value while retaining its original expiry or shortening it. */
    data class ReplaceWithVersioned<V : Any>(
        val value: V,
        val expiresAt: Instant?,
    ) : KvLegacyMigrationOutcome<V>
}
