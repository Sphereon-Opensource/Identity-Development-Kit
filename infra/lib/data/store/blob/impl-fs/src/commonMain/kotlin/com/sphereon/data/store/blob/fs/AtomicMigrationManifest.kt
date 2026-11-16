/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */

package com.sphereon.data.store.blob.fs

import kotlinx.serialization.Serializable

/** One immutable legacy payload reference. Payload bytes are not opened during migration. */
@Serializable
internal data class AtomicLegacyEntry(
    val logicalPath: String,
    val legacyPath: String,
    val revision: Long,
    val sizeBytes: Long,
    val contentType: String?,
    val legacySidecarSha256: String,
)

@Serializable
internal data class AtomicLayoutManifest(
    val schemaVersion: Int = 1,
    val legacyRootDir: String,
    val atomicRootDir: String,
    val migrationId: String,
    val records: Map<String, String>,
    val paths: Map<String, String> = emptyMap(),
    val excludedPrefixes: List<String> = emptyList(),
)

