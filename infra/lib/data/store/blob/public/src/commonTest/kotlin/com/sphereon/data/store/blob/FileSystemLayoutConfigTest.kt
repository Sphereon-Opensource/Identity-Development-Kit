/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */

package com.sphereon.data.store.blob

import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class FileSystemLayoutConfigTest {
    @Test
    fun missingLegacySelectorIsNotAnAtomicReceipt() {
        val old = Json.decodeFromString<FileSystemBlobStoreConfig>("""{"rootDir":"legacy"}""")
        assertNull(old.atomicLayout)
    }

    @Test
    fun preparationInputsRoundTripWithExplicitOwnershipAndReview() {
        val preparation = FileSystemAtomicPreparation("/target", "/owner.sqlite", "migration-1", listOf("child"), false, listOf("/legacy-overlap"))
        val config = FileSystemBlobStoreConfig(rootDir = "/source", atomicPreparation = preparation)
        assertEquals(preparation, Json.decodeFromString<FileSystemBlobStoreConfig>(Json.encodeToString(config)).atomicPreparation)
    }

    @Test
    fun explicitAtomicReferenceRoundTrips() {
        val reference = FileSystemAtomicLayoutRef("legacy", "atomic", "migration-1", "a".repeat(64))
        val config = FileSystemBlobStoreConfig(rootDir = "legacy", atomicLayout = reference)
        assertEquals(reference, Json.decodeFromString<FileSystemBlobStoreConfig>(Json.encodeToString(config)).atomicLayout)
    }
}
