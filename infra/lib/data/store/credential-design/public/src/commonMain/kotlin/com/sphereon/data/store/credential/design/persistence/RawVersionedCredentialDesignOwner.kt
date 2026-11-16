@file:OptIn(kotlin.uuid.ExperimentalUuidApi::class, kotlin.time.ExperimentalTime::class)

package com.sphereon.data.store.credential.design.persistence

import com.sphereon.data.store.credential.design.model.CredentialDesignRecord
import kotlinx.serialization.Serializable
import kotlin.uuid.Uuid
import kotlin.time.Instant

@Serializable
enum class RawDesignLifecycle { DRAFT, PUBLISHED, RETIRED }

@Serializable
data class RawDesignVersion(val version: Int, val record: CredentialDesignRecord, val state: RawDesignLifecycle, val createdAt: Instant)

@Serializable
data class RawDesignSnapshot(val current: CredentialDesignRecord, val versions: List<RawDesignVersion>)

/** Atomic raw-design history implemented by the same owner as the current record. */
interface RawVersionedCredentialDesignOwner {
    suspend fun createRaw(record: CredentialDesignRecord): RawDesignSnapshot
    suspend fun updateRaw(expected: RawDesignSnapshot, candidate: CredentialDesignRecord): RawDesignSnapshot
    suspend fun deleteRaw(expected: RawDesignSnapshot): Boolean
    suspend fun snapshotRaw(tenantId: String, id: Uuid): RawDesignSnapshot?
    suspend fun publishRaw(expected: RawDesignSnapshot, version: Int): RawDesignSnapshot
    suspend fun retireRaw(expected: RawDesignSnapshot, version: Int): RawDesignSnapshot
    suspend fun restoreRaw(expected: RawDesignSnapshot, targetVersion: Int): RawDesignSnapshot
}
