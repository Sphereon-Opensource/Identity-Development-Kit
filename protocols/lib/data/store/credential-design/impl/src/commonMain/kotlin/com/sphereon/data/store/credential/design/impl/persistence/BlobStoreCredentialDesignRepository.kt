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

@file:OptIn(ExperimentalUuidApi::class)

package com.sphereon.data.store.credential.design.impl.persistence

import com.sphereon.data.store.blob.BlobService
import com.sphereon.data.store.blob.BlobStoreIdResolver
import com.sphereon.data.store.credential.design.impl.DefaultCredentialDesignService.Companion.CREDENTIAL_DESIGN_STORE_ID_KEY
import com.sphereon.data.store.credential.design.model.CredentialDesignRecord
import com.sphereon.data.store.credential.design.model.DesignBinding
import com.sphereon.data.store.credential.design.model.DesignBindingKey
import com.sphereon.data.store.credential.design.model.DesignFilter
import com.sphereon.data.store.credential.design.persistence.CredentialDesignRepository
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlin.uuid.ExperimentalUuidApi
import kotlin.uuid.Uuid

/**
 * Blob-store-backed implementation of [CredentialDesignRepository].
 *
 * Stores credential design metadata as JSON documents in the blob store under a `_meta/` prefix.
 * EDK's SQL persistence modules replace this via `@ContributesBinding(replaces=[...])`.
 * Records live in the blob store named by [CREDENTIAL_DESIGN_STORE_ID_KEY].
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<CredentialDesignRepository>())
class BlobStoreCredentialDesignRepository(
    private val blobService: BlobService,
    private val storeIds: BlobStoreIdResolver,
) : CredentialDesignRepository, com.sphereon.data.store.credential.design.persistence.CredentialDesignLocalProtectionReader,
    com.sphereon.data.store.credential.design.persistence.ConditionalCredentialDesignRepository,
    com.sphereon.data.store.credential.design.persistence.CredentialDesignSeparateVersionBoundary,
    com.sphereon.data.store.credential.design.persistence.RawVersionedCredentialDesignOwner,
    com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOriginReader,
    com.sphereon.data.store.credential.design.persistence.CredentialDesignOwnerReadiness {
    private val owner = BlobCredentialDesignOwner(blobService, storeIds)

    private fun designStoreId(): String = storeIds.requireStoreId(CREDENTIAL_DESIGN_STORE_ID_KEY)

    override suspend fun checkOwnerReadiness(): com.sphereon.core.api.IdkResult<Unit, com.sphereon.core.api.error.IdkError> = try {
        val capabilities = blobService.getCapabilities(designStoreId())
        if (!capabilities.supportsProtectedOwnerAccess || !capabilities.supportsAtomicBatch || !capabilities.supportsConditionalWrites || !capabilities.supportsListing ||
            !(capabilities.supportsEtag || capabilities.supportsRevisions))
            com.sphereon.core.api.Err(com.sphereon.core.api.error.IdkError.SERVICE_UNAVAILABLE_ERROR(message = "Credential design owner requires protected in-process access, conditional writes, revision tokens, listing and atomic blob batches"))
        else com.sphereon.core.api.Ok(Unit)
    } catch (cancelled: kotlinx.coroutines.CancellationException) {
        throw cancelled
    } catch (failure: Exception) {
        com.sphereon.core.api.Err(com.sphereon.core.api.error.IdkError.SERVICE_UNAVAILABLE_ERROR(message = "Credential design owner storage is unavailable"))
    }

    override suspend fun readOrigin(tenantId: String, designId: Uuid, version: Int): com.sphereon.core.api.IdkResult<com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin, com.sphereon.core.api.error.IdkError> = try {
        require(version > 0) { "Credential design version must be positive" }
        val snapshot = owner.snapshot(tenantId, designId)
        if (snapshot == null || snapshot.versions.none { it.version == version }) {
            com.sphereon.core.api.Err(com.sphereon.core.api.error.IdkError.NOT_FOUND_ERROR(message = "Credential design version is unavailable"))
        } else com.sphereon.core.api.Ok(com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.Raw)
    } catch (cancelled: kotlinx.coroutines.CancellationException) {
        throw cancelled
    } catch (protected: com.sphereon.data.store.credential.design.persistence.CredentialDesignProtectedException) {
        com.sphereon.core.api.Ok(com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.ReviewRequired)
    } catch (failure: Exception) {
        com.sphereon.core.api.Err(com.sphereon.core.api.error.IdkError.SERVICE_UNAVAILABLE_ERROR(message = "Credential design origin is unavailable"))
    }

    override suspend fun createRaw(record: CredentialDesignRecord): com.sphereon.data.store.credential.design.persistence.RawDesignSnapshot = owner.createSnapshot(record)
    override suspend fun snapshotRaw(tenantId: String, id: Uuid) = owner.snapshot(tenantId, id)
    override suspend fun updateRaw(expected: com.sphereon.data.store.credential.design.persistence.RawDesignSnapshot, candidate: CredentialDesignRecord): com.sphereon.data.store.credential.design.persistence.RawDesignSnapshot = owner.updateSnapshot(expected.current, candidate, expected)
    override suspend fun deleteRaw(expected: com.sphereon.data.store.credential.design.persistence.RawDesignSnapshot) = owner.delete(expected.current, expected)
    override suspend fun publishRaw(expected: com.sphereon.data.store.credential.design.persistence.RawDesignSnapshot, version: Int) = owner.transition(expected, version, "publish")
    override suspend fun retireRaw(expected: com.sphereon.data.store.credential.design.persistence.RawDesignSnapshot, version: Int) = owner.transition(expected, version, "retire")
    override suspend fun restoreRaw(expected: com.sphereon.data.store.credential.design.persistence.RawDesignSnapshot, targetVersion: Int) = owner.transition(expected, targetVersion, "restore")

    override suspend fun protectionKind(tenantId: String, designId: Uuid) = owner.protection(tenantId, designId)

    override suspend fun findById(
        tenantId: String,
        id: Uuid,
    ): CredentialDesignRecord? {
        return owner.read(tenantId, id)
    }

    override suspend fun findByBinding(
        tenantId: String,
        binding: DesignBinding,
    ): List<CredentialDesignRecord> =
        findAllRecords(tenantId).filter { record ->
            record.bindings.any { it == binding }
        }

    override suspend fun findByBindingKey(
        tenantId: String,
        bindingKey: DesignBindingKey,
        bindingValue: String,
    ): List<CredentialDesignRecord> =
        findAllRecords(tenantId).filter { record ->
            record.bindings.anyMatchesKey(bindingKey, bindingValue)
        }

    override suspend fun findAll(
        tenantId: String,
        filter: DesignFilter,
    ): List<CredentialDesignRecord> = findAllRecords(tenantId).filter { matchesFilter(it, filter) }

    override suspend fun create(record: CredentialDesignRecord): CredentialDesignRecord {
        return owner.create(record)
    }

    override suspend fun update(record: CredentialDesignRecord): CredentialDesignRecord {
        throw com.sphereon.data.store.credential.design.persistence.CredentialDesignOwnerUnavailableException("Blob updates require the previously read record")
    }

    override suspend fun updateIfUnchanged(expected: CredentialDesignRecord, candidate: CredentialDesignRecord) = owner.update(expected, candidate)

    override suspend fun delete(
        tenantId: String,
        id: Uuid,
    ): Boolean {
        throw com.sphereon.data.store.credential.design.persistence.CredentialDesignOwnerUnavailableException("Blob deletion requires the previously read record")
    }

    override suspend fun deleteIfUnchanged(expected: CredentialDesignRecord) = owner.delete(expected)

    private suspend fun findAllRecords(tenantId: String): List<CredentialDesignRecord> {
        return owner.list(tenantId)
    }

    private fun matchesFilter(
        record: CredentialDesignRecord,
        filter: DesignFilter,
    ): Boolean {
        if (filter.hostingMode != null && record.hostingMode != filter.hostingMode) {
            return false
        }
        val aliasContains = filter.aliasContains
        val recordAlias = record.alias
        if (aliasContains != null && (recordAlias == null || !recordAlias.contains(aliasContains, ignoreCase = true))) {
            return false
        }
        if (filter.binding != null && record.bindings.none { it == filter.binding }) {
            return false
        }
        if (filter.bindingKey != null && filter.bindingValue != null) {
            if (!record.bindings.anyMatchesKey(filter.bindingKey!!, filter.bindingValue!!)) {
                return false
            }
        }
        return true
    }
}
