@file:OptIn(kotlin.uuid.ExperimentalUuidApi::class, kotlin.time.ExperimentalTime::class)

package com.sphereon.data.store.credential.design.impl.persistence

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Err
import com.sphereon.core.api.decodeFromBase64
import com.sphereon.core.api.encodeToHex
import com.sphereon.crypto.core.generic.DigestAlg as CryptoDigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.core.api.error.IdkError
import com.sphereon.data.store.blob.*
import com.sphereon.data.store.blob.cas.ContentAddress
import com.sphereon.data.store.blob.cas.ContentAddressDescriptor
import com.sphereon.data.store.blob.digest.DigestAlg
import com.sphereon.data.store.blob.memory.InMemoryBlobBackingStorageImpl
import com.sphereon.data.store.blob.memory.InMemoryBlobStoreFactoryImpl
import com.sphereon.data.store.credential.design.model.*
import com.sphereon.data.store.credential.design.persistence.CredentialDesignProtectedException
import com.sphereon.data.store.credential.design.persistence.CredentialDesignOwnerUnavailableException
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.uuid.Uuid

/** Store selection for the credential design consumers under test; the memory blob service uses store "test". */
internal val testDesignStoreIds = BlobStoreIdResolver { "test" }

class BlobCredentialDesignOwnerTest {
    @Test
    fun newRawUsesSingleAuthorityAndLegacyUnknownStaysProtectedWithSourceBytes() = runTest {
        val service = MemoryBlobService()
        val repository = BlobStoreCredentialDesignRepository(service, testDesignStoreIds)
        val now = Clock.System.now()
        fun record(id: Uuid) = CredentialDesignRecord(id = id, tenantId = "tenant", hostingMode = DesignHostingMode.LOCAL,
            bindings = listOf(DesignBinding(type = "TestCredential")), credentialType = CredentialTypeDescriptor(CredentialTypeFormat.W3C_VC, type = "TestCredential"),
            displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "Award")), createdAt = now, updatedAt = now)
        val raw = record(Uuid.random()).copy(deferral = CredentialDesignDeferralPolicy(enabled = true, pollIntervalSeconds = 12, maxDeferralSeconds = 3600, approvalRequired = false))
        repository.create(raw)
        assertEquals(com.sphereon.data.store.credential.design.command.CredentialDesignProtectionKind.RAW, repository.protectionKind("tenant", raw.id))
        assertEquals(raw, repository.findById("tenant", raw.id))
        assertEquals(raw, repository.updateIfUnchanged(raw, raw.copy(alias = "edited")).copy(alias = null))
        assertFailsWith<com.sphereon.data.store.credential.design.persistence.CredentialDesignWriteConflictException> { repository.updateIfUnchanged(raw, raw.copy(alias = "stale")) }
        assertTrue(repository.deleteIfUnchanged(raw.copy(alias = "edited")))
        assertNull(repository.findById("tenant", raw.id))

        val legacy = record(Uuid.random()).copy(credentialTemplateId = Uuid.random())
        val original = Json.encodeToString(CredentialDesignRecord.serializer(), legacy).encodeToByteArray()
        val legacyById = "vc-designs/_meta/credentials/_by-id/${legacy.id}/record.json"
        val legacyPrimary = "vc-designs/_meta/credentials/${legacy.id}/record.json"
        // A new tenant sees the pre-existing legacy object before the migration barrier is complete.
        val secondService = MemoryBlobService()
        secondService.storeBlob(BlobInfo(storeId = "test", path = legacyById, tenantId = "tenant"), original)
        secondService.storeBlob(BlobInfo(storeId = "test", path = legacyPrimary, tenantId = "tenant"), original)
        val second = BlobStoreCredentialDesignRepository(secondService, testDesignStoreIds)
        val attempts = coroutineScope {
            List(2) { async { runCatching { second.updateIfUnchanged(legacy, legacy.copy(alias = "unsafe")) } } }.awaitAll()
        }
        assertTrue(attempts.all { it.exceptionOrNull() is CredentialDesignProtectedException })
        assertEquals(com.sphereon.data.store.credential.design.command.CredentialDesignProtectionKind.REBIND_REQUIRED, second.protectionKind("tenant", legacy.id))
        assertEquals(legacy, second.findById("tenant", legacy.id))
        val canonical = secondService.getBlob(BlobInfo(storeId = "test", path = "vc-designs/_canonical/credentials/${legacy.id}.json", tenantId = "tenant"))
        assertTrue(canonical.isOk)
        val envelope = Json.decodeFromString(BlobCredentialDesignOwner.Envelope.serializer(), canonical.value.data.decodeToString())
        assertEquals(BlobCredentialDesignOwner.Protection.REBIND_REQUIRED, envelope.protection)
        assertEquals(setOf(legacyById, legacyPrimary), envelope.legacySources.map { it.path }.toSet())
        assertTrue(envelope.legacySources.all { it.sha256.length == 64 })
        assertTrue(envelope.legacySources.all { it.bytesBase64.decodeFromBase64().contentEquals(original) })

        val orphanService = MemoryBlobService()
        orphanService.storeBlob(BlobInfo(storeId = "test", path = legacyPrimary, tenantId = "tenant"), original)
        val orphan = BlobStoreCredentialDesignRepository(orphanService, testDesignStoreIds)
        assertEquals(legacy, orphan.findById("tenant", legacy.id))
        assertFailsWith<CredentialDesignProtectedException> { orphan.deleteIfUnchanged(legacy) }
        val orphanEnvelope = orphanService.getBlob(BlobInfo(storeId = "test", path = "vc-designs/_canonical/credentials/${legacy.id}.json", tenantId = "tenant"))
        assertEquals(listOf(legacyPrimary), Json.decodeFromString(BlobCredentialDesignOwner.Envelope.serializer(), orphanEnvelope.value.data.decodeToString()).legacySources.map { it.path })

        val noCas = object : BlobService by MemoryBlobService() {
            override suspend fun getCapabilities(storeId: String) = BlobStoreCapabilities.MINIMAL
        }
        assertFailsWith<CredentialDesignOwnerUnavailableException> { BlobStoreCredentialDesignRepository(noCas, testDesignStoreIds).create(record(Uuid.random())) }
    }

    @Test
    fun migrationConsumesAllLegacyPagesAndKeepsThemReadOnly() = runTest {
        val memory = MemoryBlobService()
        val paged = object : BlobService by memory {
            override suspend fun listBlobs(info: BlobInfo, options: ListOptions) = memory.listBlobs(info, options.copy(maxResults = 2))
        }
        val now = Clock.System.now()
        val records = List(5) {
            val id = Uuid.random()
            CredentialDesignRecord(id = id, tenantId = "tenant", hostingMode = DesignHostingMode.LOCAL,
                bindings = listOf(DesignBinding(type = "TestCredential")), credentialType = CredentialTypeDescriptor(CredentialTypeFormat.W3C_VC, type = "TestCredential"),
                displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "Award")), createdAt = now, updatedAt = now)
        }
        records.forEach { record ->
            memory.storeBlob(BlobInfo(storeId = "test", path = "vc-designs/_meta/credentials/${record.id}/record.json", tenantId = "tenant"),
                Json.encodeToString(CredentialDesignRecord.serializer(), record).encodeToByteArray())
        }
        val repository = BlobStoreCredentialDesignRepository(paged, testDesignStoreIds)
        assertEquals(records.map { it.id }.toSet(), repository.findAll("tenant", DesignFilter()).map { it.id }.toSet())
        records.forEach { assertFailsWith<CredentialDesignProtectedException> { repository.updateIfUnchanged(it, it.copy(alias = "unsafe")) } }
    }

    @Test
    fun interruptedMigrationResumesWithoutLosingOriginalBytes() = runTest {
        val memory = MemoryBlobService()
        val now = Clock.System.now()
        val id = Uuid.random()
        val legacy = CredentialDesignRecord(id = id, tenantId = "tenant", hostingMode = DesignHostingMode.LOCAL,
            bindings = listOf(DesignBinding(type = "TestCredential")), credentialType = CredentialTypeDescriptor(CredentialTypeFormat.W3C_VC, type = "TestCredential"),
            displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "Award")), createdAt = now, updatedAt = now)
        val original = Json.encodeToString(CredentialDesignRecord.serializer(), legacy).encodeToByteArray()
        val legacyPath = "vc-designs/_meta/credentials/$id/record.json"
        memory.storeBlob(BlobInfo(storeId = "test", path = legacyPath, tenantId = "tenant"), original)
        var failOnce = true
        val interrupted = object : BlobService by memory {
            override suspend fun storeBlob(target: BlobInfo, data: ByteArray, options: PutOptions): IdkResult<BlobDescriptor, IdkError> {
                if (failOnce && target.path?.startsWith("vc-designs/_canonical/credentials/") == true) {
                    failOnce = false
                    return Err(IdkError.UNKNOWN_ERROR(message = "simulated interrupted migration"))
                }
                return memory.storeBlob(target, data, options)
            }
        }
        val repository = BlobStoreCredentialDesignRepository(interrupted, testDesignStoreIds)
        assertFailsWith<CredentialDesignOwnerUnavailableException> { repository.findAll("tenant", DesignFilter()) }
        assertEquals(listOf(legacy), repository.findAll("tenant", DesignFilter()))
        assertFailsWith<CredentialDesignProtectedException> { repository.updateIfUnchanged(legacy, legacy.copy(alias = "unsafe")) }
        val canonical = memory.getBlob(BlobInfo(storeId = "test", path = "vc-designs/_canonical/credentials/$id.json", tenantId = "tenant")).value
        val source = Json.decodeFromString(BlobCredentialDesignOwner.Envelope.serializer(), canonical.data.decodeToString()).legacySources.single()
        assertTrue(source.bytesBase64.decodeFromBase64().contentEquals(original))
    }

    @Test
    fun rawHistoryIsAtomicAndRetainsPublishedContentAcrossEditsAndDeletion() = runTest {
        val service = MemoryBlobService()
        val repository = BlobStoreCredentialDesignRepository(service, testDesignStoreIds)
        val id = Uuid.random()
        val now = Clock.System.now()
        val record = CredentialDesignRecord(id = id, tenantId = "tenant", hostingMode = DesignHostingMode.LOCAL,
            bindings = listOf(DesignBinding(type = "TestCredential")), credentialType = CredentialTypeDescriptor(CredentialTypeFormat.W3C_VC, type = "TestCredential"),
            displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "Award")), createdAt = now, updatedAt = now)
        val earlier = repository.createRaw(record.copy(id = Uuid.random()))
        val later = repository.updateRaw(earlier, earlier.current.copy(alias = "later"))
        val olderPublished = repository.publishRaw(later, 1)
        assertEquals(com.sphereon.data.store.credential.design.persistence.RawDesignLifecycle.PUBLISHED, olderPublished.versions.first().state)
        val draftRetired = repository.retireRaw(olderPublished, 2)
        assertEquals(com.sphereon.data.store.credential.design.persistence.RawDesignLifecycle.RETIRED, draftRetired.versions.last().state)
        val initial = repository.createRaw(record)
        assertEquals(com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.Raw, repository.readOrigin("tenant", id, 1).value)
        assertTrue(repository.readOrigin("tenant", id, 2).isErr)
        assertTrue(repository.readOrigin("other-tenant", id, 1).isErr)
        val createdBlob = service.getBlob(BlobInfo(storeId = "test", path = "vc-designs/_canonical/credentials/${record.id}.json", tenantId = "tenant")).value
        val createdEnvelope = Json.decodeFromString(BlobCredentialDesignOwner.Envelope.serializer(), createdBlob.data.decodeToString())
        assertEquals(BlobCredentialDesignOwner.Provenance.OWNER_CREATED_RAW, createdEnvelope.provenance)
        val published = repository.publishRaw(initial, 1)
        assertFailsWith<com.sphereon.data.store.credential.design.persistence.CredentialDesignWriteConflictException> {
            repository.updateRaw(initial, record.copy(alias = "stale"))
        }
        val results = coroutineScope { listOf("a", "b").map { name -> async { runCatching { repository.updateRaw(published, record.copy(alias = name)) } } }.awaitAll() }
        assertEquals(1, results.count { it.isSuccess })
        val edited = requireNotNull(repository.snapshotRaw("tenant", id))
        assertEquals(2, edited.versions.size)
        assertEquals(com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.Raw, repository.readOrigin("tenant", id, 2).value)
        assertEquals(record, edited.versions.first().record)
        assertEquals(com.sphereon.data.store.credential.design.persistence.RawDesignLifecycle.PUBLISHED, edited.versions.first().state)
        val republished = repository.publishRaw(edited, 2)
        assertEquals(com.sphereon.data.store.credential.design.persistence.RawDesignLifecycle.RETIRED, republished.versions.first().state)
        assertEquals(com.sphereon.data.store.credential.design.persistence.RawDesignLifecycle.PUBLISHED, republished.versions.last().state)
        val restored = repository.restoreRaw(republished, 1)
        assertEquals(3, restored.versions.size)
        assertEquals(record.copy(updatedAt = restored.current.updatedAt), restored.current)
        assertTrue(repository.deleteRaw(restored))
        assertNull(repository.snapshotRaw("tenant", id))
        val reopened = BlobStoreCredentialDesignRepository(service, testDesignStoreIds)
        assertNull(reopened.snapshotRaw("tenant", id))
        assertTrue(reopened.readOrigin("tenant", id, 1).isErr)
        assertFailsWith<com.sphereon.data.store.credential.design.persistence.CredentialDesignWriteConflictException> { reopened.createRaw(record) }
    }

    @Test
    fun failedConditionalWriteLeavesCurrentAndHistoryUnchanged() = runTest {
        val memory = MemoryBlobService()
        var fail = false
        val service = object : BlobService by memory {
            override suspend fun storeBlob(target: BlobInfo, data: ByteArray, options: PutOptions): IdkResult<BlobDescriptor, IdkError> {
                if (fail && target.path?.startsWith("vc-designs/_canonical/credentials/") == true)
                    return Err(IdkError.UNKNOWN_ERROR(message = "simulated storage failure"))
                return memory.storeBlob(target, data, options)
            }
        }
        val repository = BlobStoreCredentialDesignRepository(service, testDesignStoreIds)
        val id = Uuid.random()
        val now = Clock.System.now()
        val record = CredentialDesignRecord(id = id, tenantId = "tenant", hostingMode = DesignHostingMode.LOCAL,
            bindings = listOf(DesignBinding(type = "TestCredential")), credentialType = CredentialTypeDescriptor(CredentialTypeFormat.W3C_VC, type = "TestCredential"),
            displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "Award")), createdAt = now, updatedAt = now)
        val initial = repository.createRaw(record)
        fail = true
        assertFailsWith<CredentialDesignOwnerUnavailableException> { repository.updateRaw(initial, record.copy(alias = "failed")) }
        fail = false
        assertEquals(initial, repository.snapshotRaw("tenant", id))
    }

    @Test
    fun v1EnvelopeUpgradePreservesExactBytesAndRequiresRebind() = runTest {
        val service = MemoryBlobService()
        val repository = BlobStoreCredentialDesignRepository(service, testDesignStoreIds)
        val id = Uuid.random()
        val now = Clock.System.now()
        val record = CredentialDesignRecord(id = id, tenantId = "tenant", hostingMode = DesignHostingMode.LOCAL,
            bindings = listOf(DesignBinding(type = "TestCredential")), credentialType = CredentialTypeDescriptor(CredentialTypeFormat.W3C_VC, type = "TestCredential"),
            displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "Award")), createdAt = now, updatedAt = now)
        val path = "vc-designs/_canonical/credentials/$id.json"
        val original = Json.encodeToString(BlobCredentialDesignOwner.Envelope.serializer(), BlobCredentialDesignOwner.Envelope(record, BlobCredentialDesignOwner.Protection.RAW)).encodeToByteArray()
        service.storeBlob(BlobInfo(storeId = "test", path = path, tenantId = "tenant"), original)
        assertFailsWith<CredentialDesignProtectedException> { repository.snapshotRaw("tenant", id) }
        assertEquals(com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.ReviewRequired, repository.readOrigin("tenant", id, 1).value)
        val upgraded = service.getBlob(BlobInfo(storeId = "test", path = path, tenantId = "tenant")).value
        val envelope = Json.decodeFromString(BlobCredentialDesignOwner.Envelope.serializer(), upgraded.data.decodeToString())
        assertEquals(BlobCredentialDesignOwner.Protection.REBIND_REQUIRED, envelope.protection)
        assertTrue(envelope.legacySources.single().bytesBase64.decodeFromBase64().contentEquals(original))
        assertEquals(hash(original, CryptoDigestAlg.SHA256).encodeToHex(), envelope.legacySources.single().sha256)
        assertFailsWith<CredentialDesignProtectedException> { repository.snapshotRaw("tenant", id) }
    }

    @Test
    fun originReaderPropagatesCancellationAndRejectsCorruptOwnerEnvelope() = runTest {
        val memory = MemoryBlobService()
        val service = object : BlobService by memory {
            override suspend fun getBlob(info: BlobInfoType): IdkResult<ResolvedBlobInfo, IdkError> {
                throw kotlinx.coroutines.CancellationException("cancel owner read")
            }
        }
        val cancelledRepository = BlobStoreCredentialDesignRepository(service, testDesignStoreIds)
        assertFailsWith<kotlinx.coroutines.CancellationException> {
            cancelledRepository.readOrigin("tenant", Uuid.random(), 1)
        }
        val id = Uuid.random()
        val now = Clock.System.now()
        val record = CredentialDesignRecord(id = id, tenantId = "tenant", hostingMode = DesignHostingMode.LOCAL,
            bindings = listOf(DesignBinding(type = "TestCredential")), credentialType = CredentialTypeDescriptor(CredentialTypeFormat.W3C_VC, type = "TestCredential"),
            displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "Award")), createdAt = now, updatedAt = now)
        val repository = BlobStoreCredentialDesignRepository(memory, testDesignStoreIds)
        repository.createRaw(record)
        memory.storeBlob(BlobInfo(storeId = "test", path = "vc-designs/_canonical/credentials/$id.json", tenantId = "tenant"), "{}".encodeToByteArray())
        assertTrue(repository.readOrigin("tenant", id, 1).isErr)
    }

    /** Real memory blob store behind the service boundary; unused operations are not invoked. */
    internal class MemoryBlobService : BlobService {
        private val store = InMemoryBlobStoreFactoryImpl(InMemoryBlobBackingStorageImpl()).create(InMemoryBlobStoreConfig(id = "test"))
        override suspend fun getCapabilities(storeId: String) = store.capabilities
        override suspend fun atomicBatch(operations: List<BlobBatchOperation>) = store.atomicBatch(operations)
        override suspend fun storeBlob(target: BlobInfo, data: ByteArray, options: PutOptions) = store.put(target, data, options)
        override suspend fun getBlob(info: BlobInfoType) = store.get(info.toBlobInfo())
        override suspend fun getBlobInfo(info: BlobInfoType) = store.stat(info.toBlobInfo())
        override suspend fun deleteBlob(info: BlobInfoType) = store.delete(info.toBlobInfo())
        override suspend fun listBlobs(info: BlobInfo, options: ListOptions) = store.list(info, options)
        override suspend fun copyBlob(source: BlobInfoType, destination: BlobInfo): IdkResult<BlobDescriptor, IdkError> = error("unused")
        override suspend fun moveBlob(source: BlobInfoType, destination: BlobInfo): IdkResult<BlobDescriptor, IdkError> = error("unused")
        override suspend fun casStore(info: BlobInfo, data: ByteArray, algorithm: DigestAlg): IdkResult<ContentAddressDescriptor, IdkError> = error("unused")
        override suspend fun casGet(info: BlobInfo, address: ContentAddress): IdkResult<ResolvedBlobInfo, IdkError> = error("unused")
        override suspend fun casVerify(info: BlobInfo, address: ContentAddress): IdkResult<Boolean, IdkError> = error("unused")
        override suspend fun findByMetadata(info: BlobInfo, query: MetadataSearchQuery): IdkResult<List<BlobDescriptor>, IdkError> = error("unused")
        override suspend fun createTempUrl(info: BlobInfoType, options: TempUrlOptions): IdkResult<TempUrlResult, IdkError> = error("unused")
    }
}
