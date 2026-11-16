@file:OptIn(kotlin.uuid.ExperimentalUuidApi::class, kotlin.time.ExperimentalTime::class)
package com.sphereon.data.store.credential.design.impl.persistence

import com.sphereon.data.store.blob.*
import com.sphereon.data.store.blob.fs.FileSystemBlobStoreFactoryImpl
import com.sphereon.data.store.blob.impl.*
import com.sphereon.data.store.kv.*
import com.sphereon.data.store.kv.impl.KvStoreService
import com.sphereon.data.store.kv.memory.InMemoryKvBackingStorageImpl
import com.sphereon.data.store.kv.memory.InMemoryKvStoreFactoryImpl
import com.sphereon.core.api.*
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.core.api.context.*
import com.sphereon.core.api.error.IdkErrorType
import com.sphereon.core.api.log.*
import com.sphereon.core.events.*
import com.sphereon.core.events.impl.DefaultEventBuilder
import com.sphereon.core.events.impl.EventHubImpl
import com.sphereon.di.context.NoOpSessionContext
import com.sphereon.di.session.SessionContext
import com.sphereon.di.session.SessionContextManager
import com.sphereon.data.store.credential.design.model.*
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import com.sphereon.data.store.credential.design.persistence.RawDesignLifecycle
import com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.time.Clock
import kotlin.uuid.Uuid

/** Real prepared generic FS authority; no modeling, recipe or education service is involved. */
class GenericFilesystemRawDesignTest {
    @Test
    fun rawDesignCreateUpdateAndReopenOnPreparedFilesystem() = runTest {
        val parent = Files.createTempDirectory("generic-raw-design")
        try {
            val legacy = Files.createDirectory(parent.resolve("legacy"))
            val config = FileSystemBlobStoreConfig(id = "test", rootDir = legacy.toString(), atomicPreparation = FileSystemAtomicPreparation(
                targetRootDir = parent.resolve("atomic").toString(), ownerJournalPath = parent.resolve("owner.sqlite").toString(), migrationId = "raw-design-test"))
            fun service(): BlobService {
                val blobStores = object : BlobStoreService {
                    override fun getStoreIds() = arrayOf("test")
                    override fun getStoreConfig(storeId: String): BlobStoreConfigBase = config
                    override suspend fun getStore(storeId: String): BlobStore {
                        require(storeId == "test")
                        return FileSystemBlobStoreFactoryImpl().prepare(config)
                    }
                }
                val kv = InMemoryKvStoreFactoryImpl(InMemoryKvBackingStorageImpl()).create(InMemoryKvStoreConfig(id = KvBlobMetadataIndex.STORE_ID, scopeBinding = KvStoreScopeBinding.APP))
                val kvStores = object : KvStoreService {
                    override fun getStoreIds() = arrayOf(KvBlobMetadataIndex.STORE_ID)
                    override fun getStoreConfig(storeId: String): KvStoreConfigBase = InMemoryKvStoreConfig(id = storeId)
                    override fun getStore(storeId: String): KvStore = kv
                }
                return DefaultBlobService(blobStores, KvBlobMetadataIndex(kvStores), DefaultRetentionPolicyService(), DefaultTempUrlPolicy(), RawTestEvents(), RawTestExecution())
            }
            val id = Uuid.random()
            val now = Clock.System.now()
            val raw = CredentialDesignRecord(id = id, tenantId = "tenant", hostingMode = DesignHostingMode.LOCAL,
                bindings = listOf(DesignBinding(vct = "urn:raw:$id")), credentialType = CredentialTypeDescriptor(CredentialTypeFormat.SD_JWT_VC, vct = "urn:raw:$id"),
                displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "Raw award")), createdAt = now, updatedAt = now)
            val repository = BlobStoreCredentialDesignRepository(service(), testDesignStoreIds)
            repository.create(raw)
            val edited = repository.updateIfUnchanged(raw, raw.copy(alias = "edited"))
            assertEquals("edited", edited.alias)
            assertEquals(edited, BlobStoreCredentialDesignRepository(service(), testDesignStoreIds).findById("tenant", id))
            val snapshot = requireNotNull(repository.snapshotRaw("tenant", id))
            val published = repository.publishRaw(snapshot, snapshot.versions.last().version)
            val duplicate = raw.copy(id = Uuid.random())
            val otherTenant = duplicate.copy(tenantId = "other-tenant")
            assertEquals(otherTenant, repository.createRaw(otherTenant).current)
            assertFailsWith<com.sphereon.data.store.credential.design.persistence.CredentialDesignWriteConflictException> { repository.createRaw(duplicate) }
            val renamed = edited.copy(bindings = listOf(DesignBinding(vct = "urn:renamed")), credentialType = CredentialTypeDescriptor(CredentialTypeFormat.SD_JWT_VC, vct = "urn:renamed"))
            val changed = repository.updateRaw(published, renamed)
            assertEquals(edited, changed.versions[1].record)
            // Recreate the old v1 index gap: current Y was reserved but published X was not.
            val priorVct = requireNotNull(raw.credentialType?.vct)
            val priorKey = "vc-designs/_canonical/vct/" + hash(priorVct.encodeToByteArray(), DigestAlg.SHA256).encodeToHex() + ".json"
            val authority = service()
            assertTrue(authority.deleteBlob(BlobInfo(storeId = "test", path = priorKey, tenantId = "tenant")).value)
            assertTrue(authority.storeBlob(BlobInfo(storeId = "test", path = "vc-designs/_canonical/vct-index-v1.json", tenantId = "tenant"), "complete-v1".encodeToByteArray()).isOk)
            // The v2 scan restores the published reservation before accepting a new owner.
            assertFailsWith<com.sphereon.data.store.credential.design.persistence.CredentialDesignWriteConflictException> { repository.createRaw(duplicate) }
            assertEquals(changed, repository.snapshotRaw("tenant", id))
            val retired = repository.retireRaw(changed, published.versions.last().version)
            val other = repository.createRaw(duplicate)
            assertFailsWith<com.sphereon.data.store.credential.design.persistence.CredentialDesignWriteConflictException> {
                repository.updateRaw(retired, retired.current.copy(bindings = duplicate.bindings, credentialType = duplicate.credentialType))
            }
            assertEquals(retired, repository.snapshotRaw("tenant", id))
            assertEquals(other, repository.snapshotRaw("tenant", duplicate.id))
            assertTrue(repository.deleteRaw(retired))
            // A historical draft cannot publish once its VCT has been claimed elsewhere.
            val draft = raw.copy(id = Uuid.random(), bindings = listOf(DesignBinding(vct = "urn:historical")), credentialType = CredentialTypeDescriptor(CredentialTypeFormat.SD_JWT_VC, vct = "urn:historical"))
            val draftSnapshot = repository.createRaw(draft)
            val moved = repository.updateRaw(draftSnapshot, draft.copy(bindings = listOf(DesignBinding(vct = "urn:current")), credentialType = CredentialTypeDescriptor(CredentialTypeFormat.SD_JWT_VC, vct = "urn:current")))
            val historicalOwner = repository.createRaw(draft.copy(id = Uuid.random()))
            assertFailsWith<com.sphereon.data.store.credential.design.persistence.CredentialDesignWriteConflictException> { repository.publishRaw(moved, 1) }
            assertEquals(moved, repository.snapshotRaw("tenant", draft.id))
            assertEquals(historicalOwner, repository.snapshotRaw("tenant", historicalOwner.current.id))
            // Recreate conflicting pre-upgrade state: A's historical X was published while B currently owns X.
            val conflictingPath = "vc-designs/_canonical/credentials/${draft.id}.json"
            val envelopeJson = Json(BlobStoreJson) { ignoreUnknownKeys = false }
            val originalEnvelope = envelopeJson.decodeFromString(BlobCredentialDesignOwner.Envelope.serializer(), authority.getBlob(BlobInfo(storeId = "test", path = conflictingPath, tenantId = "tenant")).value.data.decodeToString())
            val conflictingEnvelope = originalEnvelope.copy(versions = requireNotNull(originalEnvelope.versions).map { if (it.version == 1) it.copy(state = RawDesignLifecycle.PUBLISHED) else it })
            assertTrue(authority.storeBlob(BlobInfo(storeId = "test", path = conflictingPath, tenantId = "tenant"), envelopeJson.encodeToString(conflictingEnvelope).encodeToByteArray()).isOk)
            assertTrue(authority.storeBlob(BlobInfo(storeId = "test", path = "vc-designs/_canonical/vct-index-v1.json", tenantId = "tenant"), "complete-v1".encodeToByteArray()).isOk)
            assertEquals(CredentialDesignVersionOrigin.ReviewRequired, repository.readOrigin("tenant", draft.id, 1).value)
            assertEquals(CredentialDesignVersionOrigin.ReviewRequired, repository.readOrigin("tenant", historicalOwner.current.id, 1).value)
            // A deleted envelope cannot resurrect its published or current reservations during index upgrade.
            val deletedX = raw.copy(id = Uuid.random(), bindings = listOf(DesignBinding(vct = "urn:deleted-x")), credentialType = CredentialTypeDescriptor(CredentialTypeFormat.SD_JWT_VC, vct = "urn:deleted-x"))
            val deletedInitial = repository.createRaw(deletedX)
            val deletedPublished = repository.publishRaw(deletedInitial, 1)
            val deletedY = deletedX.copy(bindings = listOf(DesignBinding(vct = "urn:deleted-y")), credentialType = CredentialTypeDescriptor(CredentialTypeFormat.SD_JWT_VC, vct = "urn:deleted-y"))
            val deletedCurrent = repository.updateRaw(deletedPublished, deletedY)
            assertTrue(repository.deleteRaw(deletedCurrent))
            assertTrue(authority.storeBlob(BlobInfo(storeId = "test", path = "vc-designs/_canonical/vct-index-v1.json", tenantId = "tenant"), "complete-v1".encodeToByteArray()).isOk)
            assertEquals("urn:deleted-x", repository.createRaw(deletedX.copy(id = Uuid.random())).current.credentialType?.vct)
            assertEquals("urn:deleted-y", repository.createRaw(deletedY.copy(id = Uuid.random())).current.credentialType?.vct)
            assertNull(BlobStoreCredentialDesignRepository(service(), testDesignStoreIds).snapshotRaw("tenant", id))
            val candidate1 = raw.copy(id = Uuid.random(), bindings = listOf(DesignBinding(vct = "urn:race")), credentialType = CredentialTypeDescriptor(CredentialTypeFormat.SD_JWT_VC, vct = "urn:race"))
            val candidate2 = candidate1.copy(id = Uuid.random())
            val racers = coroutineScope { listOf(candidate1, candidate2).map { item -> async(Dispatchers.Default) { runCatching { BlobStoreCredentialDesignRepository(service(), testDesignStoreIds).createRaw(item) } } }.awaitAll() }
            assertEquals(1, racers.count { it.isSuccess })
            assertEquals(other, repository.snapshotRaw("tenant", duplicate.id))

            // Two retained v1 identities sharing a VCT remain protected; unrelated new identities can proceed.
            val legacyTenant = "legacy-tenant"
            val legacyA = raw.copy(id = Uuid.random(), tenantId = legacyTenant)
            val legacyB = raw.copy(id = Uuid.random(), tenantId = legacyTenant)
            val legacyService = service()
            for (old in listOf(legacyA, legacyB)) {
                val bytes = BlobStoreJson.encodeToString(CredentialDesignRecord.serializer(), old).encodeToByteArray()
                assertTrue(legacyService.storeBlob(BlobInfo(storeId = "test", path = "vc-designs/_meta/credentials/${old.id}/record.json", tenantId = legacyTenant), bytes).isOk)
            }
            val legacyRepo = BlobStoreCredentialDesignRepository(legacyService, testDesignStoreIds)
            val unrelated = raw.copy(id = Uuid.random(), tenantId = legacyTenant, bindings = listOf(DesignBinding(vct = "urn:unrelated")), credentialType = CredentialTypeDescriptor(CredentialTypeFormat.SD_JWT_VC, vct = "urn:unrelated"))
            legacyRepo.createRaw(unrelated)
            assertEquals(com.sphereon.data.store.credential.design.command.CredentialDesignProtectionKind.REBIND_REQUIRED, legacyRepo.protectionKind(legacyTenant, legacyA.id))
            assertFailsWith<com.sphereon.data.store.credential.design.persistence.CredentialDesignWriteConflictException> { legacyRepo.createRaw(legacyA.copy(id = Uuid.random())) }
        } finally { Files.walk(parent).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.delete(it) } } }
    }
}

private class RawTestLog(override val sessionContext: SessionContext = NoOpSessionContext) : SessionLogService {
    override val id = "raw-fs-test"
    override val isEnabled = false
    override val scope = IdkScope.SESSION
    override val logManager: SessionLogManager get() = kotlin.error("unused")
    override suspend fun setConfig(config: LoggerConfig): LogService = this
    override fun executeAsync(message: LogMessage): IdkResult<Unit, IdkErrorType> = Ok(Unit)
    override fun toAsync(): AsyncLogService = kotlin.error("unused")
}
private class RawTestExecution : SessionExecution {
    override val sessionContext: SessionContext = NoOpSessionContext
    override val sessionContextManager: SessionContextManager get() = kotlin.error("unused")
    override val log: SessionLogService = RawTestLog()
    override val conf: ContextConfig get() = kotlin.error("unused")
}
private class RawTestEvents : SessionEventService {
    override val scope: IdkScope = IdkScope.SESSION
    override val eventHub: EventHub = EventHubImpl()
    override val parent: UserEventService get() = kotlin.error("unused")
    override val sessionContext: SessionContext = NoOpSessionContext
    override suspend fun emit(event: Event) { eventHub.publish(event) }
    override suspend fun emit(event: Event, sign: Boolean, encrypt: Boolean, keyAlias: String?, encryptionKeyAlias: String?, encryptParts: Set<EncryptedPart>) { eventHub.publish(event) }
    override fun eventBuilder(): EventBuilder = DefaultEventBuilder(IdkScope.SESSION)
}
