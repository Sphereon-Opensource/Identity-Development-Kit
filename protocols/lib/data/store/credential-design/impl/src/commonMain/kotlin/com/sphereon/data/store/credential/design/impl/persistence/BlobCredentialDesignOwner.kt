@file:OptIn(kotlin.uuid.ExperimentalUuidApi::class, kotlin.time.ExperimentalTime::class)

package com.sphereon.data.store.credential.design.impl.persistence

import com.sphereon.core.api.encodeToBase64
import com.sphereon.core.api.encodeToHex
import com.sphereon.core.api.decodeFromBase64
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.data.store.blob.*
import com.sphereon.data.store.credential.design.impl.DefaultCredentialDesignService.Companion.CREDENTIAL_DESIGN_STORE_ID_KEY
import com.sphereon.data.store.credential.design.model.CredentialDesignRecord
import com.sphereon.data.store.credential.design.persistence.credentialDesignVcts
import com.sphereon.data.store.credential.design.persistence.reservedCredentialDesignVcts
import com.sphereon.data.store.credential.design.persistence.CredentialDesignOwnerUnavailableException
import com.sphereon.data.store.credential.design.persistence.CredentialDesignProtectedException
import com.sphereon.data.store.credential.design.persistence.CredentialDesignWriteConflictException
import com.sphereon.data.store.credential.design.persistence.RawDesignLifecycle
import com.sphereon.data.store.credential.design.persistence.RawDesignSnapshot
import com.sphereon.data.store.credential.design.persistence.RawDesignVersion
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlin.uuid.Uuid
import kotlin.time.Clock

/** One CAS-protected authority per design; legacy bytes are retained inside the envelope. */
internal class BlobCredentialDesignOwner(private val blobs: BlobService, private val storeIds: BlobStoreIdResolver) {
    private fun designStoreId(): String = storeIds.requireStoreId(CREDENTIAL_DESIGN_STORE_ID_KEY)

    @Serializable
    internal enum class Protection { RAW, REBIND_REQUIRED, DELETED }

    @Serializable
    internal enum class Provenance { OWNER_CREATED_RAW }

    @Serializable
    internal data class Source(val path: String, val bytesBase64: String, val sha256: String)

    @Serializable
    internal data class Envelope(val record: CredentialDesignRecord, val protection: Protection, val legacySources: List<Source> = emptyList(),
        val formatVersion: Int = 1, val versions: List<RawDesignVersion>? = null, val provenance: Provenance? = null)

    private val json = Json(BlobStoreJson) { ignoreUnknownKeys = false }
    private val root = "vc-designs/_canonical/credentials/"
    private fun path(id: Uuid) = "$root$id.json"
    private fun legacy(id: Uuid) = "vc-designs/_meta/credentials/$id/record.json"
    private fun legacyById(id: Uuid) = "vc-designs/_meta/credentials/_by-id/$id/record.json"
    private val barrier = "vc-designs/_canonical/migration.json"
    private val vctBarrier = "vc-designs/_canonical/vct-index-v1.json"
    @Serializable private data class VctReservation(val vct: String, val owners: Set<Uuid>)
    private fun identityVcts(record: CredentialDesignRecord): Set<String> = credentialDesignVcts(record)
    private fun reservedVcts(envelope: Envelope): Set<String> = reservedCredentialDesignVcts(
        envelope.record, envelope.versions.orEmpty().filter { it.state == RawDesignLifecycle.PUBLISHED }.map { it.record },
    )
    private fun vctPath(vct: String) = "vc-designs/_canonical/vct/" + hash(vct.encodeToByteArray(), DigestAlg.SHA256).encodeToHex() + ".json"

    /** Resume a tenant inventory before admitting any VCT mutation. Captured ownership is not publication evidence. */
    private suspend fun ensureVctIndex(tenant: String) {
        if (!blobs.getCapabilities(designStoreId()).supportsAtomicBatch) throw CredentialDesignOwnerUnavailableException("Atomic VCT reservation is unavailable")
        var marker = get(tenant, vctBarrier)
        if (marker == null) {
            val started = blobs.storeBlob(BlobInfo(storeId = designStoreId(), path = vctBarrier, tenantId = tenant), "migrating-v2".encodeToByteArray(), PutOptions(ifNoneMatch = "*"))
            marker = get(tenant, vctBarrier) ?: throw CredentialDesignOwnerUnavailableException("VCT index initialization failed")
            if (started.isErr && marker.data.decodeToString() !in setOf("migrating-v1", "migrating-v2", "complete-v1", "complete-v2")) throw CredentialDesignOwnerUnavailableException("VCT index initialization failed")
        }
        if (marker?.data?.decodeToString() in setOf("migrating-v1", "complete-v1")) {
            blobs.storeBlob(BlobInfo(storeId = designStoreId(), path = vctBarrier, tenantId = tenant), "migrating-v2".encodeToByteArray(), condition(requireNotNull(marker).descriptor))
            marker = get(tenant, vctBarrier) ?: throw CredentialDesignOwnerUnavailableException("VCT index marker is missing")
        }
        val indexMarker = marker ?: throw CredentialDesignOwnerUnavailableException("VCT index marker is missing")
        if (indexMarker.data.decodeToString() == "complete-v2") return
        if (indexMarker.data.decodeToString() != "migrating-v2") throw CredentialDesignOwnerUnavailableException("VCT index marker is invalid")
        val capturedOwners = mutableMapOf<String, MutableSet<Uuid>>()
        fun capture(vct: String, id: Uuid) { capturedOwners.getOrPut(vct) { mutableSetOf() }.add(id) }
        var token: String? = null
        val seen = mutableSetOf<String>()
        do {
            val page = blobs.listBlobs(BlobInfo(storeId = designStoreId(), path = root, tenantId = tenant), ListOptions(prefix = root, recursive = true, maxResults = 1000, pageToken = token))
            if (page.isErr) throw CredentialDesignOwnerUnavailableException("VCT index scan failed")
            for (entry in page.value.descriptors) {
                val envelope = decode(get(tenant, entry.path) ?: throw CredentialDesignOwnerUnavailableException("Credential design changed during VCT scan"))
                if (envelope.protection == Protection.DELETED) continue
                val captured = mutableListOf(envelope.record)
                captured += envelope.versions.orEmpty().filter { it.state == RawDesignLifecycle.PUBLISHED }.map { it.record }
                for (source in envelope.legacySources) {
                    val bytes = source.bytesBase64.decodeFromBase64()
                    val record = try {
                        if (source.path == path(envelope.record.id)) json.decodeFromString(Envelope.serializer(), bytes.decodeToString()).record
                        else json.decodeFromString(CredentialDesignRecord.serializer(), bytes.decodeToString())
                    } catch (_: Exception) { throw CredentialDesignOwnerUnavailableException("Retained credential design source requires VCT review") }
                    if (record.id != envelope.record.id || record.tenantId != tenant) throw CredentialDesignOwnerUnavailableException("Retained credential design identity mismatch")
                    captured += record
                }
                captured.flatMap { identityVcts(it) }.toSet().forEach { capture(it, envelope.record.id) }
            }
            token = page.value.nextPageToken
            if (token != null && !seen.add(token)) throw CredentialDesignOwnerUnavailableException("VCT scan did not advance")
        } while (token != null)
        val operations = mutableListOf<BlobBatchOperation>(BlobBatchOperation.Put(
            BlobInfo(storeId = designStoreId(), path = vctBarrier, tenantId = tenant), "complete-v2".encodeToByteArray(), condition(indexMarker.descriptor)))
        for ((vct, owners) in capturedOwners) {
            val existing = get(tenant, vctPath(vct))
            val prior = existing?.let { try { json.decodeFromString(VctReservation.serializer(), it.data.decodeToString()) } catch (_: Exception) { throw CredentialDesignOwnerUnavailableException("VCT reservation is invalid") } }
            if (prior != null && prior.vct != vct) throw CredentialDesignOwnerUnavailableException("VCT reservation hash collision")
            operations += BlobBatchOperation.Put(BlobInfo(storeId = designStoreId(), path = vctPath(vct), tenantId = tenant),
                json.encodeToString(VctReservation(vct, owners + prior?.owners.orEmpty())).encodeToByteArray(),
                existing?.let { condition(it.descriptor) } ?: PutOptions(ifNoneMatch = "*"))
        }
        val completed = blobs.atomicBatch(operations)
        if (completed.isErr && get(tenant, vctBarrier)?.data?.decodeToString() != "complete-v2") throw CredentialDesignOwnerUnavailableException("VCT inventory completion failed")
    }

    private suspend fun writeEnvelope(tenant: String, id: Uuid, data: ByteArray, options: PutOptions, before: Set<String>, after: Set<String>) {
        if (before.isEmpty() && after.isEmpty()) { put(tenant, path(id), data, options); return }
        ensureVctIndex(tenant)
        val operations = mutableListOf<BlobBatchOperation>(BlobBatchOperation.Put(BlobInfo(storeId = designStoreId(), path = path(id), tenantId = tenant), data, options))
        for (vct in before + after) {
            val reservationPath = vctPath(vct)
            val existing = get(tenant, reservationPath)
            if (existing != null) {
                val reservation = try { json.decodeFromString(VctReservation.serializer(), existing.data.decodeToString()) } catch (_: Exception) { throw CredentialDesignOwnerUnavailableException("VCT reservation is invalid") }
                if (reservation.vct != vct) throw CredentialDesignOwnerUnavailableException("VCT reservation hash collision")
                if (reservation.owners != setOf(id)) throw CredentialDesignWriteConflictException("Credential design VCT is already reserved")
            } else if (vct in before) throw CredentialDesignOwnerUnavailableException("Credential design VCT reservation is missing")
            if (vct in after && existing == null) operations += BlobBatchOperation.Put(BlobInfo(storeId = designStoreId(), path = reservationPath, tenantId = tenant), json.encodeToString(VctReservation(vct, setOf(id))).encodeToByteArray(), PutOptions(ifNoneMatch = "*"))
            if (vct !in after && existing != null) {
                val token = condition(existing.descriptor)
                operations += BlobBatchOperation.Delete(BlobInfo(storeId = designStoreId(), path = reservationPath, tenantId = tenant), DeleteOptions(ifMatch = token.ifMatch, expectedRevision = token.expectedRevision))
            }
        }
        val result = blobs.atomicBatch(operations)
        if (result.isErr) {
            if (result.error.code == "BLOB_PRECONDITION_FAILED" || result.error.code == "BLOB_ALREADY_EXISTS") throw CredentialDesignWriteConflictException("Credential design or VCT changed")
            throw CredentialDesignOwnerUnavailableException("Atomic credential design write failed: ${result.error.code}")
        }
    }

    private suspend fun requireUnambiguousReservations(tenant: String, envelope: Envelope) {
        ensureVctIndex(tenant)
        for (vct in reservedVcts(envelope)) {
            val blob = get(tenant, vctPath(vct)) ?: throw CredentialDesignOwnerUnavailableException("Credential design VCT reservation is missing")
            val reservation = try { json.decodeFromString(VctReservation.serializer(), blob.data.decodeToString()) }
                catch (_: Exception) { throw CredentialDesignOwnerUnavailableException("VCT reservation is invalid") }
            if (reservation.vct != vct) throw CredentialDesignOwnerUnavailableException("VCT reservation hash collision")
            if (reservation.owners != setOf(envelope.record.id)) throw CredentialDesignProtectedException("Credential design VCT ownership requires review")
        }
    }

    private suspend fun requireAtomic() {
        val capabilities = blobs.getCapabilities(designStoreId())
        if (!capabilities.supportsProtectedOwnerAccess || !capabilities.supportsAtomicBatch || !capabilities.supportsListing || !capabilities.supportsConditionalWrites || (!capabilities.supportsEtag && !capabilities.supportsRevisions)) {
            throw CredentialDesignOwnerUnavailableException("Credential design storage cannot access protected owner paths with atomic conditional writes and batches")
        }
    }

    private suspend fun get(tenant: String, path: String): ResolvedBlobInfo? {
        val result = blobs.getBlob(BlobInfo(storeId = designStoreId(), path = path, tenantId = tenant))
        if (result.isOk) return result.value
        if (result.error.code == "BLOB_NOT_FOUND" || result.error.category == ErrorCategory.NOT_FOUND) return null
        throw CredentialDesignOwnerUnavailableException("Credential design storage read failed")
    }

    private suspend fun put(tenant: String, path: String, data: ByteArray, options: PutOptions): BlobDescriptor {
        val result = blobs.storeBlob(BlobInfo(storeId = designStoreId(), path = path, tenantId = tenant), data, options)
        if (result.isErr) {
            if (result.error.code == "BLOB_PRECONDITION_FAILED" || result.error.code == "BLOB_ALREADY_EXISTS") {
                throw CredentialDesignWriteConflictException("Credential design changed or already exists")
            }
            throw CredentialDesignOwnerUnavailableException("Credential design storage write failed: ${result.error.code}")
        }
        return result.value
    }

    private fun condition(descriptor: BlobDescriptor): PutOptions = when {
        descriptor.etag != null -> PutOptions(ifMatch = descriptor.etag)
        descriptor.revision != null -> PutOptions(expectedRevision = descriptor.revision)
        else -> throw CredentialDesignOwnerUnavailableException("Credential design storage returned no conditional-write token")
    }

    private fun decode(blob: ResolvedBlobInfo): Envelope = try {
        json.decodeFromString(Envelope.serializer(), blob.data.decodeToString()).also { envelope ->
            check(blob.tenantId == envelope.record.tenantId && blob.path == path(envelope.record.id))
            check(envelope.formatVersion in 1..2)
            if (envelope.formatVersion == 2 && envelope.protection == Protection.RAW) {
                check(envelope.provenance == Provenance.OWNER_CREATED_RAW)
                val versions = requireNotNull(envelope.versions)
                check(versions.isNotEmpty() && versions.map { it.version } == (1..versions.size).toList())
                check(versions.last().record == envelope.record)
                check(versions.count { it.state == RawDesignLifecycle.PUBLISHED } <= 1)
                check(versions.all { it.record.id == envelope.record.id && it.record.tenantId == envelope.record.tenantId })
            }
            envelope.legacySources.forEach { source ->
                check(hash(source.bytesBase64.decodeFromBase64(), DigestAlg.SHA256).encodeToHex() == source.sha256)
            }
        }
    } catch (_: Exception) {
        throw CredentialDesignOwnerUnavailableException("Credential design owner record is invalid")
    }

    suspend fun read(tenant: String, id: Uuid): CredentialDesignRecord? {
        ensureMigrated(tenant)
        val canonical = get(tenant, path(id))
        if (canonical != null) return decode(canonical).let { if (it.protection == Protection.DELETED) null else it.record }
        return null
    }

    suspend fun protection(tenant: String, id: Uuid): com.sphereon.data.store.credential.design.command.CredentialDesignProtectionKind? {
        ensureMigrated(tenant)
        val envelope = get(tenant, path(id))?.let(::decode) ?: return null
        if (envelope.formatVersion == 1 && envelope.protection != Protection.DELETED) return com.sphereon.data.store.credential.design.command.CredentialDesignProtectionKind.REBIND_REQUIRED
        return when (envelope.protection) {
            Protection.RAW -> com.sphereon.data.store.credential.design.command.CredentialDesignProtectionKind.RAW
            Protection.REBIND_REQUIRED -> com.sphereon.data.store.credential.design.command.CredentialDesignProtectionKind.REBIND_REQUIRED
            Protection.DELETED -> null
        }
    }

    suspend fun create(record: CredentialDesignRecord): CredentialDesignRecord = createSnapshot(record).current

    suspend fun createSnapshot(record: CredentialDesignRecord): RawDesignSnapshot {
        ensureMigrated(record.tenantId)
        if (record.attributeProfileId != null || record.attributeProfileVersion != null) {
            throw CredentialDesignProtectedException("A raw design cannot assert a governed profile")
        }
        if (get(record.tenantId, legacyById(record.id)) != null || get(record.tenantId, legacy(record.id)) != null) {
            throw CredentialDesignProtectedException("A legacy design already has this identity")
        }
        val versions = listOf(RawDesignVersion(1, record, RawDesignLifecycle.DRAFT, Clock.System.now()))
        writeEnvelope(record.tenantId, record.id, json.encodeToString(Envelope(record, Protection.RAW, formatVersion = 2, versions = versions, provenance = Provenance.OWNER_CREATED_RAW)).encodeToByteArray(), PutOptions(ifNoneMatch = "*"), emptySet(), identityVcts(record))
        return RawDesignSnapshot(record, versions)
    }

    suspend fun update(expected: CredentialDesignRecord, record: CredentialDesignRecord): CredentialDesignRecord = updateSnapshot(expected, record).current

    suspend fun updateSnapshot(expected: CredentialDesignRecord, record: CredentialDesignRecord, expectedSnapshot: RawDesignSnapshot? = null): RawDesignSnapshot {
        ensureMigrated(record.tenantId)
        val blob = get(record.tenantId, path(record.id)) ?: throw CredentialDesignOwnerUnavailableException("Credential design does not exist")
        val envelope = decode(blob)
        if (envelope.protection != Protection.RAW || envelope.formatVersion != 2) throw CredentialDesignProtectedException("Credential design requires a verified rebind")
        if (envelope.record != expected || (expectedSnapshot != null && RawDesignSnapshot(envelope.record, requireNotNull(envelope.versions)) != expectedSnapshot)) throw CredentialDesignWriteConflictException("Credential design changed since it was read")
        if (expected.id != record.id || expected.tenantId != record.tenantId) throw CredentialDesignProtectedException("Credential design identity cannot change")
        if (record.attributeProfileId != null || record.attributeProfileVersion != null) throw CredentialDesignProtectedException("A raw design cannot assert a governed profile")
        val versions = requireNotNull(envelope.versions) + RawDesignVersion(envelope.versions.size + 1, record, RawDesignLifecycle.DRAFT, Clock.System.now())
        writeEnvelope(record.tenantId, record.id, json.encodeToString(envelope.copy(record = record, versions = versions)).encodeToByteArray(), condition(blob.descriptor), reservedVcts(envelope), reservedVcts(envelope.copy(record = record, versions = versions)))
        return RawDesignSnapshot(record, versions)
    }

    suspend fun delete(expected: CredentialDesignRecord, expectedSnapshot: RawDesignSnapshot? = null): Boolean {
        val tenant = expected.tenantId
        val id = expected.id
        ensureMigrated(tenant)
        val blob = get(tenant, path(id)) ?: return false
        val envelope = decode(blob)
        if (envelope.protection == Protection.DELETED) return false
        if (envelope.protection != Protection.RAW || envelope.formatVersion != 2) throw CredentialDesignProtectedException("Credential design requires a verified rebind")
        if (envelope.record != expected || (expectedSnapshot != null && RawDesignSnapshot(envelope.record, requireNotNull(envelope.versions)) != expectedSnapshot)) throw CredentialDesignWriteConflictException("Credential design changed since it was read")
        writeEnvelope(tenant, id, json.encodeToString(envelope.copy(protection = Protection.DELETED)).encodeToByteArray(), condition(blob.descriptor), reservedVcts(envelope), emptySet())
        return true
    }

    suspend fun snapshot(tenant: String, id: Uuid): RawDesignSnapshot? {
        ensureMigrated(tenant)
        val blob = get(tenant, path(id)) ?: return null
        val envelope = decode(blob)
        if (envelope.protection == Protection.DELETED) return null
        if (envelope.formatVersion == 1) {
            val original = Source(path(id), blob.data.encodeToBase64(), hash(blob.data, DigestAlg.SHA256).encodeToHex())
            put(tenant, path(id), json.encodeToString(envelope.copy(protection = Protection.REBIND_REQUIRED,
                legacySources = envelope.legacySources + original, formatVersion = 2)).encodeToByteArray(), condition(blob.descriptor))
            throw CredentialDesignProtectedException("Credential design history requires a verified rebind")
        }
        if (envelope.protection != Protection.RAW) throw CredentialDesignProtectedException("Credential design history requires a verified rebind")
        requireUnambiguousReservations(tenant, envelope)
        return RawDesignSnapshot(envelope.record, requireNotNull(envelope.versions))
    }

    suspend fun transition(expectedSnapshot: RawDesignSnapshot, version: Int, operation: String): RawDesignSnapshot {
        val expected = expectedSnapshot.current
        ensureMigrated(expected.tenantId)
        val blob = get(expected.tenantId, path(expected.id)) ?: throw CredentialDesignOwnerUnavailableException("Credential design does not exist")
        val envelope = decode(blob)
        if (envelope.protection != Protection.RAW || envelope.formatVersion != 2) throw CredentialDesignProtectedException("Credential design requires a verified rebind")
        if (envelope.record != expected) throw CredentialDesignWriteConflictException("Credential design changed since it was read")
        val versions = requireNotNull(envelope.versions)
        if (RawDesignSnapshot(envelope.record, versions) != expectedSnapshot) throw CredentialDesignWriteConflictException("Credential design history changed since it was read")
        val target = versions.singleOrNull { it.version == version } ?: throw CredentialDesignOwnerUnavailableException("Credential design version does not exist")
        val updated = when (operation) {
            "publish" -> {
                if (target.state != RawDesignLifecycle.DRAFT) throw CredentialDesignWriteConflictException("Only a draft can be published")
                envelope.copy(versions = versions.map { when { it.version == version -> it.copy(state = RawDesignLifecycle.PUBLISHED); it.state == RawDesignLifecycle.PUBLISHED -> it.copy(state = RawDesignLifecycle.RETIRED); else -> it } })
            }
            "retire" -> {
                if (target.state == RawDesignLifecycle.RETIRED) throw CredentialDesignWriteConflictException("Version is already retired")
                envelope.copy(versions = versions.map { if (it.version == version) it.copy(state = RawDesignLifecycle.RETIRED) else it })
            }
            "restore" -> {
                val now = Clock.System.now()
                val restored = target.record.copy(createdAt = expected.createdAt, updatedAt = now)
                envelope.copy(record = restored, versions = versions + RawDesignVersion(versions.size + 1, restored, RawDesignLifecycle.DRAFT, now))
            }
            else -> error("Unknown raw design transition")
        }
        writeEnvelope(expected.tenantId, expected.id, json.encodeToString(updated).encodeToByteArray(), condition(blob.descriptor), reservedVcts(envelope), reservedVcts(updated))
        return RawDesignSnapshot(updated.record, requireNotNull(updated.versions))
    }

    /** Idempotent migration: concurrent helpers may scan, but every canonical object is create-only. */
    suspend fun ensureMigrated(tenant: String) {
        requireAtomic()
        var marker = get(tenant, barrier)
        if (marker?.data?.decodeToString() == "complete-v1") return
        if (marker == null) {
            val start = blobs.storeBlob(BlobInfo(storeId = designStoreId(), path = barrier, tenantId = tenant), "migrating-v1".encodeToByteArray(), PutOptions(ifNoneMatch = "*"))
            if (start.isErr) marker = get(tenant, barrier) ?: throw CredentialDesignOwnerUnavailableException("Credential design migration barrier is unavailable")
            else marker = get(tenant, barrier) ?: throw CredentialDesignOwnerUnavailableException("Credential design migration barrier is unavailable")
        }
        if (marker!!.data.decodeToString() == "complete-v1") return
        if (marker.data.decodeToString() != "migrating-v1") throw CredentialDesignOwnerUnavailableException("Credential design migration barrier is invalid")
        var token: String? = null
        val seenTokens = mutableSetOf<String>()
        do {
            val listed = blobs.listBlobs(BlobInfo(storeId = designStoreId(), path = "vc-designs/_meta/credentials/", tenantId = tenant),
                ListOptions(prefix = "vc-designs/_meta/credentials/", recursive = true, maxResults = 1000, pageToken = token))
            if (listed.isErr) throw CredentialDesignOwnerUnavailableException("Credential design migration listing failed")
            for (descriptor in listed.value.descriptors) {
                if (!descriptor.path.endsWith("/record.json")) continue
                val listedSource = get(tenant, descriptor.path) ?: throw CredentialDesignOwnerUnavailableException("Credential design changed during migration")
                val listedRecord = try { BlobStoreJson.decodeFromString(CredentialDesignRecord.serializer(), listedSource.data.decodeToString()) }
                    catch (_: Exception) { throw CredentialDesignOwnerUnavailableException("Legacy credential design cannot be decoded") }
                if (listedRecord.tenantId != tenant || descriptor.path !in setOf(legacy(listedRecord.id), legacyById(listedRecord.id))) {
                    throw CredentialDesignOwnerUnavailableException("Legacy credential design identity mismatch")
                }
                val byId = get(tenant, legacyById(listedRecord.id))
                val primary = get(tenant, legacy(listedRecord.id))
                val old = byId ?: primary ?: throw CredentialDesignOwnerUnavailableException("Legacy credential design disappeared")
                val record = try { BlobStoreJson.decodeFromString(CredentialDesignRecord.serializer(), old.data.decodeToString()) }
                    catch (_: Exception) { throw CredentialDesignOwnerUnavailableException("Legacy credential design cannot be decoded") }
                if (record.tenantId != tenant || record.id != listedRecord.id) throw CredentialDesignOwnerUnavailableException("Legacy credential design copies disagree on identity")
                val sources = listOfNotNull(byId, primary).map {
                    Source(requireNotNull(it.path), it.data.encodeToBase64(), hash(it.data, DigestAlg.SHA256).encodeToHex())
                }
                val migrated = Envelope(record, Protection.REBIND_REQUIRED, sources)
                val inserted = blobs.storeBlob(BlobInfo(storeId = designStoreId(), path = path(record.id), tenantId = tenant), json.encodeToString(migrated).encodeToByteArray(), PutOptions(ifNoneMatch = "*"))
                if (inserted.isErr) {
                    val existing = get(tenant, path(record.id)) ?: throw CredentialDesignOwnerUnavailableException("Credential design migration write failed")
                    if (decode(existing).protection == Protection.RAW) throw CredentialDesignOwnerUnavailableException("Credential design migration encountered a raw identity collision")
                }
            }
            val next = listed.value.nextPageToken
            if (next != null && !seenTokens.add(next)) throw CredentialDesignOwnerUnavailableException("Credential design migration listing did not advance")
            token = next
        } while (token != null)
        val completed = blobs.storeBlob(BlobInfo(storeId = designStoreId(), path = barrier, tenantId = tenant), "complete-v1".encodeToByteArray(), condition(marker.descriptor))
        if (completed.isErr && get(tenant, barrier)?.data?.decodeToString() != "complete-v1") {
            throw CredentialDesignOwnerUnavailableException("Credential design migration could not complete")
        }
    }

    suspend fun list(tenant: String): List<CredentialDesignRecord> {
        ensureMigrated(tenant)
        val result = mutableListOf<CredentialDesignRecord>()
        var token: String? = null
        val seenTokens = mutableSetOf<String>()
        do {
            val page = blobs.listBlobs(BlobInfo(storeId = designStoreId(), path = root, tenantId = tenant), ListOptions(prefix = root, recursive = true, maxResults = 1000, pageToken = token))
            if (page.isErr) throw CredentialDesignOwnerUnavailableException("Credential design listing failed")
            for (descriptor in page.value.descriptors) {
                val blob = get(tenant, descriptor.path) ?: throw CredentialDesignOwnerUnavailableException("Credential design changed during listing")
                val envelope = decode(blob)
                if (envelope.protection != Protection.DELETED) result += envelope.record
            }
            val next = page.value.nextPageToken
            if (next != null && !seenTokens.add(next)) throw CredentialDesignOwnerUnavailableException("Credential design listing did not advance")
            token = next
        } while (token != null)
        return result
    }
}
