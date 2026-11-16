/*
 * Copyright 2026 Sphereon International B.V.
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

package com.sphereon.wallet.credential.store

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.data.store.blob.BlobInfo
import com.sphereon.data.store.blob.ListOptions
import com.sphereon.data.store.blob.BlobService
import com.sphereon.data.store.blob.BlobStoreIdResolver
import com.sphereon.data.store.blob.PutOptions
import com.sphereon.di.session.SessionScope
import com.sphereon.wallet.credential.BodyStorageKind
import com.sphereon.wallet.credential.BodyStorageRef
import com.sphereon.wallet.credential.CredentialInstance
import com.sphereon.wallet.credential.CredentialLifecycleState
import com.sphereon.wallet.credential.CredentialLifecycleSummary
import com.sphereon.wallet.credential.CredentialMetadata
import com.sphereon.wallet.credential.CredentialMetadataFilter
import com.sphereon.wallet.credential.CredentialRecord
import com.sphereon.wallet.credential.CredentialTypeRef
import com.sphereon.wallet.credential.CredentialValidityState
import com.sphereon.wallet.credential.LocalWalletCredentialStore
import com.sphereon.wallet.credential.StoreRef
import com.sphereon.wallet.credential.walletCredentialInstanceBodyPath
import com.sphereon.wallet.credential.walletCredentialMetadataPath
import com.sphereon.wallet.credential.walletCredentialMetadataPrefix
import com.sphereon.wallet.credential.walletCredentialRecordEnvelopePath
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.time.Clock

private val walletJson = Json { ignoreUnknownKeys = true }

private const val CONTENT_TYPE = "application/vnd.sphereon.wallet.credential+json"

private const val META_WALLET_UNIT_ID = "walletUnitId"
private const val META_CREDENTIAL_RECORD_ID = "credentialRecordId"
private const val META_ISSUER_ID = "issuerId"
private const val META_FORMAT = "format"
private const val META_LIFECYCLE = "lifecycle"
private const val META_VALIDITY = "validity"
private const val META_CREDENTIAL_CONFIGURATION_ID = "credentialConfigurationId"
private const val META_TYPE_REF_PREFIX = "credentialTypeRef."
private const val ENVELOPE_UPDATE_ATTEMPTS = 4
private const val ENVELOPE_SCHEMA_VERSION = 2

private fun digestHex(bytes: ByteArray): String = hash(bytes, DigestAlg.SHA256).joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') }

private fun envelopeJson(record: CredentialRecord, archive: JsonObject? = null, metadata: CredentialMetadata = record.metadata(Clock.System.now())): ByteArray {
    val root = walletJson.encodeToJsonElement(CredentialRecord.serializer(), record).jsonObject
    return JsonObject(root + mapOf("schemaVersion" to JsonPrimitive(ENVELOPE_SCHEMA_VERSION), "currentMetadata" to walletJson.encodeToJsonElement(CredentialMetadata.serializer(), metadata)) +
        (archive?.let { mapOf("migrationArchive" to it) } ?: emptyMap())).toString().encodeToByteArray()
}

private data class DecodedEnvelope(val record: CredentialRecord, val version: Int, val archive: JsonObject?, val metadata: CredentialMetadata?)

/** The old wire shape erased index versus property identity. Keep only paths whose
 * property identity is unambiguous; the original metadata remains in the migration archive. */
private fun legacyRecordForMigration(root: JsonObject): JsonObject {
    val display = root["display"] as? JsonObject ?: return root
    val claims = display["claims"] as? JsonArray ?: return root
    val converted = claims.mapNotNull { rawClaim ->
        val claim = rawClaim as? JsonObject ?: return@mapNotNull null
        val path = claim["path"] as? JsonArray ?: return@mapNotNull null
        if (path.isNotEmpty() && path.all { it is JsonObject }) return@mapNotNull claim
        val segments = path.mapNotNull { item ->
            val text = item as? JsonPrimitive ?: return@mapNotNull null
            if (!text.isString || text.content.isBlank() || text.content == "null" || text.content == "*" || text.content.matches(Regex("-?[0-9]+"))) return@mapNotNull null
            buildJsonObject { put("type", "property"); put("name", text.content) }
        }
        if (segments.size != path.size || segments.isEmpty()) null else JsonObject(claim + ("path" to JsonArray(segments)))
    }
    return JsonObject(root + ("display" to JsonObject(display + ("claims" to JsonArray(converted)))))
}

/** Only this storage owner interprets pre-versioned persisted data. */
private fun decodeEnvelope(bytes: ByteArray): DecodedEnvelope {
    val root = walletJson.parseToJsonElement(bytes.decodeToString()).jsonObject
    val token = root["schemaVersion"]
    val version = if (token == null) 1 else {
        val primitive = token.jsonPrimitive
        require(!primitive.isString) { "Invalid credential envelope version" }
        primitive.intOrNull ?: error("Invalid credential envelope version")
    }
    require(version == 1 || version == ENVELOPE_SCHEMA_VERSION) { "Unsupported credential envelope version $version" }
    val archiveToken = root["migrationArchive"]
    require(archiveToken == null || version == ENVELOPE_SCHEMA_VERSION) { "Invalid legacy migration archive" }
    val archive = archiveToken?.let { it as? JsonObject ?: error("Invalid migration archive") }
    if (archive != null) {
        for (prefix in listOf("envelope", "sidecar")) {
            val encoded = archive["${prefix}Base64Url"]?.jsonPrimitive?.content ?: error("Missing migration archive bytes")
            val expected = archive["${prefix}Sha256"]?.jsonPrimitive?.content ?: error("Missing migration archive hash")
            require(digestHex(encoded.decodeFromBase64Url()) == expected) { "Migration archive hash mismatch" }
        }
    }
    val metadata = root["currentMetadata"]?.let { walletJson.decodeFromJsonElement(CredentialMetadata.serializer(), it) }
    require(version != ENVELOPE_SCHEMA_VERSION || metadata != null) { "Versioned credential envelope has no metadata" }
    val recordRoot = if (version == 1) legacyRecordForMigration(root) else root
    val record = walletJson.decodeFromJsonElement(CredentialRecord.serializer(), recordRoot)
    require(metadata == null || (metadata.walletUnitId == record.walletUnitId && metadata.credentialRecordId == record.id)) { "Credential metadata identity mismatch" }
    return DecodedEnvelope(record, version, archive, metadata)
}

/**
 * Blob-backed [LocalWalletCredentialStore].
 *
 * Credential instance bodies and metadata sidecars are both persisted through [BlobService].
 * Metadata APIs read only sidecars under
 * `wallet-units/{walletUnitId}/credentials/{credentialRecordId}/metadata`; credential
 * instance body paths are opened only by [getCredential].
 *
 * New blobs go to the store named by [WALLET_STORE_ID_KEY]. Body references persisted without a store
 * are read from that configured store.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<LocalWalletCredentialStore>())
class BlobWalletCredentialStore(
    private val blobService: BlobService,
    private val credentialBodyProtector: WalletCredentialBodyProtector,
    private val storeIds: BlobStoreIdResolver,
) : LocalWalletCredentialStore {
    private fun walletStoreId(): String = storeIds.requireStoreId(WALLET_STORE_ID_KEY)

    /** Call during owner startup before publishing wallet readiness. */
    suspend fun checkOwnerReadiness(): IdkResult<Unit, IdkError> {
        val capabilities = blobService.getCapabilities(walletStoreId())
        return if (capabilities.supportsProtectedOwnerAccess && capabilities.supportsRevisions && capabilities.supportsConditionalWrites) Ok(Unit)
        else Err(IdkError.fromString(code = "WALLET_CREDENTIAL_OWNER_UNAVAILABLE", message = "Protected credential storage with revision-aware conditional writes is unavailable"))
    }

    override suspend fun putCredential(
        walletUnitId: String,
        record: CredentialRecord,
    ): IdkResult<CredentialRecord, IdkError> {
        val readiness = checkOwnerReadiness()
        if (readiness.isErr) return Err(readiness.error)
        if (record.walletUnitId != walletUnitId) {
            return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "record.walletUnitId must match walletUnitId"))
        }

        // Upgrade an existing v1 envelope before any body write; a non-CAS backend
        // must not overwrite the only retained copy of its pre-versioned data.
        var prior = blobService.getBlob(recordEnvelopeBlobInfo(walletUnitId, record.id))
        var priorDecoded: DecodedEnvelope? = null
        if (prior.isOk) {
            priorDecoded = try { decodeEnvelope(prior.value.data) } catch (failure: Exception) {
                return Err(IdkError.fromString(code = "WALLET_ENVELOPE_VERSION_INVALID", message = "Credential envelope cannot be decoded: ${failure.message}"))
            }
            if (priorDecoded.record.walletUnitId != walletUnitId || priorDecoded.record.id != record.id) return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Credential envelope identity mismatch"))
            if (priorDecoded.version == 1) {
                val upgraded = getCredentialEnvelope(walletUnitId, record.id)
                if (upgraded.isErr) return Err(upgraded.error)
                prior = blobService.getBlob(recordEnvelopeBlobInfo(walletUnitId, record.id))
                if (prior.isErr) return Err(prior.error)
                priorDecoded = try { decodeEnvelope(prior.value.data) } catch (failure: Exception) {
                    return Err(IdkError.fromString(code = "WALLET_ENVELOPE_VERSION_INVALID", message = "Credential envelope cannot be decoded: ${failure.message}"))
                }
                if (priorDecoded.version != ENVELOPE_SCHEMA_VERSION) return Err(IdkError.fromString(code = "WALLET_ENVELOPE_UPGRADE_PENDING", message = "Credential envelope store does not support conditional upgrade"))
            }
            if (priorDecoded.metadata?.lifecycleSummary?.tombstone == true) return Err(IdkError.fromString(code = "WALLET_CREDENTIAL_DELETED", message = "Credential is deleted"))
        } else if (!prior.error.isNotFound()) return Err(prior.error)
        val ownerStoreId = if (prior.isOk) prior.value.descriptor.storeId else walletStoreId()
        val capabilities = blobService.getCapabilities(ownerStoreId)
        if (!capabilities.supportsRevisions || !capabilities.supportsConditionalWrites) {
            return Err(IdkError.fromString(code = "WALLET_ENVELOPE_UPGRADE_PENDING", message = "Conditional envelope writes are required"))
        }

        val normalizedInstances = mutableListOf<CredentialInstance>()
        for (instance in record.instances) {
            val raw = instance.raw
            val priorInstance = priorDecoded?.record?.instances?.firstOrNull { it.id == instance.id }
            val bodyRef = if (raw != null) {
                val protectedBody = credentialBodyProtector.protect(walletUnitId, record.id, instance.id, raw.encodeToByteArray()).getOrElse { return Err(it) }
                // A content-addressed immutable body cannot be overwritten by a losing writer.
                val path = walletCredentialInstanceBodyPath(walletUnitId, record.id, instance.id) + "-" + digestHex(protectedBody)
                val info = BlobInfo(storeId = walletStoreId(), path = path, contentType = CONTENT_TYPE)
                val bodyResult = blobService.storeBlob(target = info, data = protectedBody, options = PutOptions.NO_OVERWRITE)
                val descriptor = if (bodyResult.isOk) bodyResult.value else {
                    val existing = blobService.getBlob(info)
                    if (existing.isErr || !existing.value.data.contentEquals(protectedBody)) return Err(bodyResult.error)
                    existing.value.descriptor
                }
                BodyStorageRef(kind = BodyStorageKind.BLOB, path = descriptor.path, storeRef = StoreRef(id = descriptor.storeId, type = "blob"))
            } else {
                val existingRef = priorInstance?.bodyStorageRef ?: instance.bodyStorageRef
                val basePath = walletCredentialInstanceBodyPath(walletUnitId, record.id, instance.id)
                if (existingRef.path != basePath && !(existingRef.path.startsWith("$basePath-") && existingRef.path.removePrefix("$basePath-").matches(Regex("[0-9a-f]{64}")))) {
                    return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Credential body reference is outside its instance"))
                }
                val existing = blobService.getBlob(BlobInfo(path = existingRef.path, storeId = existingRef.storeRef?.id ?: walletStoreId()))
                if (existing.isErr) return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Credential instance '${instance.id}' has no raw body and no existing body blob"))
                if (existingRef.path != basePath && digestHex(existing.value.data) != existingRef.path.removePrefix("$basePath-")) {
                    return Err(IdkError.fromString(code = "WALLET_BODY_INTEGRITY_INVALID", message = "Credential body does not match its content address"))
                }
                existingRef
            }
            // A save without the body keeps the status references read when the body was stored.
            val statusPointers = if (raw == null && instance.statusPointers.isEmpty()) priorInstance?.statusPointers.orEmpty() else instance.statusPointers
            normalizedInstances += instance.copy(bodyStorageRef = bodyRef, statusPointers = statusPointers)
        }
        // Status references are read once here, while the body is at hand, so status checks never reopen it.
        val normalizedRecord = record.copy(instances = normalizedInstances).withStatusPointers()
        val envelope = normalizedRecord.withoutRawBodies()
        val metadata = normalizedRecord.metadata(Clock.System.now())
        val envelopeResult =
            blobService.storeBlob(
                target = recordEnvelopeBlobInfo(walletUnitId, normalizedRecord.id).copy(metadata = sidecarIndex(metadata)).let { if (prior.isOk) it.copy(storeId = prior.value.descriptor.storeId) else it },
                data = envelopeJson(envelope, priorDecoded?.archive, metadata),
                options = if (prior.isOk) PutOptions(expectedRevision = prior.value.descriptor.revision ?: return Err(IdkError.fromString(code = "WALLET_ENVELOPE_UPGRADE_PENDING", message = "Conditional envelope writes are required"))) else PutOptions.NO_OVERWRITE,
            )
        if (envelopeResult.isErr) return Err(envelopeResult.error)

        return Ok(normalizedRecord)
    }

    override suspend fun getCredentialEnvelope(
        walletUnitId: String,
        credentialRecordId: String,
    ): IdkResult<CredentialRecord?, IdkError> {
        val metadataResult = getMetadata(walletUnitId, credentialRecordId)
        if (metadataResult.isErr) return Err(metadataResult.error)
        if (metadataResult.value?.lifecycleSummary?.tombstone == true) return Ok(null)

        repeat(ENVELOPE_UPDATE_ATTEMPTS) {
            val envelopeResult = blobService.getBlob(info = recordEnvelopeBlobInfo(walletUnitId, credentialRecordId))
            if (envelopeResult.isErr) return if (envelopeResult.error.isNotFound()) Ok(null) else Err(envelopeResult.error)
            val resolved = envelopeResult.value
            val decoded = try { decodeEnvelope(resolved.data) } catch (failure: Exception) {
                return Err(IdkError.fromString(code = "WALLET_ENVELOPE_VERSION_INVALID", message = "Credential envelope cannot be decoded: ${failure.message}"))
            }
            val record = decoded.record.takeIf { it.walletUnitId == walletUnitId && it.id == credentialRecordId }?.withoutRawBodies() ?: return Ok(null)
            if (decoded.version == ENVELOPE_SCHEMA_VERSION) return Ok(record)
            val revision = resolved.descriptor.revision
            val capabilities = blobService.getCapabilities(resolved.descriptor.storeId)
            // Non-CAS stores remain readable, but cannot durably upgrade here.
            if (revision == null || !capabilities.supportsRevisions || !capabilities.supportsConditionalWrites) return Ok(record)
            val sidecarResult = blobService.getBlob(metadataBlobInfoRef(walletUnitId, credentialRecordId))
            if (sidecarResult.isErr) return if (sidecarResult.error.isNotFound()) Ok(record) else Err(sidecarResult.error)
            val sidecarBytes = sidecarResult.value.data
            val sidecar = try { walletJson.decodeFromJsonElement(CredentialMetadata.serializer(), legacyRecordForMigration(walletJson.parseToJsonElement(sidecarBytes.decodeToString()).jsonObject)) } catch (failure: Exception) {
                return Err(IdkError.fromString(code = "WALLET_SIDECAR_INVALID", message = "Credential sidecar cannot be decoded"))
            }
            if (sidecar.walletUnitId != walletUnitId || sidecar.credentialRecordId != credentialRecordId || sidecar.lifecycleSummary.tombstone) return Ok(null)
            val archive = buildJsonObject {
                put("envelopeBase64Url", resolved.data.encodeToBase64Url())
                put("envelopeSha256", digestHex(resolved.data))
                put("sidecarBase64Url", sidecarBytes.encodeToBase64Url())
                put("sidecarSha256", digestHex(sidecarBytes))
            }
            val stored = blobService.storeBlob(
                target = recordEnvelopeBlobInfo(walletUnitId, credentialRecordId).copy(storeId = resolved.descriptor.storeId, metadata = sidecarIndex(sidecar)),
                data = envelopeJson(record, archive, sidecar),
                options = PutOptions(expectedRevision = revision),
            )
            if (stored.isErr) {
                if (stored.error.code == "BLOB_PRECONDITION_FAILED") return@repeat
                return Err(stored.error)
            }
            return Ok(record)
        }
        return Err(IdkError.fromString(code = "BLOB_PRECONDITION_FAILED", message = "Credential envelope changed repeatedly during migration"))
    }

    override suspend fun updateCredentialEnvelope(
        walletUnitId: String,
        credentialRecordId: String,
        transform: (CredentialRecord) -> CredentialRecord,
    ): IdkResult<CredentialRecord?, IdkError> {
        repeat(ENVELOPE_UPDATE_ATTEMPTS) {
            val currentMetadataResult = getMetadata(walletUnitId, credentialRecordId)
            if (currentMetadataResult.isErr) return Err(currentMetadataResult.error)
            if (currentMetadataResult.value?.lifecycleSummary?.tombstone == true) return Ok(null)

            val envelopeResult = blobService.getBlob(recordEnvelopeBlobInfo(walletUnitId, credentialRecordId))
            if (envelopeResult.isErr) {
                return if (envelopeResult.error.isNotFound()) Ok(null) else Err(envelopeResult.error)
            }
            val resolved = envelopeResult.value
            val decoded = try { decodeEnvelope(resolved.data) } catch (failure: Exception) {
                return Err(IdkError.fromString(code = "WALLET_ENVELOPE_VERSION_INVALID", message = "Credential envelope cannot be decoded: ${failure.message}"))
            }
            if (decoded.version != ENVELOPE_SCHEMA_VERSION) {
                val upgraded = getCredentialEnvelope(walletUnitId, credentialRecordId)
                if (upgraded.isErr) return Err(upgraded.error)
                // Never hydrate/rewrite a body as a migration fallback.
                val retry = blobService.getBlob(recordEnvelopeBlobInfo(walletUnitId, credentialRecordId))
                if (retry.isErr) return Err(retry.error)
                if (decodeEnvelope(retry.value.data).version != ENVELOPE_SCHEMA_VERSION) return Err(IdkError.fromString(code = "WALLET_ENVELOPE_UPGRADE_PENDING", message = "Credential envelope store does not support conditional upgrade"))
                return@repeat
            }
            val current = decoded.record.withoutRawBodies()
            if (current.walletUnitId != walletUnitId || current.id != credentialRecordId) return Ok(null)

            val transformed = transform(current)
            if (!isSafeEnvelopeUpdate(current, transformed)) {
                return Err(
                    IdkError.ILLEGAL_ARGUMENT_ERROR(
                        message = "Credential envelope updates must preserve record identity, instance inventory, and body references",
                    ),
                )
            }
            val updated = transformed.withoutRawBodies()
            if (updated == current) return Ok(current)

            val storeId = resolved.descriptor.storeId
            val revision = resolved.descriptor.revision
            val capabilities = blobService.getCapabilities(storeId)
            if (revision == null || !capabilities.supportsRevisions || !capabilities.supportsConditionalWrites) {
                return Err(IdkError.fromString(code = "WALLET_ENVELOPE_UPGRADE_PENDING", message = "Conditional envelope writes are required"))
            }

            val writeResult =
                blobService.storeBlob(
                    target = recordEnvelopeBlobInfo(walletUnitId, credentialRecordId).copy(storeId = storeId, metadata = sidecarIndex(updated.metadata(Clock.System.now()))),
                    data = envelopeJson(updated, decoded.archive),
                    options = PutOptions(expectedRevision = revision),
                )
            if (writeResult.isErr) {
                if (writeResult.error.code == "BLOB_PRECONDITION_FAILED") return@repeat
                return Err(writeResult.error)
            }

            return Ok(updated)
        }
        return Err(IdkError.fromString(message = "Credential envelope changed repeatedly during update", code = "BLOB_PRECONDITION_FAILED"))
    }

    override suspend fun getCredential(
        walletUnitId: String,
        credentialRecordId: String,
    ): IdkResult<CredentialRecord?, IdkError> {
        val envelope = getCredentialEnvelope(walletUnitId, credentialRecordId).getOrElse { return Err(it) } ?: return Ok(null)

        val hydratedInstances = mutableListOf<CredentialInstance>()
        for (instance in envelope.instances) {
            val basePath = walletCredentialInstanceBodyPath(walletUnitId, envelope.id, instance.id)
            val path = instance.bodyStorageRef.path
            if (path != basePath && !(path.startsWith("$basePath-") && path.removePrefix("$basePath-").matches(Regex("[0-9a-f]{64}")))) {
                return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Credential body reference is outside its instance"))
            }
            val bodyResult = blobService.getBlob(info = BlobInfo(path = path, storeId = instance.bodyStorageRef.storeRef?.id ?: walletStoreId()))
            if (bodyResult.isErr) {
                return Err(IdkError.NOT_FOUND_ERROR(message = "Credential instance body '${instance.id}' was not found"))
            }
            if (path != basePath && digestHex(bodyResult.value.data) != path.removePrefix("$basePath-")) {
                return Err(IdkError.fromString(code = "WALLET_BODY_INTEGRITY_INVALID", message = "Credential body does not match its content address"))
            }
            val plaintext =
                credentialBodyProtector
                    .open(walletUnitId, envelope.id, instance.id, bodyResult.value.data)
                    .getOrElse { return Err(it) }
            hydratedInstances += instance.copy(raw = plaintext.decodeToString())
        }
        return Ok(envelope.copy(instances = hydratedInstances))
    }

    override suspend fun getMetadata(
        walletUnitId: String,
        credentialRecordId: String,
    ): IdkResult<CredentialMetadata?, IdkError> {
        val envelope = blobService.getBlob(recordEnvelopeBlobInfo(walletUnitId, credentialRecordId))
        if (envelope.isOk) {
            val decoded = try { decodeEnvelope(envelope.value.data) } catch (failure: Exception) {
                return Err(IdkError.fromString(code = "WALLET_ENVELOPE_VERSION_INVALID", message = "Credential envelope cannot be decoded: ${failure.message}"))
            }
            if (decoded.record.walletUnitId != walletUnitId || decoded.record.id != credentialRecordId) return Ok(null)
            if (decoded.version == ENVELOPE_SCHEMA_VERSION) return Ok(decoded.metadata)
        } else if (!envelope.error.isNotFound()) return Err(envelope.error)
        // Only legacy records use the sidecar as authority; v2 keeps it as an archive/index.
        val result = blobService.getBlob(metadataBlobInfoRef(walletUnitId, credentialRecordId))
        if (result.isErr) return if (result.error.isNotFound()) Ok(null) else Err(result.error)
        val metadata = try { walletJson.decodeFromJsonElement(CredentialMetadata.serializer(), legacyRecordForMigration(walletJson.parseToJsonElement(result.value.data.decodeToString()).jsonObject)) } catch (failure: Exception) {
            return Err(IdkError.fromString(code = "WALLET_SIDECAR_INVALID", message = "Credential sidecar cannot be decoded"))
        }
        return Ok(metadata.takeIf {
            it.walletUnitId == walletUnitId && it.credentialRecordId == credentialRecordId &&
                (envelope.isOk || it.lifecycleSummary.tombstone)
        })
    }

    override suspend fun listMetadata(
        walletUnitId: String,
        filter: CredentialMetadataFilter,
    ): IdkResult<List<CredentialMetadata>, IdkError> {
        // Enumerate every page of the existing store, not a limited metadata-index query.
        // Only envelopes and legacy sidecars are inspected; body blobs are never opened.
        val ids = mutableSetOf<String>()
        val seenTokens = mutableSetOf<String>()
        var token: String? = null
        do {
            val page = blobService.listBlobs(
                info = BlobInfo(storeId = walletStoreId()),
                options = ListOptions(prefix = walletCredentialMetadataPrefix(walletUnitId), recursive = true, pageToken = token),
            )
            if (page.isErr) return Err(page.error)
            for (descriptor in page.value.descriptors) {
                if (!descriptor.path.endsWith("/record") && !descriptor.path.endsWith("/metadata")) continue
                val suffix = descriptor.path.removePrefix(walletCredentialMetadataPrefix(walletUnitId))
                val id = suffix.substringBefore('/')
                if (id.isBlank() || suffix != "$id/record" && suffix != "$id/metadata") continue
                ids += id
            }
            token = page.value.nextPageToken
            if (token != null && !seenTokens.add(token)) return Err(IdkError.fromString(code = "WALLET_LIST_INVALID_PAGE", message = "Credential listing repeated a page token"))
        } while (token != null)
        val result = mutableListOf<CredentialMetadata>()
        for (id in ids) {
            val metadata = getMetadata(walletUnitId, id)
            if (metadata.isErr) return Err(metadata.error)
            metadata.value?.takeIf { it.matches(filter) }?.let(result::add)
        }
        return Ok(result)
    }

    override suspend fun findByCredentialTypeRef(
        walletUnitId: String,
        ref: CredentialTypeRef,
    ): IdkResult<List<CredentialMetadata>, IdkError> {
        val metadata = listMetadata(walletUnitId, CredentialMetadataFilter())
        if (metadata.isErr) return Err(metadata.error)
        return Ok(metadata.value.filter { it.hasTypeRef(ref) && !it.lifecycleSummary.tombstone })
    }

    override suspend fun deleteCredential(
        walletUnitId: String,
        credentialRecordId: String,
    ): IdkResult<Boolean, IdkError> {
        repeat(ENVELOPE_UPDATE_ATTEMPTS) {
            val found = blobService.getBlob(recordEnvelopeBlobInfo(walletUnitId, credentialRecordId))
            if (found.isErr) return if (found.error.isNotFound()) Ok(false) else Err(found.error)
            var decoded = try { decodeEnvelope(found.value.data) } catch (failure: Exception) {
                return Err(IdkError.fromString(code = "WALLET_ENVELOPE_VERSION_INVALID", message = "Credential envelope cannot be decoded: ${failure.message}"))
            }
            if (decoded.record.walletUnitId != walletUnitId || decoded.record.id != credentialRecordId) return Ok(false)
            if (decoded.version == 1) {
                val upgraded = getCredentialEnvelope(walletUnitId, credentialRecordId)
                if (upgraded.isErr) return Err(upgraded.error)
                if (upgraded.value == null) return Ok(false)
                return@repeat
            }
            val metadata = requireNotNull(decoded.metadata)
            if (metadata.lifecycleSummary.tombstone) return Ok(false)
            val revision = found.value.descriptor.revision ?: return Err(IdkError.fromString(code = "WALLET_ENVELOPE_UPGRADE_PENDING", message = "Conditional envelope writes are required"))
            val tombstone = metadata.copy(lifecycleSummary = CredentialLifecycleSummary(lifecycleState = CredentialLifecycleState.DELETED, validityState = CredentialValidityState.UNKNOWN, tombstone = true), updatedAt = Clock.System.now())
            val written = blobService.storeBlob(
                target = recordEnvelopeBlobInfo(walletUnitId, credentialRecordId).copy(storeId = found.value.descriptor.storeId, metadata = sidecarIndex(tombstone)),
                data = envelopeJson(decoded.record, decoded.archive, tombstone),
                options = PutOptions(expectedRevision = revision),
            )
            if (written.isErr) {
                if (written.error.code == "BLOB_PRECONDITION_FAILED") return@repeat
                return Err(written.error)
            }
            // Immutable body blobs remain for retention/cleanup; readers see the CAS tombstone.
            return Ok(true)
        }
        return Err(IdkError.fromString(code = "BLOB_PRECONDITION_FAILED", message = "Credential envelope changed repeatedly during deletion"))
    }

    private fun isSafeEnvelopeUpdate(
        current: CredentialRecord,
        updated: CredentialRecord,
    ): Boolean {
        if (
            current.id != updated.id ||
            current.walletUnitId != updated.walletUnitId ||
            current.instances.size != updated.instances.size ||
            current.instances.map { it.id }.toSet() != updated.instances.map { it.id }.toSet() ||
            updated.instances.any { it.raw != null }
        ) {
            return false
        }
        val updatedById = updated.instances.associateBy { it.id }
        if (current.instances.any { it.bodyStorageRef != updatedById[it.id]?.bodyStorageRef }) return false

        val comparableUpdated =
            updated.copy(
                updatedAt = current.updatedAt,
                syncState = updated.syncState.copy(localRevision = current.syncState.localRevision),
                instances =
                    updated.instances.map { instance ->
                        val original = current.instances.first { it.id == instance.id }
                        instance.copy(bindingRefs = original.bindingRefs, updatedAt = original.updatedAt)
                    },
            )
        return comparableUpdated == current
    }

    private fun recordEnvelopeBlobInfo(
        walletUnitId: String,
        credentialRecordId: String,
    ): BlobInfo =
        BlobInfo(
            storeId = walletStoreId(),
            path = walletCredentialRecordEnvelopePath(walletUnitId, credentialRecordId),
            contentType = CONTENT_TYPE,
        )

    private fun metadataBlobInfoRef(
        walletUnitId: String,
        credentialRecordId: String,
    ): BlobInfo = BlobInfo(storeId = walletStoreId(), path = walletCredentialMetadataPath(walletUnitId, credentialRecordId))

    private fun sidecarIndex(metadata: CredentialMetadata): Map<String, String> =
        buildMap {
            put(META_WALLET_UNIT_ID, metadata.walletUnitId)
            put(META_CREDENTIAL_RECORD_ID, metadata.credentialRecordId)
            put(META_ISSUER_ID, metadata.issuerRef.value)
            put(META_FORMAT, metadata.format.value)
            put(META_LIFECYCLE, metadata.lifecycleSummary.lifecycleState.name)
            put(META_VALIDITY, metadata.lifecycleSummary.validityState.name)
            metadata.credentialTypeRefs.forEach { put(typeRefIndexKey(it), "true") }
            metadata.credentialConfigurationId?.takeIf { it.isNotBlank() }?.let { put(META_CREDENTIAL_CONFIGURATION_ID, it) }
        }

    private fun CredentialRecord.withoutRawBodies(): CredentialRecord = copy(instances = instances.map { it.withoutRaw() })
}

internal fun typeRefIndexKey(ref: CredentialTypeRef): String = "$META_TYPE_REF_PREFIX${ref.format.value}.${ref.kind.name}.${ref.value}"

private fun IdkError.isNotFound(): Boolean = category == ErrorCategory.NOT_FOUND || code == "BLOB_NOT_FOUND" || code == "NOT_FOUND_ERROR"
