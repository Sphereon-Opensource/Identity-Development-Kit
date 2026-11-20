/*
 * © 2026 Sphereon International B.V.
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

package com.sphereon.openid.oid4vci.issuer.impl.store

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.data.store.kv.InMemoryKvStoreConfig
import com.sphereon.data.store.kv.KotlinxSerializationJsonKvCodec
import com.sphereon.data.store.kv.KvNamespace
import com.sphereon.data.store.kv.KvStore
import com.sphereon.data.store.kv.KvStoreLegacyMigration
import com.sphereon.data.store.kv.KvStoreConfigBase
import com.sphereon.data.store.kv.KvStoreScopeBinding
import com.sphereon.data.store.kv.KvStoreVersioning
import com.sphereon.data.store.kv.KvVersionAppendResult
import com.sphereon.data.store.kv.KvLegacyEntrySnapshot
import com.sphereon.data.store.kv.KvLegacyMigrationOutcome
import com.sphereon.data.store.kv.impl.KvStoreManager
import com.sphereon.data.store.kv.impl.KvStoreService
import com.sphereon.di.session.SessionScope
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialEntry
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStatus
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStore
import com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import kotlinx.coroutines.CancellationException
import kotlin.math.max
import kotlin.time.Clock
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Instant

@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<DeferredCredentialStore>())
@ContributesBinding(SessionScope::class, binding = binding<DeferredCredentialLegacyMigration>())
class KvDeferredCredentialStore(
    private val kvStoreManager: KvStoreManager,
    private val kvStoreService: KvStoreService,
    private val execution: SessionExecution,
    private val legacyReadyResponseValidators: Set<DeferredCredentialLegacyReadyResponseValidator> = emptySet(),
) : DeferredCredentialStore, DeferredCredentialLegacyMigration {
    private val namespace =
        KvNamespace(
            name = "oid4vci.deferred",
            codec = KotlinxSerializationJsonKvCodec(json = Json, serializer = DeferredCredentialEntry.serializer()),
        )

    /**
     * Pipeline correlation id to the transaction ids that await its release, so a signal that only knows the
     * correlation finds its entries. A plain list beside the versioned entry stream; it decides nothing by itself.
     */
    private val correlationNamespace =
        KvNamespace(
            name = "oid4vci.deferred.by-correlation",
            codec = KotlinxSerializationJsonKvCodec(json = Json, serializer = ListSerializer(String.serializer())),
        )

    private val storeConfig: KvStoreConfigBase =
        InMemoryKvStoreConfig(
            id = "oid4vci.deferred",
            scopeBinding = KvStoreScopeBinding.TENANT,
        )

    private val kv: KvStore by lazy {
        kvStoreManager.createFromKvStoreConfig(resolveEffectiveStoreConfig(), execution)
    }

    private fun resolveEffectiveStoreConfig(): KvStoreConfigBase {
        val configured = runCatching { kvStoreService.getStoreConfig(storeConfig.id) }.getOrNull()
        val effective = configured ?: storeConfig
        require(effective.scopeBinding == storeConfig.scopeBinding) {
            "KV store '${storeConfig.id}' must use scopeBinding=${storeConfig.scopeBinding}, but was ${effective.scopeBinding}"
        }
        return effective
    }

    override suspend fun create(entry: DeferredCredentialEntry): IdkResult<DeferredCredentialEntry, IdkError> {
        if (entry.status != DeferredCredentialStatus.PENDING || entry.releasedAt != null) return Err(invalidInitialState())
        val versioning = versioningStore().getOrElse { return Err(it) }
        rejectLegacyMutable(entry.transactionId).getOrElse { return Err(it) }
        val remainingMillis = entry.expiresAt - Clock.System.now().toEpochMilliseconds()
        if (remainingMillis <= 0) return Err(expiredEntry())
        return when (
            val appended = versioning.append(namespace, entry.transactionId, null, entry, remainingMillis.milliseconds)
                .getOrElse { return Err(it) }
        ) {
            is KvVersionAppendResult.Applied -> Ok(appended.entry.value)
            is KvVersionAppendResult.Conflict -> Err(transitionConflict())
        }
    }

    override suspend fun get(transactionId: String): IdkResult<DeferredCredentialEntry?, IdkError> {
        val versioning = versioningStore().getOrElse { return Err(it) }
        rejectLegacyMutable(transactionId).getOrElse { return Err(it) }
        return versioning.getHead(namespace, transactionId).map { it?.value }
    }

    override suspend fun update(entry: DeferredCredentialEntry): IdkResult<DeferredCredentialEntry, IdkError> {
        val versioning = versioningStore().getOrElse { return Err(it) }
        rejectLegacyMutable(entry.transactionId).getOrElse { return Err(it) }
        val remainingMillis = entry.expiresAt - Clock.System.now().toEpochMilliseconds()
        if (remainingMillis <= 0) return Err(expiredEntry())
        val head = versioning.getHead(namespace, entry.transactionId).getOrElse { return Err(it) }
            ?: return Err(transitionConflict())
        if (!isAllowedTransition(head.value, entry)) return Err(transitionConflict())
        return when (
            val appended = versioning.append(
                namespace = namespace,
                key = entry.transactionId,
                expectedPreviousVersionId = head.versionId,
                value = entry,
                ttl = remainingMillis.milliseconds,
            ).getOrElse { return Err(it) }
        ) {
            is KvVersionAppendResult.Applied -> Ok(appended.entry.value)
            is KvVersionAppendResult.Conflict -> Err(transitionConflict())
        }
    }

    override suspend fun linkToCorrelation(
        correlationId: String,
        transactionId: String,
        expiresAt: Long,
    ): IdkResult<Unit, IdkError> {
        val existing = kv.getEntry(correlationNamespace, correlationId).getOrElse { return Err(it) }
        val linked = existing?.value.orEmpty()
        val nowMillis = Clock.System.now().toEpochMilliseconds()
        // The index must outlive every transaction linked to it, so a shorter link never shrinks the lifetime.
        // An almost-expired transaction still gets its link written for at least a second.
        val existingRemainingMillis = existing?.let { it.metadata.expiresAtEpochMillis - nowMillis } ?: 0L
        val remainingMillis = max(1_000L, max(existingRemainingMillis, expiresAt - nowMillis))
        kv.put(correlationNamespace, correlationId, linked + transactionId, ttl = remainingMillis.milliseconds).getOrElse { return Err(it) }
        return Ok(Unit)
    }

    override suspend fun transactionIdsFor(correlationId: String): IdkResult<List<String>, IdkError> =
        kv.get(correlationNamespace, correlationId).map { it.orEmpty() }

    /**
     * Server-only offline disposition hook. The KV namespace must already be fenced by the
     * PostgreSQL owner after external old-writer/signer quiescence. No pending or ambiguous
     * record is ever re-executed here. A READY record is adopted only when exactly one trusted
     * server validator is configured; absent that proof it is archived for review. No design pin
     * is synthesized, and the source bytes remain in the owner archive.
     */
    override suspend fun migrateFencedLegacyEntries(
        pageSize: Int,
        maxRawValueBytes: Int,
    ): IdkResult<LegacyDeferredMigrationReport, IdkError> {
        val migration = kv as? KvStoreLegacyMigration
            ?: return Err(IdkError.UNSUPPORTED_OPERATION_ERROR(
                "kv.legacy-migration", "Deferred KV owner does not support fenced migration",
            ))
        if (pageSize !in 1..100 || maxRawValueBytes !in 0..1_048_576) {
            return Err(IdkError.fromString(
                code = "DEFERRED_LEGACY_MIGRATION_INVALID_LIMIT",
                message = "Deferred KV migration limits are outside the supported bounds",
            ))
        }
        if (legacyReadyResponseValidators.size > 1) {
            return Err(IdkError.fromString(
                code = "DEFERRED_LEGACY_VALIDATOR_AMBIGUOUS",
                message = "More than one trusted deferred response validator is configured",
            ))
        }
        val readyResponseValidator = legacyReadyResponseValidators.singleOrNull()

        var cursor: String? = null
        var archivedForReview = 0
        var adoptedReady = 0
        do {
            val page = migration.listLegacyEntries(namespace, cursor, pageSize, maxRawValueBytes)
                .getOrElse { return Err(it) }
            for (snapshot in page.entries) {
                val decoded = snapshot.rawValue?.let { bytes ->
                    try {
                        namespace.codec.decode(bytes)
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (_: Exception) {
                        null
                    }
                }
                val candidateExpiry = decoded?.expiresAt?.let(Instant::fromEpochMilliseconds)
                val sourceExpiry = snapshot.expiresAt
                val isSafeReady = decoded != null &&
                    decoded.transactionId == snapshot.key &&
                    decoded.status == DeferredCredentialStatus.READY &&
                    decoded.failureCode == null && hasOneDeliverableResponse(decoded) &&
                    decoded.designSelection is IssuanceDesignSelection.Pinned &&
                    decoded.expiresAt > Clock.System.now().toEpochMilliseconds() &&
                    (sourceExpiry == null || (sourceExpiry > Clock.System.now() && candidateExpiry!! <= sourceExpiry))
                val validated = if (isSafeReady && readyResponseValidator != null) {
                    try {
                        readyResponseValidator.validates(requireNotNull(decoded))
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (_: Exception) {
                        false
                    }
                } else false

                val outcome = if (validated) {
                    val entry = requireNotNull(decoded)
                    val entryExpiry = requireNotNull(candidateExpiry)
                    val expiry = minOf(entryExpiry, sourceExpiry ?: entryExpiry)
                    KvLegacyMigrationOutcome.ReplaceWithVersioned(entry, expiry)
                } else {
                    KvLegacyMigrationOutcome.ArchiveOnly
                }
                val disposition = migration.migrateLegacyEntry(namespace, snapshot, outcome).getOrElse { return Err(it) }
                when (disposition) {
                    is com.sphereon.data.store.kv.KvLegacyMigrationDisposition.Versioned -> {
                        if (!validated) return Err(legacyMigrationConflict())
                        adoptedReady++
                    }
                    com.sphereon.data.store.kv.KvLegacyMigrationDisposition.ArchiveOnly -> {
                        if (validated) return Err(legacyMigrationConflict())
                        archivedForReview++
                    }
                }
            }
            cursor = page.nextAfterKey
        } while (cursor != null)
        return Ok(LegacyDeferredMigrationReport(archivedForReview, adoptedReady))
    }

    private fun hasOneDeliverableResponse(entry: DeferredCredentialEntry): Boolean {
        val single = entry.credentialResponse != null
        val batch = !entry.credentialResponses.isNullOrEmpty()
        return single.xor(batch) && entry.credentialResponses?.all { it.toString().isNotBlank() } != false
    }

    private fun versioningStore(): IdkResult<KvStoreVersioning, IdkError> =
        (kv as? KvStoreVersioning)?.let(::Ok)
            ?: Err(
                IdkError.fromString(
                    code = "DEFERRED_VERSIONING_REQUIRED",
                    message = "Deferred credential state requires an atomic versioned KV backend",
                ),
            )

    /**
     * Ordinary request paths never adopt mutable legacy entries. A separately invoked, fenced
     * migration owns exact source snapshots and READY validation; ambiguous records remain archived.
     */
    private suspend fun rejectLegacyMutable(transactionId: String): IdkResult<Unit, IdkError> {
        val legacy = kv.get(namespace, transactionId).getOrElse { return Err(it) }
        if (legacy != null) return Err(legacyEntry())
        val migration = kv as? KvStoreLegacyMigration ?: return Ok(Unit)
        return when (val disposition = migration.getLegacyDisposition(namespace, transactionId).getOrElse { return Err(it) }) {
            null,
            is com.sphereon.data.store.kv.KvLegacyMigrationDisposition.Versioned,
            -> Ok(Unit)
            com.sphereon.data.store.kv.KvLegacyMigrationDisposition.ArchiveOnly -> Err(legacyReviewRequired())
        }
    }

    private fun isAllowedTransition(current: DeferredCredentialEntry, next: DeferredCredentialEntry): Boolean {
        if (current.status == DeferredCredentialStatus.PENDING && next.status == DeferredCredentialStatus.PENDING) {
            return isRelease(current, next)
        }
        if (!samePinnedIdentity(current, next) || current.releasedAt != next.releasedAt) return false
        val allowed = when (current.status) {
            // An entry that awaits a release cannot claim the signing boundary before it is released.
            DeferredCredentialStatus.PENDING -> next.status in setOf(
                DeferredCredentialStatus.FAILED,
                DeferredCredentialStatus.EXPIRED,
            ) || (next.status == DeferredCredentialStatus.ISSUING && current.isReleasedForSigning)
            DeferredCredentialStatus.ISSUING -> next.status == DeferredCredentialStatus.READY || next.status == DeferredCredentialStatus.FAILED
            DeferredCredentialStatus.READY -> next.status == DeferredCredentialStatus.DELIVERED || next.status == DeferredCredentialStatus.EXPIRED
            DeferredCredentialStatus.FAILED,
            DeferredCredentialStatus.EXPIRED,
            DeferredCredentialStatus.DELIVERED,
            -> false
        }
        if (!allowed) return false
        return when (next.status) {
            DeferredCredentialStatus.ISSUING,
            DeferredCredentialStatus.EXPIRED,
            DeferredCredentialStatus.DELIVERED,
            -> current.credentialResponse == next.credentialResponse &&
                current.credentialResponses == next.credentialResponses &&
                current.notificationId == next.notificationId
            DeferredCredentialStatus.READY ->
                next.credentialResponse != null || !next.credentialResponses.isNullOrEmpty()
            DeferredCredentialStatus.FAILED ->
                current.credentialResponse == next.credentialResponse &&
                    current.credentialResponses == next.credentialResponses &&
                    current.notificationId == next.notificationId && next.failureCode != null
            DeferredCredentialStatus.PENDING -> false
        }
    }

    /**
     * The one PENDING -> PENDING version: the issuance signal releases an entry that awaits it. Only [releasedAt] is
     * set, once; every other field, the status included, stays as it is.
     */
    private fun isRelease(current: DeferredCredentialEntry, next: DeferredCredentialEntry): Boolean {
        val releasedAt = next.releasedAt ?: return false
        return current.awaitsRelease && current.releasedAt == null && next == current.copy(releasedAt = releasedAt)
    }

    private fun samePinnedIdentity(current: DeferredCredentialEntry, next: DeferredCredentialEntry): Boolean =
        current.transactionId == next.transactionId &&
            current.issuanceSessionId == next.issuanceSessionId &&
            current.instanceId == next.instanceId &&
            current.credentialConfigurationId == next.credentialConfigurationId &&
            current.retryAfterSeconds == next.retryAfterSeconds &&
            current.createdAt == next.createdAt &&
            current.expiresAt == next.expiresAt &&
            current.designSelection == next.designSelection &&
            current.holderDid == next.holderDid &&
            current.verifiedProofs == next.verifiedProofs &&
            current.awaitsRelease == next.awaitsRelease

    private fun legacyEntry(): IdkError = IdkError.fromString(
        code = "DEFERRED_LEGACY_ENTRY_REQUIRES_MIGRATION",
        message = "Deferred credential has legacy mutable state and requires a coordinated migration",
    )

    private fun legacyReviewRequired(): IdkError = IdkError.fromString(
        code = "DEFERRED_LEGACY_ENTRY_REQUIRES_REVIEW",
        message = "Deferred credential has a preserved legacy disposition and cannot be re-executed",
    )

    private fun transitionConflict(): IdkError = IdkError.fromString(
        code = "DEFERRED_STATE_CONFLICT",
        message = "Deferred credential state changed concurrently or has an invalid transition",
    )

    private fun expiredEntry(): IdkError = IdkError.fromString(
        code = "DEFERRED_ENTRY_EXPIRED",
        message = "Deferred credential state has expired",
    )

    private fun invalidInitialState(): IdkError = IdkError.fromString(
        code = "DEFERRED_INVALID_INITIAL_STATE",
        message = "Deferred credential state must be created as PENDING",
    )

    private fun legacyMigrationConflict(): IdkError = IdkError.fromString(
        code = "DEFERRED_LEGACY_MIGRATION_CONFLICT",
        message = "Deferred legacy migration disposition did not match the validated source state",
    )
}
