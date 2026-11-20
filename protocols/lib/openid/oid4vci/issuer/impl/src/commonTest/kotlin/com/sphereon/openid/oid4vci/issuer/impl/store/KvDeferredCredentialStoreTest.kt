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

import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialEntry
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStatus
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStore
import com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection
import com.sphereon.data.store.kv.KvStoreLegacyMigration
import com.sphereon.data.store.kv.KvStoreVersioning
import com.sphereon.data.store.kv.KvLegacyEntryPage
import com.sphereon.data.store.kv.KvLegacyEntrySnapshot
import com.sphereon.data.store.kv.KvLegacyMigrationDisposition
import com.sphereon.data.store.kv.KvLegacyMigrationOutcome
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.data.store.kv.KotlinxSerializationJsonKvCodec
import com.sphereon.data.store.kv.KvNamespace
import com.sphereon.data.store.kv.KvStore
import kotlinx.coroutines.test.runTest
import com.sphereon.data.store.kv.InMemoryKvStoreConfig
import com.sphereon.data.store.kv.KvStoreScopeBinding
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import com.sphereon.openid.oid4vci.issuer.proof.VerifiedKeyAttestation
import com.sphereon.openid.oid4vci.issuer.proof.VerifiedProof
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Instant
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds

class KvDeferredCredentialStoreTest {
    private val instanceId = "issuer-instance-deferred-credential-store"

    private fun createStore(
        kvStoreManager: InMemoryTestKvStoreManager = InMemoryTestKvStoreManager(),
        validators: Set<DeferredCredentialLegacyReadyResponseValidator> = emptySet(),
    ): DeferredCredentialStore {
        return KvDeferredCredentialStore(
            kvStoreManager = kvStoreManager,
            kvStoreService = UnconfiguredKvStoreService,
            execution = NoOpSessionExecution(),
            legacyReadyResponseValidators = validators,
        )
    }

    private fun validator(block: suspend (DeferredCredentialEntry) -> Boolean) =
        object : DeferredCredentialLegacyReadyResponseValidator {
            override suspend fun validates(entry: DeferredCredentialEntry): Boolean = block(entry)
        }

    private suspend fun migrateFencedLegacyEntries(store: DeferredCredentialStore) =
        (store as? DeferredCredentialLegacyMigration
            ?: error("The server-only legacy migration capability must be resolved separately from the normal store API"))
            .migrateFencedLegacyEntries()

    @Test
    fun createAndRetrieveDeferredEntry() =
        runTest {
            val store = createStore()
            val now = Clock.System.now().toEpochMilliseconds()

            val entry =
                DeferredCredentialEntry(
                    transactionId = "txn-001",
                    issuanceSessionId = "session-abc",
                    instanceId = instanceId,
                    credentialConfigurationId = "IdentityCredential",
                    status = DeferredCredentialStatus.PENDING,
                    retryAfterSeconds = 10,
                    verifiedProofs = emptyList(),
                    createdAt = now,
                    expiresAt = now + 3_600_000,
                )

            val createResult = store.create(entry)
            assertTrue(createResult.isOk, "create should succeed")
            assertEquals(entry, createResult.getOrThrow())

            val getResult = store.get("txn-001")
            assertTrue(getResult.isOk, "get should succeed")
            val retrieved = getResult.getOrThrow()
            assertNotNull(retrieved)
            assertEquals("txn-001", retrieved.transactionId)
            assertEquals("session-abc", retrieved.issuanceSessionId)
            assertEquals(instanceId, retrieved.instanceId)
            assertEquals("IdentityCredential", retrieved.credentialConfigurationId)
            assertEquals(DeferredCredentialStatus.PENDING, retrieved.status)
            assertNull(retrieved.credentialResponse)
            assertEquals(10, retrieved.retryAfterSeconds)
            assertEquals(now, retrieved.createdAt)
            assertEquals(now + 3_600_000, retrieved.expiresAt)
        }

    @Test
    fun failedTypedPolicyDiagnosisSurvivesStoreRoundTrip() = runTest {
        val store = createStore()
        val now = Clock.System.now().toEpochMilliseconds()
        val pending = DeferredCredentialEntry(transactionId = "txn-typed-failure", issuanceSessionId = "session-typed", instanceId = instanceId,
            credentialConfigurationId = "IdentityCredential", status = DeferredCredentialStatus.PENDING, createdAt = now, expiresAt = now + 3_600_000)
        assertTrue(store.create(pending).isOk)
        val immediate = com.sphereon.openid.oid4vci.issuer.impl.command.unsupportedTypedSdPolicyError()
        val response = com.sphereon.openid.oid4vci.issuer.impl.command.persistDeferredDesignFailure(store, pending, com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialFailureCode.UNSUPPORTED_TYPED_SD_POLICY)
        assertTrue(response.isErr)
        assertEquals(immediate.code, response.error.code)
        val failed = assertNotNull(store.get(pending.transactionId).getOrThrow())
        assertEquals(DeferredCredentialStatus.FAILED, failed.status)
        assertEquals(com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialFailureCode.UNSUPPORTED_TYPED_SD_POLICY, failed.failureCode)
        assertEquals(immediate.code, com.sphereon.openid.oid4vci.issuer.impl.command.deferredFailureError(failed)?.code)
    }

    @Test
    fun holderDidSurvivesStoreRoundTripAndIsImmutable() = runTest {
        val store = createStore()
        val now = Clock.System.now().toEpochMilliseconds()
        val pending = DeferredCredentialEntry(transactionId = "txn-holder", issuanceSessionId = "session-holder", instanceId = instanceId,
            credentialConfigurationId = "IdentityCredential", status = DeferredCredentialStatus.PENDING, createdAt = now, expiresAt = now + 3_600_000,
            holderDid = "did:example:holder")
        assertTrue(store.create(pending).isOk)
        assertEquals("did:example:holder", assertNotNull(store.get("txn-holder").getOrThrow()).holderDid)

        val issuing = pending.copy(status = DeferredCredentialStatus.ISSUING)
        assertTrue(store.update(issuing).isOk)
        assertEquals("did:example:holder", assertNotNull(store.get("txn-holder").getOrThrow()).holderDid, "the DID is kept across status transitions")

        assertTrue(store.update(issuing.copy(status = DeferredCredentialStatus.READY, credentialResponse = JsonPrimitive("c"), holderDid = "did:example:other")).isErr,
            "the stored holder DID cannot change")
        val without = DeferredCredentialEntry(transactionId = "txn-none", issuanceSessionId = "session-holder", instanceId = instanceId,
            credentialConfigurationId = "IdentityCredential", status = DeferredCredentialStatus.PENDING, createdAt = now, expiresAt = now + 3_600_000)
        assertTrue(store.create(without).isOk)
        assertNull(assertNotNull(store.get("txn-none").getOrThrow()).holderDid)
    }

    @Test
    fun getReturnsNullForUnknownTransactionId() =
        runTest {
            val store = createStore()

            val result = store.get("txn-unknown")
            assertTrue(result.isOk, "get should succeed")
            assertNull(result.getOrThrow())
        }

    @Test
    fun legacyMutableEntryFailsClosedAndIsNotAdoptedIntoVersionedStream() = runTest {
        val manager = InMemoryTestKvStoreManager()
        val store = KvDeferredCredentialStore(
            kvStoreManager = manager,
            kvStoreService = UnconfiguredKvStoreService,
            execution = NoOpSessionExecution(),
        )
        val now = Clock.System.now().toEpochMilliseconds()
        val legacy = DeferredCredentialEntry(
            transactionId = "txn-legacy",
            issuanceSessionId = "session-legacy",
            instanceId = instanceId,
            credentialConfigurationId = "IdentityCredential",
            status = DeferredCredentialStatus.PENDING,
            createdAt = now,
            expiresAt = now + 60_000,
        )
        val namespace = KvNamespace(
            name = "oid4vci.deferred",
            codec = KotlinxSerializationJsonKvCodec(Json, DeferredCredentialEntry.serializer()),
        )
        manager.store.put(namespace, legacy.transactionId, legacy, kotlin.time.Duration.INFINITE).getOrThrow()

        val lookup = store.get(legacy.transactionId)
        assertTrue(lookup.isErr)
        assertEquals("DEFERRED_LEGACY_ENTRY_REQUIRES_MIGRATION", lookup.error.code)

        val update = store.update(legacy.copy(status = DeferredCredentialStatus.EXPIRED))
        assertTrue(update.isErr)
        assertEquals("DEFERRED_LEGACY_ENTRY_REQUIRES_MIGRATION", update.error.code)
        assertEquals(legacy, manager.store.get(namespace, legacy.transactionId).getOrThrow())
    }

    @Test
    fun fencedLegacyPendingIsArchivedForReviewAndNeverCallsReadyValidator() = runTest {
        val backing = LegacyMigrationTestKvStore()
        var validatorCalls = 0
        val store = createStore(
            InMemoryTestKvStoreManager(backing),
            setOf(validator { validatorCalls++; true }),
        )
        val now = Clock.System.now().toEpochMilliseconds()
        val pending = legacyEntry("txn-pending-review", DeferredCredentialStatus.PENDING, now)
        val namespace = deferredNamespace()
        backing.put(namespace, pending.transactionId, pending, 1.hours)
        backing.beginLegacyMigration(namespace).getOrThrow()

        val result = migrateFencedLegacyEntries(store)

        assertTrue(result.isOk)
        assertEquals(0, result.getOrThrow().adoptedReady)
        assertEquals(1, result.getOrThrow().archivedForReview)
        assertEquals(0, validatorCalls)
        assertEquals(KvLegacyMigrationDisposition.ArchiveOnly, backing.dispositions[pending.transactionId])
        assertNull(backing.getHead(namespace, pending.transactionId).getOrThrow())
        assertTrue(backing.archivedSourceBytes[pending.transactionId]!!.isNotEmpty())
        val lookup = store.get(pending.transactionId)
        assertTrue(lookup.isErr)
        assertEquals("DEFERRED_LEGACY_ENTRY_REQUIRES_REVIEW", lookup.error.code)
        val recreate = store.create(pending)
        assertTrue(recreate.isErr)
        assertEquals("DEFERRED_LEGACY_ENTRY_REQUIRES_REVIEW", recreate.error.code)
    }

    @Test
    fun onlyValidatedStoredReadyResponseCanBeAdoptedWithItsExistingDesignPin() = runTest {
        val noValidatorBacking = LegacyMigrationTestKvStore()
        val noValidatorStore = createStore(InMemoryTestKvStoreManager(noValidatorBacking))
        val noValidatorReady = legacyEntry(
            "txn-ready-no-validator", DeferredCredentialStatus.READY, Clock.System.now().toEpochMilliseconds(),
        ).copy(
            credentialResponse = JsonPrimitive("already-signed"),
            designSelection = IssuanceDesignSelection.Pinned("legacy-design", 1),
        )
        val namespace = deferredNamespace()
        noValidatorBacking.put(
            namespace, noValidatorReady.transactionId, noValidatorReady,
            (noValidatorReady.expiresAt - Clock.System.now().toEpochMilliseconds()).milliseconds,
        )
        noValidatorBacking.beginLegacyMigration(namespace).getOrThrow()
        val noValidatorResult = migrateFencedLegacyEntries(noValidatorStore)
        assertTrue(noValidatorResult.isOk)
        assertEquals(1, noValidatorResult.getOrThrow().archivedForReview)
        assertEquals(0, noValidatorResult.getOrThrow().adoptedReady)
        assertNull(noValidatorBacking.getHead(namespace, noValidatorReady.transactionId).getOrThrow())

        val backing = LegacyMigrationTestKvStore()
        var validationCalls = 0
        val rejectedValidator = validator { validationCalls++; false }
        val store = createStore(InMemoryTestKvStoreManager(backing), setOf(rejectedValidator))
        val now = Clock.System.now().toEpochMilliseconds()
        val ready = legacyEntry("txn-ready-adopt", DeferredCredentialStatus.READY, now).copy(
            credentialResponse = JsonPrimitive("already-signed"),
            designSelection = IssuanceDesignSelection.Pinned("legacy-design", 1),
        )
        val rejectedNamespace = deferredNamespace()
        backing.put(rejectedNamespace, ready.transactionId, ready, (ready.expiresAt - Clock.System.now().toEpochMilliseconds()).milliseconds)
        backing.beginLegacyMigration(rejectedNamespace).getOrThrow()
        val rejected = migrateFencedLegacyEntries(store)
        assertTrue(rejected.isOk)
        assertEquals(1, rejected.getOrThrow().archivedForReview)
        assertNull(backing.getHead(rejectedNamespace, ready.transactionId).getOrThrow())

        val adoptionBacking = LegacyMigrationTestKvStore()
        val adoptionValidator = validator { candidate ->
            validationCalls++
            candidate.credentialResponse == JsonPrimitive("already-signed")
        }
        val adoptionStore = createStore(InMemoryTestKvStoreManager(adoptionBacking), setOf(adoptionValidator))
        val readyAgain = legacyEntry("txn-ready-valid", DeferredCredentialStatus.READY, now).copy(
            credentialResponse = JsonPrimitive("already-signed"),
            designSelection = IssuanceDesignSelection.Pinned("legacy-design", 1),
        )
        adoptionBacking.put(rejectedNamespace, readyAgain.transactionId, readyAgain,
            (readyAgain.expiresAt - Clock.System.now().toEpochMilliseconds()).milliseconds)
        adoptionBacking.beginLegacyMigration(rejectedNamespace).getOrThrow()
        val adopted = migrateFencedLegacyEntries(adoptionStore)
        assertTrue(adopted.isOk)
        assertEquals(1, adopted.getOrThrow().adoptedReady)
        assertEquals(2, validationCalls)
        val migrated = assertNotNull(adoptionStore.get(readyAgain.transactionId).getOrThrow())
        assertEquals(DeferredCredentialStatus.READY, migrated.status)
        assertEquals(readyAgain.designSelection, migrated.designSelection, "migration must retain the original design pin")
        assertEquals(readyAgain.credentialResponse, migrated.credentialResponse)

        val delivered = adoptionStore.update(migrated.copy(status = DeferredCredentialStatus.DELIVERED))
        assertTrue(delivered.isOk)
        assertEquals(DeferredCredentialStatus.DELIVERED, delivered.getOrThrow().status)
        assertEquals("already-signed", delivered.getOrThrow().credentialResponse?.let { (it as JsonPrimitive).content })
    }

    @Test
    fun legacyReadyWithoutStoredDesignPinRemainsForReviewWithoutCallingValidator() = runTest {
        val backing = LegacyMigrationTestKvStore()
        var validatorCalls = 0
        val store = createStore(
            InMemoryTestKvStoreManager(backing),
            setOf(validator { validatorCalls++; true }),
        )
        val entry = legacyEntry("txn-ready-unpinned", DeferredCredentialStatus.READY, Clock.System.now().toEpochMilliseconds())
            .copy(credentialResponse = JsonPrimitive("already-signed"))
        val namespace = deferredNamespace()
        backing.put(
            namespace, entry.transactionId, entry,
            (entry.expiresAt - Clock.System.now().toEpochMilliseconds()).milliseconds,
        )
        backing.beginLegacyMigration(namespace).getOrThrow()

        val result = migrateFencedLegacyEntries(store)

        assertTrue(result.isOk)
        assertEquals(1, result.getOrThrow().archivedForReview)
        assertEquals(0, result.getOrThrow().adoptedReady)
        assertEquals(0, validatorCalls)
        assertEquals(KvLegacyMigrationDisposition.ArchiveOnly, backing.dispositions[entry.transactionId])
        assertNull(backing.getHead(namespace, entry.transactionId).getOrThrow())
    }

    @Test
    fun ambiguousReadyValidatorConfigurationFailsBeforeDispositionOrMutation() = runTest {
        val backing = LegacyMigrationTestKvStore()
        val firstCalls = intArrayOf(0)
        val secondCalls = intArrayOf(0)
        val entry = legacyEntry("txn-validator-ambiguous", DeferredCredentialStatus.READY, Clock.System.now().toEpochMilliseconds())
            .copy(
                credentialResponse = JsonPrimitive("already-signed"),
                designSelection = IssuanceDesignSelection.Pinned("legacy-design", 1),
            )
        val namespace = deferredNamespace()
        backing.put(namespace, entry.transactionId, entry, (entry.expiresAt - Clock.System.now().toEpochMilliseconds()).milliseconds)
        backing.beginLegacyMigration(namespace).getOrThrow()
        val store = createStore(
            InMemoryTestKvStoreManager(backing),
            setOf(
                validator { firstCalls[0]++; true },
                validator { secondCalls[0]++; true },
            ),
        )

        val result = migrateFencedLegacyEntries(store)

        assertTrue(result.isErr)
        assertEquals("DEFERRED_LEGACY_VALIDATOR_AMBIGUOUS", result.error.code)
        assertEquals(0, firstCalls[0])
        assertEquals(0, secondCalls[0])
        assertNull(backing.dispositions[entry.transactionId])
        assertEquals(entry, backing.get(namespace, entry.transactionId).getOrThrow())
    }

    @Test
    fun legacyIssuingStateIsArchivedAndNeverPassedToReadyValidator() = runTest {
        val backing = LegacyMigrationTestKvStore()
        var validatorCalls = 0
        val store = createStore(
            InMemoryTestKvStoreManager(backing),
            setOf(validator { validatorCalls++; true }),
        )
        val now = Clock.System.now().toEpochMilliseconds()
        val issuing = legacyEntry("txn-issuing-review", DeferredCredentialStatus.ISSUING, now)
        val namespace = deferredNamespace()
        backing.put(namespace, issuing.transactionId, issuing, 1.hours)
        backing.beginLegacyMigration(namespace).getOrThrow()
        val result = migrateFencedLegacyEntries(store)

        assertTrue(result.isOk)
        assertEquals(1, result.getOrThrow().archivedForReview)
        assertEquals(0, validatorCalls)
        assertNull(backing.getHead(namespace, issuing.transactionId).getOrThrow())
    }

    @Test
    fun backendWithoutVersioningFailsClosedBeforeCreatingDeferredState() = runTest {
        val backing = SimpleTestKvStore()
        val mutableOnly = object : KvStore by backing {}
        val manager = InMemoryTestKvStoreManager(mutableOnly)
        val store = createStore(manager)
        val now = Clock.System.now().toEpochMilliseconds()
        val entry = DeferredCredentialEntry(
            transactionId = "txn-no-versioning",
            issuanceSessionId = "session-no-versioning",
            instanceId = instanceId,
            credentialConfigurationId = "IdentityCredential",
            status = DeferredCredentialStatus.PENDING,
            createdAt = now,
            expiresAt = now + 60_000,
        )

        val result = store.create(entry)
        assertTrue(result.isErr)
        assertEquals("DEFERRED_VERSIONING_REQUIRED", result.error.code)
        assertNull(backing.get(
            KvNamespace(
                name = "oid4vci.deferred",
                codec = KotlinxSerializationJsonKvCodec(Json, DeferredCredentialEntry.serializer()),
            ),
            entry.transactionId,
        ).getOrThrow())
    }

    @Test
    fun updateTransitionsStatusFromPendingThroughIssuingToReady() =
        runTest {
            val store = createStore()
            val now = Clock.System.now().toEpochMilliseconds()

            val entry =
                DeferredCredentialEntry(
                    transactionId = "txn-002",
                    issuanceSessionId = "session-def",
                    instanceId = instanceId,
                    credentialConfigurationId = "IdentityCredential",
                    status = DeferredCredentialStatus.PENDING,
                    verifiedProofs = emptyList(),
                    createdAt = now,
                    expiresAt = now + 3_600_000,
                )
            store.create(entry)

            val claimed = entry.copy(status = DeferredCredentialStatus.ISSUING)
            val claimResult = store.update(claimed)
            assertTrue(claimResult.isOk, "claim should succeed")

            val updated =
                entry.copy(
                    status = DeferredCredentialStatus.READY,
                    credentialResponse = JsonPrimitive("eyJhbGciOiJFUzI1NiJ9.credential.sig"),
                )
            val updateResult = store.update(updated)
            assertTrue(updateResult.isOk, "update should succeed")
            assertEquals(DeferredCredentialStatus.READY, updateResult.getOrThrow().status)

            val getResult = store.get("txn-002")
            assertTrue(getResult.isOk, "get should succeed")
            val retrieved = getResult.getOrThrow()
            assertNotNull(retrieved)
            assertEquals(DeferredCredentialStatus.READY, retrieved.status)
            assertNotNull(retrieved.credentialResponse)
            assertEquals(JsonPrimitive("eyJhbGciOiJFUzI1NiJ9.credential.sig"), retrieved.credentialResponse)
        }

    @Test
    fun updateTransitionsReadyToDelivered() =
        runTest {
            val store = createStore()
            val now = Clock.System.now().toEpochMilliseconds()

            val entry =
                DeferredCredentialEntry(
                    transactionId = "txn-003",
                    issuanceSessionId = "session-ghi",
                    instanceId = instanceId,
                    credentialConfigurationId = "IdentityCredential",
                    status = DeferredCredentialStatus.PENDING,
                    verifiedProofs = emptyList(),
                    createdAt = now,
                    expiresAt = now + 3_600_000,
                )
            store.create(entry)

            val claimed = entry.copy(status = DeferredCredentialStatus.ISSUING)
            assertTrue(store.update(claimed).isOk)
            val ready = entry.copy(
                status = DeferredCredentialStatus.READY,
                credentialResponse = JsonPrimitive("eyJhbGciOiJFUzI1NiJ9.credential.sig"),
            )
            assertTrue(store.update(ready).isOk)

            val delivered = ready.copy(status = DeferredCredentialStatus.DELIVERED)
            val updateResult = store.update(delivered)
            assertTrue(updateResult.isOk, "update should succeed")
            assertEquals(DeferredCredentialStatus.DELIVERED, updateResult.getOrThrow().status)

            val getResult = store.get("txn-003")
            assertTrue(getResult.isOk, "get should succeed")
            val retrieved = getResult.getOrThrow()
            assertNotNull(retrieved)
            assertEquals(DeferredCredentialStatus.DELIVERED, retrieved.status)
        }

    @Test
    fun verifiedProofsSurviveTheStoreRoundTrip() =
        runTest {
            val store = createStore()
            val now = Clock.System.now().toEpochMilliseconds()
            val proof =
                VerifiedProof(
                    holderBindingKey = JsonObject(mapOf("kty" to JsonPrimitive("EC"), "crv" to JsonPrimitive("P-256"))),
                    holderIdentifier = "did:example:holder",
                    keyId = "key-1",
                    algorithm = "ES256",
                    keyAttestation =
                        VerifiedKeyAttestation(
                            evidenceId = "evidence-1",
                            walletUnitId = "unit-1",
                            issuer = "https://wallet-provider.example",
                            expiresAtEpochSeconds = 1_900_000_000L,
                            keyStorage = listOf("iso_18045_high"),
                            attestedKeyCount = 1,
                            evidence = mapOf("source" to "key-attestation"),
                        ),
                )
            val entry =
                DeferredCredentialEntry(
                    transactionId = "txn-proofs",
                    issuanceSessionId = "session-abc",
                    instanceId = instanceId,
                    credentialConfigurationId = "IdentityCredential",
                    status = DeferredCredentialStatus.PENDING,
                    verifiedProofs = listOf(proof),
                    createdAt = now,
                    expiresAt = now + 3_600_000,
                )

            assertTrue(store.create(entry).isOk)

            assertEquals(listOf(proof), store.get("txn-proofs").getOrThrow()!!.verifiedProofs)
        }

    private fun awaitingEntry(transactionId: String, now: Long, awaitsRelease: Boolean = true) =
        DeferredCredentialEntry(
            transactionId = transactionId,
            issuanceSessionId = "session-release",
            instanceId = instanceId,
            credentialConfigurationId = "IdentityCredential",
            status = DeferredCredentialStatus.PENDING,
            designSelection = IssuanceDesignSelection.NoDesign,
            createdAt = now,
            expiresAt = now + 3_600_000,
            awaitsRelease = awaitsRelease,
        )

    @Test
    fun anAwaitingEntryIsReleasedOnceAndStaysPending() =
        runTest {
            val store = createStore()
            val now = Clock.System.now().toEpochMilliseconds()
            val pending = awaitingEntry("txn-release-once", now)
            assertTrue(store.create(pending).isOk)

            val released = pending.copy(releasedAt = now + 1)
            assertTrue(store.update(released).isOk, "the first release is allowed")
            val stored = assertNotNull(store.get("txn-release-once").getOrThrow())
            assertEquals(DeferredCredentialStatus.PENDING, stored.status)
            assertEquals(now + 1, stored.releasedAt)

            assertTrue(store.update(released.copy(releasedAt = now + 2)).isErr, "the release time is set once")
            assertTrue(store.update(released).isErr, "a second release of the same entry is refused")
            assertEquals(now + 1, assertNotNull(store.get("txn-release-once").getOrThrow()).releasedAt)
        }

    @Test
    fun aReleaseThatChangesAnythingElseIsRejected() =
        runTest {
            val store = createStore()
            val now = Clock.System.now().toEpochMilliseconds()
            val pending = awaitingEntry("txn-release-strict", now)
            assertTrue(store.create(pending).isOk)

            assertTrue(store.update(pending.copy(releasedAt = now, retryAfterSeconds = 99)).isErr)
            assertTrue(store.update(pending.copy(releasedAt = now, holderDid = "did:example:other")).isErr)
            assertTrue(store.update(pending.copy(releasedAt = now, expiresAt = pending.expiresAt + 1)).isErr)
            assertTrue(store.update(pending.copy(releasedAt = now, awaitsRelease = false)).isErr)
            assertTrue(store.update(pending.copy(retryAfterSeconds = 99)).isErr, "a PENDING version without a release is refused")
            assertNull(assertNotNull(store.get("txn-release-strict").getOrThrow()).releasedAt)
        }

    @Test
    fun anEntryThatDoesNotAwaitReleaseCannotBeReleased() =
        runTest {
            val store = createStore()
            val now = Clock.System.now().toEpochMilliseconds()
            val pending = awaitingEntry("txn-not-awaiting", now, awaitsRelease = false)
            assertTrue(store.create(pending).isOk)

            assertTrue(store.update(pending.copy(releasedAt = now)).isErr)
            assertTrue(store.update(pending.copy(status = DeferredCredentialStatus.ISSUING)).isOk, "it claims ISSUING as before")
        }

    @Test
    fun anEntryCannotBeCreatedReleased() =
        runTest {
            val store = createStore()
            val now = Clock.System.now().toEpochMilliseconds()

            assertTrue(store.create(awaitingEntry("txn-created-released", now).copy(releasedAt = now)).isErr)
        }

    @Test
    fun anUnreleasedEntryCannotClaimIssuingButCanFail() =
        runTest {
            val store = createStore()
            val now = Clock.System.now().toEpochMilliseconds()
            val pending = awaitingEntry("txn-unreleased", now)
            assertTrue(store.create(pending).isOk)

            assertTrue(store.update(pending.copy(status = DeferredCredentialStatus.ISSUING)).isErr, "signing waits for the release")
            val denied =
                pending.copy(
                    status = DeferredCredentialStatus.FAILED,
                    failureCode = com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialFailureCode.CREDENTIAL_REQUEST_DENIED,
                )
            assertTrue(store.update(denied).isOk, "a denial still fails the entry")
        }

    @Test
    fun aReleasedEntryGoesThroughIssuingToReadyAndDelivered() =
        runTest {
            val store = createStore()
            val now = Clock.System.now().toEpochMilliseconds()
            val released = awaitingEntry("txn-released-flow", now).copy(releasedAt = now)
            assertTrue(store.create(released.copy(releasedAt = null)).isOk)
            assertTrue(store.update(released).isOk)

            val issuing = released.copy(status = DeferredCredentialStatus.ISSUING)
            assertTrue(store.update(issuing.copy(releasedAt = now + 1)).isErr, "the release time does not change after the release")
            assertTrue(store.update(issuing).isOk)
            val ready = issuing.copy(status = DeferredCredentialStatus.READY, credentialResponse = JsonPrimitive("signed"))
            assertTrue(store.update(ready).isOk)
            assertTrue(store.update(ready.copy(status = DeferredCredentialStatus.DELIVERED)).isOk)

            val delivered = assertNotNull(store.get("txn-released-flow").getOrThrow())
            assertEquals(DeferredCredentialStatus.DELIVERED, delivered.status)
            assertTrue(delivered.awaitsRelease)
            assertEquals(now, delivered.releasedAt)
        }

    private val indexNamespace =
        KvNamespace(
            name = "oid4vci.deferred.by-correlation",
            codec = KotlinxSerializationJsonKvCodec(json = Json, serializer = ListSerializer(String.serializer())),
        )

    private suspend fun indexLifetimeMillis(manager: InMemoryTestKvStoreManager, correlationId: String): Long {
        val kv = manager.createFromKvStoreConfig(InMemoryKvStoreConfig(id = "oid4vci.deferred", scopeBinding = KvStoreScopeBinding.TENANT))
        val metadata = kv.getEntry(indexNamespace, correlationId).getOrThrow()!!.metadata
        return metadata.expiresAtEpochMillis - metadata.createdAtEpochMillis
    }

    @Test
    fun transactionsOfACorrelationAreListedInOrder() =
        runTest {
            val manager = InMemoryTestKvStoreManager()
            val store = createStore(manager)
            val now = Clock.System.now().toEpochMilliseconds()

            assertTrue(store.linkToCorrelation("corr-1", "txn-a", now + 3_600_000).isOk)
            assertTrue(store.linkToCorrelation("corr-1", "txn-b", now + 3_600_000).isOk)
            assertTrue(store.linkToCorrelation("corr-1", "txn-c", now + 1_800_000).isOk)
            assertTrue(store.linkToCorrelation("corr-2", "txn-other", now + 3_600_000).isOk)

            assertEquals(listOf("txn-a", "txn-b", "txn-c"), store.transactionIdsFor("corr-1").getOrThrow())
            assertEquals(listOf("txn-other"), store.transactionIdsFor("corr-2").getOrThrow())
            val lifetime = indexLifetimeMillis(manager, "corr-1")
            assertTrue(lifetime in 3_590_000L..3_600_000L, "a shorter link must not shrink the index, was $lifetime ms")
        }

    @Test
    fun aLongerLinkExtendsTheIndexLifetime() =
        runTest {
            val manager = InMemoryTestKvStoreManager()
            val store = createStore(manager)
            val now = Clock.System.now().toEpochMilliseconds()

            assertTrue(store.linkToCorrelation("corr-extend", "txn-a", now + 3_600_000).isOk)
            assertTrue(store.linkToCorrelation("corr-extend", "txn-b", now + 7_200_000).isOk)

            val lifetime = indexLifetimeMillis(manager, "corr-extend")
            assertTrue(lifetime in 7_190_000L..7_200_000L, "a longer link extends the index, was $lifetime ms")
        }

    @Test
    fun anUnknownCorrelationHasNoTransactions() =
        runTest {
            val store = createStore()

            val result = store.transactionIdsFor("corr-unknown")

            assertTrue(result.isOk, "an unknown correlation is not an error")
            assertEquals(emptyList(), result.getOrThrow())
        }

    @Test
    fun linkingAnAlreadyExpiredTransactionKeepsTheIndexForTheMinimumLifetime() =
        runTest {
            val manager = InMemoryTestKvStoreManager()
            val store = createStore(manager)
            val now = Clock.System.now().toEpochMilliseconds()

            assertTrue(store.linkToCorrelation("corr-expired", "txn-a", now - 5_000).isOk)

            assertEquals(1_000L, indexLifetimeMillis(manager, "corr-expired"))
        }

    private fun legacyEntry(transactionId: String, status: DeferredCredentialStatus, now: Long) =
        DeferredCredentialEntry(
            transactionId = transactionId,
            issuanceSessionId = "session-$transactionId",
            instanceId = instanceId,
            credentialConfigurationId = "IdentityCredential",
            status = status,
            createdAt = now,
            expiresAt = now + 3_600_000,
        )

    private fun deferredNamespace() = KvNamespace(
        name = "oid4vci.deferred",
        codec = KotlinxSerializationJsonKvCodec(Json, DeferredCredentialEntry.serializer()),
    )
}

private class LegacyMigrationTestKvStore(
    private val delegate: SimpleTestKvStore = SimpleTestKvStore(),
) : KvStoreVersioning by delegate, KvStoreLegacyMigration {
    private val sources = linkedMapOf<String, KvLegacyEntrySnapshot>()
    val dispositions = mutableMapOf<String, KvLegacyMigrationDisposition>()
    val archivedSourceBytes = mutableMapOf<String, ByteArray>()
    private var fenced = false

    override suspend fun <V : Any> put(
        namespace: KvNamespace<V>, key: String, value: V, ttl: Duration,
    ): IdkResult<com.sphereon.data.store.kv.KvPutResult, IdkError> {
        val put = delegate.put(namespace, key, value, ttl)
        put.getOrElse { return Err(it) }
        val metadata = delegate.getEntry(namespace, key).getOrElse { return Err(it) }!!.metadata
        val bytes = namespace.codec.encode(value)
        sources[key] = KvLegacyEntrySnapshot(
            id = "legacy-$key", storeId = "test", tenantId = "", principalId = null, sessionId = null,
            namespace = namespace.name, key = key, rawValue = bytes, rawValueLength = bytes.size.toLong(),
            sourceSha256 = "test-source-hash", expiresAt = metadata.expiresAtEpochMillis.takeUnless { it == Long.MAX_VALUE }
                ?.let(Instant::fromEpochMilliseconds),
            createdAt = Instant.fromEpochMilliseconds(metadata.createdAtEpochMillis),
            updatedAt = Instant.fromEpochMilliseconds(metadata.createdAtEpochMillis),
        )
        return put
    }

    override suspend fun beginLegacyMigration(namespace: com.sphereon.data.store.kv.KvNamespaceId): IdkResult<Unit, IdkError> {
        fenced = true
        return Ok(Unit)
    }

    override suspend fun listLegacyEntries(
        namespace: com.sphereon.data.store.kv.KvNamespaceId, afterKey: String?, limit: Int, maxRawValueBytes: Int,
    ): IdkResult<KvLegacyEntryPage, IdkError> {
        if (!fenced) return Err(IdkError.fromString("TEST_NOT_FENCED", "test migration must be fenced"))
        val selected = sources.values.filter { it.namespace == namespace.name && (afterKey == null || it.key > afterKey) }
            .sortedBy { it.key }.take(limit + 1)
        val page = selected.take(limit).map { snapshot ->
            snapshot.copy(rawValue = snapshot.rawValue?.takeIf { it.size <= maxRawValueBytes })
        }
        return Ok(KvLegacyEntryPage(page, if (selected.size > limit) page.lastOrNull()?.key else null))
    }

    override suspend fun getLegacyDisposition(
        namespace: com.sphereon.data.store.kv.KvNamespaceId, key: String,
    ): IdkResult<KvLegacyMigrationDisposition?, IdkError> = Ok(dispositions[key])

    override suspend fun <V : Any> migrateLegacyEntry(
        namespace: KvNamespace<V>, snapshot: KvLegacyEntrySnapshot, outcome: KvLegacyMigrationOutcome<V>,
    ): IdkResult<KvLegacyMigrationDisposition, IdkError> {
        val existing = dispositions[snapshot.key]
        if (existing != null) return Ok(existing)
        val current = sources[snapshot.key] ?: return Err(IdkError.fromString("TEST_STALE", "test source missing"))
        if (current.sourceSha256 != snapshot.sourceSha256 || current.id != snapshot.id) {
            return Err(IdkError.fromString("TEST_STALE", "test source changed"))
        }
        val disposition = when (outcome) {
            KvLegacyMigrationOutcome.ArchiveOnly -> KvLegacyMigrationDisposition.ArchiveOnly
            is KvLegacyMigrationOutcome.ReplaceWithVersioned -> {
                val remaining = outcome.expiresAt?.toEpochMilliseconds()?.minus(Clock.System.now().toEpochMilliseconds())
                    ?: Long.MAX_VALUE
                if (remaining <= 0) return Err(IdkError.fromString("TEST_EXPIRED", "test target expired"))
                when (val appended = delegate.append(namespace, snapshot.key, null, outcome.value, remaining.milliseconds).getOrElse { return Err(it) }) {
                    is com.sphereon.data.store.kv.KvVersionAppendResult.Applied -> KvLegacyMigrationDisposition.Versioned(appended.entry.versionId)
                    is com.sphereon.data.store.kv.KvVersionAppendResult.Conflict -> return Err(IdkError.fromString("TEST_CONFLICT", "test root conflict"))
                }
            }
        }
        archivedSourceBytes[snapshot.key] = current.rawValue!!.copyOf()
        sources.remove(snapshot.key)
        delegate.delete(namespace, snapshot.key)
        dispositions[snapshot.key] = disposition
        return Ok(disposition)
    }
}
