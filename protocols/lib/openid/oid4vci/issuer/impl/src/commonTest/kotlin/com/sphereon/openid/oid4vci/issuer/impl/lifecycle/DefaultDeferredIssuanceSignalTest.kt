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

package com.sphereon.openid.oid4vci.issuer.impl.lifecycle

import com.sphereon.openid.oid4vci.issuer.impl.command.RecordingDeferredStore
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialEntry
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialFailureCode
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStatus
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock

class DefaultDeferredIssuanceSignalTest {
    private val correlationId = "correlation-1"
    private val farFuture = Long.MAX_VALUE / 4

    private fun entry(
        transactionId: String,
        status: DeferredCredentialStatus = DeferredCredentialStatus.PENDING,
        expiresAt: Long = farFuture,
        awaitsRelease: Boolean = true,
        releasedAt: Long? = null,
    ) = DeferredCredentialEntry(
        transactionId = transactionId,
        issuanceSessionId = "session-1",
        instanceId = "instance-1",
        credentialConfigurationId = "EmployeeCredential",
        status = status,
        credentialResponse = if (status == DeferredCredentialStatus.DELIVERED) JsonPrimitive("issued") else null,
        verifiedProofs = emptyList(),
        createdAt = 1,
        expiresAt = expiresAt,
        awaitsRelease = awaitsRelease,
        releasedAt = releasedAt,
    )

    private fun store(vararg entries: DeferredCredentialEntry, linkedTo: String = correlationId): RecordingDeferredStore {
        val store = RecordingDeferredStore()
        entries.forEach {
            store.seed(it)
            store.links += Triple(linkedTo, it.transactionId, it.expiresAt)
        }
        return store
    }

    private fun signal(store: RecordingDeferredStore) = DefaultDeferredIssuanceSignal(store, Clock.System)

    @Test
    fun aReadySignalReleasesAwaitingEntriesAndKeepsThemPending() = runTest {
        val store = store(entry("tx-1"), entry("tx-2"))

        val result = signal(store).credentialReady(correlationId)

        assertTrue(result.isOk)
        assertEquals(listOf("tx-1", "tx-2"), store.updated.map { it.transactionId })
        assertTrue(store.updated.all { it.status == DeferredCredentialStatus.PENDING })
        assertTrue(store.updated.all { it.releasedAt != null })
        assertTrue(store.updated.all { it.credentialResponse == null && it.credentialResponses == null })
    }

    @Test
    fun aReadySignalChangesNothingButTheReleaseTime() = runTest {
        val pending = entry("tx-1")
        val store = store(pending)

        assertTrue(signal(store).credentialReady(correlationId).isOk)

        val released = store.updated.single()
        assertEquals(pending.copy(releasedAt = released.releasedAt), released)
    }

    @Test
    fun aReadySignalSkipsEntriesThatDoNotAwaitReleaseOrWereReleased() = runTest {
        val store = store(entry("tx-polled", awaitsRelease = false), entry("tx-released", releasedAt = 5))

        assertTrue(signal(store).credentialReady(correlationId).isOk)

        assertTrue(store.updated.isEmpty())
        assertEquals(5L, store.get("tx-released").getOrThrow()?.releasedAt)
    }

    @Test
    fun aDeniedSignalFailsAReleasedPendingEntry() = runTest {
        val store = store(entry("tx-released", releasedAt = 5))

        assertTrue(signal(store).credentialDenied(correlationId).isOk)

        assertEquals(DeferredCredentialStatus.FAILED, store.updated.single().status)
    }

    @Test
    fun aDeniedSignalMarksPendingEntriesFailed() = runTest {
        val store = store(entry("tx-1"), entry("tx-2"))

        val result = signal(store).credentialDenied(correlationId)

        assertTrue(result.isOk)
        assertEquals(2, store.updated.size)
        assertTrue(store.updated.all { it.status == DeferredCredentialStatus.FAILED })
        assertTrue(store.updated.all { it.failureCode == DeferredCredentialFailureCode.CREDENTIAL_REQUEST_DENIED }, "the store needs a reason")
    }

    @Test
    fun aSignalWithoutEntriesDoesNothing() = runTest {
        val store = store(entry("tx-1"))

        assertTrue(signal(store).credentialReady("other-correlation").isOk)
        assertTrue(signal(store).credentialDenied("other-correlation").isOk)

        assertTrue(store.updated.isEmpty())
    }

    @Test
    fun aSignalLeavesNonPendingEntriesAlone() = runTest {
        val store =
            store(
                entry("tx-ready", DeferredCredentialStatus.READY),
                entry("tx-delivered", DeferredCredentialStatus.DELIVERED),
                entry("tx-failed", DeferredCredentialStatus.FAILED),
                entry("tx-expired", DeferredCredentialStatus.EXPIRED),
            )

        assertTrue(signal(store).credentialReady(correlationId).isOk)
        assertTrue(signal(store).credentialDenied(correlationId).isOk)

        assertTrue(store.updated.isEmpty())
        assertEquals(DeferredCredentialStatus.READY, store.get("tx-ready").getOrThrow()?.status)
        assertEquals(DeferredCredentialStatus.DELIVERED, store.get("tx-delivered").getOrThrow()?.status)
        assertEquals(DeferredCredentialStatus.FAILED, store.get("tx-failed").getOrThrow()?.status)
        assertEquals(DeferredCredentialStatus.EXPIRED, store.get("tx-expired").getOrThrow()?.status)
    }

    @Test
    fun aSignalSkipsAnExpiredOrVanishedEntry() = runTest {
        val store = store(entry("tx-expired", expiresAt = 2), entry("tx-live"))
        store.links += Triple(correlationId, "tx-vanished", farFuture)

        val result = signal(store).credentialReady(correlationId)

        assertTrue(result.isOk, "a vanished or expired entry is not an error")
        assertEquals(listOf("tx-live"), store.updated.map { it.transactionId })
        assertEquals(DeferredCredentialStatus.PENDING, store.get("tx-expired").getOrThrow()?.status)
        assertNull(store.get("tx-vanished").getOrThrow())
    }

    @Test
    fun aStoreFailureIsReturned() = runTest {
        val store = store(entry("tx-1"), entry("tx-2"))
        store.failUpdates = true

        val result = signal(store).credentialReady(correlationId)

        assertTrue(result.isErr)
        assertTrue(store.updated.isEmpty())
    }
}
