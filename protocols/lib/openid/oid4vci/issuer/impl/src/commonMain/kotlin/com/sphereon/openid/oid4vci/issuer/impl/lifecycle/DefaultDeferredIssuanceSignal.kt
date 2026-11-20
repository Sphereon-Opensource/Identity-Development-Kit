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

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.di.session.SessionScope
import com.sphereon.openid.oid4vci.issuer.lifecycle.DeferredIssuanceSignal
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialEntry
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialFailureCode
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStatus
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStore
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlin.time.Clock

/**
 * Decides the pending deferred entries of a pipeline session on an approval or external signal. It never signs.
 *
 * [credentialReady] releases each PENDING entry that awaits a release by setting its `releasedAt` (a PENDING ->
 * PENDING version): the wallet's next deferred credential call then claims ISSUING and signs, with the proofs stored
 * at the first request and inside that call's validated holder token. [credentialDenied] marks each PENDING entry
 * FAILED. Entries that do not await a release are left to the ordinary poll, and entries that are no longer pending,
 * expired, vanished or already released are skipped.
 *
 * Every linked entry is tried even when one fails, and the first store error is returned afterwards. A concurrent
 * change to an entry (a lost compare-and-append) is not an error: another writer already decided it.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<DeferredIssuanceSignal>())
@ContributesBinding(SessionScope::class, binding = binding<DeferredIssuanceSignal?>())
class DefaultDeferredIssuanceSignal(
    private val deferredStore: DeferredCredentialStore,
    private val clock: Clock,
) : DeferredIssuanceSignal {
    override suspend fun credentialReady(correlationId: String): IdkResult<Unit, IdkError> =
        forEachPending(correlationId) { entry ->
            if (!entry.awaitsRelease || entry.releasedAt != null) null else entry.copy(releasedAt = clock.now().toEpochMilliseconds())
        }

    override suspend fun credentialDenied(correlationId: String): IdkResult<Unit, IdkError> =
        forEachPending(correlationId) { entry ->
            // The versioned store accepts FAILED only with a reason.
            entry.copy(status = DeferredCredentialStatus.FAILED, failureCode = DeferredCredentialFailureCode.CREDENTIAL_REQUEST_DENIED)
        }

    private suspend fun forEachPending(
        correlationId: String,
        decide: (DeferredCredentialEntry) -> DeferredCredentialEntry?,
    ): IdkResult<Unit, IdkError> {
        val transactionIds = deferredStore.transactionIdsFor(correlationId).getOrElse { return Err(it) }
        var firstError: IdkError? = null
        for (transactionId in transactionIds) {
            val read = deferredStore.get(transactionId)
            if (read.isErr) {
                if (firstError == null) firstError = read.error
                continue
            }
            val entry = read.value ?: continue
            if (entry.status != DeferredCredentialStatus.PENDING) continue
            if (clock.now().toEpochMilliseconds() >= entry.expiresAt) continue
            val next = decide(entry) ?: continue
            val written = deferredStore.update(next)
            if (written.isErr && written.error.code != DEFERRED_STATE_CONFLICT && firstError == null) firstError = written.error
        }
        return firstError?.let { Err(it) } ?: Ok(Unit)
    }

    private companion object {
        /** The versioned store's code for a lost compare-and-append or a refused transition. */
        const val DEFERRED_STATE_CONFLICT = "DEFERRED_STATE_CONFLICT"
    }
}
