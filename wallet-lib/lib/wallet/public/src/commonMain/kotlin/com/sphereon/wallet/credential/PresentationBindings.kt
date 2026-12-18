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

package com.sphereon.wallet.credential

import com.sphereon.data.store.party.model.IdentifierType
import kotlin.time.Clock

/**
 * Records, for every instance a submission presented, the binding to the verifier and the presentation query.
 * Replaying a submission repairs missing bindings without consuming another instance.
 *
 * Throws when a store write fails or when a credential of the submission is no longer in the wallet, so a caller
 * that must not seal history over a partial binding can let the failure propagate.
 */
suspend fun WalletCredentialStore.recordPresentationBindings(
    walletUnitId: String,
    sessionId: String,
    verifier: String,
    recordsByQuery: Map<String, List<String>>,
    instancesByQuery: Map<String, List<String>>,
) {
    val verifierRef = IdentifierRef(if (verifier.startsWith("did:")) IdentifierType.DID else IdentifierType("https"), verifier)
    val boundAt = Clock.System.now()
    for (recordId in recordsByQuery.values.flatten().distinct()) {
        val selected = instancesByQuery.filterKeys { recordId in recordsByQuery[it].orEmpty() }
        if (selected.isEmpty()) continue
        val updated = updateCredentialEnvelope(walletUnitId, recordId) { record ->
            val instances = record.instances.map { instance ->
                val missing = selected.filterValues { instance.id in it }.keys.filterNot { query ->
                    instance.bindingRefs.any { it.interactionId == sessionId && it.presentationId == query }
                }
                if (missing.isEmpty()) {
                    instance
                } else {
                    instance.copy(
                        bindingRefs = instance.bindingRefs + missing.map { CredentialBindingRef(verifierRef, boundAt, it, sessionId) },
                        updatedAt = boundAt,
                    )
                }
            }
            if (instances == record.instances) {
                record
            } else {
                record.copy(
                    instances = instances,
                    updatedAt = boundAt,
                    syncState = record.syncState.copy(localRevision = record.syncState.localRevision + 1),
                )
            }
        }.getOrThrow()
        checkNotNull(updated) { "Presentation credential $recordId unavailable for session $sessionId" }
    }
}
