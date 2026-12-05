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

package com.sphereon.identity.idv.wallet

import com.sphereon.identity.idv.model.WalletPresentationChannel
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.Serializable
import kotlin.time.Instant

/**
 * The presentation request a wallet step asked the verifier for: the verifier's correlation id of the
 * session, the request URI the wallet opens, and when the request expires.
 */
@Serializable
data class WalletDriverState(
    val tenantId: String,
    val executionId: String,
    val nodeId: String,
    val methodId: String,
    val verifierId: String,
    val correlationId: String,
    val requestUri: String,
    /** The channel the request went out on; it decides whether a PID presentation is phishing resistant. */
    val channel: WalletPresentationChannel = WalletPresentationChannel.REDIRECT,
    val issuedAt: Instant,
    val expiresAt: Instant,
    /** Requests on other channels offered in the same step; the first one the wallet answers completes it. */
    val alternatives: List<WalletDriverSession> = emptyList(),
)

/** A verifier session of a step: its [correlationId] and the [channel] it went out on. */
@Serializable
data class WalletDriverSession(
    val correlationId: String,
    val channel: WalletPresentationChannel,
)

/** Pending wallet presentation requests of a tenant, one per execution step. */
interface WalletDriverStateStore {
    /** Stores [state], replacing an earlier request of the same step. */
    suspend fun put(state: WalletDriverState)

    suspend fun get(
        tenantId: String,
        executionId: String,
        nodeId: String,
    ): WalletDriverState?

    /** Removes and returns the request of the step; a second call returns null, so a result is used once. */
    suspend fun remove(
        tenantId: String,
        executionId: String,
        nodeId: String,
    ): WalletDriverState?
}

/**
 * Process-local [WalletDriverStateStore] for single-process use and tests. Deployments with more than
 * one replica, or that must survive a restart, replace it with a persistent store.
 */
@Inject
@SingleIn(AppScope::class)
@ContributesBinding(AppScope::class, binding = binding<WalletDriverStateStore>())
class InMemoryWalletDriverStateStore : WalletDriverStateStore {
    private val mutex = Mutex()
    private val states = mutableMapOf<String, WalletDriverState>()

    override suspend fun put(state: WalletDriverState) {
        mutex.withLock { states[key(state.tenantId, state.executionId, state.nodeId)] = state }
    }

    override suspend fun get(
        tenantId: String,
        executionId: String,
        nodeId: String,
    ): WalletDriverState? = mutex.withLock { states[key(tenantId, executionId, nodeId)] }

    override suspend fun remove(
        tenantId: String,
        executionId: String,
        nodeId: String,
    ): WalletDriverState? = mutex.withLock { states.remove(key(tenantId, executionId, nodeId)) }

    private fun key(
        tenantId: String,
        executionId: String,
        nodeId: String,
    ): String = "$tenantId\u0000$executionId\u0000$nodeId"
}
