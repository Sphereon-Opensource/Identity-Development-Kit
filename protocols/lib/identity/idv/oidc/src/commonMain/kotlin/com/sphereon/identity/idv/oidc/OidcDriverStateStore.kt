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

package com.sphereon.identity.idv.oidc

import com.sphereon.oauth2.common.model.AuthorizationServerMetadata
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
 * The authorization request an OIDC step sent to the provider, kept until the callback arrives.
 *
 * [state] and [nonce] are the random values the callback and the ID token must echo, [codeVerifier]
 * the PKCE verifier, and [metadata] the provider's discovery document as it was fetched at dispatch,
 * so the callback verifies against the same issuer and keys.
 */
@Serializable
data class OidcDriverState(
    val tenantId: String,
    val executionId: String,
    val nodeId: String,
    val methodId: String,
    val state: String,
    val nonce: String,
    val redirectUri: String,
    val clientId: String,
    val clientSecretId: String,
    val codeVerifier: String,
    val metadata: AuthorizationServerMetadata,
    val issuedAt: Instant,
    val expiresAt: Instant,
) {
    override fun toString(): String =
        "OidcDriverState(tenantId=$tenantId, executionId=$executionId, nodeId=$nodeId, methodId=$methodId, issuer=${metadata.issuer})"
}

/** Pending OIDC authorization requests of a tenant, one per execution step. */
interface OidcDriverStateStore {
    /** Stores [state], replacing an earlier request of the same step. */
    suspend fun put(state: OidcDriverState)

    suspend fun get(
        tenantId: String,
        executionId: String,
        nodeId: String,
    ): OidcDriverState?

    /** Removes and returns the request of the step; a second call returns null, so a callback is used once. */
    suspend fun remove(
        tenantId: String,
        executionId: String,
        nodeId: String,
    ): OidcDriverState?
}

/**
 * Process-local [OidcDriverStateStore] for single-process use and tests. Deployments with more than one
 * replica, or that must survive a restart, replace it with a persistent store.
 */
@Inject
@SingleIn(AppScope::class)
@ContributesBinding(AppScope::class, binding = binding<OidcDriverStateStore>())
class InMemoryOidcDriverStateStore : OidcDriverStateStore {
    private val mutex = Mutex()
    private val states = mutableMapOf<String, OidcDriverState>()

    override suspend fun put(state: OidcDriverState) {
        mutex.withLock { states[key(state.tenantId, state.executionId, state.nodeId)] = state }
    }

    override suspend fun get(
        tenantId: String,
        executionId: String,
        nodeId: String,
    ): OidcDriverState? = mutex.withLock { states[key(tenantId, executionId, nodeId)] }

    override suspend fun remove(
        tenantId: String,
        executionId: String,
        nodeId: String,
    ): OidcDriverState? = mutex.withLock { states.remove(key(tenantId, executionId, nodeId)) }

    private fun key(
        tenantId: String,
        executionId: String,
        nodeId: String,
    ): String = "$tenantId\u0000$executionId\u0000$nodeId"
}
