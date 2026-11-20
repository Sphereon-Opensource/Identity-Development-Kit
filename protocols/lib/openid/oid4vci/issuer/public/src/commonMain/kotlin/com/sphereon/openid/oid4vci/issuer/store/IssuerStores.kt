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

package com.sphereon.openid.oid4vci.issuer.store

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.compat.JsExportCompat
import com.sphereon.openid.oid4vci.common.model.CredentialNotificationEvent
import com.sphereon.openid.oid4vci.common.model.CredentialOffer
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationPolicySnapshot
import com.sphereon.openid.oid4vci.issuer.config.requireCanonicalOid4vciIssuerInstanceId
import kotlinx.serialization.Serializable

/**
 * Store for credential offers with TTL support.
 */
@JsExportCompat
interface CredentialOfferStore {
    suspend fun store(
        offerId: String,
        offer: CredentialOffer,
        ttlSeconds: Long,
        sessionId: String? = null,
    ): IdkResult<Unit, IdkError>

    suspend fun get(offerId: String): IdkResult<CredentialOffer?, IdkError>

    suspend fun getSessionId(offerId: String): IdkResult<String?, IdkError>

    suspend fun delete(offerId: String): IdkResult<Boolean, IdkError>
}

/**
 * Store for credential nonces (single-use).
 *
 * Nonces are issuer-owned protocol state, not routed through the AS bridge.
 */
@JsExportCompat
interface CredentialNonceStore {
    suspend fun create(
        nonce: String,
        ttlSeconds: Long,
    ): IdkResult<NonceEntry, IdkError>

    suspend fun consume(nonce: String): IdkResult<NonceEntry?, IdkError>
}

@JsExportCompat
@Serializable
data class NonceEntry(
    val nonce: String,
    val createdAt: Long,
    val expiresAt: Long,
)

/**
 * Store for issuance sessions.
 */
@JsExportCompat
interface CredentialIssuanceSessionStore {
    suspend fun create(session: IssuanceSession): IdkResult<IssuanceSession, IdkError>

    suspend fun get(sessionId: String): IdkResult<IssuanceSession?, IdkError>

    suspend fun getByIssuerState(state: String): IdkResult<IssuanceSession?, IdkError>

    suspend fun findByCredentialConfigurationId(configId: String): IdkResult<IssuanceSession?, IdkError>

    suspend fun update(session: IssuanceSession): IdkResult<IssuanceSession, IdkError>
}

/**
 * Durable ownership for wallet-initiated credential requests that have no credential-offer
 * session. The first routed issuer instance atomically binds the token-derived protocol session;
 * retries and deferred continuations must reuse that immutable binding.
 */
@JsExportCompat
interface CredentialRequestIdentityStore {
    suspend fun resolveOrCreate(
        protocolSessionId: String,
        instanceId: String,
        authorizationPolicySnapshot: Oid4vciAuthorizationPolicySnapshot,
        ttlSeconds: Long,
    ): IdkResult<CredentialRequestIdentity, IdkError>

    suspend fun get(protocolSessionId: String): IdkResult<CredentialRequestIdentity?, IdkError>
}

@JsExportCompat
@Serializable
data class CredentialRequestIdentity(
    val protocolSessionId: String,
    val instanceId: String,
    val authorizationPolicySnapshot: Oid4vciAuthorizationPolicySnapshot,
) {
    init {
        Oid4vciSessionIdentity.requireCanonical("protocolSessionId", protocolSessionId)
        requireCanonicalOid4vciIssuerInstanceId(instanceId)
        require(authorizationPolicySnapshot.issuerId.toString() == instanceId) {
            "Credential-request authorization snapshot belongs to another issuer resource"
        }
    }
}

/**
 * Store for deferred credential entries, keyed by transaction ID.
 */
@JsExportCompat
interface DeferredCredentialStore {
    suspend fun create(entry: DeferredCredentialEntry): IdkResult<DeferredCredentialEntry, IdkError>

    suspend fun get(transactionId: String): IdkResult<DeferredCredentialEntry?, IdkError>

    suspend fun update(entry: DeferredCredentialEntry): IdkResult<DeferredCredentialEntry, IdkError>

    /**
     * Records that [transactionId] belongs to the pipeline run identified by [correlationId], so a signal that
     * only knows the correlation can find its deferred transactions. [expiresAt] is epoch milliseconds, like the
     * entry's own expiry. Only entries that await a release are linked.
     *
     * Default: unsupported, so a deferral that would wait for a signal the store cannot route fails instead of
     * waiting forever.
     */
    suspend fun linkToCorrelation(
        correlationId: String,
        transactionId: String,
        expiresAt: Long,
    ): IdkResult<Unit, IdkError> =
        Err(
            IdkError.UNSUPPORTED_OPERATION_ERROR("deferred.correlation-index", "This deferred store cannot link transactions to a correlation"),
        )

    /**
     * Transaction ids linked to [correlationId] in the order they were linked. An unknown correlation yields an empty list.
     *
     * Default: none, matching a store that links nothing.
     */
    suspend fun transactionIdsFor(correlationId: String): IdkResult<List<String>, IdkError> = Ok(emptyList())
}

/**
 * Store for credential notification state, providing idempotent notification processing.
 */
@JsExportCompat
interface NotificationStateStore {
    /**
     * Registers an issuer-generated notification identifier against the exact protocol session
     * that produced it. Registration is idempotent for the same pair and must reject attempts to
     * bind an existing identifier to a different session.
     */
    suspend fun registerNotification(
        notificationId: String,
        protocolSessionId: String,
        instanceId: String,
        ttlSeconds: Long,
    ): IdkResult<Unit, IdkError>

    /** Resolves durable history identity without recording receipt state. */
    suspend fun getNotificationIdentity(notificationId: String): IdkResult<NotificationSessionIdentity?, IdkError>

    /**
     * Atomically records the first receipt for a registered notification identifier.
     *
     * Returns `null` when the identifier was never registered. Repeated or racing receipts return
     * the same exact [protocolSessionId] with [NotificationReceipt.firstReceipt] set to `false`.
     */
    suspend fun recordNotification(
        notificationId: String,
        event: CredentialNotificationEvent,
    ): IdkResult<NotificationReceipt?, IdkError>
}

@JsExportCompat
@Serializable
data class NotificationReceipt(
    val protocolSessionId: String,
    val instanceId: String,
    val firstReceipt: Boolean,
)

@JsExportCompat
@Serializable
data class NotificationSessionIdentity(
    val protocolSessionId: String,
    val instanceId: String,
)
