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

package com.sphereon.openid.oid4vp.verifier.store

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vp.common.store.Oid4vpStore
import com.sphereon.openid.oid4vp.verifier.ParsedAuthorizationResponse
import com.sphereon.openid.oid4vp.verifier.ValidationResult
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSession
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSessionCreateArgs
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSessionError
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSessionStatus
import kotlinx.serialization.json.JsonElement
import kotlin.experimental.ExperimentalObjCName
import kotlin.time.Clock
import kotlin.native.ObjCName

/**
 * Store for OID4VP authorization sessions (Universal OID4VP compatible).
 *
 * Implementations are provided in the corresponding `impl` module (for example a KV-backed store).
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("AuthorizationSessionStore", exact = true)
interface AuthorizationSessionStore : Oid4vpStore<String, AuthorizationSession> {
    companion object {
        /**
         * Default session TTL: 10 minutes.
         */
        const val DEFAULT_TTL_SECONDS: Long = 600
        /** Reserved namespace for atomically claimed, durable operations. */
        const val CLAIMED_CORRELATION_PREFIX: String = "oid4vp-claim_"
        /** Recognize persisted claims created before the state became URL-safe. */
        const val LEGACY_CLAIMED_CORRELATION_PREFIX: String = "oid4vp-claim:"
    }

    /**
     * Create a new authorization session.
     *
     * @param correlationId Optional external business key (auto-generated if null by implementation).
     * @param args Create arguments.
     * @param ttlSeconds Session lifetime in seconds.
     */
    suspend fun createSession(
        correlationId: String? = null,
        args: AuthorizationSessionCreateArgs,
        ttlSeconds: Long = DEFAULT_TTL_SECONDS,
    ): IdkResult<AuthorizationSession, IdkError>

    /** Atomically create once or return the original request for the same operation fingerprint. */
    suspend fun createClaimedSession(
        session: AuthorizationSession,
        fingerprint: String,
        ttlSeconds: Long = DEFAULT_TTL_SECONDS,
    ): IdkResult<AuthorizationSession, IdkError> = com.sphereon.core.api.Err(
        IdkError.INVALID_STATE(message = "Durable claimed authorization sessions are not supported by this store"),
    )

    /**
     * Retrieve a session by correlation id.
     */
    suspend fun getByCorrelationId(correlationId: String): IdkResult<AuthorizationSession?, IdkError>

    /** True when expired exchanges are retained for the deployment's expiration worker. */
    val reportsAbandonedPresentations: Boolean get() = false

    /** Claim expired exchanges that have no reported outcome, in the current tenant only. */
    suspend fun claimAbandonedPresentations(limit: Int): IdkResult<List<AuthorizationSession>, IdkError> = Ok(emptyList())

    /**
     * Retrieve the session whose authorization request carries [state], the value a wallet echoes in its response. The
     * state is a random value of its own, never the correlation id, so a response is matched only by a party that read
     * the request. Null when no live session carries it.
     */
    suspend fun getByState(state: String): IdkResult<AuthorizationSession?, IdkError>

    /**
     * Update session status.
     */
    suspend fun updateStatus(
        correlationId: String,
        status: AuthorizationSessionStatus,
        error: AuthorizationSessionError? = null,
    ): IdkResult<AuthorizationSession, IdkError>

    /**
     * Compare-and-set of the session status: set [status] and [error] only while the stored status is one of
     * [expectedStatuses], as one atomic step with respect to the other transitions of this store.
     *
     * The verifier records a wallet's Authorization Error Response this way, so a decline can never overwrite a
     * response that is being validated or a finished outcome, however the two requests interleave.
     *
     * @return the updated session, or null when the session exists but its status was no longer one of
     *   [expectedStatuses]; nothing changed and no callback ran in that case. A missing or expired session is an error.
     */
    suspend fun updateStatusIf(
        correlationId: String,
        expectedStatuses: Set<AuthorizationSessionStatus>,
        status: AuthorizationSessionStatus,
        error: AuthorizationSessionError? = null,
    ): IdkResult<AuthorizationSession?, IdkError>

    /**
     * Store the parsed authorization response (transitions to RESPONSE_RECEIVED).
     *
     * Implementations refuse a response for a finished session. A session whose only outcome is a wallet error
     * ([com.sphereon.openid.oid4vp.verifier.model.AuthorizationSessionErrorSource.WALLET]) is not finished: the
     * response replaces that soft decline and clears its error.
     */
    suspend fun storeResponse(
        correlationId: String,
        parsedResponse: ParsedAuthorizationResponse,
    ): IdkResult<AuthorizationSession, IdkError>

    /**
     * Store validation result (transitions to RESPONSE_VERIFIED on success; implementations may also store error on failure).
     */
    suspend fun storeValidationResult(
        correlationId: String,
        validationResult: ValidationResult,
    ): IdkResult<AuthorizationSession, IdkError>

    /**
     * Persist a validation result without notifying callbacks or status publishers. The verifier
     * uses this boundary when a local relying-party business decision must be recorded before any
     * external completion signal is delivered. Implementations that do not support deferred
     * delivery retain the historical behavior through this default.
     */
    suspend fun storeValidationResultDeferred(
        correlationId: String,
        validationResult: ValidationResult,
    ): IdkResult<AuthorizationSession, IdkError> = storeValidationResult(correlationId, validationResult)

    /** Deliver notifications for a result previously persisted through [storeValidationResultDeferred]. */
    suspend fun dispatchDeferredValidation(
        correlationId: String,
        previous: AuthorizationSession? = null,
    ): IdkResult<Unit, IdkError> = Ok(Unit)

    /**
     * Get a session for request_uri handling.
     *
     * Implementations should only return a session when it is still eligible for request retrieval,
     * and may atomically transition it to [AuthorizationSessionStatus.AUTHORIZATION_REQUEST_RETRIEVED]
     * when [markRetrieved] is true.
     */
    suspend fun getForRequestUri(
        correlationId: String,
        markRetrieved: Boolean = true,
    ): IdkResult<AuthorizationSession?, IdkError>

    /**
     * Adds [fields] to the session's [AuthorizationSession.creationFields], replacing values under the same name,
     * without changing its status, its expiry or anything else. It also applies to a finished session, because the
     * fields describe the exchange and never reopen it. When [unlessPresent] names a field the session already holds,
     * nothing changes and the result is null, so a caller can record something once per session.
     *
     * Implementations apply the merge as one step with respect to the session's other transitions. This default reads
     * and rewrites the session and is not atomic.
     *
     * @return the updated session, or null when [unlessPresent] was already present. A missing or expired session is
     *   an error.
     */
    suspend fun mergeCreationFields(
        correlationId: String,
        fields: Map<String, JsonElement>,
        unlessPresent: String? = null,
    ): IdkResult<AuthorizationSession?, IdkError> {
        val existing =
            getByCorrelationId(correlationId).getOrElse { return Err(it) }
                ?: return Err(IdkError.NOT_FOUND_ERROR(resource = "authorizationSession:$correlationId", message = "Authorization session not found"))
        if (unlessPresent != null && unlessPresent in existing.creationFields) return Ok(null)
        if (fields.isEmpty()) return Ok(existing)
        val updated = existing.copy(creationFields = existing.creationFields + fields)
        val remainingSeconds = ((existing.expiresAt - Clock.System.now().toEpochMilliseconds()) / MILLIS_PER_SECOND).coerceAtLeast(1L)
        put(correlationId, updated, remainingSeconds).getOrElse { return Err(it) }
        return Ok(updated)
    }
}

private const val MILLIS_PER_SECOND: Long = 1000
