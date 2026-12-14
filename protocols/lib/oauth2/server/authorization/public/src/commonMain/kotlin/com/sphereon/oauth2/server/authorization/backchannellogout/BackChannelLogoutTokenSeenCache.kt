/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

@file:OptIn(ExperimentalTime::class)

package com.sphereon.oauth2.server.authorization.backchannellogout

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import kotlin.time.ExperimentalTime
import kotlin.time.Instant

/**
 * Outcome of reserving an inbound OIDC Back-Channel Logout `(tenantId, issuer, jti)` token.
 */
enum class BackChannelLogoutTokenReservation {
    /** Token was unseen (or prior entry expired) and is now reserved as in-progress by this caller. */
    RESERVED,

    /** Another concurrent delivery is currently processing this token; caller should return 503 for OP retry. */
    IN_PROGRESS,

    /** A prior delivery already completed processing this token; caller should return 200 idempotent replay. */
    COMPLETED,
}

/**
 * Per-message dedup for the inbound OIDC Back-Channel Logout receiver.
 *
 * BCL 1.0 §2.6 requires "reasonable" `jti` dedup so a replayed `logout_token`
 * doesn't trigger a second termination wave (idempotent semantics, but also
 * to keep audit signal honest). Implementations track `(tenantId, issuer, jti)`
 * tuples with in-progress vs completed state until [expiresAt] then prune.
 *
 * Default in-memory binding ships in `-impl` for pure-IDK / single-replica
 * deployments. Multi-replica deployments contribute a Postgres-backed binding
 * via `replaces = [InMemoryBackChannelLogoutTokenSeenCache::class]`.
 */
interface BackChannelLogoutTokenSeenCache {
    /**
     * Legacy single-phase check + mark for `(tenantId, jti)`. Prefer [markInProgress] +
     * [markCompleted] so issuer scoping and concurrent in-flight 503 semantics are preserved.
     */
    suspend fun markSeen(
        tenantId: String,
        jti: String,
        expiresAt: Instant,
    ): IdkResult<Boolean, IdkError>

    /**
     * Atomically reserves `(tenantId, issuer, jti)` as in-progress before session/token revocation.
     *
     * Returns:
     * - [BackChannelLogoutTokenReservation.RESERVED] when this caller won the reservation;
     * - [BackChannelLogoutTokenReservation.IN_PROGRESS] when another concurrent delivery is still
     *   in flight (receiver must return transient 503 so the IdP retries if the first delivery fails);
     * - [BackChannelLogoutTokenReservation.COMPLETED] when a previous delivery already completed
     *   processing (receiver returns 200 idempotent replay).
     */
    suspend fun markInProgress(
        tenantId: String,
        issuer: String,
        jti: String,
        expiresAt: Instant,
    ): IdkResult<BackChannelLogoutTokenReservation, IdkError> =
        markSeen(tenantId, issuerScopedJti(issuer, jti), expiresAt).map { newlyMarked ->
            if (newlyMarked) BackChannelLogoutTokenReservation.RESERVED else BackChannelLogoutTokenReservation.COMPLETED
        }

    /**
     * Transitions a previously reserved `(tenantId, issuer, jti)` entry to completed until [expiresAt].
     */
    suspend fun markCompleted(
        tenantId: String,
        issuer: String,
        jti: String,
        expiresAt: Instant,
    ): IdkResult<Unit, IdkError> = Ok(Unit)

    /**
     * Non-mutating check whether `(tenantId, jti)` has already been seen.
     */
    suspend fun isSeen(
        tenantId: String,
        jti: String,
    ): IdkResult<Boolean, IdkError> = Ok(false)

    /**
     * Non-mutating check whether `(tenantId, issuer, jti)` has already been completed/seen.
     */
    suspend fun isSeen(
        tenantId: String,
        issuer: String,
        jti: String,
    ): IdkResult<Boolean, IdkError> = isSeen(tenantId, issuerScopedJti(issuer, jti))

    /**
     * Removes a previously reserved `(tenantId, jti)` marker when downstream processing fails
     * so an upstream IdP retry can still complete logout.
     */
    suspend fun unmarkSeen(
        tenantId: String,
        jti: String,
    ): IdkResult<Unit, IdkError> = Ok(Unit)

    /**
     * Removes a previously reserved `(tenantId, issuer, jti)` marker when downstream processing fails.
     */
    suspend fun unmarkSeen(
        tenantId: String,
        issuer: String,
        jti: String,
    ): IdkResult<Unit, IdkError> = unmarkSeen(tenantId, issuerScopedJti(issuer, jti))

    companion object {
        fun normalizeIssuer(issuer: String): String = issuer.trim().trimEnd('/')

        fun issuerScopedJti(issuer: String, jti: String): String {
            val normalized = normalizeIssuer(issuer)
            return if (normalized.isEmpty()) jti else "$normalized\u0000$jti"
        }
    }
}
