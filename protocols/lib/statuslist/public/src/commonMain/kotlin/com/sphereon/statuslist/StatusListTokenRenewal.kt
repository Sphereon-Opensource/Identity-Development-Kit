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
package com.sphereon.statuslist

import com.sphereon.core.compat.JsExportCompat
import kotlinx.datetime.Instant
import kotlinx.serialization.Serializable
import kotlin.time.Duration.Companion.seconds

/**
 * Renew the session tenant's hosted status-list tokens that are due: re-sign each list's current bits with a new `iat`.
 *
 * A token that carries a `ttl` is fresh until `iat + ttl`, and a relying party refuses it after that. Its bits only
 * change when an entry changes, so without a renewal a list that nobody revokes goes stale `ttl` seconds after its last
 * change. At most [limit] lists are renewed in one call.
 */
@Serializable
@JsExportCompat
data class RenewDueStatusListTokensArgs(
    val limit: Int = DEFAULT_LIMIT,
) {
    init {
        require(limit in 1..MAX_LIMIT) { "limit must be between 1 and $MAX_LIMIT" }
    }

    companion object {
        const val DEFAULT_LIMIT: Int = 100
        const val MAX_LIMIT: Int = 1000
    }
}

/** What one renewal call did, and when the earliest list it left alone is due. */
@Serializable
@JsExportCompat
data class RenewDueStatusListTokensResult(
    val renewed: Int,
    val failed: Int,
    /** The earliest due time of the tenant's remaining hosted lists with a `ttl`; null when none has one. */
    val nextDueAt: Instant? = null,
)

object StatusListTokenRenewal {
    /**
     * When a token issued at [issuedAt] with [ttlSeconds] is due for renewal: halfway through its freshness window, so a
     * renewal pass that runs well within half a `ttl` keeps every served token fresh, even if one pass fails. Null when
     * the token has no positive `ttl`; such a token stays valid until its `exp` and has nothing to renew.
     */
    fun dueAt(issuedAt: Instant, ttlSeconds: Long?): Instant? {
        val ttl = ttlSeconds?.takeIf { it > 0 } ?: return null
        return issuedAt + (ttl / 2).coerceAtLeast(1).seconds
    }

    fun isDue(issuedAt: Instant, ttlSeconds: Long?, now: Instant): Boolean =
        dueAt(issuedAt, ttlSeconds)?.let { it <= now } ?: false
}
