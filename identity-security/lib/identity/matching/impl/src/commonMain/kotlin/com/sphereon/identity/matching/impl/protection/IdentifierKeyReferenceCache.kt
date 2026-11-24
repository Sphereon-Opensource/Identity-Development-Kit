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

package com.sphereon.identity.matching.impl.protection

import com.sphereon.core.api.cache.CacheRequirements
import com.sphereon.core.api.cache.CacheService
import com.sphereon.core.api.cache.CacheTtlConfig
import com.sphereon.crypto.core.ManagedKeyReference
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import kotlinx.serialization.json.Json
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes

/**
 * Application-wide memory of the identifier-protection key references a tenant's keys resolved to.
 *
 * Identifier protectors live in a session, so without this every new session asks the KMS which
 * key backs the tenant's blind-index and encryption aliases again. The answer is metadata only
 * (alias, provider, key id), partitioned by tenant and keyed by alias and the configured provider,
 * and it expires after a bounded time so a key recorded under another provider or a new key id is
 * picked up. Failed or empty lookups are never remembered, and every MAC, encryption and decryption
 * still goes through the KMS access boundary.
 */
@Inject
@SingleIn(AppScope::class)
class IdentifierKeyReferenceCache(cacheService: CacheService) {
    private var timeToLive: Duration = DEFAULT_TIME_TO_LIVE

    internal constructor(cacheService: CacheService, timeToLive: Duration) : this(cacheService) {
        this.timeToLive = timeToLive
    }

    private val cache =
        cacheService.getCache(
            CacheRequirements.localOnly(NAMESPACE).copy(
                ttlConfig = CacheTtlConfig(tenant = DEFAULT_TIME_TO_LIVE),
                maxLocalEntries = MAX_ENTRIES,
                tags = setOf("identifier-protection", "kms", "key-reference"),
            ),
        )

    suspend fun get(
        tenantId: String,
        alias: String,
        configuredProviderId: String?,
    ): ManagedKeyReference? =
        runCatching {
            cache.getTenant(tenantId, key(alias, configuredProviderId))
                ?.let { json.decodeFromString(ManagedKeyReference.serializer(), it) }
        }.getOrNull()?.takeIf { it.alias == alias }

    suspend fun put(
        tenantId: String,
        alias: String,
        configuredProviderId: String?,
        reference: ManagedKeyReference,
    ) {
        if (reference.alias != alias) return
        runCatching {
            cache.putTenant(
                tenantId,
                key(alias, configuredProviderId),
                json.encodeToString(ManagedKeyReference.serializer(), reference),
                timeToLive,
            )
        }
    }

    /** Forgets the remembered reference, for example after the KMS refused an operation with it. */
    suspend fun remove(
        tenantId: String,
        alias: String,
        configuredProviderId: String?,
    ) {
        runCatching { cache.removeTenant(tenantId, key(alias, configuredProviderId)) }
    }

    private fun key(
        alias: String,
        configuredProviderId: String?,
    ): String = "$alias|${configuredProviderId.orEmpty()}"

    private companion object {
        const val NAMESPACE = "identifier-protection-key-references"
        const val MAX_ENTRIES = 4096
        val DEFAULT_TIME_TO_LIVE: Duration = 5.minutes
        val json = Json { ignoreUnknownKeys = true }
    }
}
