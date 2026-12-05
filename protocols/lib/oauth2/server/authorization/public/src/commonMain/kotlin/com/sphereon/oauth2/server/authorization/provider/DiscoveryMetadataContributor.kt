/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.oauth2.server.authorization.provider

import com.sphereon.core.api.service.HttpsAcrAalVocabulary
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import kotlinx.serialization.json.JsonElement

/**
 * Adds members to the authorization server's discovery document that depend on deployment data the AS
 * configuration does not hold, such as `acr_values_supported` from what a tenant's sign-in can reach or the
 * OpenID Connect for Identity Assurance members.
 *
 * Contributors are multibound (`@ContributesIntoSet(SessionScope::class, binding = binding<DiscoveryMetadataContributor>())`).
 * A member the authorization server writes itself is never replaced; such a contribution is dropped. When two
 * contributors return the same member, the one whose [id] sorts first wins. A contributor that fails is left out
 * and logged, so discovery stays available.
 */
interface DiscoveryMetadataContributor {
    /** Stable identifier, used for ordering and in log lines. */
    val id: String

    suspend fun contribute(context: DiscoveryMetadataContext): IdkResult<Map<String, JsonElement>, IdkError>
}

/**
 * What a [DiscoveryMetadataContributor] contributes for: the tenant of the request (null when anonymous or
 * unknown), the configured server, and whether OpenID Connect is enabled on it.
 */
data class DiscoveryMetadataContext(
    val tenantId: String?,
    val serverId: String?,
    val oidcEnabled: Boolean,
    val acrAalBaseUri: String = HttpsAcrAalVocabulary.DEFAULT_BASE,
)
