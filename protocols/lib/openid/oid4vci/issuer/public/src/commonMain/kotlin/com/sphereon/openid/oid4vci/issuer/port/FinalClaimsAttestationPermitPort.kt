/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.openid.oid4vci.issuer.port

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import kotlinx.serialization.json.JsonElement

/**
 * Neutral IDK port invoked on the exact frozen logical claims and selective-disclosure projection
 * consumed by credential signing (after governed transformations, on immediate and deferred paths).
 * Keeps EDK receipt types completely out of IDK (Rev. 4 C4 / M1).
 */
data class FinalClaimsPermitContext(
    val tenantId: String,
    val issuerId: String,
    val issuanceSessionId: String,
    val credentialConfigurationId: String,
    val uniqueIssuanceOperationId: String,
    val formatId: String,
    val holderKeyThumbprints: List<String>,
    val credentialCount: Int,
    val finalTransformedClaimsByPath: Map<String, JsonElement>,
    val requiredVerifiedClaimPaths: Set<String> = emptySet(),
    val activePolicyRevision: String? = null,
    val activeTrustRevision: String? = null,
)

data class FinalClaimsPermitGrant(
    val permitId: String,
    val fencingToken: Long,
)

interface FinalClaimsAttestationPermitPort {
    suspend fun validateAndReserve(context: FinalClaimsPermitContext): IdkResult<FinalClaimsPermitGrant, IdkError>

    suspend fun markConsumed(permitId: String, fencingToken: Long, uniqueIssuanceOperationId: String): IdkResult<Unit, IdkError>

    suspend fun markReconciliationRequired(permitId: String, fencingToken: Long): IdkResult<Unit, IdkError>
}
