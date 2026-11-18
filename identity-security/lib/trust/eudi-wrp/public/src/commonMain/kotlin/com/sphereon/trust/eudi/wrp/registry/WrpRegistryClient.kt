/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.registry

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.jose.Jwk
import kotlinx.serialization.json.JsonObject

/** Query parameters of TS5 `GET /wrp`. Null members are omitted. */
data class WrpRegistryQuery(
    val identifier: String? = null,
    val serviceIdentifier: String? = null,
    val legalName: String? = null,
    val tradeName: String? = null,
    val policy: String? = null,
    val entitlement: String? = null,
    val providedAttestation: String? = null,
    val credentialMeta: String? = null,
    val credentialFormat: String? = null,
    val claimPath: String? = null,
    val usesIntermediary: String? = null,
    val isIntermediary: Boolean? = null,
    val intendedUseIdentifier: String? = null,
    val limit: Int? = null,
    val cursor: String? = null,
)

/** Query parameters of TS5 `GET /wrp/check-intended-use`. */
data class WrpIntendedUseCheckQuery(
    val identifier: String? = null,
    val serviceIdentifier: String? = null,
    val intendedUseIdentifier: String? = null,
    val credentialFormat: String? = null,
    val claimPath: String? = null,
    val credentialMeta: String? = null,
    val policy: String? = null,
)

/** A verified registry response: the decoded payload plus the JWS header and the key that verified it. */
data class WrpRegistryResponse<T>(
    val payload: T,
    val protectedHeader: JsonObject,
    val verificationKey: Jwk,
    /** The `x-jku-url` response header, when present. */
    val jkuUrl: String? = null,
)

/**
 * Resolves the keys a registrar signs its JWS responses with. TS5 responses carry an `x-jku-url` header pointing to a
 * JWKS; a registrar may also be pinned out of band. The default implementation refuses (fail closed).
 */
interface WrpRegistryKeyResolver {
    /**
     * @param registryUri base URI of the registrar that answered.
     * @param protectedHeader JWS protected header (`kid`, `alg`, possibly `x5c` or `jwk`).
     * @param jkuUrl the `x-jku-url` response header, when present.
     * @return candidate verification keys; the response is accepted when one verifies it.
     */
    suspend fun resolveKeys(
        registryUri: String,
        protectedHeader: JsonObject,
        jkuUrl: String?,
    ): IdkResult<List<Jwk>, IdkError>
}

/**
 * Read client of a TS5 relying party registrar (`GET /wrp`, `/wrp/{identifier}`,
 * `/wrp/{identifier}/services/{serviceIdentifier}`, `/wrp/check-intended-use`). Every response is a JWS that is
 * verified with keys from [WrpRegistryKeyResolver] before it is decoded.
 */
interface WrpRegistryClient {
    suspend fun list(
        registryUri: String,
        query: WrpRegistryQuery = WrpRegistryQuery(),
    ): IdkResult<WrpRegistryResponse<SignedWrpArray>, IdkError>

    suspend fun get(
        registryUri: String,
        identifier: String,
    ): IdkResult<WrpRegistryResponse<SignedWrp>, IdkError>

    suspend fun getService(
        registryUri: String,
        identifier: String,
        serviceIdentifier: String,
    ): IdkResult<WrpRegistryResponse<SignedWrp>, IdkError>

    suspend fun checkIntendedUse(
        registryUri: String,
        query: WrpIntendedUseCheckQuery,
    ): IdkResult<WrpRegistryResponse<SignedIntendedUseCheckResult>, IdkError>
}
