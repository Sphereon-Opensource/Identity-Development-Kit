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
 *
 */

package com.sphereon.credential.claims.mapper.api.resolver

import com.sphereon.core.api.IdkResult
import com.sphereon.data.store.credential.design.model.DesignClaimPath
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.compat.JsExportCompat
import com.sphereon.core.compat.JsExportIgnoreCompat
import com.sphereon.openid.oid4vp.common.CredentialFormat
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

/**
 * Interface for extracting claims from verifiable credentials.
 *
 * Implementations of this interface handle the format-specific logic
 * for extracting claims from different credential types (SD-JWT, mDoc, W3C VC, etc.).
 *
 * The resolver pattern allows the mapper service to support multiple
 * credential formats without knowing the details of each format.
 */
@JsExportCompat
interface CredentialClaimResolver {
    /**
     * The credential formats supported by this resolver.
     *
     * The mapper service uses this to select the appropriate resolver
     * for each credential based on its format.
     */
    @JsExportIgnoreCompat
    val supportedFormats: Set<CredentialFormat>

    /** Extract claims with canonical typed paths. */
    @JsExportIgnoreCompat
    suspend fun extractAllClaims(
        credential: String,
        format: CredentialFormat,
        disclosedClaims: JsonObject? = null,
    ): IdkResult<List<TypedCredentialClaim>, IdkError>

    /** Extract exact requested typed paths; wildcard semantics are format-specific. */
    @JsExportIgnoreCompat
    suspend fun extractClaims(
        credential: String,
        format: CredentialFormat,
        claimPaths: List<DesignClaimPath>,
        disclosedClaims: JsonObject? = null,
    ): IdkResult<List<TypedCredentialClaim>, IdkError>

    /**
     * Extract a single claim from a credential.
     *
     * @param credential The raw credential payload
     * @param format The credential format
     * @param claimPath The path to the claim to extract (list of property names)
     * @param disclosedClaims Optional pre-decoded claims
     * @return The claim value if found, null if not found, or error
     */
    suspend fun extractClaim(
        credential: String,
        format: CredentialFormat,
        claimPath: List<String>,
        disclosedClaims: JsonObject? = null,
    ): IdkResult<JsonElement?, IdkError>

    /**
     * Check if this resolver supports the given format.
     */
    fun supports(format: CredentialFormat): Boolean = format in supportedFormats
}

/** A claim value paired with its unambiguous, format-native path components. */
data class TypedCredentialClaim(
    val path: DesignClaimPath,
    val value: JsonElement,
)
