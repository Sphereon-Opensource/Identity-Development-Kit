/*
 * Copyright 2026 Sphereon International B.V.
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

import com.sphereon.identity.idv.model.AuthAssuranceLevel
import com.sphereon.identity.idv.model.EidasAssuranceLevel
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

/**
 * The levels an OpenID Connect provider asserted about a sign-in, read from its ID token. Nothing
 * here is a default: a level the provider did not assert is null.
 *
 * - Identity assurance comes from `verified_claims.verification` (OpenID Identity Assurance, trust
 *   framework `eidas` with `assurance_level`) or from a registered eIDAS LoA `acr`
 *   (`http://eidas.europa.eu/LoA/low|substantial|high`). An unknown `acr` gives none, and an AAL is
 *   never read as an identity level.
 * - Authentication assurance comes from an `acr` that names an AAL, else from `amr`: `mfa` is AAL2,
 *   any other registered authenticator method is AAL1. AAL3 is reached only through an `acr`.
 * - `amr` keeps only values of the IANA "Authentication Method Reference Values" registry.
 */
object OidcAssertedLevels {
    /** The IANA registered `amr` values (RFC 8176 and later registrations). */
    val REGISTERED_AMR: Set<String> =
        setOf(
            "face", "fpt", "geo", "hwk", "iris", "kba", "mca", "mfa", "otp", "pin", "pop", "pwd",
            "rba", "retina", "sc", "sms", "swk", "tel", "user", "vbm", "wia",
        )

    /** `amr` values that name an authenticator, so a step that reports one reached at least AAL1. */
    private val AUTHENTICATOR_AMR: Set<String> = setOf("hwk", "swk", "otp", "pwd", "pin", "sc", "sms", "tel", "pop", "fpt", "face", "iris", "retina", "vbm")

    /**
     * The registered eIDAS LoA `acr` URIs, exactly as registered. Any other value, including look-alikes such as
     * `https://` variants or `urn:eidas:LoA:*` strings, and every AAL value, names no identity level.
     */
    val EIDAS_ACR: Map<String, EidasAssuranceLevel> =
        mapOf(
            "http://eidas.europa.eu/LoA/low" to EidasAssuranceLevel.LOW,
            "http://eidas.europa.eu/LoA/substantial" to EidasAssuranceLevel.SUBSTANTIAL,
            "http://eidas.europa.eu/LoA/high" to EidasAssuranceLevel.HIGH,
        )

    /** AAL vocabularies seen in `acr`: the NIST-style URNs and https URIs that end in `aal/<n>` or `aal<n>`. */
    private val AAL_ACR = Regex("(?:^urn:nist:sp:800-63:aal|/aal/?)([123])$", RegexOption.IGNORE_CASE)

    fun registeredAmr(amr: List<String>?): List<String> = amr.orEmpty().filter { it in REGISTERED_AMR }.distinct()

    fun identityAssurance(
        acr: String?,
        claims: Map<String, JsonElement>,
    ): EidasAssuranceLevel? {
        val fromVerifiedClaims = verificationsOf(claims["verified_claims"]).mapNotNull(::eidasLevelOf).maxOrNull()
        val fromAcr = acr?.let { EIDAS_ACR[it.trim()] }
        return listOfNotNull(fromVerifiedClaims, fromAcr).maxOrNull()
    }

    fun authenticationAssurance(
        acr: String?,
        amr: List<String>,
    ): AuthAssuranceLevel? {
        acr?.let { value ->
            AAL_ACR.find(value.trim())?.groupValues?.get(1)?.let { digit ->
                return when (digit) {
                    "1" -> AuthAssuranceLevel.AAL1
                    "2" -> AuthAssuranceLevel.AAL2
                    else -> AuthAssuranceLevel.AAL3
                }
            }
        }
        return when {
            "mfa" in amr -> AuthAssuranceLevel.AAL2
            amr.any { it in AUTHENTICATOR_AMR } -> AuthAssuranceLevel.AAL1
            else -> null
        }
    }

    /** The lower of an asserted level and the method's cap; null when either is absent. */
    fun <T : Comparable<T>> capped(
        asserted: T?,
        cap: T?,
    ): T? = if (asserted == null || cap == null) null else minOf(asserted, cap)

    private fun verificationsOf(element: JsonElement?): List<JsonObject> =
        when (element) {
            is JsonObject -> listOfNotNull(element["verification"] as? JsonObject)
            is JsonArray -> element.mapNotNull { (it as? JsonObject)?.get("verification") as? JsonObject }
            else -> emptyList()
        }

    private fun eidasLevelOf(verification: JsonObject): EidasAssuranceLevel? {
        val framework = (verification["trust_framework"] as? JsonPrimitive)?.contentOrNull
        if (framework != "eidas") return null
        return (verification["assurance_level"] as? JsonPrimitive)?.contentOrNull?.let(::eidasLevel)
    }

    private fun eidasLevel(value: String): EidasAssuranceLevel? =
        when (value.lowercase()) {
            "low" -> EidasAssuranceLevel.LOW
            "substantial" -> EidasAssuranceLevel.SUBSTANTIAL
            "high" -> EidasAssuranceLevel.HIGH
            else -> null
        }
}
