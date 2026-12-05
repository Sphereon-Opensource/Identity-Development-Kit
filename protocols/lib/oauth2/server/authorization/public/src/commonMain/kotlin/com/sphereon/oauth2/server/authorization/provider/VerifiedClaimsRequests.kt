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

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Reads the `verified_claims` part of an OIDC `claims` request parameter (OpenID Connect for Identity
 * Assurance 1.0): whether the client asks for verified claims, and the identity assurance levels it names
 * in `verification.assurance_level` (a plain value, or an object with `value` or `values`).
 */
object VerifiedClaimsRequests {
    private val json = Json { ignoreUnknownKeys = true }

    /** Parses a stored `claims` request; null when [value] is blank or not a JSON object. */
    fun parse(value: String?): JsonObject? {
        if (value.isNullOrBlank()) return null
        return runCatching { json.parseToJsonElement(value) as? JsonObject }.getOrNull()
    }

    /** True when [claims] asks for `verified_claims` in the ID token or the userinfo response. */
    fun requested(claims: JsonObject?): Boolean = verifiedClaims(claims).isNotEmpty()

    /** The identity assurance levels [claims] names, in request order and without repeats. */
    fun assuranceLevels(claims: JsonObject?): List<String> =
        verifiedClaims(claims)
            .flatMap { request ->
                val verification = request["verification"] as? JsonObject ?: return@flatMap emptyList()
                values(verification["assurance_level"])
            }.distinct()

    private fun verifiedClaims(claims: JsonObject?): List<JsonObject> {
        if (claims == null) return emptyList()
        return listOf("id_token", "userinfo").flatMap { target ->
            when (val requested = (claims[target] as? JsonObject)?.get("verified_claims")) {
                is JsonObject -> listOf(requested)
                is JsonArray -> requested.filterIsInstance<JsonObject>()
                else -> emptyList()
            }
        }
    }

    private fun values(element: JsonElement?): List<String> =
        when (element) {
            is JsonPrimitive -> listOfNotNull(element.takeIf { it.isString }?.content)
            is JsonObject ->
                listOfNotNull((element["value"] as? JsonPrimitive)?.takeIf { it.isString }?.content) +
                    (element["values"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
            else -> emptyList()
        }
}
