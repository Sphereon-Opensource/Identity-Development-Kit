/*
 * (c) 2026 Sphereon International B.V.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.sphereon.openid.oid4vci.issuer.impl.command

import com.sphereon.data.store.credential.design.model.ClaimPathSegment
import com.sphereon.data.store.credential.design.model.DesignClaimPath
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Final, format-independent mandatory-claim gate. The lifecycle pipeline normally evaluates
 * completeness earlier, but issuance must still fail closed when that optional integration is
 * absent or unavailable. Both dotted claim paths and their JSON-pointer-like `/` aliases are
 * accepted because the issuer's mdoc mapper supports both forms.
 */
internal fun missingMandatoryClaimPaths(
    mandatoryClaims: Set<String>,
    attributes: Map<String, JsonElement>,
): List<String> = mandatoryClaims
    .asSequence()
    .filter { path ->
        val value = attributes[path] ?: attributes["/$path"]
        value == null || value.isMissingMandatoryValue()
    }
    .sorted()
    .toList()

private fun JsonElement.isMissingMandatoryValue(): Boolean = when (this) {
    JsonNull -> true
    is JsonArray -> isEmpty()
    is JsonObject -> isEmpty()
    is JsonPrimitive -> isString && content.trim().let { it.isEmpty() || it == "null" || it == "[]" || it == "{}" }
}

/** Resolves structural subject paths without conflating numeric properties and array indices. */
internal fun missingMandatoryTypedClaimPaths(
    mandatoryClaims: List<DesignClaimPath>,
    attributes: Map<String, JsonElement>,
): List<DesignClaimPath> = mandatoryClaims.filter { path ->
    fun missing(current: JsonElement?, offset: Int): Boolean {
        if (current == null) return true
        if (offset == path.size) return current == JsonNull ||
            (current is JsonPrimitive && current.isString && current.content.isBlank())
        return when (val segment = path[offset]) {
            is ClaimPathSegment.Property -> missing((current as? JsonObject)?.get(segment.name), offset + 1)
            is ClaimPathSegment.Index -> missing((current as? JsonArray)?.getOrNull(segment.index), offset + 1)
            ClaimPathSegment.AnyArrayElement -> {
                val array = current as? JsonArray ?: return true
                array.any { missing(it, offset + 1) }
            }
        }
    }
    missing(JsonObject(attributes), 0)
}

/** Formats whose handler consumes structural JSON credential subjects. mdoc keeps namespace keys. */
internal fun supportsStructuralCredentialSubject(format: String): Boolean = format in setOf(
    "dc+sd-jwt", "jwt_vc_json", "jwt_vc_json-ld", "ldp_vc", "vc", "vc+cose", "vc+jwt", "vc+sd-jwt",
)

/** The credential-subject objects of a prepared VCDM credential, or null when it has none in object form. */
internal fun preparedCredentialSubjects(prepared: JsonObject): List<JsonObject>? =
    when (val subject = prepared["credentialSubject"]) {
        is JsonObject -> listOf(subject)
        is JsonArray -> subject.map { it as? JsonObject ?: return null }
        else -> null
    }
