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

package com.sphereon.openid.oid4vp.verifier.impl

import com.sphereon.openid.oid4vp.dcql.ClaimsPathPointer
import com.sphereon.openid.oid4vp.dcql.DcqlClaimQuery
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.longOrNull

/**
 * Whether one verified credential contains the claims its [query] asks for, so that the verifier, and not the
 * wallet, enforces the request.
 *
 * [root] is the structure the claim paths address: the disclosed SD-JWT payload, the W3C credential document, or the
 * mdoc elements nested by namespace. Without `claim_sets` every requested claim is required. With `claim_sets` one
 * complete set is enough, and a set that fails on a claim, including a value outside the claim's `values`, does not
 * stop a later set from being complete. An empty set is never complete. A claim id that no claim declares can never be satisfied.
 *
 * A claim is present when its path resolves to at least one value, and a JSON null is a value. When the claim lists
 * `values`, at least one resolved value must equal one of them without coercion: the text `"1"` is not the number 1,
 * and the text `"true"` is not the boolean true. A value that is not allowed counts as not present.
 *
 * In an `ldp_vc` or `vc` credential the document is JSON-LD, where one value and a one-element array state the same set. There a
 * null component also selects a single non-array value, and a name component applied to an array selects that member
 * of each object element. A requested learning outcome or awarding body therefore resolves whether the issuer wrote
 * one object or an array of them. Other formats keep the strict path rules.
 */
internal fun satisfiesRequestedClaims(
    query: DcqlCredentialQuery,
    root: JsonObject,
): Boolean = evaluateRequestedClaims(query, root).satisfied

/** Why one requested claim is not satisfied. Only the claim's id and path are reported, never a credential value. */
internal enum class UnsatisfiedClaimKind {
    /** The path resolves to no value. */
    MISSING,

    /** The path resolves, but no resolved value is one of the claim's `values`. */
    VALUE_NOT_ALLOWED,

    /** A claim set names an id that no claim declares. */
    UNDECLARED,
}

internal data class UnsatisfiedClaim(
    val id: String?,
    val path: ClaimsPathPointer?,
    val kind: UnsatisfiedClaimKind,
) {
    fun describe(): String {
        val subject =
            when {
                id != null && path != null -> "claim '$id' (${renderPath(path)})"
                id != null -> "claim '$id'"
                path != null -> "claim ${renderPath(path)}"
                else -> "claim"
            }
        val problem =
            when (kind) {
                UnsatisfiedClaimKind.MISSING -> "is missing"
                UnsatisfiedClaimKind.VALUE_NOT_ALLOWED -> "has no allowed value"
                UnsatisfiedClaimKind.UNDECLARED -> "is not declared by the query"
            }
        return "$subject $problem"
    }
}

/**
 * The result of matching one credential against its query. [unsatisfied] names each requested claim that failed: every
 * failing claim without `claim_sets`, and every failing claim of any set when no set is complete. It is empty when
 * [satisfied] is true.
 */
internal data class RequestedClaimsEvaluation(
    val satisfied: Boolean,
    val unsatisfied: List<UnsatisfiedClaim>,
) {
    fun describe(): String = unsatisfied.joinToString("; ") { it.describe() }
}

internal fun evaluateRequestedClaims(
    query: DcqlCredentialQuery,
    root: JsonObject,
): RequestedClaimsEvaluation {
    val claims = query.claims.orEmpty()
    if (claims.isEmpty()) return RequestedClaimsEvaluation(true, emptyList())
    val jsonLdSets = query.format in JSON_LD_FORMATS
    val claimSets = query.claim_sets
    if (claimSets.isNullOrEmpty()) {
        val failures = claims.mapNotNull { it.failure(root, jsonLdSets) }
        return RequestedClaimsEvaluation(failures.isEmpty(), failures)
    }
    val claimsById = claims.filter { it.id != null }.associateBy { it.id }
    val failures = linkedMapOf<String, UnsatisfiedClaim>()
    for (claimSet in claimSets) {
        if (claimSet.isEmpty()) continue
        val setFailures =
            claimSet.mapNotNull { id ->
                val claim = claimsById[id] ?: return@mapNotNull UnsatisfiedClaim(id, null, UnsatisfiedClaimKind.UNDECLARED)
                claim.failure(root, jsonLdSets)
            }
        if (setFailures.isEmpty()) return RequestedClaimsEvaluation(true, emptyList())
        setFailures.forEach { failures.getOrPut(it.id.orEmpty()) { it } }
    }
    return RequestedClaimsEvaluation(false, failures.values.toList())
}

private val JSON_LD_FORMATS = setOf("ldp_vc", "vc")

private fun DcqlClaimQuery.failure(
    root: JsonObject,
    jsonLdSets: Boolean,
): UnsatisfiedClaim? {
    val resolved = resolvePath(root, path.components, jsonLdSets)
    if (resolved.isEmpty()) return UnsatisfiedClaim(id, path, UnsatisfiedClaimKind.MISSING)
    val allowed = values ?: return null
    return if (resolved.any { value -> allowed.any { sameValue(value, it) } }) null else UnsatisfiedClaim(id, path, UnsatisfiedClaimKind.VALUE_NOT_ALLOWED)
}

private fun renderPath(path: ClaimsPathPointer): String =
    path.components.joinToString(prefix = "[", postfix = "]", separator = ",") { component ->
        when {
            component is JsonNull -> "null"
            component is JsonPrimitive && component.isString -> "\"${component.content}\""
            else -> component.toString()
        }
    }

/**
 * A string component selects an object member, a non-negative integer an array element and null every array element.
 * With [jsonLdSets] a single value counts as a one-element set (see [satisfiesRequestedClaims]).
 */
private fun resolvePath(
    root: JsonElement,
    components: List<JsonElement>,
    jsonLdSets: Boolean,
): List<JsonElement> {
    var nodes = listOf(root)
    for (component in components) {
        nodes = nodes.flatMap { select(it, component, jsonLdSets) }
        if (nodes.isEmpty()) return nodes
    }
    return nodes
}

private fun select(
    node: JsonElement,
    component: JsonElement,
    jsonLdSets: Boolean,
): List<JsonElement> =
    when {
        component is JsonNull ->
            when {
                node is JsonArray -> node.toList()
                jsonLdSets && node !is JsonNull -> listOf(node)
                else -> emptyList()
            }
        component !is JsonPrimitive -> emptyList()
        component.isString && jsonLdSets && node is JsonArray ->
            node.mapNotNull { element -> (element as? JsonObject)?.get(component.content) }
        component.isString -> listOfNotNull((node as? JsonObject)?.get(component.content))
        else -> {
            val index = component.longOrNull
            val array = node as? JsonArray
            if (index == null || array == null || index < 0 || index >= array.size) emptyList() else listOf(array[index.toInt()])
        }
    }

private fun sameValue(
    actual: JsonElement,
    allowed: JsonElement,
): Boolean {
    if (actual !is JsonPrimitive || allowed !is JsonPrimitive || actual is JsonNull || allowed is JsonNull) return false
    if (actual.isString != allowed.isString) return false
    if (actual.isString) return actual.content == allowed.content
    val actualInteger = actual.longOrNull
    val allowedInteger = allowed.longOrNull
    if (actualInteger != null && allowedInteger != null) return actualInteger == allowedInteger
    val actualDecimal = actual.doubleOrNull
    val allowedDecimal = allowed.doubleOrNull
    return if (actualDecimal != null && allowedDecimal != null) actualDecimal == allowedDecimal else actual.content == allowed.content
}
