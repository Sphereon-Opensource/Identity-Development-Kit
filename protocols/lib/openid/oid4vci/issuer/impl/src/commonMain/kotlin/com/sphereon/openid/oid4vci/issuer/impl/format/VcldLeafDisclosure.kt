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

package com.sphereon.openid.oid4vci.issuer.impl.format

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vci.issuer.format.SdPolicy
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

/** VCLD is fail-closed: each scalar must have an explicit leaf policy. */
internal fun vcldLeafDisclosurePaths(ld: JsonElement?, policies: Map<String, SdPolicy>): IdkResult<Set<String>, IdkError> {
    val value = ld as? JsonObject ?: return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "VCLD ld must be a JSON object"))
    // JWT claims, not embedded lookalikes, carry these security meanings (OID4VP B.3.7.1).
    val forbidden = setOf("issuer", "type", "credentialStatus", "issuanceDate", "expirationDate", "validFrom", "validUntil")
    if (value.keys.any { it in forbidden }) return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "VCLD ld contains a JWT security counterpart"))
    val paths = mutableSetOf<String>()
    val visited = mutableSetOf<String>()
    fun visit(element: JsonElement, path: String, arrayElement: Boolean) {
        when (element) {
            is JsonObject -> {
                require(element.isNotEmpty()) { "empty VCLD objects are unsupported" }
                require(policies[path] == null) { "VCLD policies must select leaves, not containers: $path" }
                element.forEach { (key, child) ->
                    require(key.isNotEmpty() && !key.contains('.') && key.toIntOrNull() == null) { "ambiguous VCLD path segment" }
                    visit(child, "$path.$key", false)
                }
            }
            is JsonArray -> {
                require(element.isNotEmpty()) { "empty VCLD arrays are unsupported" }
                require(policies[path] == null) { "VCLD policies must select leaves, not containers: $path" }
                element.forEachIndexed { index, child -> visit(child, "$path.$index", true) }
            }
            else -> {
                val policy = requireNotNull(policies[path]) { "missing VCLD leaf policy: $path" }
                visited += path
                when (policy) {
                    SdPolicy.ALWAYS_DISCLOSED -> Unit
                    SdPolicy.SELECTIVELY_DISCLOSABLE -> {
                        // Current SdJwtIssuer traverses indexed objects, but cannot encode a selected
                        // primitive array element as an SD array placeholder.
                        require(!arrayElement) { "selective primitive array elements are unsupported: $path" }
                        paths += path
                    }
                    SdPolicy.NEVER_DISCLOSED -> error("VCLD NEVER policy requires removal before this boundary: $path")
                }
            }
        }
    }
    return try {
        visit(value, "ld", false)
        require(policies.keys.filter { it == "ld" || it.startsWith("ld.") }.toSet() == visited) { "unused or ambiguous VCLD policy" }
        Ok(paths)
    } catch (e: IllegalArgumentException) {
        Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = e.message ?: "invalid VCLD policy"))
    } catch (e: IllegalStateException) {
        Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = e.message ?: "invalid VCLD policy"))
    }
}
