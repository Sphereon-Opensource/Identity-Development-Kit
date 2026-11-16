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
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

/** Exact application claims that the SD-JWT VC handler emits outside issuer-controlled claims. */
internal fun governedSdJwtApplicationClaims(
    attributes: Map<String, JsonElement>,
    policies: Map<String, SdPolicy>,
): IdkResult<JsonObject, IdkError> {
    val claims = JsonObject(
        attributes.filterKeys { name ->
            (policies[name] ?: SdPolicy.SELECTIVELY_DISCLOSABLE) != SdPolicy.NEVER_DISCLOSED
        },
    )
    val reserved = setOf("iss", "vct", "iat", "exp", "nbf", "jti", "status", "cnf", "sub", "_sd", "_sd_alg")
    if (claims.keys.any { it in reserved }) {
        return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Governed application claims cannot override issuer-controlled SD-JWT claims"))
    }
    return Ok(claims)
}
