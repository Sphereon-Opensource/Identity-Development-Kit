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

package com.sphereon.openid.oid4vci.issuer.impl.proof

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.tryGenerateJwkThumbprint
import com.sphereon.crypto.resolution.extern.ExternalIdentifierDidOpts
import com.sphereon.crypto.resolution.extern.ExternalIdentifierResult
import com.sphereon.crypto.resolution.extern.MultiExternalIdentifierService
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

private const val INVALID_PROOF = "invalid_proof"

private fun invalidDidKid(message: String): IdkError = IdkError.fromString(code = INVALID_PROOF, message = "Invalid proof: $message")

/**
 * Resolves a holder proof `kid` that is a DID URL and returns the public JWK of the verification
 * method it identifies, only when that method is authorized for holder authentication:
 *
 * - the `kid` must carry a fragment, so that it names one verification method;
 * - the DID is resolved through the existing DID resolver and the method must be listed in the
 *   document's `authentication` relationship (by absolute id or by its relative `#fragment`
 *   reference). `assertionMethod` is for issuer signatures and is not accepted;
 * - for `did:jwk` the document is derived from the DID itself: the only method is `#0`, and the JWK
 *   must be usable for signatures (`use` absent or `sig`).
 *
 * The caller verifies the proof signature with the returned key, or compares the key with the
 * attested key, before it treats the DID as proven.
 */
internal suspend fun resolveAuthenticationMethodKey(
    resolver: MultiExternalIdentifierService,
    kid: String,
): IdkResult<JsonObject, IdkError> {
    val did = kid.substringBefore('#')
    val fragment = kid.substringAfter('#', "")
    if (!kid.startsWith("did:") || fragment.isEmpty()) {
        return Err(invalidDidKid("kid '$kid' is not a DID URL that identifies a verification method"))
    }

    if (did.startsWith("did:jwk:")) {
        val embedded = decodeDidJwk(did) ?: return Err(invalidDidKid("kid '$kid' is not a well-formed did:jwk"))
        val use = (embedded["use"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        if (fragment != "0" || (use != null && use != "sig")) {
            return Err(invalidDidKid("kid '$kid' is not the authentication method of the did:jwk"))
        }
        return Ok(embedded)
    }

    val resolved =
        resolver.resolve(ExternalIdentifierDidOpts(identifier = kid)).getOrElse {
            return Err(invalidDidKid("failed to resolve kid '$kid': ${it.message}"))
        }
    val didResult = resolved as? ExternalIdentifierResult.Did ?: return Err(invalidDidKid("kid '$kid' did not resolve to a DID document"))
    val authentication = didResult.didDocument?.authentication.orEmpty()
    if (authentication.none { it == kid || it == "#$fragment" || it == "$did#$fragment" }) {
        return Err(invalidDidKid("the verification method of kid '$kid' is not in the authentication relationship of its DID"))
    }
    val key =
        didResult.keyInfo.key as? Jwk
            ?: return Err(invalidDidKid("the key of kid '$kid' is not a JWK"))
    val publicJwk =
        key.toJsonObject() as? JsonObject
            ?: return Err(invalidDidKid("the key of kid '$kid' did not serialize to a JWK object"))
    return Ok(publicJwk)
}

/**
 * The DID proven by the `kid` of the first attested key of a key-attestation proof, or null when the
 * attested key carries no DID `kid`.
 *
 * A standalone attestation proof is signed by the wallet provider and carries no signature of the
 * attested key, so possession cannot be shown with a holder signature. The DID is therefore proven
 * only when the `kid` resolves, is in the DID's `authentication` relationship and its key has the same
 * JWK thumbprint as the attested key. Any failure is a typed refusal of the proof; a different
 * identifier is never bound silently.
 */
internal suspend fun verifyAttestedKeyDid(
    resolver: MultiExternalIdentifierService,
    attestedKey: Jwk,
): IdkResult<String?, IdkError> {
    val kid = attestedKey.kid?.takeIf { it.startsWith("did:") } ?: return Ok(null)
    val methodKey = resolveAuthenticationMethodKey(resolver, kid).getOrElse { return Err(it) }
    val methodJwk =
        runCatching { Jwk.fromJsonObject(methodKey) }.getOrNull()
            ?: return Err(invalidDidKid("the key of kid '$kid' is not a parseable JWK"))
    val attestedThumbprint = tryGenerateJwkThumbprint(attestedKey).getOrElse { return Err(invalidDidKid("failed to compute the attested key thumbprint")) }
    val methodThumbprint = tryGenerateJwkThumbprint(methodJwk).getOrElse { return Err(invalidDidKid("failed to compute the thumbprint of the key of kid '$kid'")) }
    if (attestedThumbprint != methodThumbprint) {
        return Err(invalidDidKid("the attested key does not match the key of its DID kid '$kid'"))
    }
    return Ok(kid.substringBefore('#'))
}

private fun decodeDidJwk(did: String): JsonObject? {
    val methodSpecificId = did.removePrefix("did:jwk:").substringBefore('?')
    if (methodSpecificId.isEmpty()) return null
    return try {
        Json.parseToJsonElement(methodSpecificId.decodeFromBase64Url().decodeToString()) as? JsonObject
    } catch (_: Throwable) {
        null
    }
}
