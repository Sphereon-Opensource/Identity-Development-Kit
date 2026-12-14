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

package com.sphereon.oauth2.server.authorization.impl.clientkey

import com.sphereon.crypto.core.interop.getPublicKeyJwk
import com.sphereon.crypto.core.jose.JwkType
import com.sphereon.crypto.jose.jws.JwsCompact
import com.sphereon.crypto.jose.jws.JwtService
import com.sphereon.crypto.jose.jws.command.VerifyJwsArgs
import com.sphereon.crypto.resolution.IdentifierService
import com.sphereon.crypto.resolution.extern.ExternalIdentifierResult
import com.sphereon.crypto.resolution.extern.ExternalIdentifierX5cOpts
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.putJsonArray

/**
 * Verifies that a key attestation JWT is signed by the leaf of its `x5c` chain and that the chain
 * ends at one of the given trust anchors. Claim rules are the caller's.
 */
interface ClientKeyAttestationSignatureVerifier {
    suspend fun verify(
        jwt: String,
        header: JsonObject,
        trustAnchorPems: List<String>,
    ): KeyAttestationSignatureCheck
}

sealed interface KeyAttestationSignatureCheck {
    data class Valid(
        val claims: JsonObject,
    ) : KeyAttestationSignatureCheck

    data class Invalid(
        val reason: String,
    ) : KeyAttestationSignatureCheck
}

@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<ClientKeyAttestationSignatureVerifier>())
class X5cClientKeyAttestationSignatureVerifier(
    private val identifierService: IdentifierService,
    private val jwtService: JwtService,
) : ClientKeyAttestationSignatureVerifier {
    @Suppress("ReturnCount")
    override suspend fun verify(
        jwt: String,
        header: JsonObject,
        trustAnchorPems: List<String>,
    ): KeyAttestationSignatureCheck {
        if (trustAnchorPems.isEmpty()) return KeyAttestationSignatureCheck.Invalid("no client key attestation roots are configured")
        val x5cArray = header["x5c"] as? JsonArray
        if (x5cArray == null || x5cArray.isEmpty()) return KeyAttestationSignatureCheck.Invalid("x5c header is required")
        val x5c =
            x5cArray.map { entry ->
                (entry as? JsonPrimitive)?.takeIf { it.isString }?.content
                    ?: return KeyAttestationSignatureCheck.Invalid("x5c entries must be strings")
            }
        val resolution =
            identifierService
                .resolve(ExternalIdentifierX5cOpts(identifier = x5c, verify = true, trustAnchors = trustAnchorPems))
                .getOrElse { return KeyAttestationSignatureCheck.Invalid("x5c resolution failed: ${it.message.defaultMessage}") }
        val resolved =
            resolution as? ExternalIdentifierResult.X5c
                ?: return KeyAttestationSignatureCheck.Invalid("x5c resolution did not return a certificate chain")
        if (resolved.verificationResult.error) {
            return KeyAttestationSignatureCheck.Invalid(
                "x5c chain does not end at a client key attestation root: ${resolved.verificationResult.message ?: "unknown error"}",
            )
        }
        val leaf =
            resolved.certificates.firstOrNull()
                ?: return KeyAttestationSignatureCheck.Invalid("x5c chain has no leaf certificate")
        // A self-issued leaf cannot be anchored independently, even if it was listed as a root by mistake.
        if (leaf.subjectDN == leaf.issuerDN) return KeyAttestationSignatureCheck.Invalid("x5c leaf certificate is self-signed")

        val leafJwkJson = Json.encodeToJsonElement(JwkType.serializer(), leaf.getPublicKeyJwk()).jsonObject
        val kid = (header["kid"] as? JsonPrimitive)?.contentOrNull
        val pinned = if (kid != null) JsonObject(leafJwkJson + ("kid" to JsonPrimitive(kid))) else leafJwkJson
        val trustedJwks = buildJsonObject { putJsonArray("keys") { add(pinned) } }
        val result =
            jwtService
                .verifyJws(VerifyJwsArgs(jws = JwsCompact(jwt), trustedJwks = trustedJwks))
                .getOrElse { return KeyAttestationSignatureCheck.Invalid("signature verification failed: ${it.message.defaultMessage}") }
        if (!result.isValid) {
            return KeyAttestationSignatureCheck.Invalid("signature is not valid: ${result.errorMessages.joinToString()}")
        }
        return KeyAttestationSignatureCheck.Valid(result.parsedPayload)
    }
}
