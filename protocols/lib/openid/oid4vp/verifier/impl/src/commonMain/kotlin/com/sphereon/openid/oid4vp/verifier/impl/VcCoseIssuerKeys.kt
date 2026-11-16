/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.openid.oid4vp.verifier.impl

import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.hasWellFormedPublicJwkMaterial
import com.sphereon.crypto.resolution.IdentifierOptsOrResult
import com.sphereon.crypto.resolution.IdentifierService
import com.sphereon.crypto.resolution.extern.ExternalIdentifierResult
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject

/** The public issuer key of a `vc+cose` credential, or why none could be admitted. */
internal data class VcCoseIssuerKey(
    val key: Jwk? = null,
    val failure: String? = null,
)

/**
 * Resolves the issuer key of a `vc+cose` credential from verifier trust only, with the admission
 * rules the JWS verifier applies to a `vc+jwt` issuer key:
 * - a pinned [trustedJwks] wins: exactly one public key fitting [joseAlgorithm], selected by [kid]
 *   when the credential names one;
 * - otherwise [identifier] (the admitted source, or the issuer DID URL) is resolved through the
 *   [IdentifierService]. A deactivated DID, an X.509 chain whose validation did not succeed, and any
 *   managed or private key material are refused.
 *
 * Key material carried by the credential itself is never consulted.
 */
internal suspend fun resolveVcCoseIssuerKey(
    trustedJwks: JsonObject?,
    identifier: IdentifierOptsOrResult?,
    kid: String?,
    joseAlgorithm: String,
    identifierService: IdentifierService,
): VcCoseIssuerKey {
    if (trustedJwks != null) {
        val selected = selectVcCoseTrustedJwk(trustedJwks, kid, joseAlgorithm)
            ?: return VcCoseIssuerKey(failure = "no matching trusted issuer JWK for kid=$kid alg=$joseAlgorithm")
        return publicJwk(selected)?.let { VcCoseIssuerKey(key = it) }
            ?: VcCoseIssuerKey(failure = "trusted issuer JWK is not usable public key material")
    }
    val source = identifier ?: return VcCoseIssuerKey(failure = "no verifier-admitted issuer key source")
    val resolved =
        when (source) {
            is ExternalIdentifierResult.Did,
            is ExternalIdentifierResult.X5c,
            is ExternalIdentifierResult.JwksUrl,
            is ExternalIdentifierResult.Jwk,
            -> source
            else -> {
                val result =
                    try {
                        identifierService.resolve(source)
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (expected: Exception) {
                        return VcCoseIssuerKey(failure = "issuer identifier resolution failed: ${expected.message ?: "unexpected resolver error"}")
                    }
                if (result.isErr) {
                    return VcCoseIssuerKey(
                        failure = "issuer identifier resolution failed: ${IdkError.fromDTO(result.error).message.defaultMessage}",
                    )
                }
                result.value
            }
        }
    val external = resolved as? ExternalIdentifierResult
        ?: return VcCoseIssuerKey(failure = "issuer key must be verifier-admitted public material, not a managed key")
    if (external is ExternalIdentifierResult.X5c) {
        val verification = external.verificationResult
        val validationSucceeded =
            external.identifierOpts.verify != false &&
                !verification.error &&
                !verification.critical &&
                verification.message != "X509 verification has been disabled" &&
                verification.publicKey != null
        if (!validationSucceeded) return VcCoseIssuerKey(failure = "X.509 chain validation was not successfully established")
    }
    if (external is ExternalIdentifierResult.Did &&
        external.didResolutionResult.didDocumentMetadata?.get("deactivated").toString().equals("true", ignoreCase = true)
    ) {
        return VcCoseIssuerKey(failure = "issuer DID is deactivated")
    }
    val keyInfo = external.keyInfo
    if (external is ExternalIdentifierResult.Did && keyInfo.keyVisibility != KeyVisibility.PUBLIC) {
        return VcCoseIssuerKey(failure = "resolved DID verification key is not usable public material")
    }
    val jwk = (keyInfo.key as? Jwk)?.let { candidate ->
        runCatching { candidate.toJsonObject().jsonObject }.getOrNull()?.let(::publicJwk)
    } ?: return VcCoseIssuerKey(failure = "resolved issuer key is not usable public material")
    return VcCoseIssuerKey(key = jwk)
}

/**
 * The single key of [trustedJwks] for [joseAlgorithm]. A [kid] must name exactly one key (a
 * duplicate kid is ambiguous); without one the set must hold exactly one fitting key.
 */
internal fun selectVcCoseTrustedJwk(
    trustedJwks: JsonObject,
    kid: String?,
    joseAlgorithm: String,
): JsonObject? {
    val keys = (trustedJwks["keys"] as? JsonArray)?.map { it as? JsonObject ?: return null } ?: return null
    val candidates = keys.filter { fitsAlgorithm(it, joseAlgorithm) && publicJwk(it) != null }
    if (kid != null) {
        val kidMatches = keys.filter { (it["kid"] as? JsonPrimitive)?.takeIf { p -> p.isString }?.content == kid }
        return kidMatches.singleOrNull()?.takeIf { it in candidates }
    }
    return candidates.singleOrNull()
}

private fun fitsAlgorithm(key: JsonObject, joseAlgorithm: String): Boolean {
    val kty = (key["kty"] as? JsonPrimitive)?.content
    val crv = (key["crv"] as? JsonPrimitive)?.content
    val declared = (key["alg"] as? JsonPrimitive)?.content
    if (declared != null && declared != joseAlgorithm) return false
    return when (joseAlgorithm) {
        "ES256" -> kty == "EC" && crv == "P-256"
        "ES384" -> kty == "EC" && crv == "P-384"
        "ES512" -> kty == "EC" && crv == "P-521"
        "ES256K" -> kty == "EC" && crv == "secp256k1"
        "EdDSA", "Ed25519" -> kty == "OKP" && crv == "Ed25519"
        "RS256", "RS384", "RS512", "PS256", "PS384", "PS512" -> kty == "RSA"
        else -> false
    }
}

private fun publicJwk(key: JsonObject): Jwk? {
    if (!hasWellFormedPublicJwkMaterial(key)) return null
    val jwk = runCatching { Jwk.fromJsonObject(key) }.getOrNull() ?: return null
    if (jwk.d != null || jwk.p != null || jwk.q != null || jwk.dP != null || jwk.dQ != null || jwk.qInv != null || jwk.k != null) return null
    return jwk
}
