/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.oid4vci

import com.sphereon.core.api.decodeFromBase64
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.interop.getPublicKeyJwk
import com.sphereon.crypto.core.interop.x509CertificateFromDer
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.generateJwkThumbprint
import com.sphereon.crypto.core.jose.generateJwkThumbprintUri
import com.sphereon.openid.oid4vc.common.vcdm.VcCoseCredential
import com.sphereon.wallet.interaction.WalletIssuerAuthenticationResult
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject

/**
 * The admitted issuer public keys of [authentication] (its `trustedJwks`), or null when one of them is not a
 * readable JWK. These are the only keys a received `vc+cose` credential may verify against.
 */
internal fun admittedVcCoseIssuerKeys(authentication: WalletIssuerAuthenticationResult): List<Jwk>? {
    val keys = authentication.trustedJwks["keys"] as? JsonArray ?: return null
    return keys.map { value ->
        val json = value as? JsonObject ?: return null
        runCatching { Jwk.fromJsonObject(json) }.getOrNull() ?: return null
    }
}

/**
 * Selects the single admitted issuer key a `vc+cose` credential names, or null when none or more than one fits.
 *
 * - A protected `kid` selects the admitted key whose `kid` equals it, or whose JWK thumbprint URI equals it.
 * - A protected `x5chain` without `kid` selects the admitted key whose public key is the leaf certificate's public
 *   key: the chain itself is never trusted, only the key the issuer authentication already admitted.
 * - A credential without a key identifier selects nothing.
 *
 * The key must also fit the credential algorithm: an admitted key that declares an `alg` must declare the JOSE
 * name of the COSE `alg`.
 */
internal fun selectVcCoseIssuerKey(
    credential: VcCoseCredential,
    admittedKeys: List<Jwk>,
): Jwk? {
    val kid = credential.kid
    val x5c = credential.x5c
    val candidates =
        when {
            kid != null ->
                admittedKeys.filter { key ->
                    key.kid == kid || runCatching { generateJwkThumbprintUri(key) }.getOrNull() == kid
                }

            !x5c.isNullOrEmpty() -> {
                val leafThumbprint =
                    runCatching { generateJwkThumbprint(x509CertificateFromDer(x5c.first().decodeFromBase64()).getPublicKeyJwk()) }
                        .getOrNull()
                        ?: return null
                admittedKeys.filter { key -> runCatching { generateJwkThumbprint(key) }.getOrNull() == leafThumbprint }
            }

            else -> emptyList()
        }
    val expectedAlgorithm = runCatching { SignatureAlgorithm.fromCose(credential.algorithm).jose?.value }.getOrNull()
    return candidates
        .filter { key -> key.alg?.value == null || key.alg?.value == expectedAlgorithm }
        .distinctBy { key -> runCatching { generateJwkThumbprint(key) }.getOrNull() ?: key.kid }
        .singleOrNull()
}
