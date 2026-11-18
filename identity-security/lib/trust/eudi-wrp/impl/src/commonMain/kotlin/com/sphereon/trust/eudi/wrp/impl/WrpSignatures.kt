/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl

import com.sphereon.crypto.core.generic.Curve
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.interop.resolveEcdsaKmpCurve
import com.sphereon.crypto.core.interop.toEcdsaPublicKey
import com.sphereon.crypto.core.interop.toRsaPkcs1PublicKey
import com.sphereon.crypto.core.interop.toRsaPssPublicKey
import com.sphereon.crypto.core.jose.JwaCurve
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.JwkType
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.ECDSA
import dev.whyoleg.cryptography.algorithms.SHA256
import dev.whyoleg.cryptography.algorithms.SHA384
import dev.whyoleg.cryptography.algorithms.SHA512

/** Raw JOSE/COSE signature verification with a public JWK (ECDSA `r||s`, RSA PKCS#1 v1.5 and PSS). */
internal object WrpSignatures {
    /** JOSE algorithms this module verifies and signs. */
    val SUPPORTED_ALGORITHMS: Set<String> = setOf("ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512")

    /** The JOSE algorithm of a signing key: ES* by curve, PS256 for RSA. */
    fun algorithmFor(jwk: JwkType): String? {
        val key = Jwk.from(jwk)
        return when (key.kty) {
            JwaKeyType.EC ->
                when (key.crv) {
                    JwaCurve.P_256 -> "ES256"
                    JwaCurve.P_384 -> "ES384"
                    JwaCurve.P_521 -> "ES512"
                    else -> null
                }
            JwaKeyType.RSA -> "PS256"
            else -> null
        }
    }

    fun signatureAlgorithm(alg: String): SignatureAlgorithm? =
        when (alg) {
            "ES256" -> SignatureAlgorithm.ECDSA_SHA256
            "ES384" -> SignatureAlgorithm.ECDSA_SHA384
            "ES512" -> SignatureAlgorithm.ECDSA_SHA512
            "RS256" -> SignatureAlgorithm.RSA_SHA256
            "RS384" -> SignatureAlgorithm.RSA_SHA384
            "RS512" -> SignatureAlgorithm.RSA_SHA512
            "PS256" -> SignatureAlgorithm.RSA_SSA_PSS_SHA256_MGF1
            "PS384" -> SignatureAlgorithm.RSA_SSA_PSS_SHA384_MGF1
            "PS512" -> SignatureAlgorithm.RSA_SSA_PSS_SHA512_MGF1
            else -> null
        }

    /** Verifies [signature] over [data]; false for an unsupported algorithm or a key that does not fit it. */
    suspend fun verify(
        alg: String,
        jwk: JwkType,
        data: ByteArray,
        signature: ByteArray,
    ): Boolean =
        try {
            val key = Jwk.from(jwk)
            when (alg) {
                "ES256", "ES384", "ES512" -> {
                    val expectedCurve = mapOf("ES256" to JwaCurve.P_256, "ES384" to JwaCurve.P_384, "ES512" to JwaCurve.P_521)[alg]
                    if (key.kty != JwaKeyType.EC || key.crv != expectedCurve) return false
                    val curve = resolveEcdsaKmpCurve(Curve.fromJose(requireNotNull(key.crv)))
                    val raw = if (signature.isNotEmpty() && signature[0].toInt() == 0x30) derToRaw(signature, coordinateSize(alg)) else signature
                    key
                        .toEcdsaPublicKey(CryptographyProvider.Default, curve)
                        .signatureVerifier(digest(alg), ECDSA.SignatureFormat.RAW)
                        .tryVerifySignature(data, raw)
                }
                "RS256", "RS384", "RS512" -> {
                    if (key.kty != JwaKeyType.RSA) return false
                    key.toRsaPkcs1PublicKey(CryptographyProvider.Default, digest(alg)).signatureVerifier().tryVerifySignature(data, signature)
                }
                "PS256", "PS384", "PS512" -> {
                    if (key.kty != JwaKeyType.RSA) return false
                    key.toRsaPssPublicKey(CryptographyProvider.Default, digest(alg)).signatureVerifier().tryVerifySignature(data, signature)
                }
                else -> false
            }
        } catch (_: Exception) {
            false
        }

    /** Converts a DER ECDSA-Sig-Value into JOSE `r||s`; returns the input when it is already raw. */
    fun derToRaw(
        signature: ByteArray,
        size: Int,
    ): ByteArray {
        if (signature.size == size * 2) return signature
        val seq = com.sphereon.trust.eudi.wrp.impl.der.Der.parse(signature)
        val r = seq.children[0].content.stripLeadingZeros()
        val s = seq.children[1].content.stripLeadingZeros()
        require(r.size <= size && s.size <= size) { "ECDSA signature component too long" }
        return ByteArray(size - r.size) + r + ByteArray(size - s.size) + s
    }

    fun coordinateSize(alg: String): Int =
        when (alg) {
            "ES384" -> 48
            "ES512" -> 66
            else -> 32
        }

    private fun ByteArray.stripLeadingZeros(): ByteArray {
        var i = 0
        while (i < size - 1 && this[i].toInt() == 0) i++
        return copyOfRange(i, size)
    }

    private fun digest(alg: String) =
        when (alg.takeLast(3)) {
            "384" -> SHA384
            "512" -> SHA512
            else -> SHA256
        }
}
