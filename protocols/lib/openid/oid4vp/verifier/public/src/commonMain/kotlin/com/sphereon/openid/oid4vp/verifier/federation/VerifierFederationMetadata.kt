/*
 * (c) 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.openid.oid4vp.verifier.federation

import com.sphereon.crypto.core.CoseJoseKeyMappingService
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.generateJwkThumbprint
import com.sphereon.crypto.core.kms.KeyManagerService
import com.sphereon.openid.oid4vp.common.VpFormatInfo

/**
 * How a verifier instance's protocol keys and response endpoint appear in its `openid_credential_verifier` metadata
 * (OpenID Federation for Wallet Architectures 1.0 §6.3.1) and in the requests it sends under the
 * `openid_federation:` client identifier prefix (OpenID4VP 1.0 §5.9.3).
 *
 * The keys are the verifier's own request-object signing and response-encryption keys. Federation Entity Keys, which
 * sign the verifier's Entity Configuration, are a separate set and never appear here. The verifier and the party that
 * publishes the verifier's metadata derive the same values from the same public keys, so a wallet that resolves the
 * metadata from a Trust Chain finds the `kid` the request names.
 */
object VerifierFederationMetadata {
    /** Instance setting, relative to the verifier's config namespace, naming its OpenID Federation Entity Identifier. */
    const val ENTITY_IDENTIFIER_CONFIG_KEY = "request-object.signing.federation.entity-identifier"

    /** `kid` of a protocol key in the metadata `jwks` and in the requests: its RFC 7638 SHA-256 thumbprint. */
    fun kid(publicJwk: Jwk): String = generateJwkThumbprint(publicJwk)

    /** The public half of a KMS key, or null when the key does not resolve. */
    suspend fun publicJwk(kms: KeyManagerService, keyName: String): Jwk? {
        val result = kms.getKeyResult(KeyInfo<Nothing>(alias = keyName, keyVisibility = KeyVisibility.PUBLIC))
        if (result.isErr) return null
        val key = result.value.key?.key ?: return null
        return CoseJoseKeyMappingService.toJoseJwk(key).toPublicKey()
    }

    /** The Response URI of an instance whose deployment configures none: its external base URL plus `/response`. */
    fun defaultResponseUri(externalBaseUrl: String): String = "${externalBaseUrl.trimEnd('/')}/response"

    /**
     * OpenID4VP 1.0 §11.1 `vp_formats_supported` of the verifier: the federation metadata, and requests whose query
     * names no format. Only formats this verifier actually verifies are listed, under their Credential Format
     * Identifiers: `jwt_vc_json` and `ldp_vc` (VCDM 1.1, OpenID4VP 1.0 Appendix B), `vc`, `vc+jwt` and `vc+cose` (VCDM 2.0,
     * the media-type identifiers), `mso_mdoc` and `dc+sd-jwt`. `vc+sd-jwt` (VCDM 2.0) is not verified and is not
     * listed. `jwt_vc_json-ld` is not listed either: a VCDM 1.1 JWT is verified as `jwt_vc_json`. Wallets
     * validate this object strictly, so an identifier the verifier cannot honour makes a strict wallet refuse the
     * whole request.
     */
    val VP_FORMATS_SUPPORTED: Map<String, VpFormatInfo> = mapOf(
        "dc+sd-jwt" to VpFormatInfo(sdJwtAlgValuesSupported = listOf("ES256"), kbJwtAlgValuesSupported = listOf("ES256")),
        // -7 = ES256 in IANA COSE Algorithms (RFC 8152).
        "mso_mdoc" to VpFormatInfo(issuerAuthAlgValuesSupported = listOf(-7), deviceAuthAlgValuesSupported = listOf(-7)),
        "jwt_vc_json" to VpFormatInfo(algValuesSupported = listOf("ES256")),
        // VCDM 2.0 VC-JOSE-COSE JWS: the document is the JWS payload, verified with the same JWS algorithms.
        "vc+jwt" to VpFormatInfo(algValuesSupported = listOf("ES256")),
        // VCDM 2.0 VC-JOSE-COSE COSE_Sign1 credentials, presented as EnvelopedVerifiableCredential children of a
        // `vp+jwt` presentation: alg_values are the JWS algorithms of that holder presentation.
        "vc+cose" to VpFormatInfo(algValuesSupported = listOf("ES256")),
        // W3C Data Integrity presentations (OpenID4VP 1.0 Appendix B.1.3.2): the proof type and the cryptosuites the
        // verifier's Data Integrity verifier implements. `ldp_vc` carries VCDM 1.1 and `vc` carries VCDM 2.0. Without
        // the entry a wallet answering such a query finds no format in the request's metadata and must refuse it.
        "ldp_vc" to dataIntegrityFormatInfo(),
        "vc" to dataIntegrityFormatInfo(),
    )

    private fun dataIntegrityFormatInfo() = VpFormatInfo(
        proofTypeValues = listOf("DataIntegrityProof"),
        cryptosuiteValues = listOf("eddsa-rdfc-2022", "eddsa-jcs-2022", "ecdsa-rdfc-2019"),
    )

    /**
     * `vp_formats_supported` for one request: the verifier's entries for the formats its query asks for, so the
     * wallet sees exactly what it may answer with. Falls back to [VP_FORMATS_SUPPORTED] when none are known.
     */
    fun vpFormatsFor(requestedFormats: Collection<String>): Map<String, VpFormatInfo> =
        requestedFormats.distinct().mapNotNull { format -> VP_FORMATS_SUPPORTED[format]?.let { format to it } }.toMap()
            .ifEmpty { VP_FORMATS_SUPPORTED }
}
