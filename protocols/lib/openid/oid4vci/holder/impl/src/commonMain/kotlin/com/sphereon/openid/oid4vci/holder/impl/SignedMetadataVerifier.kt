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

package com.sphereon.openid.oid4vci.holder.impl

import com.sphereon.core.api.Encoding
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.decodeFrom
import com.sphereon.core.api.encodeToBase64
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.interop.getPublicKeyJwk
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.json.cryptoJsonSerializer
import com.sphereon.crypto.core.x509.certificateFromBase64Der
import com.sphereon.crypto.jose.jws.JwsCompact
import com.sphereon.crypto.jose.jws.command.VerifyJwsArgs
import com.sphereon.crypto.jose.jws.command.VerifyJwsCommand
import com.sphereon.di.session.SessionScope
import com.sphereon.openid.oid4vci.common.Oid4vciJson
import com.sphereon.openid.oid4vci.common.issuerInfoRegistrationCertificates
import com.sphereon.openid.oid4vci.common.model.CredentialIssuerMetadata
import com.sphereon.openid.oid4vci.holder.Oid4vciRegistrationCertificate
import com.sphereon.openid.oid4vci.holder.SignedIssuerMetadataEvidence
import com.sphereon.openid.oid4vci.holder.SignedIssuerMetadataTrustEvaluator
import com.sphereon.openid.oid4vci.holder.SignedIssuerMetadataTrustResult
import com.sphereon.openid.oid4vci.holder.SignedIssuerMetadataTrustStatus
import com.sphereon.openid.oid4vci.holder.SignedIssuerMetadataVerifier
import com.sphereon.trust.eudi.wrp.WrpAccessCertificateParser
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateCodec
import com.sphereon.trust.eudi.wrp.impl.DefaultWrpAccessCertificateParser
import com.sphereon.trust.eudi.wrp.impl.DefaultWrpRegistrationCertificateCodec
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.ExposeImplBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import kotlin.time.Clock

/**
 * Verifies signed issuer metadata (OID4VCI 1.0 §12.2.3) and collects the evidence for EUDI issuance checks
 * (ETSI TS 119 472-3): the signer chain in `x5c` (the issuer's access certificate and its path), the access certificate
 * view of the signing certificate and the registration certificates of `issuer_info`.
 *
 * A JWS with `x5c` is first verified against the key of its first certificate; the [trustEvaluator] then decides on
 * the chain. When it does not evaluate, the JWS must also verify through the configured X.509 trust anchors, as before.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<SignedIssuerMetadataVerifier>())
@ExposeImplBinding
class SignedMetadataVerifier(
    private val verifyJwsCommand: VerifyJwsCommand,
    private val trustEvaluator: SignedIssuerMetadataTrustEvaluator,
    private val registrationCertificateCodec: WrpRegistrationCertificateCodec = DefaultWrpRegistrationCertificateCodec(),
    private val accessCertificateParser: WrpAccessCertificateParser = DefaultWrpAccessCertificateParser(),
) : SignedIssuerMetadataVerifier {
    suspend fun verifyAndExtract(
        jwtString: String,
        expectedIssuer: String,
    ): IdkResult<CredentialIssuerMetadata, IdkError> = verify(jwtString, expectedIssuer).map { it.metadata }

    override suspend fun verify(
        signedMetadata: String,
        expectedIssuer: String,
    ): IdkResult<SignedIssuerMetadataEvidence, IdkError> {
        val x5c = protectedHeaderX5c(signedMetadata)

        val payload =
            if (x5c.isNullOrEmpty()) {
                verifyJws(VerifyJwsArgs(jws = JwsCompact(signedMetadata))).getOrElse { return Err(it) }
            } else {
                val trustedJwks = leafJwks(x5c).getOrElse { return Err(it) }
                verifyJws(VerifyJwsArgs(jws = JwsCompact(signedMetadata), trustedJwks = trustedJwks)).getOrElse { return Err(it) }
            }

        val metadata = parseMetadata(payload).getOrElse { return Err(it) }

        // OID4VCI 12.2.4 requires simple string comparison without normalization.
        if (metadata.credentialIssuer != expectedIssuer) {
            return Err(
                IdkError.fromString(
                    message = "Signed metadata credential_issuer (${metadata.credentialIssuer}) does not match expected ($expectedIssuer)",
                    code = "SIGNED_METADATA_ISSUER_MISMATCH",
                ),
            )
        }

        val evidence = evidence(expectedIssuer, signedMetadata, metadata, x5c.orEmpty())
        val trust =
            try {
                trustEvaluator.evaluate(evidence)
            } catch (expected: Exception) {
                SignedIssuerMetadataTrustResult(SignedIssuerMetadataTrustStatus.UNTRUSTED, "Trust evaluation failed: ${expected.message}")
            }
        when (trust.status) {
            SignedIssuerMetadataTrustStatus.TRUSTED -> {
                Unit
            }

            SignedIssuerMetadataTrustStatus.UNTRUSTED -> {
                return Err(
                    IdkError.fromString(
                        message = "Signed issuer metadata signer is not trusted" + (trust.detail?.let { ": $it" } ?: ""),
                        code = "SIGNED_METADATA_UNTRUSTED",
                    ),
                )
            }

            SignedIssuerMetadataTrustStatus.NOT_EVALUATED -> {
                // Without an evaluation a header-provided chain must still anchor in the configured X.509 trust.
                if (!x5c.isNullOrEmpty()) {
                    verifyJws(VerifyJwsArgs(jws = JwsCompact(signedMetadata))).getOrElse { return Err(it) }
                }
            }
        }
        return Ok(evidence)
    }

    private suspend fun verifyJws(args: VerifyJwsArgs): IdkResult<JsonObject, IdkError> {
        val result = verifyJwsCommand.execute(args).getOrElse { return Err(it) }
        if (!result.isValid) {
            return Err(
                IdkError.fromString(
                    message = "Signed issuer metadata verification failed: ${result.errorMessages.joinToString()}",
                    code = "SIGNED_METADATA_VERIFICATION_FAILED",
                ),
            )
        }
        return Ok(result.parsedPayload)
    }

    private fun parseMetadata(payload: JsonObject): IdkResult<CredentialIssuerMetadata, IdkError> =
        try {
            Ok(Oid4vciJson.lenient.decodeFromJsonElement(CredentialIssuerMetadata.serializer(), payload))
        } catch (expected: Exception) {
            Err(
                IdkError.fromString(
                    message = "Failed to parse issuer metadata from JWT payload: ${expected.message}",
                    code = "SIGNED_METADATA_PARSE_FAILED",
                    exception = expected,
                ),
            )
        }

    /** A JWKS with the public key of the first `x5c` certificate: signature only, no trust decision. */
    private fun leafJwks(x5c: List<String>): IdkResult<JsonObject, IdkError> =
        try {
            val jwk = certificateFromBase64Der(x5c.first()).getPublicKeyJwk() as Jwk
            Ok(buildJsonObject { put("keys", JsonArray(listOf(cryptoJsonSerializer.encodeToJsonElement(Jwk.serializer(), jwk)))) })
        } catch (expected: Exception) {
            Err(
                IdkError.fromString(
                    message = "Signed issuer metadata x5c cannot be read: ${expected.message}",
                    code = "SIGNED_METADATA_VERIFICATION_FAILED",
                ),
            )
        }

    private fun evidence(
        issuerUrl: String,
        signedMetadata: String,
        metadata: CredentialIssuerMetadata,
        x5c: List<String>,
    ): SignedIssuerMetadataEvidence {
        val leaf = x5c.firstOrNull()?.let { runCatching { certificateFromBase64Der(it) }.getOrNull() }
        val accessCertificate = leaf?.let { accessCertificateParser.parse(it) }?.takeIf { it.isOk }?.value
        val profileIssues = if (leaf != null && accessCertificate != null) accessCertificateParser.validateProfile(leaf, Clock.System.now()) else emptyList()
        val registrationCertificates =
            metadata.issuerInfoRegistrationCertificates.map { data ->
                val decoded = registrationCertificateCodec.fromInfoData(data).flatMap { registrationCertificateCodec.decode(it) }
                if (decoded.isErr) {
                    Oid4vciRegistrationCertificate(data = data, decodeError = decoded.error.message.defaultMessage)
                } else {
                    Oid4vciRegistrationCertificate(
                        data = data,
                        format = decoded.value.format,
                        payload = decoded.value.payload,
                        signerChain = decoded.value.chain.map { it.der.encodeToBase64() },
                    )
                }
            }
        return SignedIssuerMetadataEvidence(
            issuerUrl = issuerUrl,
            signedMetadata = signedMetadata,
            metadata = metadata,
            signerChain = x5c,
            accessCertificate = accessCertificate,
            accessCertificateProfileIssues = profileIssues,
            registrationCertificates = registrationCertificates,
        )
    }

    companion object {
        private const val JWT_PART_COUNT = 3

        fun isJwtResponse(body: String): Boolean {
            val trimmed = body.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("{")) {
                return false
            }
            val parts = trimmed.split('.')
            return parts.size == JWT_PART_COUNT &&
                parts.all { part ->
                    part.isNotEmpty() && part.all { c -> c.isLetterOrDigit() || c == '-' || c == '_' || c == '=' }
                }
        }

        /** The `x5c` of the JWS protected header, or null when absent or unreadable. */
        internal fun protectedHeaderX5c(jws: String): List<String>? =
            try {
                val header = Json.parseToJsonElement(jws.trim().substringBefore('.').decodeFrom(Encoding.BASE64URL).decodeToString()).jsonObject
                (header["x5c"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
            } catch (expected: Exception) {
                null
            }
    }
}
