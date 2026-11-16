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

package com.sphereon.credential.claims.mapper.impl.resolver

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.credential.claims.mapper.api.error.ClaimMappingErrors
import com.sphereon.credential.claims.mapper.api.resolver.CredentialClaimResolver
import com.sphereon.credential.claims.mapper.api.resolver.TypedCredentialClaim
import com.sphereon.crypto.core.cose.CoseSign1CborCodec
import com.sphereon.crypto.core.cose.CoseSign1CborCodecImpl
import com.sphereon.data.store.credential.design.model.ClaimPathSegment
import com.sphereon.data.store.credential.design.model.DesignClaimPath
import com.sphereon.openid.oid4vc.common.vcdm.VcCose
import com.sphereon.openid.oid4vc.common.vcdm.VcdmClassifier
import com.sphereon.openid.oid4vc.common.vcdm.VcdmDocumentKind
import com.sphereon.openid.oid4vc.common.vcdm.VcdmProfiles
import com.sphereon.openid.oid4vc.common.vcdm.VcdmVersion
import com.sphereon.openid.oid4vp.common.CredentialFormat
import com.sphereon.sdjwt.vc.ClaimPath
import com.sphereon.sdjwt.vc.ClaimPathLookupResult
import com.sphereon.sdjwt.vc.ClaimPathUtils
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesIntoSet
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

/**
 * Claim resolver for W3C VCDM credentials: compact JWS (`jwt_vc_json` and `jwt_vc_json-ld` for
 * VCDM 1.1, `vc+jwt` for VCDM 2.0), COSE (`vc+cose`, VCDM 2.0, the COSE_Sign1 payload) and Data
 * Integrity (`ldp_vc` for VCDM 1.1, `vc` for VCDM 2.0).
 * A credential whose VCDM version does not match its declared format fails closed.
 *
 * A thin adapter over the IDK VCDM model ([VcdmClassifier], [VcdmProfiles]); it parses nothing
 * itself, never verifies a signature and never alters the stored bytes. Claims are yielded as
 * paths from the credential root, without the JWT registered claims and without `proof`.
 * Anything the VCDM model rejects fails closed with the claim extraction error.
 *
 * `vc+sd-jwt` is not handled here: it is the SD-JWT resolver's.
 */
@ContributesIntoSet(AppScope::class, binding = binding<CredentialClaimResolver>())
class W3cVcClaimResolver
    @Inject
    constructor(
        private val coseSign1CborCodec: CoseSign1CborCodec,
    ) : CredentialClaimResolver {
    constructor() : this(CoseSign1CborCodecImpl())

    override val supportedFormats: Set<CredentialFormat> =
        setOf(
            CredentialFormat.JWT_VC_JSON,
            CredentialFormat.JWT_VC_JSON_LD,
            CredentialFormat.LDP_VC,
            CredentialFormat.VC,
            CredentialFormat.VC_JWT,
            CredentialFormat.VC_COSE,
        )

    override suspend fun extractAllClaims(
        credential: String,
        format: CredentialFormat,
        disclosedClaims: JsonObject?,
    ): IdkResult<List<TypedCredentialClaim>, IdkError> {
        val body = body(credential, format, disclosedClaims).getOrElse { return Err(it) }
        val output = mutableListOf<TypedCredentialClaim>()
        fun visit(value: JsonElement, path: DesignClaimPath) {
            when (value) {
                is JsonObject -> if (value.isEmpty() && path.isNotEmpty()) output += TypedCredentialClaim(path, value) else value.forEach { (key, child) -> visit(child, path + ClaimPathSegment.Property(key)) }
                is JsonArray -> if (value.isEmpty() && path.isNotEmpty()) output += TypedCredentialClaim(path, value) else value.forEachIndexed { index, child -> visit(child, path + ClaimPathSegment.Index(index)) }
                else -> if (path.isNotEmpty()) output += TypedCredentialClaim(path, value)
            }
        }
        visit(body, emptyList())
        return Ok(output)
    }

    override suspend fun extractClaims(
        credential: String,
        format: CredentialFormat,
        claimPaths: List<DesignClaimPath>,
        disclosedClaims: JsonObject?,
    ): IdkResult<List<TypedCredentialClaim>, IdkError> {
        val body = body(credential, format, disclosedClaims).getOrElse { return Err(it) }
        val output = mutableListOf<TypedCredentialClaim>()
        fun visit(value: JsonElement, remaining: DesignClaimPath, actual: DesignClaimPath) {
            if (remaining.isEmpty()) { output += TypedCredentialClaim(actual, value); return }
            when (val head = remaining.first()) {
                is ClaimPathSegment.Property -> (value as? JsonObject)?.get(head.name)?.let { visit(it, remaining.drop(1), actual + head) }
                is ClaimPathSegment.Index -> (value as? JsonArray)?.getOrNull(head.index)?.let { visit(it, remaining.drop(1), actual + head) }
                ClaimPathSegment.AnyArrayElement -> (value as? JsonArray)?.forEachIndexed { index, child -> visit(child, remaining.drop(1), actual + ClaimPathSegment.Index(index)) }
            }
        }
        claimPaths.filter { it.isNotEmpty() }.forEach { visit(body, it, emptyList()) }
        return Ok(output.distinctBy { it.path })
    }

    override suspend fun extractClaim(
        credential: String,
        format: CredentialFormat,
        claimPath: List<String>,
        disclosedClaims: JsonObject?,
    ): IdkResult<JsonElement?, IdkError> {
        val body = body(credential, format, disclosedClaims).getOrElse { return Err(it) }
        return when (val result = ClaimPathUtils.lookup(body, ClaimPath(claimPath))) {
            is ClaimPathLookupResult.Found -> Ok(result.value)
            is ClaimPathLookupResult.NotFound -> Ok(null)
            is ClaimPathLookupResult.Error -> failure(result.message)
        }
    }

    /**
     * The credential root for [format], read through the shared IDK VCDM model. Compact JWS goes
     * through [VcdmClassifier.classifyCompactJws], whose semantic document is the VCDM credential
     * (the `vc` wrapper decoded and, for VCDM 1.1, `iss`/`nbf`/`exp`/`jti`/`sub` folded into
     * `issuer`/`issuanceDate`/`expirationDate`/`id`/`credentialSubject.id`). Data Integrity
     * credentials go through [VcdmClassifier.classifyDocument]. Both must pass the VCDM profile
     * for their version. Pre-decoded [decoded] claims are treated as the credential document.
     */
    private fun body(credential: String, format: CredentialFormat, decoded: JsonObject?): IdkResult<JsonObject, IdkError> {
        if (!supports(format)) return failure("Unsupported credential format '${format.value}'")
        val document =
            if (format == CredentialFormat.VC_COSE) {
                if (decoded != null) return failure("Pre-decoded claims are not supported for vc+cose credentials")
                // VcCose checks the COSE_Sign1 structure and the VCDM 2.0 profile; the signature was verified on receipt.
                val credentialDocument = VcCose.decodeWireValue(credential.trim(), coseSign1CborCodec)
                    .getOrElse { return failure("Not a vc+cose credential: ${it.message.defaultMessage}", it.exception) }
                credentialDocument.classification.document
            } else if (format.isDataIntegrity) {
                val json = decoded ?: parseJsonObject(credential).getOrElse { return Err(it) }
                val classified = VcdmClassifier.classifyDocument(json).getOrElse { return failure("Not a VCDM credential: ${it.message.defaultMessage}", it.exception) }
                VcdmClassifier.requireFormatMatchesVersion(format, classified.version).getOrElse {
                    return failure("The VCDM ${classified.version.value} credential is not a '${format.value}' credential", it.exception)
                }
                classified
            } else {
                if (decoded != null) return failure("Pre-decoded claims are not supported for compact JWS VCDM credentials")
                val classification = VcdmClassifier.classifyCompactJws(credential.trim())
                    .getOrElse { return failure("Not a VCDM JWT credential: ${it.message.defaultMessage}", it.exception) }
                if (!format.isCompatibleWithVcdmVersion(classification.document.version.value)) {
                    return failure("The VCDM ${classification.document.version.value} JWT is not a '${format.value}' credential")
                }
                classification.document
            }
        if (document.kind != VcdmDocumentKind.CREDENTIAL) return failure("The VCDM document is not a credential")
        val profile = when (document.version) {
            VcdmVersion.V1_1 -> VcdmProfiles.v1_1
            VcdmVersion.V2_0 -> VcdmProfiles.v2_0
            else -> return failure("Unsupported VCDM version '${document.version.value}'")
        }
        val validation = profile.validateCredential(document.json)
        if (!validation.valid) return failure("The VCDM credential is invalid: ${validation.errors.joinToString("; ")}")
        val excluded = if (format.isDataIntegrity) setOf("proof") else jwtRegisteredClaims
        return Ok(JsonObject(document.json.filterKeys { it !in excluded }))
    }

    private fun parseJsonObject(text: String): IdkResult<JsonObject, IdkError> {
        val element = try {
            Json.parseToJsonElement(text)
        } catch (expected: Throwable) {
            return failure("The ldp_vc credential is not valid JSON", expected)
        }
        return if (element is JsonObject) Ok(element) else failure("The ldp_vc credential is not a JSON object")
    }

    private fun failure(reason: String, cause: Throwable? = null): IdkResult<Nothing, IdkError> =
        Err(ClaimMappingErrors.claimExtractionFailed(credentialId = "unknown", reason = reason, cause = cause))

    private companion object {
        val jwtRegisteredClaims = setOf("iss", "sub", "aud", "iat", "exp", "nbf", "jti", "cnf")
    }
}
