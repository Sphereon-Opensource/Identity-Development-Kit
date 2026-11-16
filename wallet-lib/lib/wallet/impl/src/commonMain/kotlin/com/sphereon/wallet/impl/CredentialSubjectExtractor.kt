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

package com.sphereon.wallet.impl

import com.sphereon.crypto.core.cose.CoseSign1CborCodec
import com.sphereon.crypto.core.cose.CoseSign1CborCodecImpl
import com.sphereon.crypto.jose.jws.JwsUtils
import com.sphereon.data.store.party.model.IdentifierType
import com.sphereon.openid.oid4vc.common.vcdm.VcCose
import com.sphereon.sdjwt.SdJwtCodec
import com.sphereon.wallet.credential.CredentialFormat
import com.sphereon.wallet.credential.CredentialSubjectExtractor
import com.sphereon.wallet.credential.IdentifierRef
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * Default implementation of [CredentialSubjectExtractor] (the interface lives in lib-wallet-public;
 * this class stays here in lib-wallet-impl). Uses IDK's [SdJwtCodec] for SD-JWT variants and
 * [JwsUtils.decodeBase64UrlToJson] for plain-JWT variants. mdoc returns empty by design
 * (ISO 18013-5 carries no globally scoped subject URI). `vc+cose` reads the VCDM 2.0 document that
 * is the COSE_Sign1 payload.
 */
private val subjectCoseSign1CborCodec: CoseSign1CborCodec = CoseSign1CborCodecImpl()

@Inject
@SingleIn(AppScope::class)
@ContributesBinding(AppScope::class, binding = binding<CredentialSubjectExtractor>())
class CredentialSubjectExtractorImpl : CredentialSubjectExtractor {
    override fun extractSubjects(
        format: CredentialFormat,
        raw: String
    ): List<IdentifierRef> =
        when {
            format.isSdJwt -> extractFromSdJwt(raw)

            // vc+cose: the VCDM 2.0 document is the COSE_Sign1 payload; read `credentialSubject` directly.
            format == CredentialFormat.VC_COSE ->
                VcCose.documentOf(raw, subjectCoseSign1CborCodec)?.let(::subjectsFromCredentialSubjectClaim).orEmpty()

            format.isJwt -> extractFromJwt(format, raw)

            format.isMdoc -> emptyList()

            // ISO 18013-5 has no globally scoped subject URI
            else -> emptyList()
        }

    /**
     * SD-JWT: parse via [SdJwtCodec] (resolves all disclosures), then read the `sub` string
     * claim from the full payload. Returns one [IdentifierRef] when present, empty otherwise.
     */
    private fun extractFromSdJwt(raw: String): List<IdentifierRef> {
        val parseResult = SdJwtCodec.parse(raw)
        if (parseResult.isErr) return emptyList()
        val subValue =
            parseResult.value.payload.fullPayload["sub"]
                ?.jsonPrimitive
                ?.contentOrNull
                ?: return emptyList()
        return listOf(identifierRefFor(subValue))
    }

    /**
     * JWT: split on '.' and base64url-decode the payload part via
     * [JwsUtils.decodeBase64UrlToJson]. Then:
     *
     * - For jwt_vc_json and jwt_vc_json-ld (VCDM 1.1): read `vc.credentialSubject` — may be an
     *   object with an `id` field, or a JSON array of objects each with an `id` field (W3C
     *   multi-subject).
     * - For vc+jwt (VCDM 2.0, VC-JOSE-COSE): the document is the entire payload; read
     *   `credentialSubject` directly (same object-or-array shape).
     * - Fallback: read the top-level `sub` string claim (covers the VCDM 1.1 envelope style
     *   where the issuer mirrors the subject DID at JWT level).
     */
    private fun extractFromJwt(
        format: CredentialFormat,
        raw: String,
    ): List<IdentifierRef> {
        val parts = raw.split(".")
        if (parts.size < 2) return emptyList()
        return try {
            val payload = JwsUtils.decodeBase64UrlToJson(parts[1])
            credentialSubjectsFromJwtPayload(format, payload)
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun credentialSubjectsFromJwtPayload(
        format: CredentialFormat,
        payload: JsonObject,
    ): List<IdentifierRef> {
        if (format.vcdmVersion == "2.0") {
            // vc+jwt: the VCDM 2.0 document is the payload root, there is no `vc` claim
            val fromRoot = subjectsFromCredentialSubjectClaim(payload)
            if (fromRoot.isNotEmpty()) return fromRoot
        } else {
            // jwt_vc_json / jwt_vc_json-ld: VCDM 1.1 subjects are inside the `vc` claim
            val vcClaim = payload["vc"]
            if (vcClaim is JsonObject) {
                val fromVc = subjectsFromCredentialSubjectClaim(vcClaim)
                if (fromVc.isNotEmpty()) return fromVc
            }
        }

        // Fallback: top-level `sub` JWT claim (skip blank values — the W3C VC spec
        // requires a non-empty URI; a pre-auth flow without a real user yields "")
        val sub =
            payload["sub"]?.jsonPrimitive?.contentOrNull?.takeIf { it.isNotBlank() }
                ?: return emptyList()
        return listOf(identifierRefFor(sub))
    }

    /**
     * Reads `credentialSubject` from [parent], accepting both a single [JsonObject] and a
     * [JsonArray] of objects (W3C VC Data Model allows multiple subjects).
     *
     * Blank `id` values (empty string) are skipped — the W3C VC spec requires a non-empty
     * URI for the subject identifier.
     */
    private fun subjectsFromCredentialSubjectClaim(parent: JsonObject): List<IdentifierRef> {
        val cs = parent["credentialSubject"] ?: return emptyList()
        return when (cs) {
            is JsonObject -> {
                val id =
                    cs["id"]?.jsonPrimitive?.contentOrNull?.takeIf { it.isNotBlank() }
                        ?: return emptyList()
                listOf(identifierRefFor(id))
            }

            is JsonArray -> {
                cs.mapNotNull { element ->
                    (element as? JsonObject)
                        ?.get("id")
                        ?.jsonPrimitive
                        ?.contentOrNull
                        ?.takeIf { it.isNotBlank() }
                        ?.let { identifierRefFor(it) }
                }
            }

            else -> {
                emptyList()
            }
        }
    }

    private fun identifierRefFor(value: String): IdentifierRef {
        val type = if (value.startsWith("did:")) IdentifierType.DID else IdentifierType("uri")
        return IdentifierRef(type = type, value = value)
    }
}
