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

package com.sphereon.openid.oid4vci.common

import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialIssuerMetadata
import com.sphereon.trust.eudi.wrp.WrpAccessCertificate
import com.sphereon.trust.eudi.wrp.WrpCredential
import com.sphereon.trust.eudi.wrp.WrpCredentialFormats
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificate
import com.sphereon.trust.eudi.wrp.WrpUris
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.put

/** Top-level issuer metadata parameter carrying registrar data and the registration certificate (TS 119 472-3 clause 4.2.3). */
const val ISSUER_INFO_PARAMETER = "issuer_info"

/**
 * One element of `issuer_info`, which has the structure of the OpenID4VP `verifier_info` parameter
 * (ETSI TS 119 472-3 ISS-MDATA-REG_CERT-4.2.3-03): a `format` and its `data`.
 */
@Serializable
data class Oid4vciIssuerInfoElement(
    val format: String,
    val data: JsonElement,
) {
    /** The string `data` member, or null when it is an object. */
    val dataString: String? get() = (data as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull

    fun toJson(): JsonObject =
        buildJsonObject {
            put("format", format)
            put("data", data)
        }
}

/**
 * The `issuer_info` element for a registration certificate (ISS-MDATA-REG_CERT-4.2.3-05/06): `format` is
 * `registration_cert`; [data] is the registration certificate itself, a compact `rc-wrp+jwt`, or the base64url of a
 * CWT.
 */
fun registrationCertificateIssuerInfo(data: String): Oid4vciIssuerInfoElement =
    Oid4vciIssuerInfoElement(format = WrpUris.INFO_FORMAT_REGISTRATION_CERT, data = JsonPrimitive(data))

/** The `issuer_info` elements of this metadata; malformed elements are skipped. */
val CredentialIssuerMetadata.issuerInfo: List<Oid4vciIssuerInfoElement>
    get() =
        (additionalMetadata[ISSUER_INFO_PARAMETER] as? JsonArray)
            .orEmpty()
            .mapNotNull { element ->
                val obj = element as? JsonObject ?: return@mapNotNull null
                val format = (obj["format"] as? JsonPrimitive)?.contentOrNull ?: return@mapNotNull null
                val data = obj["data"] ?: return@mapNotNull null
                Oid4vciIssuerInfoElement(format = format, data = data)
            }

/** The `data` members of the `registration_cert` elements of `issuer_info`. */
val CredentialIssuerMetadata.issuerInfoRegistrationCertificates: List<String>
    get() = issuerInfo.filter { it.format == WrpUris.INFO_FORMAT_REGISTRATION_CERT }.mapNotNull { it.dataString }

/** This metadata with [elements] as its `issuer_info` (replacing any present). */
fun CredentialIssuerMetadata.withIssuerInfo(elements: List<Oid4vciIssuerInfoElement>): CredentialIssuerMetadata =
    if (elements.isEmpty()) {
        copy(additionalMetadata = additionalMetadata - ISSUER_INFO_PARAMETER)
    } else {
        copy(additionalMetadata = additionalMetadata + (ISSUER_INFO_PARAMETER to JsonArray(elements.map { it.toJson() })))
    }

/**
 * Whether a `provides_attestations` entry (ETSI TS 119 475 Table 10) lists the credential type of [configuration]:
 * the format matches (with `vc+sd-jwt` an alias of `dc+sd-jwt`), and for SD-JWT VC the `vct` is among the entry's
 * `vct_values` (an entry without `vct_values` lists every type of the format), for mdoc the `doctype` equals the
 * entry's `doctype_value`.
 */
fun WrpCredential.providesAttestation(configuration: CredentialConfigurationSupported): Boolean {
    if (WrpCredentialFormats.canonical(format) != WrpCredentialFormats.canonical(configuration.format)) return false
    val vctValues = meta?.vctValues.orEmpty()
    val doctype = meta?.doctypeValue
    return when {
        configuration.doctype != null || doctype != null -> doctype == null || doctype == configuration.doctype
        else -> vctValues.isEmpty() || (configuration.vct != null && configuration.vct in vctValues)
    }
}

/** Whether any of [providesAttestations] lists the credential type of [configuration]. */
fun providesAttestationsCover(
    providesAttestations: List<WrpCredential>?,
    configuration: CredentialConfigurationSupported,
): Boolean = providesAttestations.orEmpty().any { it.providesAttestation(configuration) }

/**
 * Result of [checkIssuerRegistrationCertificate].
 *
 * @property subjectMatches the registration certificate names the access certificate subject; null when no access
 *   certificate was given.
 * @property uncoveredConfigurationIds credential configurations whose type is not in `provides_attestations`.
 */
@Serializable
data class Oid4vciIssuerRegistrationCheck(
    val subjectMatches: Boolean?,
    val uncoveredConfigurationIds: List<String>,
) {
    val passed: Boolean get() = subjectMatches != false && uncoveredConfigurationIds.isEmpty()
}

/**
 * Checks an issuer's registration certificate against its metadata (ARF / plan: issuance step 7): the certificate
 * `sub` (or the intermediary `act.sub` / `intermediary.sub`) equals the access certificate identifier
 * (TS 119 475 GEN-5.2.4-02), and every offered configuration is within `provides_attestations`.
 *
 * Signature, `typ`, `policy_id`, validity, status and signer trust are the registration certificate verifier's job.
 */
fun checkIssuerRegistrationCertificate(
    registrationCertificate: WrpRegistrationCertificate,
    accessCertificate: WrpAccessCertificate?,
    offered: Map<String, CredentialConfigurationSupported>,
): Oid4vciIssuerRegistrationCheck {
    val subjectMatches =
        accessCertificate?.let { access ->
            val identifier = access.identifier?.raw
            identifier != null &&
                (
                    registrationCertificate.sub == identifier ||
                        registrationCertificate.intermediary?.sub == identifier ||
                        registrationCertificate.act?.sub == identifier
                )
        }
    val uncovered =
        offered
            .filterValues { !providesAttestationsCover(registrationCertificate.providesAttestations, it) }
            .keys
            .toList()
    return Oid4vciIssuerRegistrationCheck(subjectMatches = subjectMatches, uncoveredConfigurationIds = uncovered)
}
