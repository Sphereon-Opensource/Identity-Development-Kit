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

package com.sphereon.openid.oid4vc.common

import com.sphereon.core.compat.JsExportCompat
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlin.jvm.JvmStatic

/** How a credential in a [CredentialFormat] is secured. */
@JsExportCompat
enum class CredentialSecuring {
    /** W3C Data Integrity proof embedded in the JSON document. */
    DATA_INTEGRITY,

    /** A compact JWS (JOSE). */
    JOSE,

    /** An SD-JWT (selective disclosure JWT with disclosures). */
    SD_JWT,

    /** COSE_Sign1 (CBOR). */
    COSE,

    /** ISO 18013-5 mobile security object. */
    MSO_MDOC,

    /** JAdES JSON signature held as a file. */
    JADES,
}

/**
 * Credential Format shared across OpenID4VC protocols (OID4VP, OID4VCI).
 *
 * The identifier follows the Verifiable Credentials Data Model (VCDM) version of the credential.
 *
 * VCDM 1.1, using the OpenID4VCI 1.0 identifiers:
 * - jwt_vc_json: JWT, no JSON-LD processing (OID4VCI A.1.1)
 * - ldp_vc: Data Integrity (OID4VCI A.1.2)
 * - jwt_vc_json-ld: JWT with JSON-LD (OID4VCI A.1.3), the VCDM 1.1 JWT encoding with the `vc` claim
 *
 * VCDM 2.0, using media-type identifiers:
 * - vc: Data Integrity / embedded proof (`application/vc`)
 * - vc+jwt: W3C VC-JOSE-COSE section 3.1.1, the document is the JWS payload
 * - vc+sd-jwt: W3C VC-JOSE-COSE section 3.2.1
 * - vc+cose: W3C VC-JOSE-COSE section 3.3.1
 *
 * Not VCDM:
 * - dc+sd-jwt: IETF SD-JWT VC (`vct`). It shares only the SD-JWT mechanism with vc+sd-jwt.
 * - mso_mdoc: ISO 18013-5 mobile document format
 * - jades_vc_json: a VCDM credential sealed with a JAdES JSON signature and held as a file. This is
 *   not an OpenID4VC wire format: [isOid4vcWireFormat] is false and the OpenID4VC resolvers
 *   ([fromValueLenient], [isKnownFormat]) never return it.
 */
@JsExportCompat
@Serializable
enum class CredentialFormat(
    val value: String,
    /**
     * True when OID4VCI can issue and OID4VP can request a credential in this format. Formats a
     * wallet only receives out of band (for example by file import) are false.
     */
    val isOid4vcWireFormat: Boolean = true,
    /**
     * The VCDM version this format carries, as `"1.1"` or `"2.0"`, or null when the format is not a
     * VCDM format (dc+sd-jwt, mso_mdoc) or does not pin a version (jades_vc_json).
     */
    val vcdmVersion: String? = null,
    /** How credentials in this format are secured. */
    val securing: CredentialSecuring,
) {
    /**
     * IETF SD-JWT VC (not VCDM).
     *
     * The IETF SD-JWT VC format profiled by OpenID4VP 1.0, identified by `vct`. It is a separate
     * data model from [W3C_VC_SD_JWT] and shares only the SD-JWT mechanism.
     * Structure: issuer-signed-jwt~disclosure1~disclosure2~...~kb-jwt
     */
    @SerialName("dc+sd-jwt")
    SD_JWT_VC("dc+sd-jwt", securing = CredentialSecuring.SD_JWT),

    /**
     * VCDM 2.0 credential secured with SD-JWT (W3C VC-JOSE-COSE section 3.2.1,
     * `application/vc+sd-jwt`).
     *
     * The payload is the VCDM 2.0 document. This is not [SD_JWT_VC]: the two have different data
     * models and must never be treated as interchangeable.
     */
    @SerialName("vc+sd-jwt")
    W3C_VC_SD_JWT("vc+sd-jwt", vcdmVersion = "2.0", securing = CredentialSecuring.SD_JWT),

    /**
     * ISO mDoc (ISO 18013-5) format
     *
     * Mobile document format, typically used for mobile driving licenses.
     * Structure: Base64/Base64url encoded CBOR DeviceResponse
     */
    @SerialName("mso_mdoc")
    MSO_MDOC("mso_mdoc", securing = CredentialSecuring.MSO_MDOC),

    /**
     * VCDM 1.1 credential as a JWT without JSON-LD processing (OID4VCI A.1.1).
     *
     * Structure: header.payload.signature, with the credential in the `vc` claim.
     */
    @SerialName("jwt_vc_json")
    JWT_VC_JSON("jwt_vc_json", vcdmVersion = "1.1", securing = CredentialSecuring.JOSE),

    /**
     * VCDM 1.1 credential as a JWT with JSON-LD processing (OID4VCI A.1.3).
     *
     * The VCDM 1.1 JWT encoding: the credential is carried in the `vc` claim and the registered
     * JWT claims (`iss`, `sub`, `jti`, `nbf`, `exp`) map to the VCDM 1.1 properties. For a VCDM 2.0
     * JWT use [VC_JWT].
     */
    @SerialName("jwt_vc_json-ld")
    JWT_VC_JSON_LD("jwt_vc_json-ld", vcdmVersion = "1.1", securing = CredentialSecuring.JOSE),

    /** VCDM 1.1 credential secured with Data Integrity (OID4VCI A.1.2). For VCDM 2.0 use [VC]. */
    @SerialName("ldp_vc")
    LDP_VC("ldp_vc", vcdmVersion = "1.1", securing = CredentialSecuring.DATA_INTEGRITY),

    /** VCDM 2.0 credential secured with an embedded proof such as Data Integrity (`application/vc`). */
    @SerialName("vc")
    VC("vc", vcdmVersion = "2.0", securing = CredentialSecuring.DATA_INTEGRITY),

    /**
     * VCDM 2.0 credential secured as a JWS (W3C VC-JOSE-COSE section 3.1.1, `application/vc+jwt`).
     *
     * The VCDM 2.0 document is the JWS payload; there is no `vc` wrapper claim.
     */
    @SerialName("vc+jwt")
    VC_JWT("vc+jwt", vcdmVersion = "2.0", securing = CredentialSecuring.JOSE),

    /**
     * VCDM 2.0 credential secured with COSE (W3C VC-JOSE-COSE section 3.3.1, `application/vc+cose`).
     */
    @SerialName("vc+cose")
    VC_COSE("vc+cose", vcdmVersion = "2.0", securing = CredentialSecuring.COSE),

    /**
     * W3C VCDM credential sealed with a JAdES signature in JWS JSON general serialization with an
     * unencoded payload (`b64: false`), for example a Europass European Digital Credential file.
     *
     * Not an OpenID4VC wire format: no OID4VCI credential response or OID4VP query carries it.
     */
    @SerialName("jades_vc_json")
    JADES_VC_JSON("jades_vc_json", isOid4vcWireFormat = false, securing = CredentialSecuring.JADES),
    ;

    /**
     * Check if this format is an SD-JWT variant
     */
    val isSdJwt: Boolean
        get() = securing == CredentialSecuring.SD_JWT

    /**
     * Check if this format is a compact JWT VCDM variant (but not SD-JWT)
     */
    val isJwt: Boolean
        get() = securing == CredentialSecuring.JOSE

    /** True for all strict compact-JWS VCDM representations. */
    val isCompactJws: Boolean
        get() = securing == CredentialSecuring.JOSE

    /** True only for compact-JWS VCDM credential representations. */
    val isJwtVc: Boolean
        get() = securing == CredentialSecuring.JOSE

    /**
     * True when verifying a holder presentation in this format authenticates the holder against
     * verifier-admitted holder trust material. Only compact JWS VCDM presentations do: the
     * presentation is signed by the holder's own key, which the verifier must have admitted.
     * SD-JWT binds the holder through the credential's `cnf` key, mdoc through the device key in the
     * issuer-signed MSO, and Data Integrity presentations through their own verification
     * method, so none of those read holder trust material.
     */
    val usesTrustedHolderAuthentication: Boolean
        get() = isCompactJws

    /**
     * Check if this format is mDoc
     */
    val isMdoc: Boolean
        get() = this == MSO_MDOC

    /** True for the Data Integrity formats: [LDP_VC] (VCDM 1.1) and [VC] (VCDM 2.0). */
    val isDataIntegrity: Boolean
        get() = securing == CredentialSecuring.DATA_INTEGRITY

    /** True when this format is bound to a VCDM version, see [vcdmVersion]. */
    val isVcdm: Boolean
        get() = vcdmVersion != null

    /**
     * True when a credential of VCDM [version] ("1.1" or "2.0") may be carried in this format.
     * Formats that do not pin a version (dc+sd-jwt, mso_mdoc, jades_vc_json) accept any version
     * here, because the question is only about a VCDM version/identifier mismatch. A VCDM 2.0
     * document is never compatible with `ldp_vc`, and a VCDM 1.1 document never with `vc`.
     */
    fun isCompatibleWithVcdmVersion(version: String): Boolean = vcdmVersion == null || vcdmVersion == version

    companion object {
        /**
         * Parse credential format from string value, including formats that are not OpenID4VC wire
         * formats. Use [fromValueLenient] when the value came off an OpenID4VC exchange.
         *
         * @param value String value of credential format
         * @return CredentialFormat enum value, or null if not recognized
         */
        @JvmStatic
        fun fromValue(value: String): CredentialFormat? = entries.find { it.value == value }

        private const val MEDIA_TYPE_PREFIX = "application/"

        /** Formats that are also identified by their `application/<identifier>` media type. */
        private val MEDIA_TYPE_FORMATS = setOf(VC, VC_JWT, W3C_VC_SD_JWT, VC_COSE, SD_JWT_VC)

        /**
         * Parse a credential format from a wire identifier or its media type.
         *
         * Only exact identifiers are accepted, plus the `application/<identifier>` media type for
         * the media-type formats (`vc`, `vc+jwt`, `vc+sd-jwt`, `vc+cose`, `dc+sd-jwt`); media types
         * compare case-insensitively. `dc+sd-jwt` and `vc+sd-jwt` have different credential data
         * models and never collapse into one another. Unknown strings are not guessed. Only
         * OpenID4VC wire formats are returned; see [isOid4vcWireFormat].
         *
         * @param value String value that may contain format identifier
         * @return CredentialFormat enum value, or null if not recognized
         */
        @JvmStatic
        fun fromValueLenient(value: String): CredentialFormat? {
            fromValue(value)?.let { return it.takeIf { format -> format.isOid4vcWireFormat } }

            val lowerValue = value.lowercase()
            if (!lowerValue.startsWith(MEDIA_TYPE_PREFIX)) return null
            val identifier = lowerValue.removePrefix(MEDIA_TYPE_PREFIX)
            return MEDIA_TYPE_FORMATS.firstOrNull { it.value == identifier }
        }

        /**
         * Check if a format string matches any known credential format
         *
         * @param format The format string to check
         * @return True if the format is recognized
         */
        @JvmStatic
        fun isKnownFormat(format: String): Boolean = fromValueLenient(format) != null
    }
}

/**
 * Extension function to check if a format string matches a CredentialFormat
 */
fun String.matchesCredentialFormat(format: CredentialFormat): Boolean {
    val detected = CredentialFormat.fromValueLenient(this)
    return detected == format
}
