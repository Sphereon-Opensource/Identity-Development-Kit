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

package com.sphereon.trust.etsi.lote.model

import com.sphereon.core.compat.JsExportCompat
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Top-level process status values defined in ETSI TS 119 605 V1.1.1 clause 4.1.1.
 */
@JsExportCompat
@Serializable
enum class LoTEProcessStatus {
    PROCESS_PASSED,
    PROCESS_FAILED,
}

/**
 * Scope confirmation result values defined in ETSI TS 119 605 V1.1.1 clause 4.6.3.
 */
@JsExportCompat
@Serializable
enum class LoTEScopeResult {
    CONFIRMED_IN_SCOPE,
    CONFIRMED_NOT_IN_SCOPE,
    INDETERMINATE,
}

/**
 * Normative sub-status values defined in ETSI TS 119 605 V1.1.1 clause 4.1.3,
 * Annex B.1, and referenced ETSI EN 319 102-1 clause 5.1.3 sub-indications.
 */
@JsExportCompat
@Serializable
enum class LoTEProcessSubStatus {
    // ETSI TS 119 605 clause 4.1.3 (23 sub-statuses)
    LOTE_SIGNER_NOT_AUTHENTICATED,
    LOTE_EXPIRED,
    LOTE_NOT_YET_VALID,
    LOLOTE_SIGNER_NOT_AUTHENTICATED,
    LOLOTE_EXPIRED,
    LOLOTE_NOT_YET_VALID,
    NO_LOTE_POINTER_FOUND,
    LOTE_POINTER_DUPLICATION,
    NO_MATCHING_TE_SERVICE,
    NO_REQUIRED_DATE_TIME_PROVIDED,
    NO_REQUIRED_TARGET_STATUSES_PROVIDED,
    STATUS_NOT_APPLICABLE,
    STATUS_CONFLICT,
    WARNING_STATUS_CONFLICT,
    WARNING_TE_SERVICE_DUPLICATION,
    INFO_TE_SERVICE_DUPLICATION,
    SDI_CONSTRAINT_FAILURE,
    CRITICAL_EXTENSION_FAILURE,
    LOTE_TYPE_FAILURE,
    LOTE_SCHEME_TERRITORY_FAILURE,
    LOTE_MIMETYPE_FAILURE,
    TARGET_STI_NOT_SUPPORTED,
    TARGET_STATUSES_NOT_SUPPORTED,

    // ETSI TS 119 605 Annex B.1
    NO_REQUIRED_POE_SET_OR_CERT_VD_PROVIDED,
    CERT_CHAIN_NOT_VALID_AT_DATE_TIME,

    // Referenced ETSI EN 319 102-1 clause 5.1.3 sub-indications
    FORMAT_FAILURE,
    HASH_FAILURE,
    SIG_CRYPTO_FAILURE,
    REVOKED,
    EXPIRED,
    NOT_YET_VALID,
    SIG_CONSTRAINTS_FAILURE,
    CHAIN_CONSTRAINTS_FAILURE,
    CERTIFICATE_CHAIN_GENERAL_FAILURE,
    CRYPTO_CONSTRAINTS_FAILURE,
    POLICY_PROCESSING_ERROR,
    SIGNATURE_POLICY_NOT_AVAILABLE,
    TIMESTAMP_ORDER_FAILURE,
    NO_SIGNING_CERTIFICATE_FOUND,
    NO_CERTIFICATE_CHAIN_FOUND,
    REVOKED_NO_POE,
    REVOKED_CA_NO_POE,
    OUT_OF_BOUNDS_NO_POE,
    OUT_OF_BOUNDS_NOT_REVOKED,
    NO_POE,
    TRY_LATER,
    SIGNED_DATA_NOT_FOUND,
    ;

    /**
     * Maps LoTE authentication sub-statuses to their LoLoTE equivalents per
     * ETSI TS 119 605 clause 4.6.4 PRO-4.6.4-04.
     */
    fun toLoLoTESubStatus(): LoTEProcessSubStatus =
        when (this) {
            LOTE_SIGNER_NOT_AUTHENTICATED -> LOLOTE_SIGNER_NOT_AUTHENTICATED
            LOTE_EXPIRED -> LOLOTE_EXPIRED
            LOTE_NOT_YET_VALID -> LOLOTE_NOT_YET_VALID
            else -> this
        }

    /**
     * True for non-failure warning/informational sub-statuses that may accompany
     * a [LoTEProcessStatus.PROCESS_PASSED] outcome (clause 4.5.4).
     */
    fun isWarningOrInfo(): Boolean =
        this == WARNING_STATUS_CONFLICT ||
            this == WARNING_TE_SERVICE_DUPLICATION ||
            this == INFO_TE_SERVICE_DUPLICATION
}

/**
 * Certificate field family referenced by a [SdiMatchingRule] (ETSI TS 119 605 clause 4.1.2).
 */
@JsExportCompat
@Serializable
enum class SdiCertificateFieldKind {
    SUBJECT_RDN,
    ISSUER_RDN,
    SUBJECT_ALT_NAME,
    EXTENSION,
}

/**
 * LoTE component compared against a certificate attribute in [SdiMatchingRule].
 */
@JsExportCompat
@Serializable
enum class LoTEEntityComponent {
    TE_NAME,
    TE_TRADE_NAME,
    SERVICE_NAME,
    SCHEME_OPERATOR_NAME,
    SCHEME_TERRITORY,
}

/**
 * Normative Service Digital Identity (SDI) matching constraint per ETSI TS 119 605 clause 4.1.2.
 *
 * Distinguished Name attribute values extracted from X.509 certificates are converted
 * to string representation using IETF RFC 4514 and compared using exact case matching by default.
 */
@JsExportCompat
@Serializable
data class SdiMatchingRule(
    val certificateFieldKind: SdiCertificateFieldKind = SdiCertificateFieldKind.SUBJECT_RDN,
    /** RFC 4514 attribute name (e.g. `organizationName`, `organizationIdentifier`) or dotted OID (`2.5.4.10`, `2.5.4.97`). */
    val attributeNameOrOid: String,
    val loteComponent: LoTEEntityComponent,
    val requirePresentInCertificate: Boolean = true,
    val exactCaseMatch: Boolean = true,
)

/**
 * Per-ServiceTypeIdentifier status coherence setting (ETSI TS 119 605 clause 4.1.2 `StatusCoherenceOnSti`).
 */
@JsExportCompat
@Serializable
data class StatusCoherenceRule(
    val serviceTypeIdentifier: String,
    val coherent: Boolean = true,
)

/**
 * The eleven LoTE profile constraints defined in ETSI TS 119 605 V1.1.1 clause 4.1.2.
 */
@JsExportCompat
@Serializable
data class LoTEProfileConstraints(
    /** Expected `ListAndSchemeInformation.LoTEType` URI (M). */
    val loTEType: String,
    /** Expected `ListAndSchemeInformation.SchemeTerritory` two-letter territory code (M). */
    val schemeTerritory: String,
    /** Trusted LoTE signing certificates (Base64 DER X.509) (M). */
    val loTESigningCertificates: List<String> = emptyList(),
    /** Expected MIME type of the LoTE representation, e.g. `application/jose` or `application/xml` (M). */
    val loTEMimeType: String = LoTEMimeType.JOSE,
    /** HTTP(S) URI where the LoTE is published (M). */
    val loTELocation: String = "",
    /** Whether the pivot mechanism is supported for signer/location rollover (O, default false). */
    val pivotEnabled: Boolean = false,
    /** Supported `ServiceTypeIdentifier` URIs (O). */
    val supportedSti: List<String> = emptyList(),
    /** Supported `ServiceStatus` URIs; empty indicates implicit status determination (O). */
    val supportedStatuses: List<String> = emptyList(),
    /** Per-STI status coherence overrides (M; defaults to [defaultStatusCoherence] = true). */
    val statusCoherenceOnSti: List<StatusCoherenceRule> = emptyList(),
    /** Default status coherence when an STI is not explicitly listed in [statusCoherenceOnSti] (clause 4.1.2 default: TRUE). */
    val defaultStatusCoherence: Boolean = true,
    /** Matching rules between SDI X.509 certificate attributes and LoTE entity/service fields (O). */
    val sdiMatching: List<SdiMatchingRule> = emptyList(),
    /** Whether `StatusStartingTime` is required to be present on services (M). */
    val statusStartingTimePresent: Boolean = false,
) {
    /**
     * Resolves `StatusCoherenceOnSti` for a given [serviceTypeIdentifier], defaulting to [defaultStatusCoherence] (`true`).
     */
    fun isStatusCoherentFor(serviceTypeIdentifier: String?): Boolean {
        if (serviceTypeIdentifier == null) return defaultStatusCoherence
        return statusCoherenceOnSti.firstOrNull { it.serviceTypeIdentifier == serviceTypeIdentifier }?.coherent
            ?: defaultStatusCoherence
    }
}

/**
 * Standard LoTE MIME types referenced in ETSI TS 119 605 clause 4.1.2 and Annex C.
 */
object LoTEMimeType {
    const val JOSE = "application/jose"
    const val JSON = "application/json"
    const val XML = "application/xml"
}

/**
 * Output values for ETSI TS 119 605 Annex C.1 (EU List of PID Providers).
 */
@JsExportCompat
@Serializable
enum class PidProviderResult {
    @SerialName("PID_Provider")
    PID_PROVIDER,

    @SerialName("Not_PID_Provider")
    NOT_PID_PROVIDER,

    @SerialName("Indeterminate")
    INDETERMINATE,
}

/**
 * Output values for ETSI TS 119 605 Annex C.2 (EU List of Wallet Providers).
 */
@JsExportCompat
@Serializable
enum class WalletProviderResult {
    @SerialName("Wallet_Provider")
    WALLET_PROVIDER,

    @SerialName("Not_Wallet_Provider")
    NOT_WALLET_PROVIDER,

    @SerialName("Indeterminate")
    INDETERMINATE,
}

/**
 * Output values for ETSI TS 119 605 Annex C.3 (EU List of Providers of WRPRCs).
 */
@JsExportCompat
@Serializable
enum class WrprcProviderResult {
    @SerialName("WRPRC_Provider")
    WRPRC_PROVIDER,

    @SerialName("Not_WRPRC_Provider")
    NOT_WRPRC_PROVIDER,

    @SerialName("Indeterminate")
    INDETERMINATE,
}

/**
 * Output values for ETSI TS 119 605 Annex C.4 (EU List of Providers of WRPACs).
 */
@JsExportCompat
@Serializable
enum class WrpacProviderResult {
    @SerialName("WRPAC_Provider")
    WRPAC_PROVIDER,

    @SerialName("Not_WRPAC_Provider")
    NOT_WRPAC_PROVIDER,

    @SerialName("Indeterminate")
    INDETERMINATE,
}

/**
 * Normative EUDI Wallet LoTE profile constraint presets per ETSI TS 119 605 V1.1.1 Annex C.1–C.4
 * plus the EU Pub-EAA Providers profile.
 */
object EudiWalletLoTEProfileConstraints {
    const val EU_SCHEME_TERRITORY = "EU"

    /**
     * Normative Annex C.1–C.4 `SdiMatching` rules:
     * - `organizationName` (OID `2.5.4.10`) in Subject DN matches at least one `TEName` value (RFC 4514 exact case).
     * - `organizationIdentifier` (OID `2.5.4.97`) in Subject DN matches at least one `TETradeName` value (RFC 4514 exact case).
     */
    val EUDI_ANNEX_C_SDI_MATCHING: List<SdiMatchingRule> =
        listOf(
            SdiMatchingRule(
                certificateFieldKind = SdiCertificateFieldKind.SUBJECT_RDN,
                attributeNameOrOid = "organizationName",
                loteComponent = LoTEEntityComponent.TE_NAME,
                requirePresentInCertificate = true,
                exactCaseMatch = true,
            ),
            SdiMatchingRule(
                certificateFieldKind = SdiCertificateFieldKind.SUBJECT_RDN,
                attributeNameOrOid = "organizationIdentifier",
                loteComponent = LoTEEntityComponent.TE_TRADE_NAME,
                requirePresentInCertificate = true,
                exactCaseMatch = true,
            ),
        )

    /** ETSI TS 119 605 Annex C.1 — EU List of PID Providers. */
    fun pidProviders(
        loTELocation: String = "",
        loTESigningCertificates: List<String> = emptyList(),
        schemeTerritory: String = EU_SCHEME_TERRITORY,
    ): LoTEProfileConstraints =
        LoTEProfileConstraints(
            loTEType = LoTEType.EU_PID_PROVIDERS,
            schemeTerritory = schemeTerritory,
            loTESigningCertificates = loTESigningCertificates,
            loTEMimeType = LoTEMimeType.JOSE,
            loTELocation = loTELocation,
            pivotEnabled = false,
            supportedSti = listOf(LoTEServiceType.PID_ISSUANCE, LoTEServiceType.PID_REVOCATION),
            supportedStatuses = emptyList(),
            statusCoherenceOnSti =
                listOf(
                    StatusCoherenceRule(LoTEServiceType.PID_ISSUANCE, coherent = true),
                    StatusCoherenceRule(LoTEServiceType.PID_REVOCATION, coherent = true),
                ),
            defaultStatusCoherence = true,
            sdiMatching = EUDI_ANNEX_C_SDI_MATCHING,
            statusStartingTimePresent = false,
        )

    /** ETSI TS 119 605 Annex C.2 — EU List of Wallet Providers. */
    fun walletProviders(
        loTELocation: String = "",
        loTESigningCertificates: List<String> = emptyList(),
        schemeTerritory: String = EU_SCHEME_TERRITORY,
    ): LoTEProfileConstraints =
        LoTEProfileConstraints(
            loTEType = LoTEType.EU_WALLET_PROVIDERS,
            schemeTerritory = schemeTerritory,
            loTESigningCertificates = loTESigningCertificates,
            loTEMimeType = LoTEMimeType.JOSE,
            loTELocation = loTELocation,
            pivotEnabled = false,
            supportedSti = listOf(LoTEServiceType.WALLET_ISSUANCE, LoTEServiceType.WALLET_REVOCATION),
            supportedStatuses = emptyList(),
            statusCoherenceOnSti =
                listOf(
                    StatusCoherenceRule(LoTEServiceType.WALLET_ISSUANCE, coherent = true),
                    StatusCoherenceRule(LoTEServiceType.WALLET_REVOCATION, coherent = true),
                ),
            defaultStatusCoherence = true,
            sdiMatching = EUDI_ANNEX_C_SDI_MATCHING,
            statusStartingTimePresent = false,
        )

    /** ETSI TS 119 605 Annex C.3 — EU List of Providers of WRPRCs. */
    fun wrprcProviders(
        loTELocation: String = "",
        loTESigningCertificates: List<String> = emptyList(),
        schemeTerritory: String = EU_SCHEME_TERRITORY,
    ): LoTEProfileConstraints =
        LoTEProfileConstraints(
            loTEType = LoTEType.EU_WRPRC_PROVIDERS,
            schemeTerritory = schemeTerritory,
            loTESigningCertificates = loTESigningCertificates,
            loTEMimeType = LoTEMimeType.JOSE,
            loTELocation = loTELocation,
            pivotEnabled = false,
            supportedSti = listOf(LoTEServiceType.WRPRC_ISSUANCE, LoTEServiceType.WRPRC_REVOCATION),
            supportedStatuses = emptyList(),
            statusCoherenceOnSti =
                listOf(
                    StatusCoherenceRule(LoTEServiceType.WRPRC_ISSUANCE, coherent = true),
                    StatusCoherenceRule(LoTEServiceType.WRPRC_REVOCATION, coherent = true),
                ),
            defaultStatusCoherence = true,
            sdiMatching = EUDI_ANNEX_C_SDI_MATCHING,
            statusStartingTimePresent = false,
        )

    /** ETSI TS 119 605 Annex C.4 — EU List of Providers of WRPACs. */
    fun wrpacProviders(
        loTELocation: String = "",
        loTESigningCertificates: List<String> = emptyList(),
        schemeTerritory: String = EU_SCHEME_TERRITORY,
    ): LoTEProfileConstraints =
        LoTEProfileConstraints(
            loTEType = LoTEType.EU_WRPAC_PROVIDERS,
            schemeTerritory = schemeTerritory,
            loTESigningCertificates = loTESigningCertificates,
            loTEMimeType = LoTEMimeType.JOSE,
            loTELocation = loTELocation,
            pivotEnabled = false,
            supportedSti = listOf(LoTEServiceType.WRPAC_ISSUANCE, LoTEServiceType.WRPAC_REVOCATION),
            supportedStatuses = emptyList(),
            statusCoherenceOnSti =
                listOf(
                    StatusCoherenceRule(LoTEServiceType.WRPAC_ISSUANCE, coherent = true),
                    StatusCoherenceRule(LoTEServiceType.WRPAC_REVOCATION, coherent = true),
                ),
            defaultStatusCoherence = true,
            sdiMatching = EUDI_ANNEX_C_SDI_MATCHING,
            statusStartingTimePresent = false,
        )

    /** EU List of Pub-EAA Providers (explicit status determination with `notified`/`withdrawn`). */
    fun pubEaaProviders(
        loTELocation: String = "",
        loTESigningCertificates: List<String> = emptyList(),
        schemeTerritory: String = EU_SCHEME_TERRITORY,
    ): LoTEProfileConstraints =
        LoTEProfileConstraints(
            loTEType = LoTEType.EU_PUB_EAA_PROVIDERS,
            schemeTerritory = schemeTerritory,
            loTESigningCertificates = loTESigningCertificates,
            loTEMimeType = LoTEMimeType.JOSE,
            loTELocation = loTELocation,
            pivotEnabled = false,
            supportedSti = listOf(LoTEServiceType.PUB_EAA_ISSUANCE, LoTEServiceType.PUB_EAA_REVOCATION),
            supportedStatuses = listOf(LoTEServiceStatus.NOTIFIED, LoTEServiceStatus.WITHDRAWN),
            statusCoherenceOnSti =
                listOf(
                    StatusCoherenceRule(LoTEServiceType.PUB_EAA_ISSUANCE, coherent = true),
                    StatusCoherenceRule(LoTEServiceType.PUB_EAA_REVOCATION, coherent = true),
                ),
            defaultStatusCoherence = true,
            sdiMatching = EUDI_ANNEX_C_SDI_MATCHING,
            statusStartingTimePresent = true,
        )
}
