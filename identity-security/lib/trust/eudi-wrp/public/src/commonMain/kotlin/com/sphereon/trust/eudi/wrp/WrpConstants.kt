/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp

/**
 * Object identifiers used by wallet-relying party access certificates (WRPAC, ETSI TS 119 411-8) and
 * registration certificates (WRPRC, ETSI TS 119 475).
 */
object WrpOids {
    /** `id-etsi-eudiwrp-policy-identifiers` arc, ETSI TS 119 411-8 clause 5.3. */
    const val ACCESS_CERTIFICATE_POLICY_ARC = "0.4.0.194118.1"

    /** NCP-n-eudiwrp: normalized policy, natural person (TS 119 411-8 clause 5.3 item 1). */
    const val POLICY_NCP_N = "0.4.0.194118.1.1"

    /** NCP-l-eudiwrp: normalized policy, legal person (TS 119 411-8 clause 5.3 item 2). */
    const val POLICY_NCP_L = "0.4.0.194118.1.2"

    /** QCP-n-eudiwrp: qualified policy, natural person (TS 119 411-8 clause 5.3 item 3). */
    const val POLICY_QCP_N = "0.4.0.194118.1.3"

    /** QCP-l-eudiwrp: qualified policy, legal person (TS 119 411-8 clause 5.3 item 4). */
    const val POLICY_QCP_L = "0.4.0.194118.1.4"

    /** The four access certificate policies of TS 119 411-8 GEN-6.6.1-03. */
    val ACCESS_CERTIFICATE_POLICIES: List<String> = listOf(POLICY_NCP_N, POLICY_NCP_L, POLICY_QCP_N, POLICY_QCP_L)

    /** Policies that make an access certificate qualified (QCP-n, QCP-l). */
    val QUALIFIED_ACCESS_CERTIFICATE_POLICIES: List<String> = listOf(POLICY_QCP_N, POLICY_QCP_L)

    /** WRPRC certificate policy, ETSI TS 119 475 OVR-6.1.3-01. Carried in the `policy_id` claim. */
    const val REGISTRATION_CERTIFICATE_POLICY = "0.4.0.19475.3.1"

    /** `id-etsi-wrpa-entitlement` arc, ETSI TS 119 475 clause A.1. */
    const val ENTITLEMENT_ARC = "0.4.0.19475.1"

    /** X.520 `organizationIdentifier` attribute (EN 319 412-1 clause 5.1.4). */
    const val ORGANIZATION_IDENTIFIER = "2.5.4.97"

    /** X.520 `serialNumber` attribute (EN 319 412-1 clause 5.1.3). */
    const val SERIAL_NUMBER = "2.5.4.5"

    /** X.520 `telephoneNumber`, used as the otherName type id for SAN phone contacts (TS 119 411-8 GEN-6.6.1-07). */
    const val TELEPHONE_NUMBER = "2.5.4.20"

    const val COMMON_NAME = "2.5.4.3"
    const val SURNAME = "2.5.4.4"
    const val COUNTRY_NAME = "2.5.4.6"
    const val ORGANIZATION_NAME = "2.5.4.10"
    const val ORGANIZATIONAL_UNIT_NAME = "2.5.4.11"
    const val GIVEN_NAME = "2.5.4.42"

    /** RFC 5280 extensions. */
    const val EXT_KEY_USAGE = "2.5.29.15"
    const val EXT_SUBJECT_ALT_NAME = "2.5.29.17"
    const val EXT_BASIC_CONSTRAINTS = "2.5.29.19"
    const val EXT_CERTIFICATE_POLICIES = "2.5.29.32"

    /** RFC 5280 `id-qt-cps` policy qualifier. */
    const val QUALIFIER_CPS = "1.3.6.1.5.5.7.2.1"
}

/** Token types, format names and labels of the registration certificate and its carriage in protocols. */
object WrpUris {
    /** JWT `typ` of a registration certificate, ETSI TS 119 475 Table 5. */
    const val TYP_JWT = "rc-wrp+jwt"

    /** CWT `typ` of a registration certificate, ETSI TS 119 475 Table 6. */
    const val TYP_CWT = "rc-wrp+cwt"

    /**
     * `format` of a `verifier_info` (OpenID4VP) or `issuer_info` (OpenID4VCI) element carrying a registration
     * certificate (TS 119 472-2 OIDFVP-HAIP-COMMON-REQ-RO-15, TS 119 472-3 ISS-MDATA-REG_CERT-4.2.3-05).
     */
    const val INFO_FORMAT_REGISTRATION_CERT = "registration_cert"

    /** ISO/IEC 18013-5 `ItemsRequest.requestInfo` label carrying the registration certificate (TS 119 472-2 ISO/IEC 18013-REQ-06..08). */
    const val MDOC_REQUEST_INFO_EU_WRPRC = "euWrprc"

    /** Prefix of the entitlement URIs, ETSI TS 119 475 clause A.2. */
    const val ENTITLEMENT_PREFIX = "https://uri.etsi.org/19475/Entitlement/"

    /** Prefix of the service provider sub-entitlement URIs, ETSI TS 119 475 clause A.3. */
    const val SUB_ENTITLEMENT_PREFIX = "https://uri.etsi.org/19475/SubEntitlement/"

    /** Prefix of the payment service provider sub-entitlements, ETSI TS 119 475 clause A.3.1. */
    const val PSP_SUB_ENTITLEMENT_PREFIX = "https://uri.etsi.org/19475/SubEntitlement/psp/"
}

/** Entitlement URIs, ETSI TS 119 475 clause A.2. */
object WrpEntitlements {
    const val SERVICE_PROVIDER = "https://uri.etsi.org/19475/Entitlement/Service_Provider"
    const val QEAA_PROVIDER = "https://uri.etsi.org/19475/Entitlement/QEAA_Provider"
    const val NON_Q_EAA_PROVIDER = "https://uri.etsi.org/19475/Entitlement/Non_Q_EAA_Provider"
    const val PUB_EAA_PROVIDER = "https://uri.etsi.org/19475/Entitlement/PUB_EAA_Provider"
    const val PID_PROVIDER = "https://uri.etsi.org/19475/Entitlement/PID_Provider"
    const val QCERT_FOR_ESEAL_PROVIDER = "https://uri.etsi.org/19475/Entitlement/QCert_for_ESeal_Provider"
    const val QCERT_FOR_ESIG_PROVIDER = "https://uri.etsi.org/19475/Entitlement/QCert_for_ESig_Provider"
    const val RQSEALCDS_PROVIDER = "https://uri.etsi.org/19475/Entitlement/rQSealCDs_Provider"
    const val RQSIGCDS_PROVIDER = "https://uri.etsi.org/19475/Entitlement/rQSigCDs_Provider"
    const val ESIG_ESEAL_CREATION_PROVIDER = "https://uri.etsi.org/19475/Entitlement/ESig_ESeal_Creation_Provider"

    /** Payment service provider sub-entitlements, ETSI TS 119 475 clause A.3.1. */
    const val PSP_ACCOUNT_SERVICING = "https://uri.etsi.org/19475/SubEntitlement/psp/psp-as"
    const val PSP_PAYMENT_INITIATION = "https://uri.etsi.org/19475/SubEntitlement/psp/psp-pi"
    const val PSP_ACCOUNT_INFORMATION = "https://uri.etsi.org/19475/SubEntitlement/psp/psp-ai"
    const val PSP_CARD_ISSUING = "https://uri.etsi.org/19475/SubEntitlement/psp/psp-ic"
    const val PSP_UNSPECIFIED = "https://uri.etsi.org/19475/SubEntitlement/psp/unspecified"

    /** All entitlements of clause A.2. */
    val ENTITLEMENTS: List<String> =
        listOf(
            SERVICE_PROVIDER,
            QEAA_PROVIDER,
            NON_Q_EAA_PROVIDER,
            PUB_EAA_PROVIDER,
            PID_PROVIDER,
            QCERT_FOR_ESEAL_PROVIDER,
            QCERT_FOR_ESIG_PROVIDER,
            RQSEALCDS_PROVIDER,
            RQSIGCDS_PROVIDER,
            ESIG_ESEAL_CREATION_PROVIDER,
        )

    /** All sub-entitlements of clause A.3.1. */
    val PSP_SUB_ENTITLEMENTS: List<String> =
        listOf(PSP_ACCOUNT_SERVICING, PSP_PAYMENT_INITIATION, PSP_ACCOUNT_INFORMATION, PSP_CARD_ISSUING, PSP_UNSPECIFIED)

    /** Entitlements that make a WRP an attestation provider (TS 119 475 GEN-5.2.4-05). */
    val ATTESTATION_PROVIDER_ENTITLEMENTS: List<String> = listOf(PID_PROVIDER, QEAA_PROVIDER, NON_Q_EAA_PROVIDER, PUB_EAA_PROVIDER)
}

/**
 * Semantic identifier type prefixes of `organizationIdentifier` (EN 319 412-1 clause 5.1.4, TS 119 475 Table 2) and
 * of a natural person `serialNumber` (EN 319 412-1 clause 5.1.3, TS 119 475 Table 4).
 */
object WrpIdentifierTypes {
    const val EORI = "EOR"
    const val LEI = "LEI"
    const val NATIONAL_TRADE_REGISTER = "NTR"
    const val VAT = "VAT"
    const val EXCISE = "EXC"
    const val PSD = "PSD"

    /** Natural person prefixes of EN 319 412-1 NAT-5.1.3-03. */
    const val PASSPORT = "PAS"
    const val IDENTITY_CARD = "IDC"
    const val PERSONAL_NUMBER = "PNO"
    const val TAX = "TAX"
    const val TIN = "TIN"

    /** Legal person prefixes accepted for an access certificate `organizationIdentifier` (TS 119 475 Table 2, EN 319 412-1). */
    val LEGAL_PERSON_PREFIXES: List<String> = listOf(EORI, LEI, NATIONAL_TRADE_REGISTER, VAT, EXCISE, PSD)

    /** Natural person prefixes of EN 319 412-1 NAT-5.1.3-03 plus TS 119 475 Table 4. */
    val NATURAL_PERSON_PREFIXES: List<String> = listOf(PASSPORT, IDENTITY_CARD, PERSONAL_NUMBER, TAX, TIN)

    /** TS 119 475 Annex B.2.5 identifier type URIs mapped to their semantic identifier prefix (Table 2 and 4). */
    val TYPE_URI_TO_PREFIX: Map<String, String> =
        mapOf(
            "http://data.europa.eu/eudi/id/EORI-No" to EORI,
            "http://data.europa.eu/eudi/id/LEI" to LEI,
            "http://data.europa.eu/eudi/id/EUID" to NATIONAL_TRADE_REGISTER,
            "http://data.europa.eu/eudi/id/VATIN" to VAT,
            "http://data.europa.eu/eudi/id/TIN" to VAT,
            "http://data.europa.eu/eudi/id/Excise" to EXCISE,
        )
}

/** Credential format identifiers used in `credentials` / `provides_attestations` and in DCQL. */
object WrpCredentialFormats {
    const val SD_JWT_VC = "dc+sd-jwt"
    const val SD_JWT_VC_LEGACY = "vc+sd-jwt"
    const val MSO_MDOC = "mso_mdoc"

    /** Canonical form used for comparisons: `vc+sd-jwt` is an alias of `dc+sd-jwt`. */
    fun canonical(format: String): String =
        when (format.trim()) {
            SD_JWT_VC_LEGACY -> SD_JWT_VC
            else -> format.trim()
        }
}
