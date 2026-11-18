/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.x509.Certificate
import kotlinx.serialization.Serializable
import kotlin.time.Instant

/** Whether the access certificate subject is a legal person (`organizationIdentifier`) or a natural person (`serialNumber`). */
@Serializable
enum class WrpSubjectKind {
    LEGAL_PERSON,
    NATURAL_PERSON,
}

/**
 * A semantic identifier as defined in ETSI EN 319 412-1 clause 5.1.3 (natural person `serialNumber`) and 5.1.4
 * (legal person `organizationIdentifier`): three character type, two character country, a hyphen and the value,
 * for example `LEIXG-529900T8BM49AURSDO55` or `NTRNL-12345678`. A national scheme takes the form `CC:value`.
 *
 * The [raw] value is what a registration certificate `sub` (TS 119 475 GEN-5.1.3-03, GEN-5.1.5-03) and a TS5
 * `ServiceReference.identifier` carry. Comparisons use [raw].
 */
@Serializable
data class WrpIdentifier(
    val raw: String,
    /** The three letter type, for example `LEI`, `NTR`, `VAT`, or null for a national scheme or an unstructured value. */
    val typePrefix: String? = null,
    /** ISO 3166-1 alpha-2 country code (or `EL` for Greece, `XG` for global identifiers such as LEI). */
    val country: String? = null,
    /** The identifier value after the type, country and separator. */
    val value: String = raw,
) {
    /** True when the identifier follows the `TTTCC-value` semantic identifier form. */
    val isSemantic: Boolean get() = typePrefix != null && country != null

    companion object {
        private val SEMANTIC = Regex("^([A-Z]{3})([A-Z]{2})-(.+)$")
        private val NATIONAL = Regex("^([A-Z]{2}):(.+)$")

        /** Parses an identifier leniently; an unstructured value is kept as [raw] without type and country. */
        fun parse(raw: String): WrpIdentifier {
            val trimmed = raw.trim()
            SEMANTIC.matchEntire(trimmed)?.let { m ->
                return WrpIdentifier(raw = trimmed, typePrefix = m.groupValues[1], country = m.groupValues[2], value = m.groupValues[3])
            }
            NATIONAL.matchEntire(trimmed)?.let { m ->
                return WrpIdentifier(raw = trimmed, typePrefix = null, country = m.groupValues[1], value = m.groupValues[2])
            }
            return WrpIdentifier(raw = trimmed)
        }
    }
}

/**
 * A parsed wallet-relying party access certificate (WRPAC), ETSI TS 119 411-8 clause 6.6.1 with the attribute mapping
 * of ETSI TS 119 475 clause 5.1.
 *
 * The service identifier is read from the subject `OU` (TS 119 411-8 GEN-6.6.1-08) until ETSI defines a dedicated
 * field: [serviceIdentifier] is the first organizational unit.
 */
data class WrpAccessCertificate(
    val subjectKind: WrpSubjectKind,
    /** `organizationIdentifier` (legal person) or `serialNumber` (natural person), TS 119 475 Table 1 and 3. */
    val identifier: WrpIdentifier?,
    /** Trade or service name shown to users (TS 119 411-8 GEN-6.1.1-04, TS 119 475 Table 1 `tradeName`). */
    val commonName: String? = null,
    /** Legal name (TS 119 475 Table 1 `legalName`). */
    val organizationName: String? = null,
    val givenName: String? = null,
    val surname: String? = null,
    /** ISO 3166-1 alpha-2 country of establishment. */
    val country: String? = null,
    /** Subject `OU` values; they distinguish services or instances (TS 119 411-8 GEN-6.6.1-08). */
    val organizationalUnits: List<String> = emptyList(),
    /** SAN uniformResourceIdentifier entries (support URI, TS 119 411-8 GEN-6.6.1-07). */
    val uris: List<String> = emptyList(),
    /** SAN rfc822Name entries. */
    val emails: List<String> = emptyList(),
    /** SAN otherName entries with type id `id-at-telephoneNumber` (2.5.4.20). */
    val phones: List<String> = emptyList(),
    /** SAN dNSName entries (not required by the profile, some CAs add them). */
    val dnsNames: List<String> = emptyList(),
    /** Certificate policy OIDs. */
    val policyOids: List<String> = emptyList(),
    /** The cpsURI qualifier of the certificate policies extension (TS 119 411-8 GEN-6.6.1-06). */
    val cpsUri: String? = null,
    /** True when a QCP-n or QCP-l policy is present. */
    val qualified: Boolean = false,
    val notBefore: Instant,
    val notAfter: Instant,
    /** True when basicConstraints marks the certificate as a CA. */
    val isCa: Boolean = false,
    /** True when keyUsage contains digitalSignature, null when keyUsage is absent. */
    val digitalSignatureKeyUsage: Boolean? = null,
    /** True when the issuer DN equals the subject DN. */
    val selfIssued: Boolean = false,
    /** The leaf certificate this view was parsed from. */
    val certificate: Certificate,
) {
    /** Service identifier from the first `OU`, pending a dedicated ETSI field. */
    val serviceIdentifier: String? get() = organizationalUnits.firstOrNull()

    /** The name a wallet shows: the common name, else the organization name, else the natural person name. */
    val displayName: String?
        get() = commonName ?: organizationName ?: listOfNotNull(givenName, surname).joinToString(" ").ifBlank { null }
}

/** Severity of a profile or verification finding. */
@Serializable
enum class WrpIssueSeverity {
    /** The certificate does not meet a mandatory requirement. */
    ERROR,

    /** A recommendation or optional requirement is not met, or a check could not be performed. */
    WARNING,
}

/**
 * A profile finding keyed by the requirement it violates, for example `GEN-6.6.1-05` (TS 119 411-8) or
 * `GEN-5.2.4-08` (TS 119 475).
 */
@Serializable
data class WrpProfileIssue(
    val requirementId: String,
    val message: String,
    val severity: WrpIssueSeverity = WrpIssueSeverity.ERROR,
    /** The certificate field the finding is about, for example `organizationName`. */
    val field: String? = null,
)

/** Requirement identifiers reported by [WrpAccessCertificateParser.validateProfile]. */
object WrpAccessCertificateRequirements {
    /** TS 119 411-8 GEN-6.1.1-04: a legal person commonName (trade or service name) recognisable to the user. */
    const val COMMON_NAME = "GEN-6.1.1-04"

    /** TS 119 411-8 GEN-6.6.1-03: at least one access certificate policy identifier. */
    const val POLICY = "GEN-6.6.1-03"

    /** TS 119 411-8 GEN-6.6.1-05: organizationIdentifier present and encoded per EN 319 412-1 clause 5.1.4. */
    const val ORGANIZATION_IDENTIFIER = "GEN-6.6.1-05"

    /** TS 119 411-8 GEN-6.6.1-06: cpsURI under the certificate policies. */
    const val CPS_URI = "GEN-6.6.1-06"

    /** TS 119 411-8 GEN-6.6.1-07: at least one SAN contact (URI, rfc822Name or telephoneNumber otherName). */
    const val CONTACT = "GEN-6.6.1-07"

    /** TS 119 411-8 GEN-6.6.1-08: instances differentiated with OU (informational). */
    const val ORGANIZATIONAL_UNIT = "GEN-6.6.1-08"

    /** TS 119 475 GEN-5.1.5-01: natural person serialNumber per EN 319 412-1 clause 5.1.3. */
    const val SERIAL_NUMBER = "GEN-5.1.5-01"

    /** TS 119 475 Table 1: legal person attributes (countryName, organizationName) present. */
    const val LEGAL_PERSON_ATTRIBUTES = "GEN-5.1.2-01"

    /** TS 119 475 Table 3: natural person attributes (givenName, surname, countryName) present. */
    const val NATURAL_PERSON_ATTRIBUTES = "GEN-5.1.4-01"

    /** RFC 5280 / EN 319 412-2: an end-entity access certificate is not a CA. */
    const val NOT_CA = "WRPAC-CA-FLAG"

    /** EN 319 412-2 clause 4.3.2: keyUsage contains digitalSignature (request objects and readerAuth are signed). */
    const val DIGITAL_SIGNATURE = "WRPAC-KEY-USAGE"

    /** The access certificate is issued by an access CA, never self-signed. */
    const val NOT_SELF_SIGNED = "WRPAC-SELF-SIGNED"

    /** The certificate is within its validity period. */
    const val VALIDITY = "WRPAC-VALIDITY"
}

/**
 * Parses and checks wallet-relying party access certificates. Trust in the issuing access CA is not evaluated here:
 * that belongs to the caller's trust-domain backed chain validation.
 */
interface WrpAccessCertificateParser {
    /** Extracts the WRPAC view of [certificate]. Fails only when the certificate cannot be decoded. */
    fun parse(certificate: Certificate): IdkResult<WrpAccessCertificate, IdkError>

    /**
     * Checks [certificate] against the TS 119 411-8 / TS 119 475 profile at [now]. An empty list means the profile
     * is met. A certificate that cannot be decoded yields a single error issue.
     */
    fun validateProfile(
        certificate: Certificate,
        now: Instant,
    ): List<WrpProfileIssue>
}
