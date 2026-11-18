/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.x509.Certificate
import com.sphereon.di.session.SessionScope
import com.sphereon.trust.eudi.wrp.WrpAccessCertificate
import com.sphereon.trust.eudi.wrp.WrpAccessCertificateParser
import com.sphereon.trust.eudi.wrp.WrpAccessCertificateRequirements as Req
import com.sphereon.trust.eudi.wrp.WrpIdentifier
import com.sphereon.trust.eudi.wrp.WrpIdentifierTypes
import com.sphereon.trust.eudi.wrp.WrpIssueSeverity
import com.sphereon.trust.eudi.wrp.WrpOids
import com.sphereon.trust.eudi.wrp.WrpProfileIssue
import com.sphereon.trust.eudi.wrp.WrpSubjectKind
import com.sphereon.trust.eudi.wrp.impl.der.X509Fields
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.binding
import kotlin.time.Instant

/**
 * Reads WRPAC fields (ETSI TS 119 411-8 clause 6.6.1, TS 119 475 clause 5.1) directly from the certificate DER so that
 * otherName SAN entries and policy qualifiers are not lost.
 */
@Inject
@ContributesBinding(SessionScope::class, binding = binding<WrpAccessCertificateParser>())
class DefaultWrpAccessCertificateParser : WrpAccessCertificateParser {
    override fun parse(certificate: Certificate): IdkResult<WrpAccessCertificate, IdkError> {
        val fields =
            try {
                X509Fields.parse(certificate.der)
            } catch (e: Exception) {
                return Err(decodeError(e))
            }
        return try {
            Ok(build(certificate, fields))
        } catch (e: Exception) {
            Err(decodeError(e))
        }
    }

    override fun validateProfile(
        certificate: Certificate,
        now: Instant,
    ): List<WrpProfileIssue> {
        val wrpac = parse(certificate).getOrElse { return listOf(WrpProfileIssue("WRPAC-DECODE", it.message.defaultMessage)) }
        val issues = mutableListOf<WrpProfileIssue>()

        // TS 119 411-8 GEN-6.6.1-03: at least one of the four access certificate policies.
        if (wrpac.policyOids.none { it in WrpOids.ACCESS_CERTIFICATE_POLICIES }) {
            issues += WrpProfileIssue(Req.POLICY, "No access certificate policy identifier (${WrpOids.ACCESS_CERTIFICATE_POLICY_ARC}.1..4)")
        }
        // TS 119 411-8 GEN-6.6.1-06: cpsURI under certificate policies.
        if (wrpac.cpsUri.isNullOrBlank()) {
            issues += WrpProfileIssue(Req.CPS_URI, "No cpsURI policy qualifier")
        }
        // TS 119 411-8 GEN-6.6.1-07: at least one contact in the SAN.
        if (wrpac.uris.isEmpty() && wrpac.emails.isEmpty() && wrpac.phones.isEmpty()) {
            issues += WrpProfileIssue(Req.CONTACT, "No SAN contact: uniformResourceIdentifier, rfc822Name or telephoneNumber otherName")
        }
        if (wrpac.country.isNullOrBlank()) {
            val req = if (wrpac.subjectKind == WrpSubjectKind.LEGAL_PERSON) Req.LEGAL_PERSON_ATTRIBUTES else Req.NATURAL_PERSON_ATTRIBUTES
            issues += WrpProfileIssue(req, "No countryName in the subject", field = "countryName")
        }
        when (wrpac.subjectKind) {
            WrpSubjectKind.LEGAL_PERSON -> validateLegalPerson(wrpac, issues)
            WrpSubjectKind.NATURAL_PERSON -> validateNaturalPerson(wrpac, issues)
        }
        if (wrpac.isCa) {
            issues += WrpProfileIssue(Req.NOT_CA, "basicConstraints marks the access certificate as a CA")
        }
        if (wrpac.digitalSignatureKeyUsage != true) {
            issues += WrpProfileIssue(Req.DIGITAL_SIGNATURE, "keyUsage does not contain digitalSignature")
        }
        if (wrpac.selfIssued) {
            issues += WrpProfileIssue(Req.NOT_SELF_SIGNED, "The access certificate is self-signed")
        }
        if (now < wrpac.notBefore || now > wrpac.notAfter) {
            issues += WrpProfileIssue(Req.VALIDITY, "The access certificate is not valid at $now")
        }
        return issues
    }

    private fun validateLegalPerson(
        wrpac: WrpAccessCertificate,
        issues: MutableList<WrpProfileIssue>,
    ) {
        // TS 119 411-8 GEN-6.6.1-05 / EN 319 412-1 clause 5.1.4 / TS 119 475 GEN-5.1.3-02.
        val id = wrpac.identifier
        when {
            id == null -> issues += WrpProfileIssue(Req.ORGANIZATION_IDENTIFIER, "No organizationIdentifier in the subject")
            !id.isSemantic && id.country == null ->
                issues += WrpProfileIssue(Req.ORGANIZATION_IDENTIFIER, "organizationIdentifier '${id.raw}' is not in EN 319 412-1 semantic form")
            id.typePrefix != null && id.typePrefix !in WrpIdentifierTypes.LEGAL_PERSON_PREFIXES ->
                issues += WrpProfileIssue(Req.ORGANIZATION_IDENTIFIER, "organizationIdentifier type '${id.typePrefix}' is not a legal person identifier type")
            id.country == "GR" ->
                issues += WrpProfileIssue(Req.ORGANIZATION_IDENTIFIER, "Greece is identified by 'EL' in organizationIdentifier")
        }
        // TS 119 411-8 GEN-6.1.1-04: commonName as trade or service name.
        if (wrpac.commonName.isNullOrBlank()) {
            issues += WrpProfileIssue(Req.COMMON_NAME, "No commonName (trade or service name) in the subject", WrpIssueSeverity.WARNING)
        }
        // TS 119 475 Table 1: organizationName carries the legal name (EN 319 412-3 clause 4.2.1).
        if (wrpac.organizationName.isNullOrBlank()) {
            issues += WrpProfileIssue(Req.LEGAL_PERSON_ATTRIBUTES, "No organizationName (legal name) in the subject", field = "organizationName")
        }
    }

    private fun validateNaturalPerson(
        wrpac: WrpAccessCertificate,
        issues: MutableList<WrpProfileIssue>,
    ) {
        // TS 119 475 GEN-5.1.5-01 / EN 319 412-1 clause 5.1.3.
        val id = wrpac.identifier
        if (id == null) {
            issues += WrpProfileIssue(Req.SERIAL_NUMBER, "No serialNumber in the subject")
        } else if (!id.isSemantic && id.country == null) {
            issues += WrpProfileIssue(Req.SERIAL_NUMBER, "serialNumber '${id.raw}' is not in EN 319 412-1 semantic form")
        }
        // TS 119 475 Table 3: givenName and surname.
        if (wrpac.givenName.isNullOrBlank() || wrpac.surname.isNullOrBlank()) {
            issues += WrpProfileIssue(Req.NATURAL_PERSON_ATTRIBUTES, "A natural person access certificate needs givenName and surname")
        }
    }

    private fun build(
        certificate: Certificate,
        fields: X509Fields,
    ): WrpAccessCertificate {
        val organizationIdentifier = fields.subjectValue(WrpOids.ORGANIZATION_IDENTIFIER)
        val serialNumber = fields.subjectValue(WrpOids.SERIAL_NUMBER)
        val givenName = fields.subjectValue(WrpOids.GIVEN_NAME)
        val surname = fields.subjectValue(WrpOids.SURNAME)
        val policies = fields.certificatePolicies()
        val kind =
            when {
                organizationIdentifier != null -> WrpSubjectKind.LEGAL_PERSON
                serialNumber != null && (givenName != null || surname != null) -> WrpSubjectKind.NATURAL_PERSON
                policies.oids.any { it == WrpOids.POLICY_NCP_N || it == WrpOids.POLICY_QCP_N } -> WrpSubjectKind.NATURAL_PERSON
                else -> WrpSubjectKind.LEGAL_PERSON
            }
        val identifierValue = if (kind == WrpSubjectKind.LEGAL_PERSON) organizationIdentifier else serialNumber
        val san = fields.subjectAltNames()
        return WrpAccessCertificate(
            subjectKind = kind,
            identifier = identifierValue?.let { WrpIdentifier.parse(it) },
            commonName = fields.subjectValue(WrpOids.COMMON_NAME),
            organizationName = fields.subjectValue(WrpOids.ORGANIZATION_NAME),
            givenName = givenName,
            surname = surname,
            country = fields.subjectValue(WrpOids.COUNTRY_NAME),
            organizationalUnits = fields.subjectValues(WrpOids.ORGANIZATIONAL_UNIT_NAME),
            uris = san.uris,
            emails = san.emails,
            phones = san.phones,
            dnsNames = san.dnsNames,
            policyOids = policies.oids,
            cpsUri = policies.cpsUris.firstOrNull(),
            qualified = policies.oids.any { it in WrpOids.QUALIFIED_ACCESS_CERTIFICATE_POLICIES },
            notBefore = certificate.notBefore,
            notAfter = certificate.notAfter,
            isCa = fields.isCa(),
            digitalSignatureKeyUsage = fields.digitalSignature(),
            selfIssued = fields.selfIssued,
            certificate = certificate,
        )
    }

    private fun decodeError(e: Exception): IdkError =
        IdkError.fromString(
            code = "wrpac_decode",
            message = "The access certificate cannot be decoded: ${e.message}",
            category = ErrorCategory.VALIDATION,
            exception = e,
        )
}
