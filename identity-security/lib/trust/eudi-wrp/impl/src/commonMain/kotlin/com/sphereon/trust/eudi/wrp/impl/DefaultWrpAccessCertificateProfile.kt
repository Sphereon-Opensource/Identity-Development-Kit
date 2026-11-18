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
import com.sphereon.crypto.core.kms.X509CertificateExtensionSpec
import com.sphereon.di.session.SessionScope
import com.sphereon.trust.eudi.wrp.WrpAccessCertificateProfile
import com.sphereon.trust.eudi.wrp.WrpAccessCertificateProfileSpec
import com.sphereon.trust.eudi.wrp.WrpAccessCertificateRequirements as Req
import com.sphereon.trust.eudi.wrp.WrpIdentifier
import com.sphereon.trust.eudi.wrp.WrpIdentifierTypes
import com.sphereon.trust.eudi.wrp.WrpIssueSeverity
import com.sphereon.trust.eudi.wrp.WrpOids
import com.sphereon.trust.eudi.wrp.WrpProfileIssue
import com.sphereon.trust.eudi.wrp.WrpSubjectAttribute
import com.sphereon.trust.eudi.wrp.WrpSubjectKind
import com.sphereon.trust.eudi.wrp.impl.der.Der
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.binding

/** Builds WRPAC subjects and extensions per ETSI TS 119 411-8 clause 6.6.1 and TS 119 475 Tables 1 and 3. */
@Inject
@ContributesBinding(SessionScope::class, binding = binding<WrpAccessCertificateProfile>())
class DefaultWrpAccessCertificateProfile : WrpAccessCertificateProfile {
    override fun validate(spec: WrpAccessCertificateProfileSpec): List<WrpProfileIssue> {
        val issues = mutableListOf<WrpProfileIssue>()
        if (!COUNTRY.matches(spec.country)) {
            val req = if (spec.subjectKind == WrpSubjectKind.LEGAL_PERSON) Req.LEGAL_PERSON_ATTRIBUTES else Req.NATURAL_PERSON_ATTRIBUTES
            issues += WrpProfileIssue(req, "countryName must be an ISO 3166-1 alpha-2 code", field = "countryName")
        }
        if (spec.commonName.isBlank()) {
            issues += WrpProfileIssue(Req.COMMON_NAME, "commonName (trade or service name) is required", field = "commonName")
        }
        val id = WrpIdentifier.parse(spec.identifier)
        when (spec.subjectKind) {
            WrpSubjectKind.LEGAL_PERSON -> {
                // GEN-6.6.1-05, EN 319 412-1 clause 5.1.4.
                if (!id.isSemantic || id.typePrefix !in WrpIdentifierTypes.LEGAL_PERSON_PREFIXES) {
                    issues += WrpProfileIssue(Req.ORGANIZATION_IDENTIFIER, "organizationIdentifier must be 'TTTCC-value' with a legal person type", field = "organizationIdentifier")
                } else if (id.country == "GR") {
                    issues += WrpProfileIssue(Req.ORGANIZATION_IDENTIFIER, "Greece is identified by 'EL'", field = "organizationIdentifier")
                }
                if (spec.organizationName.isNullOrBlank()) {
                    issues += WrpProfileIssue(Req.LEGAL_PERSON_ATTRIBUTES, "organizationName (legal name) is required", field = "organizationName")
                }
            }
            WrpSubjectKind.NATURAL_PERSON -> {
                // TS 119 475 GEN-5.1.5-01, EN 319 412-1 clause 5.1.3.
                if (!id.isSemantic && id.country == null) {
                    issues += WrpProfileIssue(Req.SERIAL_NUMBER, "serialNumber must follow EN 319 412-1 clause 5.1.3", field = "serialNumber")
                }
                if (spec.givenName.isNullOrBlank() || spec.surname.isNullOrBlank()) {
                    issues += WrpProfileIssue(Req.NATURAL_PERSON_ATTRIBUTES, "givenName and surname are required", field = "givenName")
                }
            }
        }
        if (spec.uris.isEmpty() && spec.emails.isEmpty() && spec.phones.isEmpty()) {
            issues += WrpProfileIssue(Req.CONTACT, "At least one URI, email or phone contact is required", field = "subjectAltName")
        }
        if (spec.cpsUri.isBlank()) {
            issues += WrpProfileIssue(Req.CPS_URI, "cpsURI is required", field = "certificatePolicies")
        }
        if (effectivePolicies(spec).none { it in WrpOids.ACCESS_CERTIFICATE_POLICIES }) {
            issues += WrpProfileIssue(Req.POLICY, "No access certificate policy identifier", WrpIssueSeverity.WARNING, field = "certificatePolicies")
        }
        return issues
    }

    override fun subjectRdns(spec: WrpAccessCertificateProfileSpec): IdkResult<List<WrpSubjectAttribute>, IdkError> {
        val errors = validate(spec).filter { it.severity == WrpIssueSeverity.ERROR }
        if (errors.isNotEmpty()) return Err(invalid(errors))
        val out = mutableListOf<WrpSubjectAttribute>()
        out += WrpSubjectAttribute(WrpOids.COUNTRY_NAME, "C", spec.country, printable = true)
        when (spec.subjectKind) {
            WrpSubjectKind.LEGAL_PERSON -> {
                spec.organizationName?.let { out += WrpSubjectAttribute(WrpOids.ORGANIZATION_NAME, "O", it) }
                spec.organizationalUnits.forEach { out += WrpSubjectAttribute(WrpOids.ORGANIZATIONAL_UNIT_NAME, "OU", it) }
                out += WrpSubjectAttribute(WrpOids.ORGANIZATION_IDENTIFIER, "organizationIdentifier", spec.identifier)
            }
            WrpSubjectKind.NATURAL_PERSON -> {
                spec.organizationalUnits.forEach { out += WrpSubjectAttribute(WrpOids.ORGANIZATIONAL_UNIT_NAME, "OU", it) }
                spec.givenName?.let { out += WrpSubjectAttribute(WrpOids.GIVEN_NAME, "GN", it) }
                spec.surname?.let { out += WrpSubjectAttribute(WrpOids.SURNAME, "SN", it) }
                out += WrpSubjectAttribute(WrpOids.SERIAL_NUMBER, "serialNumber", spec.identifier, printable = true)
            }
        }
        out += WrpSubjectAttribute(WrpOids.COMMON_NAME, "CN", spec.commonName)
        return Ok(out)
    }

    override fun subjectDer(spec: WrpAccessCertificateProfileSpec): IdkResult<ByteArray, IdkError> =
        subjectRdns(spec).map { attributes -> encodeName(attributes) }

    override fun extensions(spec: WrpAccessCertificateProfileSpec): IdkResult<List<X509CertificateExtensionSpec>, IdkError> {
        val errors = validate(spec).filter { it.severity == WrpIssueSeverity.ERROR }
        if (errors.isNotEmpty()) return Err(invalid(errors))
        val extensions = mutableListOf<X509CertificateExtensionSpec>()
        extensions += X509CertificateExtensionSpec(WrpOids.EXT_CERTIFICATE_POLICIES, false, certificatePolicies(effectivePolicies(spec), spec.cpsUri))
        extensions += X509CertificateExtensionSpec(WrpOids.EXT_SUBJECT_ALT_NAME, false, subjectAltName(spec))
        extensions += X509CertificateExtensionSpec(WrpOids.EXT_KEY_USAGE, true, Der.namedBits(KEY_USAGE_DIGITAL_SIGNATURE))
        extensions += X509CertificateExtensionSpec(WrpOids.EXT_BASIC_CONSTRAINTS, true, Der.sequence(emptyList()))
        return Ok(extensions)
    }

    private fun effectivePolicies(spec: WrpAccessCertificateProfileSpec): List<String> =
        spec.policyOids.ifEmpty {
            listOf(if (spec.subjectKind == WrpSubjectKind.LEGAL_PERSON) WrpOids.POLICY_NCP_L else WrpOids.POLICY_NCP_N)
        }

    private fun certificatePolicies(
        policies: List<String>,
        cpsUri: String,
    ): ByteArray =
        Der.sequence(
            policies.distinct().map { oid ->
                Der.sequence(
                    Der.oid(oid),
                    Der.sequence(Der.sequence(Der.oid(WrpOids.QUALIFIER_CPS), Der.ia5(cpsUri))),
                )
            },
        )

    private fun subjectAltName(spec: WrpAccessCertificateProfileSpec): ByteArray {
        val names = mutableListOf<ByteArray>()
        spec.uris.forEach { names += Der.contextPrimitive(6, it.encodeToByteArray()) }
        spec.emails.forEach { names += Der.contextPrimitive(1, it.encodeToByteArray()) }
        spec.phones.forEach { phone ->
            // otherName [0] { type-id id-at-telephoneNumber, value [0] EXPLICIT PrintableString }
            names += Der.contextConstructed(0, Der.oid(WrpOids.TELEPHONE_NUMBER) + Der.contextConstructed(0, Der.printable(phone)))
        }
        spec.dnsNames.forEach { names += Der.contextPrimitive(2, it.encodeToByteArray()) }
        return Der.sequence(names)
    }

    private fun invalid(errors: List<WrpProfileIssue>): IdkError =
        IdkError.fromString(
            code = "wrpac_profile_invalid",
            message = "Access certificate profile data is invalid: " + errors.joinToString("; ") { "${it.requirementId} ${it.message}" },
            category = ErrorCategory.VALIDATION,
        )

    companion object {
        private val COUNTRY = Regex("^[A-Z]{2}$")
        private const val KEY_USAGE_DIGITAL_SIGNATURE = 0

        /** DER Name: one single-valued RDN per attribute. */
        internal fun encodeName(attributes: List<WrpSubjectAttribute>): ByteArray =
            Der.sequence(
                attributes.map { attribute ->
                    val value = if (attribute.printable) Der.printable(attribute.value) else Der.utf8(attribute.value)
                    Der.set(listOf(Der.sequence(Der.oid(attribute.oid), value)))
                },
            )
    }
}
