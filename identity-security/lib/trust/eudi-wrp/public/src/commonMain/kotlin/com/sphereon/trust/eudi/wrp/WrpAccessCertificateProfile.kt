/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.kms.X509CertificateExtensionSpec

/**
 * The registered data an access CA turns into a WRPAC (ETSI TS 119 411-8 clause 6.6.1, TS 119 475 clause 5.1).
 *
 * @property identifier `organizationIdentifier` for a legal person, `serialNumber` for a natural person, already in
 *   EN 319 412-1 semantic form (for example `NTRNL-12345678`).
 * @property organizationalUnits subject `OU` values; the first is the service identifier (GEN-6.6.1-08).
 * @property policyOids certificate policies; defaults to NCP-l or NCP-n by [subjectKind].
 */
data class WrpAccessCertificateProfileSpec(
    val subjectKind: WrpSubjectKind,
    val identifier: String,
    val commonName: String,
    val country: String,
    val organizationName: String? = null,
    val givenName: String? = null,
    val surname: String? = null,
    val organizationalUnits: List<String> = emptyList(),
    val uris: List<String> = emptyList(),
    val emails: List<String> = emptyList(),
    val phones: List<String> = emptyList(),
    val dnsNames: List<String> = emptyList(),
    val policyOids: List<String> = emptyList(),
    val cpsUri: String,
)

/** One subject attribute in issuance order: OID, conventional short name and the string value. */
data class WrpSubjectAttribute(
    val oid: String,
    val shortName: String,
    val value: String,
    /** True when the value must be a PrintableString (countryName, serialNumber); UTF8String otherwise. */
    val printable: Boolean = false,
)

/**
 * Builds the subject and extensions of an access certificate for a CA. Authority and subject key identifiers,
 * CRL distribution points and AIA belong to the issuing CA and are not produced here.
 */
interface WrpAccessCertificateProfile {
    /** Validates [spec] against the profile requirements that can be checked before issuance. */
    fun validate(spec: WrpAccessCertificateProfileSpec): List<WrpProfileIssue>

    /** The subject attributes, one per RDN, in the order the CA should encode them. */
    fun subjectRdns(spec: WrpAccessCertificateProfileSpec): IdkResult<List<WrpSubjectAttribute>, IdkError>

    /** DER encoding of the subject Name (SEQUENCE OF RDN) for CAs that take a raw name. */
    fun subjectDer(spec: WrpAccessCertificateProfileSpec): IdkResult<ByteArray, IdkError>

    /**
     * certificatePolicies (policy OIDs with the cpsURI qualifier), subjectAltName (URI, rfc822Name, telephoneNumber
     * otherName, dNSName), keyUsage digitalSignature (critical) and basicConstraints CA=false (critical).
     */
    fun extensions(spec: WrpAccessCertificateProfileSpec): IdkResult<List<X509CertificateExtensionSpec>, IdkError>
}
