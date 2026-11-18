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

package com.sphereon.crypto.core.x509

import com.sphereon.crypto.core.kms.X509CertificateExtensionSpec
import kotlin.jvm.JvmOverloads
import kotlin.jvm.JvmStatic

/**
 * ASN.1 string type used to encode a name attribute or an otherName value.
 */
enum class X509StringEncoding {
    UTF8,
    PRINTABLE,
    IA5,
}

/**
 * One attribute of an X.509 distinguished name. Every attribute becomes its own relative
 * distinguished name, in list order.
 *
 * @property type a dotted OID (`2.5.4.97`) or a known short name (`CN`, `O`, `OU`, `C`, `L`, `ST`,
 *   `STREET`, `serialNumber`, `givenName`, `surname`, `organizationIdentifier`, `title`, `pseudonym`,
 *   `emailAddress`, `DC`, `UID`, ...). Short names are matched case-insensitively.
 * @property value the attribute value.
 * @property encoding the ASN.1 string type. When null the type's default is used: PrintableString
 *   for `countryName`, `serialNumber` and `dnQualifier`, IA5String for `emailAddress` and
 *   `domainComponent`, UTF8String otherwise.
 */
data class X509NameAttribute
    @JvmOverloads
    constructor(
        val type: String,
        val value: String,
        val encoding: X509StringEncoding? = null,
    ) {
        init {
            require(type.isNotBlank()) { "Name attribute type must not be blank" }
            require(value.isNotEmpty()) { "Name attribute value must not be empty" }
        }
    }

/**
 * One entry of a subjectAlternativeName (or other GeneralNames) extension.
 *
 * Supported [type]s: [GeneralNameType.DNS_NAME], [GeneralNameType.URI], [GeneralNameType.RFC822_NAME]
 * (email), [GeneralNameType.IP_ADDRESS] (IPv4 or IPv6 text form), [GeneralNameType.REGISTERED_ID] (an OID)
 * and [GeneralNameType.OTHER_NAME], which needs [otherNameTypeId] and encodes [value] as the
 * explicitly tagged string of [otherNameEncoding].
 */
data class X509GeneralNameSpec
    @JvmOverloads
    constructor(
        val type: GeneralNameType,
        val value: String,
        val otherNameTypeId: String? = null,
        val otherNameEncoding: X509StringEncoding = X509StringEncoding.UTF8,
    ) {
        init {
            require(value.isNotEmpty()) { "General name value must not be empty" }
            require(type != GeneralNameType.OTHER_NAME || !otherNameTypeId.isNullOrBlank()) {
                "An otherName general name requires a type-id OID"
            }
        }

        companion object {
            @JvmStatic
            fun dns(value: String) = X509GeneralNameSpec(GeneralNameType.DNS_NAME, value)

            @JvmStatic
            fun uri(value: String) = X509GeneralNameSpec(GeneralNameType.URI, value)

            @JvmStatic
            fun email(value: String) = X509GeneralNameSpec(GeneralNameType.RFC822_NAME, value)

            @JvmStatic
            fun ipAddress(value: String) = X509GeneralNameSpec(GeneralNameType.IP_ADDRESS, value)

            @JvmStatic
            fun otherName(
                typeId: String,
                value: String,
                encoding: X509StringEncoding = X509StringEncoding.UTF8,
            ) = X509GeneralNameSpec(GeneralNameType.OTHER_NAME, value, typeId, encoding)

            /** A telephone number as otherName with type-id telephoneNumber (2.5.4.20) and a PrintableString value. */
            @JvmStatic
            fun telephoneNumber(value: String) =
                otherName(X500AttributeTypeOids.TELEPHONE_NUMBER, value, X509StringEncoding.PRINTABLE)
        }
    }

/**
 * A certificate policy (RFC 5280 section 4.2.1.4) with optional CPS pointer qualifiers.
 */
data class X509CertificatePolicySpec
    @JvmOverloads
    constructor(
        val policyOid: String,
        val cpsUris: List<String> = emptyList(),
    ) {
        init {
            require(policyOid.isNotBlank()) { "Certificate policy OID must not be blank" }
        }
    }

/**
 * Basic constraints (RFC 5280 section 4.2.1.9). [pathLength] is only allowed for a CA.
 */
data class X509BasicConstraintsSpec
    @JvmOverloads
    constructor(
        val ca: Boolean,
        val pathLength: Int? = null,
        val critical: Boolean = true,
    ) {
        init {
            require(pathLength == null || pathLength >= 0) { "Basic constraints path length must be non-negative" }
            require(pathLength == null || ca) { "A path length constraint requires a CA certificate" }
        }
    }

/**
 * How extensions requested in a PKCS#10 extensionRequest attribute are treated.
 */
enum class CsrExtensionMode {
    /** Requested extensions are ignored; only the issuance profile decides the extensions. */
    IGNORE,

    /** Requested extensions whose OID is in the allow list are copied. */
    ALLOW_LISTED,

    /** Every requested extension is copied unless the profile sets the same OID. */
    ALLOW_ALL,
}

/**
 * Certificate content that a certificate authority controls, apart from names, key and validity.
 *
 * Generated extensions: subjectKeyIdentifier and authorityKeyIdentifier (always, unless the latter
 * is disabled), basicConstraints, keyUsage, extendedKeyUsage, subjectAlternativeName,
 * certificatePolicies, cRLDistributionPoints and authorityInfoAccess when configured. [extensions]
 * holds raw DER extensions; an OID may appear only once across generated and raw extensions.
 */
data class X509CertificateProfile
    @JvmOverloads
    constructor(
        val basicConstraints: X509BasicConstraintsSpec? = null,
        val keyUsage: Set<KeyUsageFlag> = emptySet(),
        val keyUsageCritical: Boolean = true,
        val extendedKeyUsages: List<String> = emptyList(),
        val extendedKeyUsageCritical: Boolean = false,
        val subjectAlternativeNames: List<X509GeneralNameSpec> = emptyList(),
        val subjectAlternativeNamesCritical: Boolean = false,
        val certificatePolicies: List<X509CertificatePolicySpec> = emptyList(),
        val crlDistributionPointUris: List<String> = emptyList(),
        val caIssuersUris: List<String> = emptyList(),
        val ocspUris: List<String> = emptyList(),
        val extensions: List<X509CertificateExtensionSpec> = emptyList(),
        val includeAuthorityKeyIdentifier: Boolean = true,
    ) {
        companion object {
            @JvmStatic
            val EMPTY = X509CertificateProfile()
        }
    }
