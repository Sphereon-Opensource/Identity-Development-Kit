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

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1String
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.TagClass
import at.asitplus.awesn1.crypto.pki.X500AttributeTypeAndValue
import at.asitplus.awesn1.crypto.pki.X500RelativeDistinguishedName
import at.asitplus.awesn1.encoding.Asn1
import com.sphereon.crypto.core.generic.X509DistinguishedNameElements
import com.sphereon.crypto.core.kms.X509CertificateExtensionSpec

/**
 * Builds X.500 names from [X509NameAttribute] lists.
 */
object X509NameEncoder {
    private val shortNames: Map<String, String> =
        mapOf(
            "cn" to X500AttributeTypeOids.CN,
            "commonname" to X500AttributeTypeOids.CN,
            "sn" to X500AttributeTypeOids.SN,
            "surname" to X500AttributeTypeOids.SN,
            "serialnumber" to X500AttributeTypeOids.SERIALNUMBER,
            "c" to X500AttributeTypeOids.C,
            "countryname" to X500AttributeTypeOids.C,
            "l" to X500AttributeTypeOids.L,
            "localityname" to X500AttributeTypeOids.L,
            "st" to X500AttributeTypeOids.ST,
            "s" to X500AttributeTypeOids.ST,
            "stateorprovincename" to X500AttributeTypeOids.ST,
            "street" to X500AttributeTypeOids.STREET,
            "streetaddress" to X500AttributeTypeOids.STREET,
            "o" to X500AttributeTypeOids.O,
            "organizationname" to X500AttributeTypeOids.O,
            "ou" to X500AttributeTypeOids.OU,
            "organizationalunitname" to X500AttributeTypeOids.OU,
            "t" to X500AttributeTypeOids.TITLE,
            "title" to X500AttributeTypeOids.TITLE,
            "description" to X500AttributeTypeOids.DESCRIPTION,
            "businesscategory" to X500AttributeTypeOids.BUSINESS_CATEGORY,
            "postalcode" to X500AttributeTypeOids.POSTAL_CODE,
            "telephonenumber" to X500AttributeTypeOids.TELEPHONE_NUMBER,
            "name" to X500AttributeTypeOids.NAME,
            "gn" to X500AttributeTypeOids.GIVEN_NAME,
            "givenname" to X500AttributeTypeOids.GIVEN_NAME,
            "initials" to X500AttributeTypeOids.INITIALS,
            "generationqualifier" to X500AttributeTypeOids.GENERATION_QUALIFIER,
            "dnqualifier" to X500AttributeTypeOids.DN_QUALIFIER,
            "pseudonym" to X500AttributeTypeOids.PSEUDONYM,
            "organizationidentifier" to X500AttributeTypeOids.ORGANIZATION_IDENTIFIER,
            "uid" to X500AttributeTypeOids.UID,
            "dc" to X500AttributeTypeOids.DC,
            "domaincomponent" to X500AttributeTypeOids.DC,
            "e" to X500AttributeTypeOids.EMAIL_ADDRESS,
            "email" to X500AttributeTypeOids.EMAIL_ADDRESS,
            "emailaddress" to X500AttributeTypeOids.EMAIL_ADDRESS,
        )

    private val oidPattern = Regex("^[0-2](\\.(0|[1-9][0-9]*))+$")

    /** Resolves a short name or dotted OID to the attribute type OID. */
    fun resolveAttributeType(type: String): String {
        val trimmed = type.trim()
        if (oidPattern.matches(trimmed)) return trimmed
        return shortNames[trimmed.lowercase()]
            ?: throw IllegalArgumentException("Unknown name attribute type '$type'; use a dotted OID")
    }

    /** The string type an attribute uses when the caller does not choose one. */
    fun defaultEncoding(attributeOid: String): X509StringEncoding =
        when (attributeOid) {
            X500AttributeTypeOids.C, X500AttributeTypeOids.SERIALNUMBER, X500AttributeTypeOids.DN_QUALIFIER -> X509StringEncoding.PRINTABLE
            X500AttributeTypeOids.EMAIL_ADDRESS, X500AttributeTypeOids.DC -> X509StringEncoding.IA5
            else -> X509StringEncoding.UTF8
        }

    fun toRelativeDistinguishedNames(attributes: List<X509NameAttribute>): List<X500RelativeDistinguishedName> {
        require(attributes.isNotEmpty()) { "A distinguished name needs at least one attribute" }
        return attributes.map { attribute ->
            val oid = resolveAttributeType(attribute.type)
            if (oid == X500AttributeTypeOids.C) {
                require(attribute.value.length == 2) { "countryName must be a two-letter code" }
            }
            val encoding = attribute.encoding ?: defaultEncoding(oid)
            X500RelativeDistinguishedName(
                X500AttributeTypeAndValue(ObjectIdentifier(oid), encodeString(attribute.value, encoding, "name attribute ${attribute.type}")),
            )
        }
    }

    /** Converts the legacy name element bag to attributes, in the order the legacy encoder used. */
    fun fromDistinguishedNameElements(elements: X509DistinguishedNameElements): List<X509NameAttribute> =
        buildList {
            add(X509NameAttribute("CN", elements.commonName))
            elements.country?.let { add(X509NameAttribute("C", it)) }
            elements.state?.let { add(X509NameAttribute("ST", it)) }
            elements.organizationName?.let { add(X509NameAttribute("O", it)) }
            elements.organizationUnit?.let { add(X509NameAttribute("OU", it)) }
            elements.locality?.let { add(X509NameAttribute("L", it)) }
            elements.email?.let { add(X509NameAttribute("emailAddress", it)) }
        }

    /** DER encoding of an X.501 Name. */
    fun encodeName(rdns: List<X500RelativeDistinguishedName>): Asn1Element =
        Asn1.Sequence {
            rdns.forEach { rdn ->
                +Asn1.Set {
                    rdn.attrsAndValues.forEach { atv ->
                        +Asn1.Sequence {
                            +atv.oid
                            +atv.value
                        }
                    }
                }
            }
        }

    internal fun encodeString(
        value: String,
        encoding: X509StringEncoding,
        what: String,
    ): Asn1Primitive =
        try {
            when (encoding) {
                X509StringEncoding.UTF8 -> Asn1String.UTF8(value)
                X509StringEncoding.PRINTABLE -> Asn1String.Printable(value)
                X509StringEncoding.IA5 -> Asn1String.IA5(value)
            }.encodeToTlv()
        } catch (invalid: IllegalArgumentException) {
            throw invalid
        } catch (invalid: Exception) {
            throw IllegalArgumentException("The value of $what is not a valid ${encoding.name} string", invalid)
        }
}

/**
 * DER encoders for the X.509 v3 extensions an issuing CA sets (RFC 5280 section 4.2).
 * Each function returns the extnValue content, i.e. the DER encoding that goes inside the OCTET STRING.
 */
object X509ExtensionEncoder {
    private fun contextPrimitive(
        tag: Int,
        content: ByteArray,
    ) = Asn1Primitive(Asn1Element.Tag(tag.toULong(), constructed = false, tagClass = TagClass.CONTEXT_SPECIFIC), content)

    private fun contextConstructed(tag: Int) = Asn1Element.Tag(tag.toULong(), constructed = true, tagClass = TagClass.CONTEXT_SPECIFIC)

    private fun ia5Bytes(
        value: String,
        what: String,
    ): ByteArray {
        require(value.all { it.code in 0..0x7F }) { "$what must contain only ASCII characters" }
        return value.encodeToByteArray()
    }

    fun encodeGeneralName(name: X509GeneralNameSpec): Asn1Element =
        when (name.type) {
            GeneralNameType.RFC822_NAME -> contextPrimitive(1, ia5Bytes(name.value, "An email general name"))
            GeneralNameType.DNS_NAME -> contextPrimitive(2, ia5Bytes(name.value, "A DNS general name"))
            GeneralNameType.URI -> {
                require(name.value.contains(':')) { "A URI general name must be an absolute URI" }
                contextPrimitive(6, ia5Bytes(name.value, "A URI general name"))
            }
            GeneralNameType.IP_ADDRESS -> contextPrimitive(7, parseIpAddress(name.value))
            GeneralNameType.REGISTERED_ID -> contextPrimitive(8, ObjectIdentifier(name.value).encodeToTlv().content)
            GeneralNameType.OTHER_NAME -> {
                val typeId = requireNotNull(name.otherNameTypeId) { "An otherName general name requires a type-id OID" }
                Asn1.Sequence {
                    +ObjectIdentifier(X509NameEncoder.resolveAttributeType(typeId))
                    +Asn1.ExplicitlyTagged(0uL) {
                        +X509NameEncoder.encodeString(name.value, name.otherNameEncoding, "otherName $typeId")
                    }
                } withImplicitTag contextConstructed(0)
            }
            else -> throw IllegalArgumentException("General name type ${name.type} is not supported for issuance")
        }

    fun encodeGeneralNames(names: List<X509GeneralNameSpec>): ByteArray {
        require(names.isNotEmpty()) { "GeneralNames must not be empty" }
        return Asn1.Sequence { names.forEach { +encodeGeneralName(it) } }.derEncoded
    }

    fun encodeBasicConstraints(spec: X509BasicConstraintsSpec): ByteArray =
        Asn1.Sequence {
            if (spec.ca) +Asn1.Bool(true)
            spec.pathLength?.let { +Asn1.Int(it) }
        }.derEncoded

    /** keyUsage BIT STRING with DER named-bit trimming. */
    fun encodeKeyUsage(flags: Set<KeyUsageFlag>): ByteArray {
        require(flags.isNotEmpty()) { "keyUsage must contain at least one usage" }
        val highest = flags.maxOf { it.position }
        val byteCount = highest / 8 + 1
        val bytes = ByteArray(byteCount)
        flags.forEach { flag ->
            val index = flag.position / 8
            bytes[index] = (bytes[index].toInt() or (0x80 ushr (flag.position % 8))).toByte()
        }
        val unusedBits = 7 - (highest % 8)
        return Asn1Primitive(Asn1Element.Tag.BIT_STRING, byteArrayOf(unusedBits.toByte()) + bytes).derEncoded
    }

    fun encodeExtendedKeyUsage(purposeOids: List<String>): ByteArray {
        require(purposeOids.isNotEmpty()) { "extendedKeyUsage must contain at least one purpose" }
        require(purposeOids.distinct().size == purposeOids.size) { "extendedKeyUsage purposes must be unique" }
        return Asn1.Sequence { purposeOids.forEach { +ObjectIdentifier(it) } }.derEncoded
    }

    fun encodeCertificatePolicies(policies: List<X509CertificatePolicySpec>): ByteArray {
        require(policies.isNotEmpty()) { "certificatePolicies must contain at least one policy" }
        require(policies.map { it.policyOid }.distinct().size == policies.size) { "certificatePolicies must not repeat a policy OID" }
        return Asn1.Sequence {
            policies.forEach { policy ->
                +Asn1.Sequence {
                    +ObjectIdentifier(policy.policyOid)
                    if (policy.cpsUris.isNotEmpty()) {
                        +Asn1.Sequence {
                            policy.cpsUris.forEach { cps ->
                                +Asn1.Sequence {
                                    +ObjectIdentifier(X509ExtensionOids.CPS_QUALIFIER)
                                    ia5Bytes(cps, "A CPS URI")
                                    +Asn1String.IA5(cps).encodeToTlv()
                                }
                            }
                        }
                    }
                }
            }
        }.derEncoded
    }

    /** cRLDistributionPoints with one distribution point (fullName URI) per URI. */
    fun encodeCrlDistributionPoints(uris: List<String>): ByteArray {
        require(uris.isNotEmpty()) { "cRLDistributionPoints must contain at least one URI" }
        return Asn1.Sequence {
            uris.forEach { uri ->
                +Asn1.Sequence {
                    // distributionPoint [0] DistributionPointName; fullName [0] IMPLICIT GeneralNames
                    +Asn1.ExplicitlyTagged(0uL) {
                        +(Asn1.Sequence { +encodeGeneralName(X509GeneralNameSpec.uri(uri)) } withImplicitTag contextConstructed(0))
                    }
                }
            }
        }.derEncoded
    }

    fun encodeAuthorityInformationAccess(
        caIssuersUris: List<String>,
        ocspUris: List<String>,
    ): ByteArray {
        require(caIssuersUris.isNotEmpty() || ocspUris.isNotEmpty()) { "authorityInfoAccess needs at least one access description" }
        return Asn1.Sequence {
            ocspUris.forEach { uri ->
                +Asn1.Sequence {
                    +ObjectIdentifier(X509ExtensionOids.OCSP)
                    +encodeGeneralName(X509GeneralNameSpec.uri(uri))
                }
            }
            caIssuersUris.forEach { uri ->
                +Asn1.Sequence {
                    +ObjectIdentifier(X509ExtensionOids.CA_ISSUERS)
                    +encodeGeneralName(X509GeneralNameSpec.uri(uri))
                }
            }
        }.derEncoded
    }

    fun encodeSubjectKeyIdentifier(keyIdentifier: ByteArray): ByteArray = Asn1.OctetString(keyIdentifier).derEncoded

    fun encodeAuthorityKeyIdentifier(keyIdentifier: ByteArray): ByteArray =
        Asn1.Sequence { +contextPrimitive(0, keyIdentifier) }.derEncoded

    /**
     * Encodes the profile's extensions. Subject and authority key identifiers are handled by the
     * issuer because they depend on keys, not on the profile.
     */
    fun profileExtensions(profile: X509CertificateProfile): List<X509CertificateExtensionSpec> =
        buildList {
            profile.basicConstraints?.let {
                add(X509CertificateExtensionSpec(X509ExtensionOids.BASIC_CONSTRAINTS, it.critical, encodeBasicConstraints(it)))
            }
            if (profile.keyUsage.isNotEmpty()) {
                add(X509CertificateExtensionSpec(X509ExtensionOids.KEY_USAGE, profile.keyUsageCritical, encodeKeyUsage(profile.keyUsage)))
            }
            if (profile.extendedKeyUsages.isNotEmpty()) {
                add(
                    X509CertificateExtensionSpec(
                        X509ExtensionOids.EXTENDED_KEY_USAGE,
                        profile.extendedKeyUsageCritical,
                        encodeExtendedKeyUsage(profile.extendedKeyUsages),
                    ),
                )
            }
            if (profile.subjectAlternativeNames.isNotEmpty()) {
                add(
                    X509CertificateExtensionSpec(
                        X509ExtensionOids.SUBJECT_ALTERNATIVE_NAME,
                        profile.subjectAlternativeNamesCritical,
                        encodeGeneralNames(profile.subjectAlternativeNames),
                    ),
                )
            }
            if (profile.certificatePolicies.isNotEmpty()) {
                add(X509CertificateExtensionSpec(X509ExtensionOids.CERTIFICATE_POLICIES, false, encodeCertificatePolicies(profile.certificatePolicies)))
            }
            if (profile.crlDistributionPointUris.isNotEmpty()) {
                add(
                    X509CertificateExtensionSpec(
                        X509ExtensionOids.CRL_DISTRIBUTION_POINTS,
                        false,
                        encodeCrlDistributionPoints(profile.crlDistributionPointUris),
                    ),
                )
            }
            if (profile.caIssuersUris.isNotEmpty() || profile.ocspUris.isNotEmpty()) {
                add(
                    X509CertificateExtensionSpec(
                        X509ExtensionOids.AUTHORITY_INFORMATION_ACCESS,
                        false,
                        encodeAuthorityInformationAccess(profile.caIssuersUris, profile.ocspUris),
                    ),
                )
            }
        }

    /** Parses an IPv4 dotted quad or an IPv6 address (with optional `::` compression) into octets. */
    fun parseIpAddress(value: String): ByteArray {
        val text = value.trim().removePrefix("[").removeSuffix("]")
        if (!text.contains(':')) {
            val parts = text.split('.')
            require(parts.size == 4) { "Invalid IPv4 address '$value'" }
            return ByteArray(4) { index ->
                val octet = parts[index].toIntOrNull()
                require(octet != null && octet in 0..255 && parts[index].isNotEmpty()) { "Invalid IPv4 address '$value'" }
                octet.toByte()
            }
        }
        val halves = text.split("::")
        require(halves.size <= 2) { "Invalid IPv6 address '$value'" }
        fun groups(part: String): List<Int> =
            if (part.isEmpty()) {
                emptyList()
            } else {
                part.split(':').map { group ->
                    val parsed = if (group.length in 1..4) group.toIntOrNull(16) else null
                    requireNotNull(parsed) { "Invalid IPv6 address '$value'" }
                }
            }
        val head = groups(halves[0])
        val tail = if (halves.size == 2) groups(halves[1]) else emptyList()
        val all =
            if (halves.size == 2) {
                require(head.size + tail.size < 8) { "Invalid IPv6 address '$value'" }
                head + List(8 - head.size - tail.size) { 0 } + tail
            } else {
                head
            }
        require(all.size == 8) { "Invalid IPv6 address '$value'" }
        return ByteArray(16) { index ->
            val group = all[index / 2]
            (if (index % 2 == 0) group ushr 8 else group and 0xFF).toByte()
        }
    }
}
