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

package com.sphereon.trust.etsi.ts119605

import com.sphereon.core.api.Encoding
import com.sphereon.core.api.decodeFrom
import kotlin.time.Instant

/**
 * Pure Kotlin Multiplatform ASN.1 DER X.509 certificate inspector supporting
 * ETSI TS 119 605 V1.1.1:
 * - Clause 4.4 (`PRO-4.4.4-01`): public key (`SubjectPublicKeyInfo`) and associated
 *   subject name matching per IETF RFC 5280 clause 6.1.1.
 * - Clause 4.1.2 & 4.6 (`SdiMatching`): IETF RFC 4514 string conversion of DN
 *   attributes and full distinguished names, plus SAN and X.509 extension extraction.
 * - Annex B.1: validity period (`notBefore`, `notAfter`), BasicConstraints, KeyUsage,
 *   SubjectKeyIdentifier, and AuthorityKeyIdentifier inspection.
 */
object X509DerInspector {
    const val OID_COMMON_NAME = "2.5.4.3"
    const val OID_SURNAME = "2.5.4.4"
    const val OID_SERIAL_NUMBER = "2.5.4.5"
    const val OID_COUNTRY_NAME = "2.5.4.6"
    const val OID_LOCALITY_NAME = "2.5.4.7"
    const val OID_STATE_OR_PROVINCE = "2.5.4.8"
    const val OID_STREET_ADDRESS = "2.5.4.9"
    const val OID_ORGANIZATION_NAME = "2.5.4.10"
    const val OID_ORGANIZATIONAL_UNIT_NAME = "2.5.4.11"
    const val OID_TITLE = "2.5.4.12"
    const val OID_GIVEN_NAME = "2.5.4.42"
    const val OID_ORGANIZATION_IDENTIFIER = "2.5.4.97"
    const val OID_DOMAIN_COMPONENT = "0.9.2342.19200300.100.1.25"
    const val OID_USER_ID = "0.9.2342.19200300.100.1.1"
    const val OID_EMAIL_ADDRESS = "1.2.840.113549.1.9.1"

    const val OID_EXT_SUBJECT_KEY_IDENTIFIER = "2.5.29.14"
    const val OID_EXT_KEY_USAGE = "2.5.29.15"
    const val OID_EXT_SUBJECT_ALT_NAME = "2.5.29.17"
    const val OID_EXT_BASIC_CONSTRAINTS = "2.5.29.19"
    const val OID_EXT_AUTHORITY_KEY_IDENTIFIER = "2.5.29.35"
    const val OID_EXT_EXTENDED_KEY_USAGE = "2.5.29.37"

    private val nameToOidMap: Map<String, String> =
        mapOf(
            "cn" to OID_COMMON_NAME,
            "commonname" to OID_COMMON_NAME,
            "sn" to OID_SURNAME,
            "surname" to OID_SURNAME,
            "serialnumber" to OID_SERIAL_NUMBER,
            "c" to OID_COUNTRY_NAME,
            "countryname" to OID_COUNTRY_NAME,
            "l" to OID_LOCALITY_NAME,
            "localityname" to OID_LOCALITY_NAME,
            "st" to OID_STATE_OR_PROVINCE,
            "stateorprovincename" to OID_STATE_OR_PROVINCE,
            "street" to OID_STREET_ADDRESS,
            "streetaddress" to OID_STREET_ADDRESS,
            "o" to OID_ORGANIZATION_NAME,
            "organizationname" to OID_ORGANIZATION_NAME,
            "ou" to OID_ORGANIZATIONAL_UNIT_NAME,
            "organizationalunitname" to OID_ORGANIZATIONAL_UNIT_NAME,
            "title" to OID_TITLE,
            "givenname" to OID_GIVEN_NAME,
            "organizationidentifier" to OID_ORGANIZATION_IDENTIFIER,
            "dc" to OID_DOMAIN_COMPONENT,
            "domaincomponent" to OID_DOMAIN_COMPONENT,
            "uid" to OID_USER_ID,
            "userid" to OID_USER_ID,
            "emailaddress" to OID_EMAIL_ADDRESS,
        )

    private val oidToRfc4514ShortName: Map<String, String> =
        mapOf(
            OID_COMMON_NAME to "CN",
            OID_LOCALITY_NAME to "L",
            OID_STATE_OR_PROVINCE to "ST",
            OID_ORGANIZATION_NAME to "O",
            OID_ORGANIZATIONAL_UNIT_NAME to "OU",
            OID_COUNTRY_NAME to "C",
            OID_STREET_ADDRESS to "STREET",
            OID_DOMAIN_COMPONENT to "DC",
            OID_USER_ID to "UID",
        )

    /** Resolves an RFC 4514 attribute name, short name, or dotted OID to a canonical dotted OID string. */
    fun resolveAttributeOid(attributeNameOrOid: String): String {
        val trimmed = attributeNameOrOid.trim()
        if (trimmed.isNotEmpty() && trimmed.all { it.isDigit() || it == '.' } && trimmed.contains('.')) {
            return trimmed
        }
        return nameToOidMap[trimmed.lowercase()] ?: trimmed
    }

    /** Parses a Base64-encoded (or PEM-wrapped) DER X.509 certificate. */
    fun parseBase64(certBase64OrPem: String): ParsedX509Certificate {
        val cleaned =
            certBase64OrPem
                .replace("-----BEGIN CERTIFICATE-----", "")
                .replace("-----END CERTIFICATE-----", "")
                .replace("\r", "")
                .replace("\n", "")
                .trim()
        return parseDer(cleaned.decodeFrom(Encoding.BASE64))
    }

    /** Parses raw DER-encoded X.509 certificate bytes. */
    fun parseDer(der: ByteArray): ParsedX509Certificate {
        val root = readTlv(der, 0)
        require(root.tag == 0x30) { "X.509 Certificate must start with SEQUENCE (0x30)" }
        val certChildren = readChildren(der, root.contentStart, root.contentEnd)
        require(certChildren.size >= 3) { "X.509 Certificate must contain tbsCertificate, signatureAlgorithm, and signatureValue" }

        val tbs = certChildren[0]
        require(tbs.tag == 0x30) { "tbsCertificate must be a SEQUENCE" }
        val tbsChildren = readChildren(der, tbs.contentStart, tbs.contentEnd)

        var idx = 0
        var version = 1
        if (idx < tbsChildren.size && tbsChildren[idx].tag == 0xA0) {
            val verTlv = readTlv(der, tbsChildren[idx].contentStart)
            version = decodeSmallInt(der, verTlv.contentStart, verTlv.contentEnd) + 1
            idx++
        }

        require(idx + 5 < tbsChildren.size) { "tbsCertificate is missing required fields" }
        val serialTlv = tbsChildren[idx++]
        val serialHex = der.sliceArray(serialTlv.contentStart until serialTlv.contentEnd).toHexLower()

        // signature AlgorithmIdentifier
        idx++

        val issuerTlv = tbsChildren[idx++]
        val issuerDer = der.sliceArray(issuerTlv.start until issuerTlv.end)
        val issuerRdns = parseName(der, issuerTlv)

        val validityTlv = tbsChildren[idx++]
        val validityChildren = readChildren(der, validityTlv.contentStart, validityTlv.contentEnd)
        require(validityChildren.size >= 2) { "Validity must contain notBefore and notAfter" }
        val notBefore = parseAsn1Time(der, validityChildren[0])
        val notAfter = parseAsn1Time(der, validityChildren[1])

        val subjectTlv = tbsChildren[idx++]
        val subjectDer = der.sliceArray(subjectTlv.start until subjectTlv.end)
        val subjectRdns = parseName(der, subjectTlv)

        val spkiTlv = tbsChildren[idx++]
        val spkiDer = der.sliceArray(spkiTlv.start until spkiTlv.end)

        val extensions = mutableListOf<ParsedX509Extension>()
        while (idx < tbsChildren.size) {
            val field = tbsChildren[idx++]
            if (field.tag == 0xA3) {
                val extSeq = readTlv(der, field.contentStart)
                if (extSeq.tag == 0x30) {
                    for (extTlv in readChildren(der, extSeq.contentStart, extSeq.contentEnd)) {
                        if (extTlv.tag != 0x30) continue
                        val parts = readChildren(der, extTlv.contentStart, extTlv.contentEnd)
                        if (parts.size < 2) continue
                        val oid = decodeOid(der, parts[0].contentStart, parts[0].contentEnd)
                        var critical = false
                        val valueTlv =
                            if (parts.size >= 3 && parts[1].tag == 0x01) {
                                critical = parts[1].contentStart < parts[1].contentEnd && der[parts[1].contentStart].toInt() != 0
                                parts[2]
                            } else {
                                parts[1]
                            }
                        val valueBytes = der.sliceArray(valueTlv.contentStart until valueTlv.contentEnd)
                        extensions.add(ParsedX509Extension(oid = oid, critical = critical, value = valueBytes))
                    }
                }
            }
        }

        val basicConstraints = parseBasicConstraints(extensions.firstOrNull { it.oid == OID_EXT_BASIC_CONSTRAINTS }?.value)
        val ski = parseOctetStringContent(extensions.firstOrNull { it.oid == OID_EXT_SUBJECT_KEY_IDENTIFIER }?.value)
        val aki = parseAuthorityKeyIdentifier(extensions.firstOrNull { it.oid == OID_EXT_AUTHORITY_KEY_IDENTIFIER }?.value)
        val subjectAltNames = parseSubjectAltNames(extensions.firstOrNull { it.oid == OID_EXT_SUBJECT_ALT_NAME }?.value)

        return ParsedX509Certificate(
            der = der.copyOf(),
            version = version,
            serialNumberHex = serialHex,
            issuerDer = issuerDer,
            issuerRdns = issuerRdns,
            subjectDer = subjectDer,
            subjectRdns = subjectRdns,
            subjectPublicKeyInfoDer = spkiDer,
            notBefore = notBefore,
            notAfter = notAfter,
            extensions = extensions,
            isCa = basicConstraints?.first ?: false,
            pathLenConstraint = basicConstraints?.second,
            subjectKeyIdentifier = ski,
            authorityKeyIdentifier = aki,
            subjectAltNames = subjectAltNames,
        )
    }

    /**
     * Converts a Distinguished Name (sequence of RDNs) to its IETF RFC 4514 string representation.
     * Note: RFC 4514 reverses the RDN sequence order (most specific RDN first).
     */
    fun formatRfc4514DistinguishedName(rdns: List<List<X509AttributeTypeAndValue>>): String =
        rdns.asReversed().joinToString(",") { rdn ->
            rdn.joinToString("+") { atv ->
                val attrType = oidToRfc4514ShortName[atv.oid] ?: atv.oid
                "$attrType=${atv.rfc4514Value}"
            }
        }

    /**
     * Formats an attribute value according to IETF RFC 4514 clause 2.4.
     * For non-string ASN.1 types, returns `#<lowercase-hex-of-DER-encoding>`.
     */
    fun formatRfc4514AttributeValue(
        tag: Int,
        rawEncodedElement: ByteArray,
        decodedString: String?,
    ): String {
        if (decodedString == null) {
            return "#${rawEncodedElement.toHexLower()}"
        }
        return escapeRfc4514String(decodedString)
    }

    internal fun escapeRfc4514String(input: String): String {
        if (input.isEmpty()) return ""
        val sb = StringBuilder(input.length)
        for (i in input.indices) {
            val ch = input[i]
            val isFirst = i == 0
            val isLast = i == input.lastIndex
            when {
                isFirst && (ch == ' ' || ch == '#') -> sb.append('\\').append(ch)
                isLast && ch == ' ' -> sb.append('\\').append(ch)
                ch == '"' || ch == '+' || ch == ',' || ch == ';' || ch == '<' || ch == '>' || ch == '\\' ->
                    sb.append('\\').append(ch)
                ch.code < 0x20 || ch.code == 0x7F -> {
                    sb.append('\\')
                    sb.append(ch.code.toString(16).padStart(2, '0').lowercase())
                }
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }

    /**
     * Compares two X.509 Names according to RFC 5280 clause 7.1 (canonical RDN sequence
     * matching with case-folded whitespace-collapsed string preparation).
     */
    fun namesEqualRfc5280(
        leftDer: ByteArray,
        leftRdns: List<List<X509AttributeTypeAndValue>>,
        rightDer: ByteArray,
        rightRdns: List<List<X509AttributeTypeAndValue>>,
    ): Boolean {
        if (leftDer.contentEquals(rightDer)) return true
        if (leftRdns.size != rightRdns.size) return false
        return leftRdns.indices.all { i ->
            val lSet = leftRdns[i].map { it.oid to normalizeRfc5280Value(it) }.toSet()
            val rSet = rightRdns[i].map { it.oid to normalizeRfc5280Value(it) }.toSet()
            lSet == rSet
        }
    }

    private fun normalizeRfc5280Value(atv: X509AttributeTypeAndValue): String =
        atv.rawValue
            ?.trim()
            ?.replace(Regex("\\s+"), " ")
            ?.lowercase()
            ?: atv.rfc4514Value.lowercase()

    // --- ASN.1 DER primitives ---

    private data class DerTlv(
        val tag: Int,
        val start: Int,
        val contentStart: Int,
        val contentEnd: Int,
    ) {
        val end: Int get() = contentEnd
    }

    private fun readTlv(data: ByteArray, offset: Int): DerTlv {
        require(offset < data.size) { "Truncated ASN.1 DER at offset $offset" }
        var pos = offset
        val firstTag = data[pos++].toInt() and 0xFF
        if ((firstTag and 0x1F) == 0x1F) {
            // High-tag-number form
            while (pos < data.size && (data[pos].toInt() and 0x80) != 0) {
                pos++
            }
            require(pos < data.size) { "Truncated ASN.1 high-tag number at offset $offset" }
            pos++
        }
        require(pos < data.size) { "Truncated ASN.1 length at offset $offset" }
        val lenByte = data[pos++].toInt() and 0xFF
        require(lenByte != 0x80) { "Indefinite length is not valid in DER" }
        val length =
            if ((lenByte and 0x80) == 0) {
                lenByte
            } else {
                val numOctets = lenByte and 0x7F
                require(numOctets in 1..4 && pos + numOctets <= data.size) {
                    "Invalid DER length octets ($numOctets) at offset $offset"
                }
                var acc = 0
                repeat(numOctets) {
                    acc = (acc shl 8) or (data[pos++].toInt() and 0xFF)
                }
                acc
            }
        val end = pos + length
        require(end <= data.size && end >= pos) { "DER element exceeds buffer bounds ($end > ${data.size})" }
        return DerTlv(tag = firstTag, start = offset, contentStart = pos, contentEnd = end)
    }

    private fun readChildren(data: ByteArray, start: Int, end: Int): List<DerTlv> {
        val list = mutableListOf<DerTlv>()
        var pos = start
        while (pos < end) {
            val child = readTlv(data, pos)
            list.add(child)
            pos = child.end
        }
        return list
    }

    private fun decodeSmallInt(data: ByteArray, start: Int, end: Int): Int {
        var v = 0
        for (i in start until end) {
            v = (v shl 8) or (data[i].toInt() and 0xFF)
        }
        return v
    }

    private fun decodeOid(data: ByteArray, start: Int, end: Int): String {
        require(start < end) { "Empty OID" }
        val first = data[start].toInt() and 0xFF
        val arc0 = minOf(first / 40, 2)
        val arc1 = first - arc0 * 40
        val sb = StringBuilder().append(arc0).append('.').append(arc1)
        var pos = start + 1
        while (pos < end) {
            var value = 0L
            var b: Int
            do {
                require(pos < end) { "Truncated OID arc" }
                b = data[pos++].toInt() and 0xFF
                value = (value shl 7) or (b and 0x7F).toLong()
            } while ((b and 0x80) != 0)
            sb.append('.').append(value)
        }
        return sb.toString()
    }

    private fun parseName(data: ByteArray, nameTlv: DerTlv): List<List<X509AttributeTypeAndValue>> {
        if (nameTlv.tag != 0x30) return emptyList()
        val rdns = mutableListOf<List<X509AttributeTypeAndValue>>()
        for (rdnSet in readChildren(data, nameTlv.contentStart, nameTlv.contentEnd)) {
            if (rdnSet.tag != 0x31) continue
            val atvs = mutableListOf<X509AttributeTypeAndValue>()
            for (atvSeq in readChildren(data, rdnSet.contentStart, rdnSet.contentEnd)) {
                if (atvSeq.tag != 0x30) continue
                val parts = readChildren(data, atvSeq.contentStart, atvSeq.contentEnd)
                if (parts.size < 2) continue
                val oid = decodeOid(data, parts[0].contentStart, parts[0].contentEnd)
                val valTlv = parts[1]
                val rawElement = data.sliceArray(valTlv.start until valTlv.end)
                val decoded = decodeAsn1String(data, valTlv)
                val rfc4514 = formatRfc4514AttributeValue(valTlv.tag, rawElement, decoded)
                atvs.add(
                    X509AttributeTypeAndValue(
                        oid = oid,
                        rawValue = decoded,
                        rfc4514Value = rfc4514,
                    ),
                )
            }
            if (atvs.isNotEmpty()) {
                rdns.add(atvs)
            }
        }
        return rdns
    }

    private fun decodeAsn1String(data: ByteArray, tlv: DerTlv): String? {
        val bytes = data.sliceArray(tlv.contentStart until tlv.contentEnd)
        return when (tlv.tag) {
            0x0C, 0x13, 0x16, 0x14, 0x1A -> bytes.decodeToString()
            0x1E -> {
                // BMPString (UTF-16BE)
                if (bytes.size % 2 != 0) return null
                val chars = CharArray(bytes.size / 2)
                for (i in chars.indices) {
                    val hi = bytes[i * 2].toInt() and 0xFF
                    val lo = bytes[i * 2 + 1].toInt() and 0xFF
                    chars[i] = ((hi shl 8) or lo).toChar()
                }
                chars.concatToString()
            }
            0x1C -> {
                // UniversalString (UTF-32BE)
                if (bytes.size % 4 != 0) return null
                val sb = StringBuilder(bytes.size / 4)
                var i = 0
                while (i < bytes.size) {
                    val cp =
                        ((bytes[i].toInt() and 0xFF) shl 24) or
                            ((bytes[i + 1].toInt() and 0xFF) shl 16) or
                            ((bytes[i + 2].toInt() and 0xFF) shl 8) or
                            (bytes[i + 3].toInt() and 0xFF)
                    if (cp <= 0xFFFF) {
                        sb.append(cp.toChar())
                    } else {
                        val u = cp - 0x10000
                        sb.append((0xD800 + (u ushr 10)).toChar())
                        sb.append((0xDC00 + (u and 0x3FF)).toChar())
                    }
                    i += 4
                }
                sb.toString()
            }
            else -> null
        }
    }

    private fun parseAsn1Time(data: ByteArray, tlv: DerTlv): Instant {
        val raw = data.sliceArray(tlv.contentStart until tlv.contentEnd).decodeToString().trim()
        val iso =
            when (tlv.tag) {
                0x17 -> {
                    // UTCTime: YYMMDDHHMM[SS]Z (RFC 5280 §4.1.2.5.1: >= 50 -> 19xx, < 50 -> 20xx)
                    val yy = raw.substring(0, 2).toInt()
                    val yyyy = if (yy >= 50) 1900 + yy else 2000 + yy
                    val mm = raw.substring(2, 4)
                    val dd = raw.substring(4, 6)
                    val hh = raw.substring(6, 8)
                    val min = raw.substring(8, 10)
                    val rest = raw.substring(10)
                    val sec = if (rest.length >= 2 && rest[0].isDigit() && rest[1].isDigit()) rest.substring(0, 2) else "00"
                    val tz = if (rest.endsWith("Z")) "Z" else rest.drop(if (rest.length >= 2 && rest[0].isDigit()) 2 else 0).ifEmpty { "Z" }
                    "$yyyy-$mm-${dd}T$hh:$min:$sec$tz"
                }
                0x18 -> {
                    // GeneralizedTime: YYYYMMDDHHMMSS[.fff]Z
                    val yyyy = raw.substring(0, 4)
                    val mm = raw.substring(4, 6)
                    val dd = raw.substring(6, 8)
                    val hh = raw.substring(8, 10)
                    val min = raw.substring(10, 12)
                    val secAndRest = raw.substring(12)
                    val sec = if (secAndRest.length >= 2 && secAndRest[0].isDigit()) secAndRest.substring(0, 2) else "00"
                    val tail = secAndRest.drop(if (secAndRest.length >= 2 && secAndRest[0].isDigit()) 2 else 0).ifEmpty { "Z" }
                    "$yyyy-$mm-${dd}T$hh:$min:$sec$tail"
                }
                else -> throw IllegalArgumentException("Unsupported ASN.1 time tag 0x${tlv.tag.toString(16)}")
            }
        return Instant.parse(iso)
    }

    private fun parseBasicConstraints(extValue: ByteArray?): Pair<Boolean, Int?>? {
        if (extValue == null || extValue.isEmpty()) return null
        return runCatching {
            val seq = readTlv(extValue, 0)
            if (seq.tag != 0x30) return null
            val children = readChildren(extValue, seq.contentStart, seq.contentEnd)
            var isCa = false
            var pathLen: Int? = null
            for (child in children) {
                when (child.tag) {
                    0x01 -> isCa = child.contentStart < child.contentEnd && extValue[child.contentStart].toInt() != 0
                    0x02 -> pathLen = decodeSmallInt(extValue, child.contentStart, child.contentEnd)
                }
            }
            isCa to pathLen
        }.getOrNull()
    }

    private fun parseOctetStringContent(extValue: ByteArray?): ByteArray? {
        if (extValue == null || extValue.isEmpty()) return null
        return runCatching {
            val tlv = readTlv(extValue, 0)
            if (tlv.tag == 0x04) extValue.sliceArray(tlv.contentStart until tlv.contentEnd) else null
        }.getOrNull()
    }

    private fun parseAuthorityKeyIdentifier(extValue: ByteArray?): ByteArray? {
        if (extValue == null || extValue.isEmpty()) return null
        return runCatching {
            val seq = readTlv(extValue, 0)
            if (seq.tag != 0x30) return null
            val keyId = readChildren(extValue, seq.contentStart, seq.contentEnd).firstOrNull { it.tag == 0x80 }
            keyId?.let { extValue.sliceArray(it.contentStart until it.contentEnd) }
        }.getOrNull()
    }

    private fun parseSubjectAltNames(extValue: ByteArray?): List<ParsedSubjectAltName> {
        if (extValue == null || extValue.isEmpty()) return emptyList()
        return runCatching {
            val seq = readTlv(extValue, 0)
            if (seq.tag != 0x30) return emptyList()
            readChildren(extValue, seq.contentStart, seq.contentEnd).mapNotNull { gn ->
                val bytes = extValue.sliceArray(gn.contentStart until gn.contentEnd)
                when (gn.tag) {
                    0x81 -> ParsedSubjectAltName(type = "rfc822Name", value = bytes.decodeToString())
                    0x82 -> ParsedSubjectAltName(type = "dNSName", value = bytes.decodeToString())
                    0x86 -> ParsedSubjectAltName(type = "uniformResourceIdentifier", value = bytes.decodeToString())
                    0xA4 -> {
                        val nameTlv = readTlv(extValue, gn.contentStart)
                        val rdns = parseName(extValue, nameTlv)
                        ParsedSubjectAltName(type = "directoryName", value = formatRfc4514DistinguishedName(rdns))
                    }
                    else -> null
                }
            }
        }.getOrDefault(emptyList())
    }

    private fun ByteArray.toHexLower(): String {
        val hex = "0123456789abcdef"
        val out = CharArray(size * 2)
        for (i in indices) {
            val b = this[i].toInt() and 0xFF
            out[i * 2] = hex[b ushr 4]
            out[i * 2 + 1] = hex[b and 0x0F]
        }
        return out.concatToString()
    }
}

data class X509AttributeTypeAndValue(
    val oid: String,
    val rawValue: String?,
    val rfc4514Value: String,
)

data class ParsedX509Extension(
    val oid: String,
    val critical: Boolean,
    val value: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ParsedX509Extension) return false
        return oid == other.oid && critical == other.critical && value.contentEquals(other.value)
    }

    override fun hashCode(): Int {
        var result = oid.hashCode()
        result = 31 * result + critical.hashCode()
        result = 31 * result + value.contentHashCode()
        return result
    }
}

data class ParsedSubjectAltName(
    val type: String,
    val value: String,
)

data class ParsedX509Certificate(
    val der: ByteArray,
    val version: Int,
    val serialNumberHex: String,
    val issuerDer: ByteArray,
    val issuerRdns: List<List<X509AttributeTypeAndValue>>,
    val subjectDer: ByteArray,
    val subjectRdns: List<List<X509AttributeTypeAndValue>>,
    val subjectPublicKeyInfoDer: ByteArray,
    val notBefore: Instant,
    val notAfter: Instant,
    val extensions: List<ParsedX509Extension>,
    val isCa: Boolean,
    val pathLenConstraint: Int?,
    val subjectKeyIdentifier: ByteArray?,
    val authorityKeyIdentifier: ByteArray?,
    val subjectAltNames: List<ParsedSubjectAltName>,
) {
    val subjectRfc4514: String by lazy { X509DerInspector.formatRfc4514DistinguishedName(subjectRdns) }
    val issuerRfc4514: String by lazy { X509DerInspector.formatRfc4514DistinguishedName(issuerRdns) }

    /** Returns decoded ASN.1 string values (falling back to RFC 4514 hex for non-string DER) of all Subject DN attributes matching [attributeNameOrOid]. */
    fun subjectAttributeValues(attributeNameOrOid: String): List<String> {
        val targetOid = X509DerInspector.resolveAttributeOid(attributeNameOrOid)
        return subjectRdns.flatten().filter { it.oid == targetOid }.map { it.rawValue ?: it.rfc4514Value }
    }

    /** Returns decoded ASN.1 string values (falling back to RFC 4514 hex for non-string DER) of all Issuer DN attributes matching [attributeNameOrOid]. */
    fun issuerAttributeValues(attributeNameOrOid: String): List<String> {
        val targetOid = X509DerInspector.resolveAttributeOid(attributeNameOrOid)
        return issuerRdns.flatten().filter { it.oid == targetOid }.map { it.rawValue ?: it.rfc4514Value }
    }

    /** Returns RFC 4514 string values of all Subject DN attributes matching [attributeNameOrOid]. */
    fun subjectAttributesRfc4514(attributeNameOrOid: String): List<String> {
        val targetOid = X509DerInspector.resolveAttributeOid(attributeNameOrOid)
        return subjectRdns.flatten().filter { it.oid == targetOid }.map { it.rfc4514Value }
    }

    /** Returns RFC 4514 string values of all Issuer DN attributes matching [attributeNameOrOid]. */
    fun issuerAttributesRfc4514(attributeNameOrOid: String): List<String> {
        val targetOid = X509DerInspector.resolveAttributeOid(attributeNameOrOid)
        return issuerRdns.flatten().filter { it.oid == targetOid }.map { it.rfc4514Value }
    }

    /**
     * ETSI TS 119 605 clause 4.4.4 `PRO-4.4.4-01` (i)(a):
     * True iff the public key (`SubjectPublicKeyInfo`) and associated Subject Name
     * match per IETF RFC 5280 clause 6.1.1 (independent of serial number or certificate wrapper).
     */
    fun matchesPublicKeyAndSubjectName(other: ParsedX509Certificate): Boolean =
        subjectPublicKeyInfoDer.contentEquals(other.subjectPublicKeyInfoDer) &&
            X509DerInspector.namesEqualRfc5280(subjectDer, subjectRdns, other.subjectDer, other.subjectRdns)

    /**
     * True iff [candidateIssuer] could prospectively be the issuer of this certificate
     * (issuer DN == candidateIssuer.subject DN, and if both AKI and SKI are present they match).
     */
    fun hasProspectiveIssuer(candidateIssuer: ParsedX509Certificate): Boolean {
        if (!X509DerInspector.namesEqualRfc5280(issuerDer, issuerRdns, candidateIssuer.subjectDer, candidateIssuer.subjectRdns)) {
            return false
        }
        if (authorityKeyIdentifier != null && candidateIssuer.subjectKeyIdentifier != null) {
            return authorityKeyIdentifier.contentEquals(candidateIssuer.subjectKeyIdentifier)
        }
        return true
    }

    /** True iff this certificate is self-issued (subject DN == issuer DN). */
    fun isSelfIssued(): Boolean =
        X509DerInspector.namesEqualRfc5280(issuerDer, issuerRdns, subjectDer, subjectRdns)

    override fun equals(other: Any?): Boolean = this === other || (other is ParsedX509Certificate && der.contentEquals(other.der))

    override fun hashCode(): Int = der.contentHashCode()
}
