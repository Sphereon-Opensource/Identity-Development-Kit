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
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.Asn1Time
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.encoding.parse
import kotlin.jvm.JvmOverloads
import kotlin.jvm.JvmStatic
import kotlin.time.Instant

/**
 * CRL reason codes from RFC 5280 section 5.3.1.
 */
enum class CrlReason(
    val code: Int,
    val value: String,
) {
    UNSPECIFIED(0, "unspecified"),
    KEY_COMPROMISE(1, "keyCompromise"),
    CA_COMPROMISE(2, "cACompromise"),
    AFFILIATION_CHANGED(3, "affiliationChanged"),
    SUPERSEDED(4, "superseded"),
    CESSATION_OF_OPERATION(5, "cessationOfOperation"),
    CERTIFICATE_HOLD(6, "certificateHold"),
    REMOVE_FROM_CRL(8, "removeFromCRL"),
    PRIVILEGE_WITHDRAWN(9, "privilegeWithdrawn"),
    AA_COMPROMISE(10, "aACompromise"),
    ;

    companion object {
        @JvmStatic
        fun fromCode(code: Int): CrlReason =
            entries.firstOrNull { it.code == code } ?: throw IllegalArgumentException("Unknown CRL reason code $code")

        @JvmStatic
        fun fromValue(value: String): CrlReason =
            entries.firstOrNull { it.value.equals(value, ignoreCase = true) || it.name.equals(value, ignoreCase = true) }
                ?: throw IllegalArgumentException("Unknown CRL reason '$value'")
    }
}

/**
 * One revoked certificate in a CRL.
 *
 * @property serialNumber the certificate serial number as an unsigned big-endian magnitude.
 * @property reason the reason code; [CrlReason.UNSPECIFIED] or null omits the reasonCode entry
 *   extension, as RFC 5280 recommends.
 */
data class X509CrlEntry
    @JvmOverloads
    constructor(
        val serialNumber: ByteArray,
        val revocationTime: Instant,
        val reason: CrlReason? = null,
        val invalidityDate: Instant? = null,
    ) {
        override fun equals(other: Any?): Boolean =
            other is X509CrlEntry &&
                serialNumber.contentEquals(other.serialNumber) &&
                revocationTime == other.revocationTime &&
                reason == other.reason &&
                invalidityDate == other.invalidityDate

        override fun hashCode(): Int {
            var result = serialNumber.contentHashCode()
            result = 31 * result + revocationTime.hashCode()
            result = 31 * result + (reason?.hashCode() ?: 0)
            result = 31 * result + (invalidityDate?.hashCode() ?: 0)
            return result
        }
    }

/**
 * Encodes X.509 v2 certificate revocation lists (RFC 5280 section 5).
 *
 * The CRL is produced in two steps so the signature can be created by a KMS: [encodeTbsCertList]
 * returns the bytes to sign, [assemble] wraps them with the algorithm and signature.
 */
object X509CrlEncoder {
    /**
     * @param issuerName the DER encoded issuer Name; it must equal the issuer field of the revoked certificates.
     * @param authorityKeyIdentifier the CA's subject key identifier, added as authorityKeyIdentifier CRL extension.
     */
    fun encodeTbsCertList(
        signatureAlgorithm: X509AlgorithmIdentifier,
        issuerName: ByteArray,
        thisUpdate: Instant,
        nextUpdate: Instant?,
        entries: List<X509CrlEntry>,
        crlNumber: Long,
        authorityKeyIdentifier: ByteArray?,
    ): ByteArray {
        require(crlNumber >= 0) { "CRL number must be non-negative" }
        require(nextUpdate == null || nextUpdate > thisUpdate) { "CRL nextUpdate must be after thisUpdate" }
        return Asn1.Sequence {
            +Asn1.Int(1) // v2
            +signatureAlgorithm.element
            +Asn1Element.parse(issuerName)
            +Asn1Time(thisUpdate)
            nextUpdate?.let { +Asn1Time(it) }
            if (entries.isNotEmpty()) {
                +Asn1.Sequence {
                    entries.forEach { entry ->
                        +Asn1.Sequence {
                            +Asn1Integer.fromUnsignedByteArray(entry.serialNumber)
                            +Asn1Time(entry.revocationTime)
                            val entryExtensions = entryExtensions(entry)
                            if (entryExtensions.isNotEmpty()) {
                                +Asn1.Sequence { entryExtensions.forEach { +it } }
                            }
                        }
                    }
                }
            }
            +Asn1.ExplicitlyTagged(0uL) {
                +Asn1.Sequence {
                    authorityKeyIdentifier?.let {
                        +extension(X509ExtensionOids.AUTHORITY_KEY_IDENTIFIER, false, X509ExtensionEncoder.encodeAuthorityKeyIdentifier(it))
                    }
                    +extension(X509ExtensionOids.CRL_NUMBER, false, Asn1.Int(crlNumber).derEncoded)
                }
            }
        }.derEncoded
    }

    /** Builds the CertificateList from the signed TBS bytes and the BIT STRING signature content. */
    fun assemble(
        tbsCertList: ByteArray,
        signatureAlgorithm: X509AlgorithmIdentifier,
        signatureValue: ByteArray,
    ): ByteArray =
        Asn1.Sequence {
            +Asn1Element.parse(tbsCertList)
            +signatureAlgorithm.element
            +Asn1.BitString(signatureValue)
        }.derEncoded

    private fun entryExtensions(entry: X509CrlEntry): List<Asn1Element> =
        buildList {
            val reason = entry.reason
            if (reason != null && reason != CrlReason.UNSPECIFIED) {
                add(extension(X509ExtensionOids.REASON_CODE, false, Asn1.Enumerated(reason.code).derEncoded))
            }
            entry.invalidityDate?.let {
                add(extension(X509ExtensionOids.INVALIDITY_DATE, false, Asn1Time(it, Asn1Time.Format.GENERALIZED).encodeToTlv().derEncoded))
            }
        }

    private fun extension(
        oid: String,
        critical: Boolean,
        value: ByteArray,
    ): Asn1Element =
        Asn1.Sequence {
            +ObjectIdentifier(oid)
            if (critical) +Asn1.Bool(true)
            +Asn1.OctetString(value)
        }
}
