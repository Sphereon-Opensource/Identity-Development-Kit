/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.core.revocation

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.encoding.parse
import com.sphereon.crypto.core.interop.toX509Certificate
import com.sphereon.crypto.core.x509.X509ExtensionOids
import com.sphereon.crypto.core.x509.certificateFromDer
import com.sphereon.crypto.core.x509.extractUriFromTaggedObject
import com.sphereon.crypto.core.x509.isAccessMethodOid

/**
 * Cross-platform utilities for extracting revocation-related information from certificates.
 */
object CertificateRevocationUtils {
    /** OID for OCSP access method (1.3.6.1.5.5.7.48.1) */
    private const val OCSP_ACCESS_METHOD = "1.3.6.1.5.5.7.48.1"

    /**
     * Extracts the OCSP responder URL from the Authority Information Access extension.
     */
    fun extractOcspUrl(certificateDer: ByteArray): String? {
        return try {
            val cert = certificateFromDer(certificateDer)
            val x509Cert = cert.toX509Certificate()
            val exts = x509Cert.tbsCertificate.extensions ?: return null
            val aiaExt =
                exts.firstOrNull {
                    it.oid.toString() == X509ExtensionOids.AUTHORITY_INFORMATION_ACCESS
                } ?: return null

            val seq = Asn1Element.parse(aiaExt.value) as? Asn1Sequence ?: return null

            for (accessDesc in seq.children) {
                val adSeq = accessDesc as? Asn1Sequence ?: continue
                if (adSeq.children.size < 2) {
                    continue
                }

                if (isAccessMethodOid(adSeq.children.first(), listOf(OCSP_ACCESS_METHOD))) {
                    return extractUriFromTaggedObject(adSeq.children[1])
                }
            }
            null
        } catch (_: Asn1Exception) {
            null
        } catch (_: Exception) {
            // Ignored: failed to extract OCSP URL from certificate
            null
        }
    }

    /**
     * Extracts CRL Distribution Point URLs from the CDP extension.
     */
    fun extractCdpUrls(certificateDer: ByteArray): List<String> {
        return try {
            val cert = certificateFromDer(certificateDer)
            val x509Cert = cert.toX509Certificate()
            val exts = x509Cert.tbsCertificate.extensions ?: return emptyList()
            val cdpExt =
                exts.firstOrNull {
                    it.oid.toString() == X509ExtensionOids.CRL_DISTRIBUTION_POINTS
                } ?: return emptyList()

            val points = parseDer(cdpExt.value).asSequence().children
            points.flatMap { point ->
                val fields = DerFields(point)
                val name = fields.optional(0xa0)?.explicit(0xa0)
                val reasons = fields.optional(0x81)
                val crlIssuer = fields.optional(0xa2)
                fields.finish()
                if (name?.hasTag(0xa0) == true && reasons == null && crlIssuer == null) {
                    name.asStructure().children.filter { it.hasTag(0x86) }
                        .map { it.asPrimitive().content.decodeToString(throwOnInvalidSequence = true) }
                        .filter { it.startsWith("http://", ignoreCase = true) || it.startsWith("https://", ignoreCase = true) }
                } else {
                    emptyList()
                }
            }
        } catch (_: Asn1Exception) {
            emptyList()
        } catch (_: Exception) {
            // Ignored: failed to extract CDP URLs from certificate
            emptyList()
        }
    }

    /**
     * Extracts the serial number from a DER-encoded certificate.
     */
    fun extractSerialNumber(certificateDer: ByteArray): String? =
        try {
            certificateFromDer(certificateDer).serialNumber
        } catch (_: Asn1Exception) {
            null
        } catch (_: Exception) {
            // Ignored: failed to extract serial number from certificate
            null
        }

}
