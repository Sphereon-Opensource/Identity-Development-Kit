/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl.der

import com.sphereon.trust.eudi.wrp.WrpOids

/** A subject or issuer attribute: OID and decoded string value. */
internal data class NameAttribute(
    val oid: String,
    val value: String,
)

internal data class X509Extension(
    val oid: String,
    val critical: Boolean,
    val value: ByteArray,
)

internal data class SanEntries(
    val uris: List<String> = emptyList(),
    val emails: List<String> = emptyList(),
    val phones: List<String> = emptyList(),
    val dnsNames: List<String> = emptyList(),
)

internal data class PolicyEntries(
    val oids: List<String>,
    val cpsUris: List<String>,
)

/** The fields of an X.509 certificate this module reads, decoded with [Der]. */
internal class X509Fields private constructor(
    val issuerRaw: ByteArray,
    val subjectRaw: ByteArray,
    val subject: List<NameAttribute>,
    val extensions: List<X509Extension>,
) {
    fun subjectValues(oid: String): List<String> = subject.filter { it.oid == oid }.map { it.value }

    fun subjectValue(oid: String): String? = subjectValues(oid).firstOrNull()

    fun extension(oid: String): X509Extension? = extensions.firstOrNull { it.oid == oid }

    val selfIssued: Boolean get() = issuerRaw.contentEquals(subjectRaw)

    fun subjectAltNames(): SanEntries {
        val ext = extension(WrpOids.EXT_SUBJECT_ALT_NAME) ?: return SanEntries()
        val uris = mutableListOf<String>()
        val emails = mutableListOf<String>()
        val phones = mutableListOf<String>()
        val dns = mutableListOf<String>()
        Der.parse(ext.value).children.forEach { name ->
            when {
                name.tagClass == Der.CLASS_CONTEXT && name.tagNumber == 0 && name.constructed -> {
                    // otherName ::= SEQUENCE { type-id OID, value [0] EXPLICIT ANY } (implicitly tagged [0])
                    val parts = name.children
                    val typeId = parts.getOrNull(0)?.takeIf { it.tag == Der.OID }?.let { Der.oidString(it.content) }
                    val wrapped = parts.getOrNull(1)?.takeIf { it.isContext(0) }?.children?.firstOrNull()
                    if (typeId == WrpOids.TELEPHONE_NUMBER && wrapped != null) {
                        phones += Der.string(wrapped)
                    }
                }
                name.isContext(1) && !name.constructed -> emails += name.content.decodeToString()
                name.isContext(2) && !name.constructed -> dns += name.content.decodeToString()
                name.isContext(6) && !name.constructed -> uris += name.content.decodeToString()
            }
        }
        return SanEntries(uris, emails, phones, dns)
    }

    fun certificatePolicies(): PolicyEntries {
        val ext = extension(WrpOids.EXT_CERTIFICATE_POLICIES) ?: return PolicyEntries(emptyList(), emptyList())
        val oids = mutableListOf<String>()
        val cps = mutableListOf<String>()
        Der.parse(ext.value).children.forEach { info ->
            val parts = info.children
            parts.getOrNull(0)?.takeIf { it.tag == Der.OID }?.let { oids += Der.oidString(it.content) }
            parts.getOrNull(1)?.takeIf { it.tag == Der.SEQUENCE }?.children?.forEach { qualifier ->
                val q = qualifier.children
                val qOid = q.getOrNull(0)?.takeIf { it.tag == Der.OID }?.let { Der.oidString(it.content) }
                if (qOid == WrpOids.QUALIFIER_CPS) {
                    q.getOrNull(1)?.let { cps += Der.string(it) }
                }
            }
        }
        return PolicyEntries(oids, cps)
    }

    /** True / false for basicConstraints cA, false when the extension is absent. */
    fun isCa(): Boolean {
        val ext = extension(WrpOids.EXT_BASIC_CONSTRAINTS) ?: return false
        val first = Der.parse(ext.value).children.firstOrNull() ?: return false
        return first.tag == Der.BOOLEAN && first.content.isNotEmpty() && first.content[0].toInt() != 0
    }

    /** digitalSignature bit (0) of keyUsage, or null when the extension is absent. */
    fun digitalSignature(): Boolean? {
        val ext = extension(WrpOids.EXT_KEY_USAGE) ?: return null
        val bits = Der.parse(ext.value)
        if (bits.tag != Der.BIT_STRING || bits.content.size < 2) return false
        return bits.content[1].toInt() and 0x80 != 0
    }

    companion object {
        fun parse(der: ByteArray): X509Fields {
            val certificate = Der.parse(der)
            require(certificate.tag == Der.SEQUENCE) { "Certificate is not a SEQUENCE" }
            val tbs = certificate.children.firstOrNull() ?: error("Certificate has no tbsCertificate")
            val fields = tbs.children
            val base = if (fields.firstOrNull()?.isContext(0) == true) 1 else 0
            val issuer = fields.getOrNull(base + 2) ?: error("tbsCertificate has no issuer")
            val subject = fields.getOrNull(base + 4) ?: error("tbsCertificate has no subject")
            val extensions =
                fields
                    .drop(base + 6)
                    .firstOrNull { it.isContext(3) }
                    ?.children
                    ?.firstOrNull()
                    ?.children
                    .orEmpty()
                    .map { ext ->
                        val parts = ext.children
                        val oid = Der.oidString(parts[0].content)
                        val critical = parts.size == 3 && parts[1].tag == Der.BOOLEAN && parts[1].content.firstOrNull()?.toInt() != 0
                        X509Extension(oid, critical, parts.last().content)
                    }
            return X509Fields(issuer.encoded, subject.encoded, readName(subject), extensions)
        }

        private fun readName(name: DerElement): List<NameAttribute> =
            name.children.flatMap { rdn ->
                rdn.children.mapNotNull { atv ->
                    val parts = atv.children
                    val oid = parts.getOrNull(0)?.takeIf { it.tag == Der.OID } ?: return@mapNotNull null
                    val value = parts.getOrNull(1) ?: return@mapNotNull null
                    NameAttribute(Der.oidString(oid.content), Der.string(value))
                }
            }
    }
}
