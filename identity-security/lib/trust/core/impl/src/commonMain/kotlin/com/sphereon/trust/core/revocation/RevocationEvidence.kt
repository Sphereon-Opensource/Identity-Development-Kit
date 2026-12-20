/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.core.revocation

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Element.Tag
import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.Asn1Time
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.crypto.pki.X509Certificate
import at.asitplus.awesn1.encoding.parse
import com.sphereon.core.api.cache.ScopedCache
import com.sphereon.crypto.core.generic.Curve
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.interop.resolveEcdsaKmpCurve
import com.sphereon.crypto.core.interop.resolveEcdsaKmpDigest
import com.sphereon.crypto.core.interop.resolveRSAKmpDigest
import com.sphereon.crypto.core.interop.toEcdsaPublicKey
import com.sphereon.crypto.core.interop.toEdDsaPublicKey
import com.sphereon.crypto.core.interop.toJwk
import com.sphereon.crypto.core.interop.toRsaPkcs1PublicKey
import com.sphereon.crypto.core.interop.toRsaPssPublicKey
import com.sphereon.crypto.core.interop.toSignatureAlgorithm
import com.sphereon.crypto.core.interop.x509CertificateFromDer
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.ECDSA
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsChannel
import io.ktor.http.HttpHeaders
import io.ktor.http.isSuccess
import io.ktor.utils.io.readAvailable
import kotlinx.coroutines.CancellationException
import org.kotlincrypto.hash.sha2.SHA256
import kotlin.io.encoding.Base64
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Instant

internal inline fun <T> decodeAsn1Evidence(block: () -> T): T =
    try {
        block()
    } catch (invalid: Asn1Exception) {
        throw IllegalArgumentException("Invalid revocation ASN.1 evidence: ${invalid.message}", invalid)
    }

internal fun parseDer(bytes: ByteArray): Asn1Element =
    Asn1Element.parse(bytes).also { require(it.derEncoded.contentEquals(bytes)) { "Invalid DER encoding" } }

internal fun Asn1Element.hasTag(octet: Int): Boolean = tag.encodedTag.contentEquals(byteArrayOf(octet.toByte()))

internal fun Asn1Element.explicit(octet: Int): Asn1Element {
    require(hasTag(octet)) { "Unexpected ASN.1 context tag" }
    return asStructure().children.single()
}

internal fun Asn1Element.primitive(tag: Tag): ByteArray {
    require(this.tag == tag) { "Unexpected ASN.1 primitive tag" }
    return asPrimitive().content
}

internal fun Asn1Element.oid(): String =
    ObjectIdentifier.decodeFromAsn1ContentBytes(primitive(Tag.OID)).toString()

internal fun Asn1Element.revocationReason(): RevocationReason {
    val value = primitive(Tag.ENUM)
    require(value.size == 1) { "Invalid revocation reason" }
    return requireNotNull(RevocationReason.fromCode(value[0].toInt())) { "Unknown revocation reason" }
}

internal fun Asn1Element.serial(): ByteArray {
    val bytes = primitive(Tag.INT)
    require(bytes.isNotEmpty() && bytes.first() >= 0) { "Invalid certificate serial number" }
    val start = bytes.indexOfFirst { it != 0.toByte() }
    return if (start < 0) byteArrayOf(0) else bytes.copyOfRange(start, bytes.size)
}

internal fun Asn1Element.time(generalizedOnly: Boolean = false): Instant {
    require(tag == Tag.TIME_GENERALIZED || (!generalizedOnly && tag == Tag.TIME_UTC)) { "Invalid revocation time tag" }
    val date = asPrimitive().content
    require(date.size == (if (tag == Tag.TIME_GENERALIZED) 15 else 13) &&
        date.last() == 'Z'.code.toByte() && date.dropLast(1).all { it.toInt() in 48..57 }) { "Invalid revocation time encoding" }
    return Asn1Time.decodeFromTlv(asPrimitive(), tag).instant
}

internal class DerFields(private val fields: List<Asn1Element>) {
    constructor(sequence: Asn1Element) : this(sequence.asSequence().children)

    private var index = 0

    fun next(): Asn1Element = requireNotNull(fields.getOrNull(index++)) { "Missing required ASN.1 field" }

    fun optional(tag: Tag): Asn1Element? = fields.getOrNull(index)?.takeIf { it.tag == tag }?.also { index++ }

    fun optional(octet: Int): Asn1Element? = fields.getOrNull(index)?.takeIf { it.hasTag(octet) }?.also { index++ }

    fun finish() = require(index == fields.size) { "Unexpected ASN.1 fields" }
}

internal data class EvidenceExtension(val oid: String, val critical: Boolean, val value: ByteArray)

internal fun Asn1Element.extensions(): List<EvidenceExtension> {
    val ids = mutableSetOf<String>()
    return asSequence().children.map { extension ->
        val fields = DerFields(extension)
        val oid = fields.next().oid()
        require(ids.add(oid)) { "Duplicate extension $oid" }
        val critical = fields.optional(Tag.BOOL)?.asPrimitive()?.content?.let {
            require(it.size == 1 && it[0] == 0xff.toByte()) { "Invalid extension critical flag" }
            true
        } ?: false
        val value = fields.next().primitive(Tag.OCTET_STRING)
        fields.finish()
        EvidenceExtension(oid, critical, value)
    }.also { require(it.isNotEmpty()) { "Empty extensions sequence" } }
}

internal data class RevocationCertificate(val x509: X509Certificate, val der: ByteArray) {
    private val certificateFields = parseDer(der).asSequence().children.also { require(it.size == 3) }
    private val tbs = certificateFields.first().asSequence().children
    private val offset = if (tbs.first().hasTag(0xa0)) 1 else 0
    val serialField = tbs[offset]
    val issuerName = tbs[offset + 2].asSequence().derEncoded
    val subjectName = tbs[offset + 4].asSequence().derEncoded
    val keyBytes = x509.tbsCertificate.subjectPublicKeyInfo.subjectPublicKey.rawBytes

    fun allowsKeyUsage(bit: Int): Boolean {
        val keyUsage = x509.tbsCertificate.extensions.orEmpty().singleOrNull { it.oid.toString() == "2.5.29.15" }
            ?: return true
        val bits = parseDer(keyUsage.value).primitive(Tag.BIT_STRING)
        return bits.size > 1 && (bits[1].toInt() and (0x80 shr bit)) != 0
    }

    suspend fun isIssuedBy(issuer: RevocationCertificate): Boolean =
        issuerName.contentEquals(issuer.subjectName) &&
            tbs[offset + 1].derEncoded.contentEquals(certificateFields[1].derEncoded) &&
            issuer.verifies(certificateFields[0].asSequence(), certificateFields[1], certificateFields[2])

    suspend fun verifies(
        signedData: Asn1Sequence,
        algorithmField: Asn1Element,
        signatureField: Asn1Element,
    ): Boolean {
        val identifier = X509AlgorithmIdentifier(algorithmField.asSequence())
        val parameters = identifier.parameters
        require(algorithmField.asSequence().children.size in 1..2) { "Invalid signature algorithm identifier" }
        val bits = signatureField.primitive(Tag.BIT_STRING)
        require(bits.size > 1 && bits[0] == 0.toByte()) { "Invalid signature BIT STRING" }
        val signature = bits.copyOfRange(1, bits.size)
        val input = signedData.derEncoded
        val key = x509.tbsCertificate.subjectPublicKeyInfo.toJwk()
        val provider = CryptographyProvider.Default

        if (identifier.oid.toString() == "1.2.840.113549.1.1.10") {
            val pss = requireNotNull(identifier.rsaSsaPssParams) { "Missing RSA-PSS parameters" }
            val hash = pss.effectiveHashAlgorithm
            val mask = pss.effectiveMaskGenAlgorithm
            require(mask.oid.toString() == "1.2.840.113549.1.1.8" &&
                X509AlgorithmIdentifier(requireNotNull(mask.parameters).asSequence()).oid == hash.oid &&
                pss.effectiveTrailerField == 1) { "Unsupported RSA-PSS parameters" }
            val (algorithm, saltLength) = when (hash.oid.toString()) {
                "2.16.840.1.101.3.4.2.1" -> SignatureAlgorithm.RSA_SSA_PSS_SHA256_MGF1 to 32
                "2.16.840.1.101.3.4.2.2" -> SignatureAlgorithm.RSA_SSA_PSS_SHA384_MGF1 to 48
                "2.16.840.1.101.3.4.2.3" -> SignatureAlgorithm.RSA_SSA_PSS_SHA512_MGF1 to 64
                else -> throw IllegalArgumentException("Unsupported RSA-PSS digest")
            }
            require(pss.effectiveSaltLength == saltLength) { "Unsupported RSA-PSS salt length" }
            return key.toRsaPssPublicKey(provider, resolveRSAKmpDigest(algorithm))
                .signatureVerifier().tryVerifySignature(input, signature)
        }

        return when (val algorithm = identifier.toSignatureAlgorithm()) {
            SignatureAlgorithm.ECDSA_SHA256, SignatureAlgorithm.ECDSA_SHA384, SignatureAlgorithm.ECDSA_SHA512 -> {
                require(parameters == null) { "Unexpected ECDSA parameters" }
                val curve = resolveEcdsaKmpCurve(Curve.fromJose(requireNotNull(key.crv)))
                key.toEcdsaPublicKey(provider, curve)
                    .signatureVerifier(resolveEcdsaKmpDigest(algorithm), ECDSA.SignatureFormat.DER)
                    .tryVerifySignature(input, signature)
            }
            SignatureAlgorithm.RSA_SHA256, SignatureAlgorithm.RSA_SHA384, SignatureAlgorithm.RSA_SHA512 -> {
                require(parameters == null || parameters.primitive(Tag.NULL).isEmpty()) { "Unexpected RSA parameters" }
                key.toRsaPkcs1PublicKey(provider, resolveRSAKmpDigest(algorithm)).signatureVerifier()
                    .tryVerifySignature(input, signature)
            }
            SignatureAlgorithm.ED25519, SignatureAlgorithm.ED448 -> {
                require(parameters == null) { "Unexpected EdDSA parameters" }
                val curve = if (algorithm == SignatureAlgorithm.ED25519) Curve.Ed25519 else Curve.Ed448
                require(Curve.fromJose(requireNotNull(key.crv)) == curve) { "EdDSA key does not match signature algorithm" }
                key.toEdDsaPublicKey(provider, curve).signatureVerifier().tryVerifySignature(input, signature)
            }
            else -> throw IllegalArgumentException("Unsupported revocation signature algorithm")
        }
    }

    companion object {
        fun parse(der: ByteArray): RevocationCertificate = decodeAsn1Evidence {
            RevocationCertificate(x509CertificateFromDer(der), der)
        }
    }
}

internal data class RevocationEvidence(val result: RevocationCheckResult, val nextUpdate: Instant?) {
    fun cacheTtl(options: RevocationCheckOptions): Duration =
        nextUpdate?.let { minOf(it - Clock.System.now(), options.maxCacheAgeMs.milliseconds) } ?: Duration.ZERO
}

internal fun revocationCacheKey(
    issuer: RevocationCertificate,
    certificate: RevocationCertificate,
    url: String,
): String =
    "${SHA256().digest(issuer.der).toHexString()}/${certificate.serialField.serial().toHexString()}/$url"

internal suspend fun ScopedCache<String, String>.verifiedEvidence(
    key: String,
    options: RevocationCheckOptions,
    validate: suspend (ByteArray) -> RevocationEvidence,
    download: suspend () -> ByteArray,
): RevocationCheckResult {
    if (options.useCache && options.maxCacheAgeMs > 0) {
        try {
            getApp(key)?.let { cached ->
                val (storedAt, body) = cached.split(':', limit = 2)
                val age = Clock.System.now() - Instant.fromEpochMilliseconds(storedAt.toLong())
                if (age >= Duration.ZERO && age < options.maxCacheAgeMs.milliseconds) {
                    val evidence = decodeAsn1Evidence { validate(Base64.decode(body)) }
                    if (evidence.cacheTtl(options) > Duration.ZERO) return evidence.result.copy(fromCache = true)
                }
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            // Validate fresh evidence if a cache entry cannot be used.
        }
    }

    val bytes = download()
    val evidence = decodeAsn1Evidence { validate(bytes) }
    val ttl = evidence.cacheTtl(options)
    if (options.useCache && ttl > Duration.ZERO) {
        try {
            putApp(key, "${evidence.result.checkedAt}:${Base64.encode(bytes)}", ttl)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            // A valid signed response is sufficient when cache storage is unavailable.
        }
    }
    return evidence.result
}

internal fun checkFreshness(thisUpdate: Instant, nextUpdate: Instant, now: Instant, skew: Duration) {
    require(thisUpdate <= now + skew) { "Revocation evidence thisUpdate is in the future" }
    require(nextUpdate > thisUpdate && nextUpdate > now - skew) { "Revocation evidence has expired or has an invalid update interval" }
}

internal suspend fun HttpResponse.readRevocationBody(limit: Int): ByteArray {
    require(status.isSuccess()) { "Revocation endpoint returned HTTP ${status.value}" }
    val length = headers[HttpHeaders.ContentLength]?.toLongOrNull()
    require(length == null || length in 0..limit.toLong()) { "Revocation response exceeds $limit bytes" }
    val channel = bodyAsChannel()
    val chunks = mutableListOf<ByteArray>()
    val buffer = ByteArray(8192)
    var total = 0
    while (true) {
        val count = channel.readAvailable(buffer)
        if (count < 0) break
        require(count <= limit - total) { "Revocation response exceeds $limit bytes" }
        if (count > 0) {
            chunks += buffer.copyOf(count)
            total += count
        }
    }
    return ByteArray(total).also { output ->
        var offset = 0
        for (chunk in chunks) {
            chunk.copyInto(output, offset)
            offset += chunk.size
        }
    }
}
