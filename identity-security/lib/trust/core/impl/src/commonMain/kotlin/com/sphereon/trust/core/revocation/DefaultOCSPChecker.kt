/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.core.revocation

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Element.Tag
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.encoding.Asn1
import com.sphereon.core.api.cache.CacheRequirements
import com.sphereon.core.api.cache.CacheService
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.di.session.SessionScope
import com.sphereon.ktor.http.client.provider.HttpClientFactory
import com.sphereon.ktor.http.client.provider.HttpClientOptions
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import io.ktor.client.request.header
import io.ktor.client.request.preparePost
import io.ktor.client.request.setBody
import io.ktor.http.ContentType
import io.ktor.http.contentType
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withTimeoutOrNull
import org.kotlincrypto.hash.sha1.SHA1
import org.kotlincrypto.hash.sha2.SHA256
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(scope = SessionScope::class, binding = binding<OCSPChecker>())
class DefaultOCSPChecker(
    private val httpClientFactory: HttpClientFactory,
    private val cacheService: CacheService,
    private val execution: SessionExecution,
) : OCSPChecker {
    private val logger = execution.log.logManager.withTag("DefaultOCSPChecker")
    private val httpClient by lazy { httpClientFactory.createClient(HttpClientOptions()) }
    private val cache by lazy { cacheService.getCache(CacheRequirements(namespace = "trust.revocation.ocsp.der")) }

    override suspend fun checkOCSP(
        certificate: ByteArray,
        issuerCertificate: ByteArray?,
        options: RevocationCheckOptions,
    ): RevocationCheckResult {
        return try {
            val issuer = RevocationCertificate.parse(requireNotNull(issuerCertificate) { "Issuer certificate is required for OCSP" })
            val leaf = RevocationCertificate.parse(certificate)
            decodeAsn1Evidence {
                require(leaf.isIssuedBy(issuer)) { "Certificate was not issued by the supplied issuer" }
            }
            val url = options.ocspResponderUrl ?: CertificateRevocationUtils.extractOcspUrl(certificate)
                ?: return unavailable("No OCSP responder URL found in certificate")
            val certId = decodeAsn1Evidence { OcspCertId(leaf, issuer, options.ocspCertIdHash) }
            cache.verifiedEvidence(
                key = revocationCacheKey(issuer, leaf, url) + "/${certId.hashOid}",
                options = options,
                validate = { bytes -> verifyOcspResponse(bytes, issuer, certId, options.clockSkewMs.milliseconds) },
                download = {
                    withTimeoutOrNull(options.timeoutMs) {
                        httpClient.preparePost(url) {
                            contentType(ContentType("application", "ocsp-request"))
                            header("Accept", "application/ocsp-response")
                            setBody(certId.request())
                        }.execute { it.readRevocationBody(1024 * 1024) }
                    } ?: throw IllegalArgumentException("OCSP request timed out")
                },
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (expected: Exception) {
            logger.debug("OCSP evidence unavailable: ${expected.message}")
            unavailable(expected.message ?: "OCSP evidence unavailable")
        }
    }

    private fun unavailable(message: String) = RevocationCheckResult(
        status = RevocationStatus.UNAVAILABLE,
        method = RevocationCheckMethod.OCSP,
        checkedAt = Clock.System.now().toEpochMilliseconds(),
        errorMessage = message,
    )
}

internal class OcspCertId(
    leaf: RevocationCertificate,
    issuer: RevocationCertificate,
    hash: OcspCertIdHash,
) {
    val hashOid = when (hash) {
        OcspCertIdHash.SHA1 -> "1.3.14.3.2.26"
        OcspCertIdHash.SHA256 -> "2.16.840.1.101.3.4.2.1"
    }
    private val serialField = leaf.serialField
    private val nameHash = digest(hash, leaf.issuerName)
    private val keyHash = digest(hash, issuer.keyBytes)

    fun request(): ByteArray {
        val identifier = Asn1.Sequence {
            +Asn1.Sequence {
                +ObjectIdentifier(hashOid).encodeToTlv()
                +Asn1.Null()
            }
            +Asn1.OctetString(nameHash)
            +Asn1.OctetString(keyHash)
            +serialField
        }
        val singleRequest = Asn1.Sequence { +identifier }
        val requestList = Asn1.Sequence { +singleRequest }
        val tbsRequest = Asn1.Sequence { +requestList }
        return Asn1.Sequence { +tbsRequest }.derEncoded
    }

    fun matches(element: Asn1Element): Boolean {
        val fields = DerFields(element)
        val algorithm = DerFields(fields.next())
        val oid = algorithm.next().oid()
        algorithm.optional(Tag.NULL)?.let { require(it.asPrimitive().content.isEmpty()) }
        algorithm.finish()
        val name = fields.next().primitive(Tag.OCTET_STRING)
        val key = fields.next().primitive(Tag.OCTET_STRING)
        val serial = fields.next().serial()
        fields.finish()
        return oid == hashOid && name.contentEquals(nameHash) && key.contentEquals(keyHash) &&
            serial.contentEquals(serialField.serial())
    }

    private fun digest(hash: OcspCertIdHash, bytes: ByteArray): ByteArray = when (hash) {
        OcspCertIdHash.SHA1 -> SHA1().digest(bytes)
        OcspCertIdHash.SHA256 -> SHA256().digest(bytes)
    }
}

internal suspend fun verifyOcspResponse(
    bytes: ByteArray,
    issuer: RevocationCertificate,
    requested: OcspCertId,
    skew: Duration,
    now: Instant = Clock.System.now(),
): RevocationEvidence {
    require(skew in Duration.ZERO..5.minutes) { "Invalid revocation clock skew" }
    val response = DerFields(parseDer(bytes))
    require(response.next().primitive(Tag.ENUM).contentEquals(byteArrayOf(0))) { "OCSP responder did not report success" }
    val responseBytes = DerFields(response.next().explicit(0xa0))
    response.finish()
    require(responseBytes.next().oid() == "1.3.6.1.5.5.7.48.1.1") { "Unsupported OCSP response type" }
    val basic = DerFields(parseDer(responseBytes.next().primitive(Tag.OCTET_STRING)))
    responseBytes.finish()
    val signed = basic.next().asSequence()
    val signatureAlgorithm = basic.next()
    val signature = basic.next()
    val certificates = basic.optional(0xa0)?.explicit(0xa0)?.asSequence()?.children.orEmpty()
    basic.finish()

    val data = DerFields(signed)
    data.optional(0xa0)?.let {
        require(it.explicit(0xa0).primitive(Tag.INT).contentEquals(byteArrayOf(0))) { "Unsupported OCSP version" }
    }
    val responderId = data.next()
    val matchesResponder: (RevocationCertificate) -> Boolean = when {
        responderId.hasTag(0xa1) -> {
            val name = responderId.explicit(0xa1).asSequence().derEncoded
            val matches: (RevocationCertificate) -> Boolean = { candidate -> name.contentEquals(candidate.subjectName) }
            matches
        }
        responderId.hasTag(0xa2) -> {
            val keyHash = responderId.explicit(0xa2).primitive(Tag.OCTET_STRING)
            require(keyHash.size == 20) { "Invalid OCSP responder key hash" }
            val matches: (RevocationCertificate) -> Boolean = { candidate -> keyHash.contentEquals(SHA1().digest(candidate.keyBytes)) }
            matches
        }
        else -> throw IllegalArgumentException("Invalid OCSP responder identifier")
    }
    val producedAt = data.next().time(generalizedOnly = true)
    require(producedAt <= now + skew) { "OCSP producedAt is in the future" }
    val responses = data.next().asSequence().children
    data.optional(0xa1)?.explicit(0xa1)?.rejectCriticalOcspExtensions()
    data.finish()

    val issuerSigned = matchesResponder(issuer) && issuer.verifies(signed, signatureAlgorithm, signature)
    if (!issuerSigned) {
        require(certificates.any { element ->
            val responder = RevocationCertificate.parse(element.derEncoded)
            matchesResponder(responder) &&
                responder.isAuthorizedResponder(issuer, producedAt, now, skew) &&
                responder.verifies(signed, signatureAlgorithm, signature)
        }) { "OCSP signature or responder authorization could not be verified" }
    }

    val matching = responses.filter { requested.matches(it.asSequence().children.first()) }
    require(matching.size == 1) { "OCSP response must contain exactly one matching CertID" }
    return matching.single().parseSingleResponse(producedAt, now, skew)
}

private suspend fun RevocationCertificate.isAuthorizedResponder(
    issuer: RevocationCertificate,
    producedAt: Instant,
    now: Instant,
    skew: Duration,
): Boolean {
    val tbs = x509.tbsCertificate
    val extensions = tbs.extensions.orEmpty()
    if (extensions.any { it.critical && it.oid.toString() !in setOf("2.5.29.15", "2.5.29.19", "2.5.29.37") }) return false
    val eku = extensions.singleOrNull { it.oid.toString() == "2.5.29.37" } ?: return false
    val usages = parseDer(eku.value).asSequence().children.map { it.oid() }
    val validFrom = tbs.validity.validFrom.instant - skew
    val validUntil = tbs.validity.validUntil.instant + skew
    return "1.3.6.1.5.5.7.3.9" in usages && allowsKeyUsage(0) &&
        producedAt in validFrom..validUntil && now in validFrom..validUntil &&
        isIssuedBy(issuer)
}

private fun Asn1Element.parseSingleResponse(producedAt: Instant, now: Instant, skew: Duration): RevocationEvidence {
    val fields = DerFields(this)
    fields.next() // CertID matched against the request.
    val status = fields.next()
    val thisUpdate = fields.next().time(generalizedOnly = true)
    val nextUpdate = fields.optional(0xa0)?.explicit(0xa0)?.time(generalizedOnly = true)
    fields.optional(0xa1)?.explicit(0xa1)?.rejectCriticalOcspExtensions()
    fields.finish()
    // RFC 6960 permits no nextUpdate. Use a short local freshness window for such replies.
    val freshnessEnd = nextUpdate ?: (thisUpdate + 5.minutes)
    checkFreshness(thisUpdate, freshnessEnd, now, skew)
    require(producedAt >= thisUpdate - skew && producedAt <= freshnessEnd + skew) { "OCSP producedAt is outside the update interval" }

    val result = when {
        status.hasTag(0x80) || status.hasTag(0x82) -> {
            require(status.asPrimitive().content.isEmpty()) { "Invalid OCSP certStatus" }
            val value = if (status.hasTag(0x80)) RevocationStatus.GOOD else RevocationStatus.UNKNOWN
            RevocationCheckResult(value, RevocationCheckMethod.OCSP, now.toEpochMilliseconds())
        }
        status.hasTag(0xa1) -> {
            val revoked = DerFields(status.asStructure().children)
            val time = revoked.next().time(generalizedOnly = true)
            val reason = revoked.optional(0xa0)?.explicit(0xa0)?.revocationReason()
            revoked.finish()
            RevocationCheckResult(
                RevocationStatus.REVOKED,
                RevocationCheckMethod.OCSP,
                now.toEpochMilliseconds(),
                revocationTime = time.toEpochMilliseconds(),
                revocationReason = reason,
            )
        }
        else -> throw IllegalArgumentException("Unknown OCSP certStatus")
    }
    return RevocationEvidence(result, nextUpdate)
}

private fun Asn1Element.rejectCriticalOcspExtensions() {
    require(extensions().none { it.critical }) { "Unsupported critical OCSP extension" }
}
