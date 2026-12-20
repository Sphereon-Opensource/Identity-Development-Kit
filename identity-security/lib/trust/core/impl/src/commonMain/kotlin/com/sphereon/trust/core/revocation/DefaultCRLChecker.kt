/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.core.revocation

import at.asitplus.awesn1.Asn1Element.Tag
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
import io.ktor.client.request.prepareGet
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(scope = SessionScope::class, binding = binding<CRLChecker>())
class DefaultCRLChecker(
    private val httpClientFactory: HttpClientFactory,
    private val cacheService: CacheService,
    private val execution: SessionExecution,
) : CRLChecker {
    private val logger = execution.log.logManager.withTag("DefaultCRLChecker")
    private val httpClient by lazy { httpClientFactory.createClient(HttpClientOptions()) }
    private val cache by lazy { cacheService.getCache(CacheRequirements(namespace = "trust.revocation.crl.der")) }

    override suspend fun checkCRL(
        certificate: ByteArray,
        issuerCertificate: ByteArray?,
        options: RevocationCheckOptions,
    ): RevocationCheckResult {
        return try {
            val issuer = RevocationCertificate.parse(requireNotNull(issuerCertificate) { "Issuer certificate is required for CRL" })
            val leaf = RevocationCertificate.parse(certificate)
            decodeAsn1Evidence {
                require(leaf.isIssuedBy(issuer)) { "Certificate was not issued by the supplied issuer" }
                require(issuer.allowsKeyUsage(6)) { "Issuer key usage does not permit CRL signing" }
            }
            val urls = options.crlDistributionPoint?.let(::listOf) ?: CertificateRevocationUtils.extractCdpUrls(certificate)
            require(urls.isNotEmpty()) { "No supported CRL distribution point found in certificate" }
            var lastError = "No CRL available"
            for (url in urls.distinct()) {
                try {
                    return cache.verifiedEvidence(
                        key = revocationCacheKey(issuer, leaf, url),
                        options = options,
                        validate = { bytes -> verifyCrl(bytes, issuer, leaf.serialField.serial(), options.clockSkewMs.milliseconds) },
                        download = {
                            withTimeoutOrNull(options.timeoutMs) {
                                httpClient.prepareGet(url) {
                                    header("Accept", "application/pkix-crl")
                                }.execute { it.readRevocationBody(MAX_CRL_BYTES) }
                            } ?: throw IllegalArgumentException("CRL request timed out")
                        },
                    )
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (expected: Exception) {
                    lastError = expected.message ?: "CRL evidence unavailable"
                    logger.debug("CRL distribution point unavailable: $lastError")
                }
            }
            unavailable(lastError)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (expected: Exception) {
            unavailable(expected.message ?: "CRL evidence unavailable")
        }
    }

    private fun unavailable(message: String) = RevocationCheckResult(
        status = RevocationStatus.UNAVAILABLE,
        method = RevocationCheckMethod.CRL,
        checkedAt = Clock.System.now().toEpochMilliseconds(),
        errorMessage = message,
    )

    private companion object {
        const val MAX_CRL_BYTES = 8 * 1024 * 1024
    }
}

internal suspend fun verifyCrl(
    bytes: ByteArray,
    issuer: RevocationCertificate,
    serial: ByteArray,
    skew: Duration,
    now: Instant = Clock.System.now(),
): RevocationEvidence {
    require(skew in Duration.ZERO..5.minutes) { "Invalid revocation clock skew" }
    val certificateList = DerFields(parseDer(bytes))
    val signed = certificateList.next().asSequence()
    val signatureAlgorithm = certificateList.next()
    val signature = certificateList.next()
    certificateList.finish()

    val tbs = DerFields(signed)
    val version = tbs.optional(Tag.INT)?.asPrimitive()?.content
    require(version == null || version.contentEquals(byteArrayOf(1))) { "Unsupported CRL version" }
    require(tbs.next().derEncoded.contentEquals(signatureAlgorithm.derEncoded)) { "CRL signature algorithm identifiers disagree" }
    require(tbs.next().asSequence().derEncoded.contentEquals(issuer.subjectName)) { "CRL issuer does not match certificate issuer" }
    val thisUpdate = tbs.next().time()
    val nextUpdate = tbs.next().time()
    checkFreshness(thisUpdate, nextUpdate, now, skew)
    val entries = tbs.optional(Tag.SEQUENCE)?.asSequence()?.children.orEmpty()
    val extensions = tbs.optional(0xa0)?.explicit(0xa0)?.extensions()
    tbs.finish()

    require(extensions == null || version != null) { "CRL extensions require version 2" }
    extensions.orEmpty().forEach { extension ->
        when (extension.oid) {
            "2.5.29.27" -> throw IllegalArgumentException("Delta CRLs are unsupported")
            "2.5.29.28" -> throw IllegalArgumentException("Scoped and indirect CRLs are unsupported")
            else -> require(!extension.critical) { "Unsupported critical CRL extension ${extension.oid}" }
        }
    }
    require(issuer.verifies(signed, signatureAlgorithm, signature)) { "CRL signature could not be verified" }

    var revocationTime: Instant? = null
    var revocationReason: RevocationReason? = null
    for (entry in entries) {
        val fields = DerFields(entry)
        val revokedSerial = fields.next().serial()
        val date = fields.next().time()
        val entryExtensions = fields.optional(Tag.SEQUENCE)?.extensions()
        fields.finish()
        require(entryExtensions == null || version != null) { "CRL entry extensions require version 2" }
        var reason: RevocationReason? = null
        entryExtensions.orEmpty().forEach { extension ->
            when (extension.oid) {
                "2.5.29.21" -> {
                    reason = parseDer(extension.value).revocationReason()
                    require(reason != RevocationReason.REMOVE_FROM_CRL) { "Delta CRL entry is unsupported" }
                }
                "2.5.29.29" -> throw IllegalArgumentException("Indirect CRL entries are unsupported")
                else -> require(!extension.critical) { "Unsupported critical CRL entry extension ${extension.oid}" }
            }
        }
        if (serial.contentEquals(revokedSerial)) {
            require(revocationTime == null) { "Duplicate matching CRL entry" }
            revocationTime = date
            revocationReason = reason
        }
    }
    return RevocationEvidence(
        RevocationCheckResult(
            if (revocationTime == null) RevocationStatus.GOOD else RevocationStatus.REVOKED,
            RevocationCheckMethod.CRL,
            now.toEpochMilliseconds(),
            revocationTime = revocationTime?.toEpochMilliseconds(),
            revocationReason = revocationReason,
        ),
        nextUpdate,
    )
}
