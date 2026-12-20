/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.core.revocation

import com.sphereon.core.api.cache.DefaultCacheManager
import com.sphereon.core.api.cache.DefaultCacheService
import com.sphereon.core.api.cache.MapCacheBackend
import com.sphereon.ktor.http.client.provider.HttpClientEngineType
import com.sphereon.ktor.http.client.provider.HttpClientFactory
import com.sphereon.ktor.http.client.provider.HttpClientOptions
import com.sphereon.trust.core.testutil.TrustTestContext
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AccessDescription
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.AuthorityInformationAccess
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.CRLDistPoint
import org.bouncycastle.asn1.x509.DistributionPoint
import org.bouncycastle.asn1.x509.DistributionPointName
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.IssuingDistributionPoint
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.cert.ocsp.BasicOCSPRespBuilder
import org.bouncycastle.cert.ocsp.CertificateID
import org.bouncycastle.cert.ocsp.CertificateStatus
import org.bouncycastle.cert.ocsp.OCSPReq
import org.bouncycastle.cert.ocsp.OCSPRespBuilder
import org.bouncycastle.cert.ocsp.RespID
import org.bouncycastle.cert.ocsp.RevokedStatus
import org.bouncycastle.cert.ocsp.UnknownStatus
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.time.Instant
import java.util.Date
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class RevocationEvidenceTest {
    private val now = Instant.now()
    private val issuerKey = keyPair()
    private val otherKey = keyPair()
    private val leafKey = keyPair()
    private val issuerName = X500Name("CN=Fixture issuer")
    private val rootName = X500Name("CN=Fixture root")
    private val serial = BigInteger("0080A1", 16)
    private val issuer = certificate(issuerName, rootName, issuerKey, otherKey, BigInteger.ONE, ca = true)
    private val leaf = certificate(X500Name("CN=Fixture leaf"), issuerName, leafKey, issuerKey, serial, endpoints = true)
    private val digests = JcaDigestCalculatorProviderBuilder().build()

    @Test
    fun acceptsMatchingGoodRevokedAndUnknownOcspEvidence() = runBlocking {
        for ((status, expected) in listOf(
            CertificateStatus.GOOD to RevocationStatus.GOOD,
            RevokedStatus(date(-300), 1) to RevocationStatus.REVOKED,
            UnknownStatus() to RevocationStatus.UNKNOWN,
        )) {
            withCheckers(ocsp(status = status, addUnrelatedResponse = true)) { ocsp, _, _ ->
                val result = ocsp.checkOCSP(leaf.encoded, issuer.encoded, RevocationCheckOptions(useCache = false))
                assertEquals(expected, result.status, result.errorMessage)
            }
        }
    }

    @Test
    fun verifiesDelegatedSignerAndSha256CertId() = runBlocking {
        val responder = certificate(
            X500Name("CN=Fixture responder"), issuerName, otherKey, issuerKey, BigInteger.TWO, ocspSigning = true,
        )
        withCheckers(ocsp(signer = otherKey, responder = responder, hash = OcspCertIdHash.SHA256)) { ocsp, _, requests ->
            val options = RevocationCheckOptions(ocspCertIdHash = OcspCertIdHash.SHA256)
            val result = ocsp.checkOCSP(leaf.encoded, issuer.encoded, options)
            assertEquals(RevocationStatus.GOOD, result.status, result.errorMessage)
            val request = OCSPReq(assertNotNull(requests.single().body))
            assertEquals(NISTObjectIdentifiers.id_sha256, request.requestList.single().certID.hashAlgOID)
            assertEquals(RevocationStatus.UNAVAILABLE, ocsp.checkOCSP(leaf.encoded, issuer.encoded, RevocationCheckOptions()).status)
        }
    }

    @Test
    fun rejectsInvalidOcspEvidence() = runBlocking {
        val unauthorized = certificate(X500Name("CN=Unqualified responder"), issuerName, otherKey, issuerKey, BigInteger.TWO)
        val valid = ocsp()
        val cases = mapOf(
            "wrong signature" to ocsp(signer = otherKey),
            "missing OCSP EKU" to ocsp(signer = otherKey, responder = unauthorized),
            "different serial" to ocsp(responseSerial = serial + BigInteger.ONE),
            "different issuer hashes" to ocsp(certIdIssuer = unauthorized),
            "expired" to ocsp(thisUpdate = -600, nextUpdate = -300, producedAt = -500),
            "future thisUpdate" to ocsp(thisUpdate = 300, nextUpdate = 600, producedAt = 360),
            "future producedAt" to ocsp(producedAt = 600),
            "truncated" to valid.copyOf(valid.size - 1),
            "trailing bytes" to (valid + byteArrayOf(0)),
            "garbage" to byteArrayOf(1, 2, 3),
            "missing responseBytes" to OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL, null).encoded,
        )
        for ((label, response) in cases) {
            withCheckers(response) { ocsp, _, _ ->
                val result = ocsp.checkOCSP(leaf.encoded, issuer.encoded, RevocationCheckOptions(useCache = false))
                assertEquals(RevocationStatus.UNAVAILABLE, result.status, label)
                assertNotNull(result.errorMessage, label)
            }
        }
    }

    @Test
    fun acceptsCompleteCrlAndNormalizesRevokedSerials() = runBlocking {
        val cases = mapOf(
            "empty" to (crl() to RevocationStatus.GOOD),
            "unrelated" to (crl(revoked = BigInteger("000042", 16)) to RevocationStatus.GOOD),
            "high bit and leading sign octet" to (crl(revoked = BigInteger("000080A1", 16)) to RevocationStatus.REVOKED),
        )
        for ((label, pair) in cases) {
            val (response, expected) = pair
            withCheckers(response, firstDistributionPointUnavailable = true) { _, crl, requests ->
                val result = crl.checkCRL(leaf.encoded, issuer.encoded, RevocationCheckOptions())
                assertEquals(expected, result.status, "$label: ${result.errorMessage}")
                assertEquals(listOf("/first.crl", "/second.crl"), requests.map { it.path })
            }
        }
    }

    @Test
    fun rejectsInvalidCrlEvidence() = runBlocking {
        val cases = mapOf(
            "wrong signature" to crl(signer = otherKey),
            "wrong issuer" to crl(name = rootName),
            "expired" to crl(thisUpdate = -600, nextUpdate = -300),
            "future" to crl(thisUpdate = 300, nextUpdate = 600),
            "unknown critical extension" to crl(criticalExtension = "1.3.6.1.4.1.1"),
            "scoped CRL" to crl(scoped = true),
            "garbage" to byteArrayOf(1, 2, 3),
        )
        for ((label, response) in cases) {
            withCheckers(response) { _, crl, _ ->
                val result = crl.checkCRL(leaf.encoded, issuer.encoded, RevocationCheckOptions(useCache = false))
                assertEquals(RevocationStatus.UNAVAILABLE, result.status, label)
                assertNotNull(result.errorMessage, label)
            }
        }
    }

    @Test
    fun cachesVerifiedEvidenceButNeverReusesExpiredNextUpdate() = runBlocking {
        withCheckers(ocsp()) { ocsp, _, requests ->
            assertEquals(RevocationStatus.GOOD, ocsp.checkOCSP(leaf.encoded, issuer.encoded, RevocationCheckOptions()).status)
            val result = ocsp.checkOCSP(leaf.encoded, issuer.encoded, RevocationCheckOptions())
            assertTrue(result.fromCache)
            assertEquals(1, requests.size)
        }
        // Clock skew may admit evidence for the current check, while cache expiry still uses nextUpdate.
        withCheckers(ocsp(thisUpdate = -60, nextUpdate = -10, producedAt = -20)) { ocsp, _, requests ->
            repeat(2) {
                val result = ocsp.checkOCSP(leaf.encoded, issuer.encoded, RevocationCheckOptions())
                assertEquals(RevocationStatus.GOOD, result.status, result.errorMessage)
            }
            assertEquals(2, requests.size)
        }
    }

    private suspend fun withCheckers(
        response: ByteArray,
        firstDistributionPointUnavailable: Boolean = false,
        block: suspend (DefaultOCSPChecker, DefaultCRLChecker, List<Request>) -> Unit,
    ) {
        val requests = mutableListOf<Request>()
        val client = HttpClient(MockEngine { request ->
            val path = request.url.encodedPath
            val body = (request.body as? OutgoingContent.ByteArrayContent)?.bytes()
            requests += Request(path, body)
            if (firstDistributionPointUnavailable && path == "/first.crl") respond("", HttpStatusCode.ServiceUnavailable)
            else respond(response)
        })
        val factory = object : HttpClientFactory {
            override fun createClient(options: HttpClientOptions): HttpClient = client
            override fun isSupportedOptions(options: HttpClientOptions): Boolean = true
            override fun getEngineTypesSupported(): List<HttpClientEngineType> = emptyList()
            override fun getEngineTypeDefault(): HttpClientEngineType = HttpClientEngineType.entries.first()
        }
        val cache = DefaultCacheService(DefaultCacheManager().apply { registerBackend(MapCacheBackend()) })
        val context = TrustTestContext("revocation-evidence", this)
        try {
            val execution = context.session.sessionExecution
            block(DefaultOCSPChecker(factory, cache, execution), DefaultCRLChecker(factory, cache, execution), requests)
        } finally {
            client.close()
            context.destroy()
        }
    }

    private data class Request(val path: String, val body: ByteArray?)

    private fun certificate(
        subject: X500Name,
        issuer: X500Name,
        key: KeyPair,
        signer: KeyPair,
        serial: BigInteger,
        ca: Boolean = false,
        ocspSigning: Boolean = false,
        endpoints: Boolean = false,
    ): X509CertificateHolder {
        val builder = JcaX509v3CertificateBuilder(issuer, serial, date(-3600), date(3600), subject, key.public)
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(ca))
        builder.addExtension(Extension.keyUsage, true, KeyUsage(if (ca) KeyUsage.keyCertSign or KeyUsage.cRLSign else KeyUsage.digitalSignature))
        if (ocspSigning) builder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_OCSPSigning))
        if (endpoints) {
            val points = listOf("https://revocation.example/first.crl", "https://revocation.example/second.crl").map { url ->
                DistributionPoint(DistributionPointName(GeneralNames(GeneralName(GeneralName.uniformResourceIdentifier, url))), null, null)
            }
            builder.addExtension(Extension.cRLDistributionPoints, false, CRLDistPoint(points.toTypedArray()))
            builder.addExtension(Extension.authorityInfoAccess, false, AuthorityInformationAccess(
                AccessDescription.id_ad_ocsp, GeneralName(GeneralName.uniformResourceIdentifier, "https://revocation.example/ocsp"),
            ))
        }
        return builder.build(contentSigner(signer))
    }

    private fun ocsp(
        status: CertificateStatus? = CertificateStatus.GOOD,
        signer: KeyPair = issuerKey,
        responder: X509CertificateHolder? = null,
        hash: OcspCertIdHash = OcspCertIdHash.SHA1,
        responseSerial: BigInteger = serial,
        certIdIssuer: X509CertificateHolder = issuer,
        thisUpdate: Long = -60,
        nextUpdate: Long = 600,
        producedAt: Long = -30,
        addUnrelatedResponse: Boolean = false,
    ): ByteArray {
        val algorithm = if (hash == OcspCertIdHash.SHA1) CertificateID.HASH_SHA1 else AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256)
        val builder = BasicOCSPRespBuilder(RespID(responder?.subject ?: issuerName))
        fun id(serial: BigInteger) = CertificateID(digests.get(algorithm), certIdIssuer, serial)
        if (addUnrelatedResponse) builder.addResponse(id(serial + BigInteger.ONE), RevokedStatus(date(-300), 1), date(thisUpdate), date(nextUpdate), null)
        builder.addResponse(id(responseSerial), status, date(thisUpdate), date(nextUpdate), null)
        val signed = builder.build(contentSigner(signer), responder?.let { arrayOf(it) }, date(producedAt))
        return OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL, signed).encoded
    }

    private fun crl(
        signer: KeyPair = issuerKey,
        name: X500Name = issuerName,
        revoked: BigInteger? = null,
        thisUpdate: Long = -60,
        nextUpdate: Long = 600,
        criticalExtension: String? = null,
        scoped: Boolean = false,
    ): ByteArray {
        val builder = X509v2CRLBuilder(name, date(thisUpdate)).setNextUpdate(date(nextUpdate))
        revoked?.let { builder.addCRLEntry(it, date(-300), 1) }
        criticalExtension?.let { builder.addExtension(ASN1ObjectIdentifier(it), true, DERNull.INSTANCE) }
        if (scoped) {
            builder.addExtension(Extension.issuingDistributionPoint, true, IssuingDistributionPoint(null, true, false, null, false, false))
        }
        return builder.build(contentSigner(signer)).encoded
    }

    private fun date(secondsFromNow: Long): Date = Date.from(now.plusSeconds(secondsFromNow))
    private fun keyPair(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
    private fun contentSigner(key: KeyPair) = JcaContentSignerBuilder("SHA256withECDSA").build(key.private)
}
