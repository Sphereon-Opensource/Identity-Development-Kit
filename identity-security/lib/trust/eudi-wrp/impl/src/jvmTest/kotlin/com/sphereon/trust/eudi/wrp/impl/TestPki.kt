/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl

import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.crypto.core.kms.X509CertificateExtensionSpec
import com.sphereon.crypto.core.x509.Certificate
import com.sphereon.crypto.core.x509.certificateFromDer
import com.sphereon.trust.eudi.wrp.WrpOids
import com.sphereon.trust.eudi.wrp.WrpSubjectAttribute
import com.sphereon.trust.eudi.wrp.impl.der.Der
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.EC
import dev.whyoleg.cryptography.algorithms.ECDSA
import dev.whyoleg.cryptography.algorithms.SHA256
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant
import kotlin.time.Clock

/** A P-256 key pair for test certificates and signatures. */
class TestKey(
    private val keyPair: ECDSA.KeyPair,
) {
    suspend fun spkiDer(): ByteArray = keyPair.publicKey.encodeToByteArray(EC.PublicKey.Format.DER)

    suspend fun signDer(data: ByteArray): ByteArray = keyPair.privateKey.signatureGenerator(SHA256, ECDSA.SignatureFormat.DER).generateSignature(data)

    suspend fun signRaw(data: ByteArray): ByteArray = keyPair.privateKey.signatureGenerator(SHA256, ECDSA.SignatureFormat.RAW).generateSignature(data)

    /** The public key as a P-256 JWK, from the uncompressed point `04 || x || y`. */
    suspend fun publicJwk(): JsonObject {
        val point = keyPair.publicKey.encodeToByteArray(EC.PublicKey.Format.RAW)
        return buildJsonObject {
            put("kty", "EC")
            put("crv", "P-256")
            put("x", point.copyOfRange(1, 33).encodeToBase64Url())
            put("y", point.copyOfRange(33, 65).encodeToBase64Url())
        }
    }
}

/** Builds DER certificates for tests with the module's own DER writer. */
object TestPki {
    private const val ECDSA_WITH_SHA256 = "1.2.840.10045.4.3.2"
    private var serial = 1000L

    suspend fun newKey(): TestKey = TestKey(CryptographyProvider.Default.get(ECDSA).keyPairGenerator(EC.Curve.P256).generateKey())

    fun name(vararg attributes: WrpSubjectAttribute): ByteArray = DefaultWrpAccessCertificateProfile.encodeName(attributes.toList())

    fun cn(value: String): ByteArray = name(WrpSubjectAttribute(WrpOids.COMMON_NAME, "CN", value))

    /** A CA certificate (basicConstraints cA=true, keyUsage keyCertSign+cRLSign), self-signed. */
    suspend fun ca(
        key: TestKey,
        commonName: String = "Test Access CA",
    ): Certificate {
        val subject = cn(commonName)
        return certificate(
            subjectName = subject,
            issuerName = subject,
            subjectSpki = key.spkiDer(),
            signer = key,
            extensions =
                listOf(
                    X509CertificateExtensionSpec(WrpOids.EXT_BASIC_CONSTRAINTS, true, Der.sequence(Der.boolean(true))),
                    X509CertificateExtensionSpec(WrpOids.EXT_KEY_USAGE, true, Der.namedBits(5, 6)),
                ),
        )
    }

    suspend fun certificate(
        subjectName: ByteArray,
        issuerName: ByteArray,
        subjectSpki: ByteArray,
        signer: TestKey,
        extensions: List<X509CertificateExtensionSpec>,
        notBefore: Instant = Clock.System.now() - 1.days,
        notAfter: Instant = Clock.System.now() + 365.days,
    ): Certificate {
        val algorithm = Der.sequence(Der.oid(ECDSA_WITH_SHA256))
        val extensionDer =
            extensions.map { ext ->
                val parts = mutableListOf(Der.oid(ext.oid))
                if (ext.critical) parts += Der.boolean(true)
                parts += Der.octetString(ext.valueDer)
                Der.sequence(parts)
            }
        val tbsParts =
            mutableListOf(
                Der.contextConstructed(0, integer(2)),
                integer(serial++),
                algorithm,
                issuerName,
                Der.sequence(time(notBefore), time(notAfter)),
                subjectName,
                subjectSpki,
            )
        if (extensionDer.isNotEmpty()) tbsParts += Der.contextConstructed(3, Der.sequence(extensionDer))
        val tbs = Der.sequence(tbsParts)
        val signature = signer.signDer(tbs)
        val der = Der.sequence(tbs, algorithm, Der.encode(Der.BIT_STRING, byteArrayOf(0) + signature))
        return certificateFromDer(der)
    }

    private fun integer(value: Long): ByteArray {
        var bytes = java.math.BigInteger.valueOf(value).toByteArray()
        if (bytes.isEmpty()) bytes = byteArrayOf(0)
        return Der.encode(Der.INTEGER, bytes)
    }

    private fun time(instant: Instant): ByteArray {
        val formatted =
            DateTimeFormatter
                .ofPattern("yyMMddHHmmss'Z'")
                .withZone(ZoneOffset.UTC)
                .format(java.time.Instant.ofEpochSecond(instant.epochSeconds))
        return Der.encode(Der.UTC_TIME, formatted.encodeToByteArray())
    }
}
