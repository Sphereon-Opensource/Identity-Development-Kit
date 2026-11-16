package com.sphereon.trust.etsi.signature.jades

import com.sphereon.trust.etsi.testutil.EtsiTestContext
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Base64
import java.util.Date
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Unencoded payloads (RFC 7797, `b64=false`) and the content timestamp header (`adoTst`).
 * The signing input of an unencoded payload is `protected + "." + payload`, with the payload as raw text.
 */
class JAdESUnencodedPayloadTest {
    private val validator = EtsiTestContext("jades-unencoded-payload", this).jadesValidator

    private val payload = """{"@context":["https://www.w3.org/2018/credentials/v1"],"id":"urn:uuid:1"}"""

    @Test
    fun verifiesJsonGeneralSerializationWithUnencodedPayload() = runTest {
        val jws = jsonGeneral(header(b64 = false, crit = listOf("b64")), payload)
        val result = validator.validate(jws.encodeToByteArray(), options = pinnedOptions())
        assertTrue(result.signatureValid, result.errors.toString())
        assertTrue(result.valid, result.errors.toString())
    }

    @Test
    fun acceptsAdoTstAsCriticalHeader() = runTest {
        val headers = header(b64 = false, crit = listOf("b64", "adoTst"), extra = mapOf("adoTst" to adoTst()))
        val result = validator.validate(jsonGeneral(headers, payload).encodeToByteArray(), options = pinnedOptions())
        assertTrue(result.signatureValid, result.errors.toString())
        assertTrue(result.valid, result.errors.toString())
    }

    @Test
    fun acceptsTheEuropassSampleCritSetWithSigT() = runTest {
        // Shape of the EC's signed Europass samples: typ jose+json, b64=false, crit [b64, sigT, adoTst], sigT time.
        val headers = header(
            b64 = false,
            crit = listOf("b64", "sigT", "adoTst"),
            extra = mapOf("sigT" to JsonPrimitive("2025-02-12T12:09:45Z"), "adoTst" to adoTst()),
            withIat = false,
        )
        val result = validator.validate(jsonGeneral(headers, payload).encodeToByteArray(), options = pinnedOptions())
        assertTrue(result.signatureValid, result.errors.toString())
        assertTrue(result.valid, result.errors.toString())
        assertFalse(result.reasonCodes.contains(com.sphereon.trust.core.TrustDiagnosticReasonCodes.UNSUPPORTED_CRITICAL_HEADER))
    }

    @Test
    fun verifiesCompactSerializationWithUnencodedPayload() = runTest {
        val protectedSegment = encode(header(b64 = false, crit = listOf("b64")).toString().toByteArray())
        // RFC 7797 compact serialization cannot carry a dot inside the raw payload.
        val dotFree = """{"id":"urn:uuid:1"}"""
        val compact = "$protectedSegment.$dotFree.${encode(sign("$protectedSegment.$dotFree"))}"
        val result = validator.validate(compact.encodeToByteArray(), options = pinnedOptions())
        assertTrue(result.signatureValid, result.errors.toString())
        assertTrue(result.valid, result.errors.toString())
    }

    @Test
    fun rejectsSignatureOverTheEncodedPayloadWhenHeaderSaysUnencoded() = runTest {
        val protectedSegment = encode(header(b64 = false, crit = listOf("b64")).toString().toByteArray())
        val signatureOverEncoded = sign("$protectedSegment.${encode(payload.toByteArray())}")
        val jws = """{"payload":${JsonPrimitive(payload)},"signatures":[{"protected":"$protectedSegment","signature":"${encode(signatureOverEncoded)}"}]}"""
        val result = validator.validate(jws.encodeToByteArray(), options = pinnedOptions())
        assertFalse(result.signatureValid)
        assertFalse(result.valid)
    }

    @Test
    fun rejectsTamperedUnencodedPayload() = runTest {
        val jws = jsonGeneral(header(b64 = false, crit = listOf("b64")), payload)
        val tampered = jws.replace("urn:uuid:1", "urn:uuid:2")
        val result = validator.validate(tampered.encodeToByteArray(), options = pinnedOptions())
        assertFalse(result.signatureValid)
        assertFalse(result.valid)
    }

    @Test
    fun requiresB64ToBeCritical() = runTest {
        val jws = jsonGeneral(header(b64 = false, crit = null), payload)
        val result = validator.validate(jws.encodeToByteArray(), options = pinnedOptions())
        assertTrue(result.signatureValid, result.errors.toString())
        assertFalse(result.valid)
        assertTrue(result.errors.any { it.contains("b64") && it.contains("crit") }, result.errors.toString())
    }

    @Test
    fun rejectsNonBooleanB64() = runTest {
        val headers = header(b64 = true, crit = listOf("b64"), extra = mapOf("b64" to JsonPrimitive("false")))
        val result = validator.validate(jsonGeneral(headers, payload).encodeToByteArray(), options = pinnedOptions())
        assertFalse(result.valid)
        assertTrue(result.errors.any { it.contains("b64") && it.contains("boolean") }, result.errors.toString())
    }

    @Test
    fun encodedPayloadStillVerifiesWithB64True() = runTest {
        val headers = header(b64 = true, crit = listOf("b64"))
        val protectedSegment = encode(headers.toString().toByteArray())
        val encodedPayload = encode(payload.toByteArray())
        val jws = """{"payload":"$encodedPayload","signatures":[{"protected":"$protectedSegment","signature":"${encode(sign("$protectedSegment.$encodedPayload"))}"}]}"""
        val result = validator.validate(jws.encodeToByteArray(), options = pinnedOptions())
        assertTrue(result.signatureValid, result.errors.toString())
        assertTrue(result.valid, result.errors.toString())
    }

    private fun adoTst() = JsonObject(
        mapOf("tstTokens" to JsonArray(listOf(JsonObject(mapOf("val" to JsonPrimitive("AAAA")))))),
    )

    private fun header(b64: Boolean, crit: List<String>?, extra: Map<String, kotlinx.serialization.json.JsonElement> = emptyMap(), withIat: Boolean = true): JsonObject {
        val headers = linkedMapOf<String, kotlinx.serialization.json.JsonElement>(
            "alg" to JsonPrimitive("RS256"),
            "typ" to JsonPrimitive("jose+json"),
            "x5c" to JsonArray(listOf(JsonPrimitive(Base64.getEncoder().encodeToString(certificate.encoded)))),
            "b64" to JsonPrimitive(b64),
        )
        if (withIat) headers["iat"] = JsonPrimitive(System.currentTimeMillis() / 1000)
        if (crit != null) headers["crit"] = JsonArray(crit.map { JsonPrimitive(it) })
        headers.putAll(extra)
        return JsonObject(headers)
    }

    /** General JWS JSON serialization with the payload as raw text (b64=false). */
    private fun jsonGeneral(headers: JsonObject, rawPayload: String): String {
        val protectedSegment = encode(headers.toString().toByteArray())
        val signature = encode(sign("$protectedSegment.$rawPayload"))
        return """{"payload":${JsonPrimitive(rawPayload)},"signatures":[{"protected":"$protectedSegment","signature":"$signature"}]}"""
    }

    private fun sign(input: String): ByteArray =
        Signature.getInstance("SHA256withRSA").apply {
            initSign(keyPair.private)
            update(input.toByteArray())
        }.sign()

    private fun pinnedOptions() = JAdESValidationOptions(
        requireEtsiHeaders = true,
        validateSigningCertificate = true,
        validateCertificateChain = true,
        trustedCertificates = listOf(certificate.encoded),
    )

    private fun encode(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    private companion object {
        val keyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val certificate = run {
            val issuer = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
            val now = System.currentTimeMillis()
            val builder = JcaX509v3CertificateBuilder(
                X500Name("CN=JAdES test issuer"), BigInteger.ONE,
                Date(now - 60_000), Date(now + 86_400_000),
                X500Name("C=NL,O=Test signer,CN=JAdES unencoded leaf"), keyPair.public,
            ).addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            JcaX509CertificateConverter().getCertificate(builder.build(JcaContentSignerBuilder("SHA256withRSA").build(issuer.private)))
        }
    }
}
