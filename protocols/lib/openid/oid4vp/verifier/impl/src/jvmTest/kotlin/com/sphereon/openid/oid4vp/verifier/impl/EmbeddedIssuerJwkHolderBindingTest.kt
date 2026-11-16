/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.openid.oid4vp.verifier.impl

import com.sphereon.core.api.session.asCoreApiServiceGraph
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.kms.asKeyManagerServiceGraph
import com.sphereon.crypto.kms.provider.software.SoftwareKmsProviderConfig
import com.sphereon.crypto.kms.provider.software.SoftwareKmsProviderFactoryImpl
import com.sphereon.crypto.resolution.extern.ExternalIdentifierJwkOpts
import com.sphereon.openid.oid4vp.common.CredentialFormat
import com.sphereon.openid.oid4vp.verifier.TrustedAuthenticationPurpose
import com.sphereon.openid.oid4vp.verifier.TrustedAuthenticationResolution
import com.sphereon.openid.oid4vp.verifier.VerifyHolderBindingArgs
import dev.whyoleg.cryptography.CryptographyProvider
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.*
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Clock

/** Real ES256 issuer and holder proofs through the production SD-JWT and holder-binding graph. */
class EmbeddedIssuerJwkHolderBindingTest {
    private val app = createOid4vpRpJvmTestAppGraph(this)
    private val session = app.userContextManager.getAnonymous().sessionContextManager.createOrGetFromId(
        "embedded-issuer-jwk-test", principalType = com.sphereon.di.context.PrincipalType.USER)
    private val issuer = generateKey()
    private val holder = generateKey()
    private val other = generateKey()
    private val issuerId = "https://issuer.example"
    private val nonce = "binding-nonce"
    private val audience = "https://verifier.example"
    private val encoder = Base64.getUrlEncoder().withoutPadding()

    init {
        val provider = (app as SoftwareKmsProviderFactoryImpl.Graph).softwareKmsProvider.create(
            SoftwareKmsProviderConfig(id = "embedded-issuer-jwk-test", cryptographyProvider = CryptographyProvider.Default.name),
            session.asCoreApiServiceGraph().serviceExecution)
        session.graph.asKeyManagerServiceGraph().keyManagerService.registerProvider(provider, makeDefaultKms = true)
    }

    @Test
    fun admittedIssuerKeyWithMatchingEmbeddedJwkVerifiesRealIssuerAndHolderSignatures() = runTest {
        // Public key exports may retain both sign and verify; native VERIFY policy allows this.
        val exported = JsonObject(publicJwk(issuer) + mapOf("alg" to JsonPrimitive("ES256"),
            "use" to JsonPrimitive("sig"), "key_ops" to JsonArray(listOf(JsonPrimitive("sign"), JsonPrimitive("verify")))))
        val result = verify(presentation(embedded = exported))
        assertTrue(result.verified, result.errors.toString())
        assertEquals(true, result.issuerTrustEstablished)
        assertEquals(true, result.issuerCryptoVerified)
        assertTrue(result.signatureValid)
        assertTrue(result.nonceValid)
        assertTrue(result.audienceValid)
        assertEquals(true, result.sdHashValid)
    }

    @Test
    fun validTrustedIssuerSignatureCannotAuthorizeDifferentOrPrivateEmbeddedKey() = runTest {
        val headers = listOf(
            publicJwk(other) to "embedded_jwk_key_mismatch",
            JsonObject(publicJwk(issuer) + ("d" to JsonPrimitive("private-fixture"))) to "embedded_jwk_private_or_symmetric",
            buildJsonObject { put("kty", "oct"); put("k", "c2VjcmV0") } to "embedded_jwk_private_or_symmetric",
            JsonObject(publicJwk(issuer) + ("d" to JsonNull)) to "embedded_jwk_private_or_symmetric",
            buildJsonObject { put("kty", "EC") } to "embedded_jwk_malformed",
            JsonObject(publicJwk(issuer) + ("use" to JsonPrimitive("enc"))) to "embedded_jwk_algorithm_incompatible",
            JsonObject(publicJwk(issuer) + ("alg" to JsonPrimitive("ES384"))) to "embedded_jwk_algorithm_incompatible",
            JsonObject(publicJwk(issuer) + ("key_ops" to JsonArray(listOf(JsonPrimitive("encrypt"))))) to "embedded_jwk_algorithm_incompatible",
        )
        for ((header, refusal) in headers) {
            // Re-sign every modified protected header with the admitted issuer private key.
            val result = verify(presentation(embedded = header))
            assertFalse(result.verified)
            assertTrue(result.errors.any { it.endsWith(refusal) }, result.errors.toString())
        }
    }

    @Test
    fun embeddedSelfSignedKeyAndRemoteKeyReferencesNeverEstablishIssuerTrust() = runTest {
        assertFalse(verify(presentation(signingKey = other, embedded = publicJwk(other)), admitted = false).verified)
        for (remote in listOf("jku", "x5u")) {
            val result = verify(presentation(extraHeader = mapOf(remote to JsonPrimitive("https://untrusted.example/material"))))
            assertFalse(result.verified)
            assertTrue(result.errors.any { it.contains("header '$remote' cannot be used as a trust anchor") })
        }
    }

    @Test
    fun admittedEmbeddedKeyStillRequiresValidNonceAudienceHashAndHolderSignature() = runTest {
        val wrongNonce = verify(presentation(kbNonce = "wrong-nonce"))
        assertFalse(wrongNonce.verified)
        assertFalse(wrongNonce.nonceValid)
        val wrongAudience = verify(presentation(kbAudience = "https://different.example"))
        assertFalse(wrongAudience.verified)
        assertFalse(wrongAudience.audienceValid)
        assertFalse(verify(presentation(sdHash = "incorrect-hash")).verified)
        assertFalse(verify(presentation(holderSigningKey = other)).verified)
    }

    private suspend fun verify(value: String, admitted: Boolean = true) =
        (session.graph as Oid4VpVerifierServiceImpl.Graph).oid4vpVerifierService.commands.verifyHolderBinding.execute(
            VerifyHolderBindingArgs(presentation = value, credentialFormat = CredentialFormat.SD_JWT_VC,
                expectedNonce = nonce, expectedAudience = audience,
                trustedAuthentications = if (admitted) listOf(TrustedAuthenticationResolution(
                    controller = issuerId, identifier = ExternalIdentifierJwkOpts(Jwk.fromJsonObject(publicJwk(issuer))),
                    purpose = TrustedAuthenticationPurpose.CREDENTIAL_ISSUER)) else emptyList())
        ).getOrThrow()

    private fun presentation(
        embedded: JsonObject = publicJwk(issuer), signingKey: KeyPair = issuer,
        extraHeader: Map<String, JsonElement> = emptyMap(), kbNonce: String = nonce,
        kbAudience: String = audience, sdHash: String? = null, holderSigningKey: KeyPair = holder,
    ): String {
        val now = Clock.System.now().epochSeconds
        val header = JsonObject(mapOf("alg" to JsonPrimitive("ES256"), "typ" to JsonPrimitive("dc+sd-jwt"), "jwk" to embedded) + extraHeader)
        val payload = buildJsonObject {
            put("iss", issuerId); put("iat", now); put("exp", now + 300); put("vct", "urn:example:credential")
            put("_sd_alg", "sha-256"); put("cnf", buildJsonObject { put("jwk", publicJwk(holder)) })
        }
        val sdJwt = sign(header, payload, signingKey) + "~"
        val binding = buildJsonObject {
            put("aud", kbAudience); put("nonce", kbNonce); put("iat", now)
            put("sd_hash", sdHash ?: encoder.encodeToString(MessageDigest.getInstance("SHA-256").digest(sdJwt.toByteArray())))
        }
        return sdJwt + sign(buildJsonObject { put("alg", "ES256"); put("typ", "kb+jwt") }, binding, holderSigningKey)
    }

    private fun sign(header: JsonObject, payload: JsonObject, key: KeyPair): String {
        val input = encoder.encodeToString(header.toString().toByteArray()) + "." + encoder.encodeToString(payload.toString().toByteArray())
        val signer = Signature.getInstance("SHA256withECDSAinP1363Format")
        signer.initSign(key.private); signer.update(input.toByteArray())
        return input + "." + encoder.encodeToString(signer.sign())
    }

    private fun generateKey(): KeyPair = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()

    private fun publicJwk(key: KeyPair): JsonObject {
        val public = key.public as ECPublicKey
        fun coordinate(value: java.math.BigInteger): String {
            val bytes = value.toByteArray().takeLast(32).toByteArray()
            return encoder.encodeToString(ByteArray(32 - bytes.size) + bytes)
        }
        return buildJsonObject {
            put("kty", "EC"); put("crv", "P-256"); put("x", coordinate(public.w.affineX)); put("y", coordinate(public.w.affineY))
        }
    }
}
