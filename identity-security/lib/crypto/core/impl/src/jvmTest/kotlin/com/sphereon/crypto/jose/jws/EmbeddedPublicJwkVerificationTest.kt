/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.crypto.jose.jws

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.sphereon.core.api.Err
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.sign.SignatureService
import com.sphereon.crypto.jose.jws.command.VerifyJwsArgs
import com.sphereon.crypto.jose.jws.command.VerifyJwsCommandImpl
import com.sphereon.crypto.resolution.IdentifierService
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class EmbeddedPublicJwkVerificationTest {
    private val key = ECKeyGenerator(Curve.P_256).generate()
    private val identifiers = mockk<IdentifierService>()
    private val signatures = mockk<SignatureService>()
    private val signatureProvider = lazy { signatures }
    private val command = VerifyJwsCommandImpl(mockk<SessionExecution>(relaxed = true), identifiers, signatureProvider)

    private fun signed(jwk: ECKey? = key.toPublicJWK(), kid: String? = null): String = JWSObject(
        JWSHeader.Builder(JWSAlgorithm.ES256).apply { jwk?.let { this.jwk(it) }; kid?.let { keyID(it) } }.build(),
        Payload("""{"aud":"https://issuer.example","nonce":"native-proof-nonce"}"""),
    ).also { it.sign(ECDSASigner(key)) }.serialize()

    private fun noKmsOrIdentifierResolution() {
        assertFalse(signatureProvider.isInitialized(), "public verification must not initialize the KMS signature service")
        coVerify(exactly = 0) { signatures.isValidRawSignature(any(), any(), any()) }
        coVerify(exactly = 0) { identifiers.resolve(any()) }
    }

    @Test
    fun embeddedAsymmetricPublicKeyVerifiesWithoutKmsAuthority() = runTest {
        val result = command.execute(VerifyJwsArgs(jws = JwsCompact(signed())))
        assertTrue(result.isOk)
        assertTrue(result.value.isValid)
        noKmsOrIdentifierResolution()
    }

    @Test
    fun embeddedPublicKeyRejectsTamperedSignatureWithoutKmsFallback() = runTest {
        val parts = signed().split('.')
        val result = command.execute(VerifyJwsArgs(jws = JwsCompact("${parts[0]}.dGFtcGVyZWQ.${parts[2]}")))
        assertTrue(result.isOk)
        assertFalse(result.value.isValid)
        noKmsOrIdentifierResolution()
    }

    @Test
    fun embeddedPublicKeyStillEnforcesAlgorithmConstraints() = runTest {
        val constrained = ECKey.Builder(key.toPublicJWK()).algorithm(JWSAlgorithm.ES384).build()
        val result = command.execute(VerifyJwsArgs(jws = JwsCompact(signed(constrained))))
        assertTrue(result.isOk)
        assertFalse(result.value.isValid)
        noKmsOrIdentifierResolution()
    }

    @Test
    fun embeddedKeyCannotOverridePinnedTrustedKeys() = runTest {
        val result = command.execute(VerifyJwsArgs(jws = JwsCompact(signed()),
            trustedJwks = Json.parseToJsonElement("""{"keys":[]}""").jsonObject))
        assertTrue(result.isOk)
        assertFalse(result.value.isValid)
        assertFalse(result.value.trustEstablished)
        noKmsOrIdentifierResolution()
    }

    @Test
    fun forbiddenManagedKeySelectorRemainsAnAuthoritativeRefusal() = runTest {
        coEvery { identifiers.resolve(any()) } returns Err(IdkError.FORBIDDEN_ERROR(message = "Managed key is not authorized"))
        val result = command.execute(VerifyJwsArgs(jws = JwsCompact(signed(jwk = null, kid = "forbidden-managed-key"))))
        assertTrue(result.isOk)
        assertFalse(result.value.isValid)
        assertFalse(result.value.trustEstablished)
        coVerify(exactly = 1) { identifiers.resolve(any()) }
        coVerify(exactly = 0) { signatures.isValidRawSignature(any(), any(), any()) }
    }
}
