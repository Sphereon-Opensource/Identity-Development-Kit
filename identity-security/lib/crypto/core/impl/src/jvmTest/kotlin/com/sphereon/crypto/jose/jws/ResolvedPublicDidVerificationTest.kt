/* Copyright 2026 Sphereon International B.V. Licensed under the Apache-2.0 license. */
package com.sphereon.crypto.jose.jws

import com.nimbusds.jose.*
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.sphereon.core.api.Err
import com.sphereon.core.api.Ok
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.*
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.JwkType
import com.sphereon.crypto.core.sign.SignatureService
import com.sphereon.crypto.jose.jws.command.VerifyJwsArgs
import com.sphereon.crypto.jose.jws.command.VerifyJwsCommandImpl
import com.sphereon.crypto.resolution.IdentifierContext
import com.sphereon.crypto.resolution.IdentifierService
import com.sphereon.crypto.resolution.extern.ExternalIdentifierResult
import com.sphereon.crypto.resolution.managed.ManagedIdentifierKeyResult
import io.mockk.*
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.*
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Admitted resolver outputs, real ES256 verification, and no ambient KMS authority. */
class ResolvedPublicDidVerificationTest {
    private val key = ECKeyGenerator(Curve.P_256).generate()
    private val public = Jwk.fromJsonObject(Json.parseToJsonElement(key.toPublicJWK().toJSONString()).jsonObject)
    private val identifiers = mockk<IdentifierService>()
    private val signatures = mockk<SignatureService>()
    private val command = VerifyJwsCommandImpl(mockk<SessionExecution>(relaxed = true), identifiers, signatures)
    private val didKid = "did:web:issuer.example#status-key"

    private fun signed(): String = JWSObject(JWSHeader.Builder(JWSAlgorithm.ES256).keyID(didKid).build(),
        Payload("""{"sub":"https://issuer.example/public/statuslists/list","iat":1}"""))
        .also { it.sign(ECDSASigner(key)) }.serialize()

    private fun resolved(jwk: Jwk = public, visibility: KeyVisibility = KeyVisibility.PUBLIC,
        deactivated: Boolean = false, provider: String? = null, alias: String? = null): ExternalIdentifierResult.Did {
        val result = mockk<ExternalIdentifierResult.Did>(relaxed = true)
        every { result.keyInfo } returns ResolvedKeyInfo<JwkType>(key = jwk, kid = didKid,
            keyVisibility = visibility, providerId = provider, alias = alias)
        every { result.didResolutionResult.didDocumentMetadata } returns mapOf("deactivated" to deactivated.toString())
        return result
    }

    private fun admit(result: ExternalIdentifierResult.Did = resolved()) {
        coEvery { identifiers.resolve(any()) } returns Ok(result)
    }

    private fun noProviderVerification() = coVerify(exactly = 0) { signatures.isValidRawSignature(any(), any(), any()) }

    @Test
    fun resolvedPublicDidKeyVerifiesRealSignatureWithoutKms() = runTest {
        admit()
        val result = command.execute(VerifyJwsArgs(jws = JwsCompact(signed())))
        assertTrue(result.isOk)
        assertTrue(result.value.isValid)
        assertTrue(result.value.trustEstablished)
        assertTrue(result.value.cryptoVerified == true)
        coVerify(exactly = 1) { identifiers.resolve(any()) }
        noProviderVerification()
    }

    @Test
    fun tamperedDidSignatureFailsWithoutProviderFallback() = runTest {
        admit()
        val parts = signed().split('.')
        val result = command.execute(VerifyJwsArgs(jws = JwsCompact("${parts[0]}.dGFtcGVyZWQ.${parts[2]}")))
        assertTrue(result.isOk)
        assertFalse(result.value.isValid)
        assertTrue(result.value.trustEstablished)
        assertTrue(result.value.cryptoVerified == false)
        noProviderVerification()
    }

    @Test
    fun deactivatedMissingMalformedPrivateAndSymmetricDidKeysFailClosed() = runTest {
        val invalidKeys = listOf(
            resolved(deactivated = true),
            resolved(Jwk.fromJsonObject(buildJsonObject { put("kty", "EC"); put("crv", "P-256") })),
            resolved(Jwk.fromJsonObject(Json.parseToJsonElement(key.toJSONString()).jsonObject)),
            resolved(visibility = KeyVisibility.PRIVATE),
            resolved(Jwk.fromJsonObject(buildJsonObject { put("kty", "oct"); put("k", "c2VjcmV0") })),
        )
        for (invalid in invalidKeys) {
            admit(invalid)
            val result = command.execute(VerifyJwsArgs(jws = JwsCompact(signed())))
            assertTrue(result.isOk)
            assertFalse(result.value.isValid)
            assertFalse(result.value.trustEstablished)
        }
        coEvery { identifiers.resolve(any()) } returns Err(IdkError.NOT_FOUND_ERROR())
        val missing = command.execute(VerifyJwsArgs(jws = JwsCompact(signed())))
        assertTrue(missing.isOk)
        assertFalse(missing.value.isValid)
        assertFalse(missing.value.trustEstablished)
        noProviderVerification()
    }

    @Test
    fun publicDidMetadataLabelsCannotTriggerProviderDispatch() = runTest {
        admit(resolved(provider = "opaque-provider-label", alias = "opaque-key-label"))
        val result = command.execute(VerifyJwsArgs(jws = JwsCompact(signed())))
        assertTrue(result.isOk)
        assertTrue(result.value.isValid)
        noProviderVerification()
    }

    @Test
    fun didPublicKeyStillEnforcesAlgorithmUseAndOperationPolicy() = runTest {
        val invalidMetadata = listOf(
            "alg" to JsonPrimitive("ES384"), "use" to JsonPrimitive("enc"),
            "key_ops" to JsonArray(listOf(JsonPrimitive("sign"))),
        )
        for ((field, value) in invalidMetadata) {
            admit(resolved(Jwk.fromJsonObject(JsonObject(public.toJsonObject().jsonObject + (field to value)))))
            val result = command.execute(VerifyJwsArgs(jws = JwsCompact(signed())))
            assertTrue(result.isOk)
            assertFalse(result.value.isValid)
        }
        noProviderVerification()
    }

    @Test
    fun pinnedJwksRemainAuthoritativeAndManagedKeysRetainTheirProviderPath() = runTest {
        val pinned = command.execute(VerifyJwsArgs(jws = JwsCompact(signed()),
            trustedJwks = buildJsonObject { put("keys", JsonArray(emptyList())) }))
        assertTrue(pinned.isOk)
        assertFalse(pinned.value.isValid)
        coVerify(exactly = 0) { identifiers.resolve(any()) }
        noProviderVerification()
        @Suppress("UNCHECKED_CAST")
        val managedInfo = ManagedKeyInfo<JwkType>(alias = "managed-key", providerId = "managed-provider",
            resolvedKeyInfo = ResolvedKeyInfo<JwkType>(key = public)) as ManagedKeyInfo<KeyType>
        val managed = ManagedIdentifierKeyResult(context = IdentifierContext(), keyInfo = managedInfo, identifier = public)
        coEvery { identifiers.resolve(any()) } returns Ok(managed)
        coEvery { signatures.isValidRawSignature(any(), any(), any()) } returns true
        val result = command.execute(VerifyJwsArgs(jws = JwsCompact(signed())))
        assertTrue(result.isOk)
        assertTrue(result.value.isValid)
        coVerify(exactly = 1) { signatures.isValidRawSignature(any(), any(), any()) }
    }
}
