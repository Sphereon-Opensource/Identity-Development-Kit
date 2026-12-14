/* Copyright 2026 Sphereon International B.V. SPDX-License-Identifier: Apache-2.0 */
package com.sphereon.crypto.jose.jws

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.crypto.core.KeyType
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.ManagedKeyInfo
import com.sphereon.crypto.core.ResolvedKeyInfo
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.JwkType
import com.sphereon.crypto.core.sign.SignatureService
import com.sphereon.crypto.jose.jws.command.VerifyJwsArgs
import com.sphereon.crypto.jose.jws.command.VerifyJwsCommandImpl
import com.sphereon.crypto.resolution.IdentifierContext
import com.sphereon.crypto.resolution.IdentifierOptsOrResult
import com.sphereon.crypto.resolution.IdentifierService
import com.sphereon.crypto.resolution.extern.DIDDocument
import com.sphereon.crypto.resolution.extern.DIDResolutionResult
import com.sphereon.crypto.resolution.extern.ExternalIdentifierDidOpts
import com.sphereon.crypto.resolution.extern.ExternalIdentifierOIDFEntityIdOpts
import com.sphereon.crypto.resolution.extern.ExternalIdentifierResult
import com.sphereon.crypto.resolution.extern.ParsedDID
import com.sphereon.crypto.resolution.extern.VerificationMethod
import com.sphereon.crypto.resolution.managed.ManagedIdentifierKeyResult
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * A JWS that carries its public key in the protected header, such as an OID4VCI holder proof or a DPoP proof, is verified
 * with local public-key math. The signature service is a KMS operation that an anonymous holder may not run; only a
 * managed key reference, which has no caller-supplied public material, still goes there.
 */
class VerifyJwsEmbeddedJwkTest {
    private val holder: ECKey = ECKeyGenerator(Curve.P_256).generate()
    private val messages = mutableListOf<String>()
    private val execution = mockk<SessionExecution>(relaxed = true).also { execution ->
        val log = execution.log
        every { log.warn(any<String>()) } answers { messages += firstArg<String>() }
    }

    /** Strict: any call fails the verification, and the tests assert none was made. */
    private val signatures = mockk<SignatureService>()
    private val identifiers = mockk<IdentifierService>()
    private val command = VerifyJwsCommandImpl(execution, identifiers, signatures)

    /** A compact ES256 JWS over [header] signed by [key]; the header is written as given. */
    private fun signed(header: String, key: ECKey = holder): String {
        val input = "${header.encodeToByteArray().encodeToBase64Url()}.${PAYLOAD.encodeToByteArray().encodeToBase64Url()}"
        val signature = ECDSASigner(key).sign(JWSHeader(JWSAlgorithm.ES256), input.encodeToByteArray())
        return "$input.$signature"
    }

    private fun proof(key: ECKey = holder, headerJwk: String = holder.toPublicJWK().toJSONString()): String =
        signed("""{"alg":"ES256","typ":"openid4vci-proof+jwt","jwk":$headerJwk}""", key)

    private companion object {
        const val PAYLOAD = """{"aud":"https://issuer.example","nonce":"n-1","iat":1700000000}"""
    }

    private suspend fun verify(compact: String) = command.execute(VerifyJwsArgs(jws = JwsCompact(compact))).also {
        assertTrue(it.isOk, "the command reports the result")
    }.value

    @Test
    fun aResolvedFederationKeyRequiresTrustAndAValidSignatureWithoutManagedResolution() = runTest {
        val anchor = "https://anchor.example"
        val key = ResolvedKeyInfo<JwkType>(
            key = Jwk.fromJsonObject(Json.parseToJsonElement(holder.toPublicJWK().toJSONString()).jsonObject),
            keyVisibility = KeyVisibility.PUBLIC,
        )
        val resolved = ExternalIdentifierResult.OIDFEntityId(
            identifierOpts = ExternalIdentifierOIDFEntityIdOpts(identifier = "https://verifier.example", trustAnchors = listOf(anchor)),
            jwks = arrayOf(key), keyInfo = key, trustedAnchors = listOf(anchor), trustEstablished = true,
        )
        suspend fun checkSignature(signer: ECKey, trusted: Boolean) = command.execute(
            VerifyJwsArgs(jws = JwsCompact(signed("""{"alg":"ES256"}""", signer)), identifier = resolved.copy(trustEstablished = trusted)),
        ).value.isValid

        assertTrue(checkSignature(holder, true))
        assertFalse(checkSignature(holder, false))
        assertFalse(checkSignature(ECKeyGenerator(Curve.P_256).generate(), true))
        coVerify(exactly = 0) { identifiers.resolve(any()) }
        coVerify(exactly = 0) { signatures.isValidRawSignature(any(), any(), any()) }
    }

    @Test
    fun anEmbeddedJwkJwsVerifiesWithoutTheSignatureService() = runTest {
        val result = verify(proof())
        assertTrue(result.isValid, result.errorMessages.toString())
        assertEquals(true, result.cryptoVerified)
        assertTrue(result.trustEstablished)
        coVerify(exactly = 0) { signatures.isValidRawSignature(any(), any(), any()) }
        coVerify(exactly = 0) { identifiers.resolve(any()) }
        assertTrue(messages.isEmpty(), messages.toString())
    }

    @Test
    fun aTamperedSignatureIsRefused() = runTest {
        val (header, payload, signature) = proof().split('.')
        val bytes = java.util.Base64.getUrlDecoder().decode(signature).also { it[5] = (it[5].toInt() xor 0x01).toByte() }
        val result = verify("$header.$payload.${bytes.encodeToBase64Url()}")
        assertFalse(result.isValid)
        assertEquals(false, result.cryptoVerified)
        coVerify(exactly = 0) { signatures.isValidRawSignature(any(), any(), any()) }
        assertTrue(
            messages.single().startsWith(
                "JWS_VERIFICATION_FAILED stage=cryptographic-verification reason=signature_invalid signatureIndex=0 keyType=EC",
            ),
            messages.toString(),
        )

        // A valid signature by another key under the embedded key is refused too.
        val other = ECKeyGenerator(Curve.P_256).generate()
        val forged = proof(key = other)
        assertFalse(verify(forged).isValid)
        coVerify(exactly = 0) { signatures.isValidRawSignature(any(), any(), any()) }
    }

    @Test
    fun anAlgorithmThatDoesNotFitTheEmbeddedKeyIsRefused() = runTest {
        val signed = proof()
        val (_, payload, signature) = signed.split('.')
        val jwk = holder.toPublicJWK().toJSONString()
        for (alg in listOf("ES384", "RS256", "PS256", "EdDSA", "HS256", "none")) {
            messages.clear()
            val header = """{"alg":"$alg","typ":"openid4vci-proof+jwt","jwk":$jwk}""".encodeToByteArray().encodeToBase64Url()
            val result = verify("$header.$payload.$signature")
            assertFalse(result.isValid, alg)
            assertTrue(result.cryptoVerified != true, alg)
        }
        coVerify(exactly = 0) { signatures.isValidRawSignature(any(), any(), any()) }
    }

    @Test
    fun anEmbeddedJwkWithPrivateMembersIsRejected() = runTest {
        val public = Json.parseToJsonElement(holder.toPublicJWK().toJSONString()).jsonObject
        for (member in listOf("d", "p", "q", "dp", "dq", "qi", "oth", "k")) {
            messages.clear()
            // The header carries a private member; the proof itself is well formed and signed by the embedded key.
            val leaking = kotlinx.serialization.json.JsonObject(public + (member to kotlinx.serialization.json.JsonPrimitive(holder.d.toString())))
            val result = verify(proof(headerJwk = leaking.toString()))
            assertFalse(result.isValid, member)
            assertFalse(result.trustEstablished)
            assertTrue(messages.single().startsWith("JWS_VERIFICATION_FAILED stage=identifier-resolution"), messages.toString())
            assertTrue(holder.d.toString() !in messages.toString(), "the private member is never logged")
        }
        coVerify(exactly = 0) { signatures.isValidRawSignature(any(), any(), any()) }
    }

    /** A `did:jwk` key the identifier service resolved to its DID document, as a DID resolver answers it; no network. */
    private fun didResolution(): Pair<String, ExternalIdentifierResult.Did> {
        val publicJwk = Jwk.fromJsonObject(Json.parseToJsonElement(holder.toPublicJWK().toJSONString()).jsonObject)
        val did = "did:jwk:" + holder.toPublicJWK().toJSONString().encodeToByteArray().encodeToBase64Url()
        val reference = "$did#0"
        val key = ResolvedKeyInfo(kid = reference, key = publicJwk)
        val result = ExternalIdentifierResult.Did(
            identifierOpts = ExternalIdentifierDidOpts(reference),
            jwks = arrayOf(key),
            keyInfo = key,
            did = did,
            didDocument = DIDDocument(
                id = did,
                verificationMethod = listOf(VerificationMethod(reference, "JsonWebKey", did, publicKeyJwk = publicJwk)),
                assertionMethod = listOf(reference),
                authentication = listOf(reference),
            ),
            didResolutionResult = DIDResolutionResult(),
            didParsed = ParsedDID(did, "jwk", did.removePrefix("did:jwk:"), fragment = "0"),
        )
        return reference to result
    }

    @Test
    fun aDidResolvedKeyVerifiesLocallyAndRefusesATamperedSignatureOrAnotherAlgorithm() = runTest {
        val (reference, resolved) = didResolution()
        coEvery { identifiers.resolve(any<IdentifierOptsOrResult>()) } returns IdkResult.ok(resolved)

        val proof = signed("""{"alg":"ES256","typ":"openid4vci-proof+jwt","kid":"$reference"}""")
        val result = verify(proof)
        assertTrue(result.isValid, result.errorMessages.toString())
        assertEquals(true, result.cryptoVerified)
        coVerify(exactly = 1) { identifiers.resolve(any()) }

        val (header, payload, signature) = proof.split('.')
        val bytes = java.util.Base64.getUrlDecoder().decode(signature).also { it[5] = (it[5].toInt() xor 0x01).toByte() }
        val tampered = verify("$header.$payload.${bytes.encodeToBase64Url()}")
        assertFalse(tampered.isValid)
        assertEquals(false, tampered.cryptoVerified)

        for (alg in listOf("ES384", "RS256", "PS256", "EdDSA")) {
            val otherAlg = """{"alg":"$alg","kid":"$reference"}""".encodeToByteArray().encodeToBase64Url()
            assertFalse(verify("$otherAlg.$payload.$signature").isValid, alg)
        }
        coVerify(exactly = 0) { signatures.isValidRawSignature(any(), any(), any()) }
    }

    @Test
    fun aManagedKeyReferenceStillUsesTheSignatureService() = runTest {
        val publicJwk = Jwk.fromJsonObject(Json.parseToJsonElement(holder.toPublicJWK().toJSONString()).jsonObject)
        @Suppress("UNCHECKED_CAST")
        val managed = ManagedKeyInfo<JwkType>(
            alias = "managed-signing-key", providerId = "managed-provider",
            resolvedKeyInfo = ResolvedKeyInfo<JwkType>(key = publicJwk, keyVisibility = KeyVisibility.PUBLIC),
        ) as ManagedKeyInfo<KeyType>
        coEvery { identifiers.resolve(any<IdentifierOptsOrResult>()) } returns
            IdkResult.ok(ManagedIdentifierKeyResult(context = IdentifierContext(), keyInfo = managed, identifier = publicJwk))
        coEvery { signatures.isValidRawSignature(any(), any(), any()) } returns true

        val result = verify(signed("""{"alg":"ES256","kid":"managed-signing-key"}"""))
        assertTrue(result.isValid, result.errorMessages.toString())
        coVerify(exactly = 1) { signatures.isValidRawSignature(any(), any(), any()) }
    }

    @Test
    fun aProtectedHeaderWithoutAlgIsRefusedOnTheIdentifierPath() = runTest {
        // RFC 7515 4.1.1: alg is required. The signature is valid under the embedded key, so only the missing alg refuses it.
        val jwk = holder.toPublicJWK().toJSONString()
        val embedded = verify(signed("""{"typ":"openid4vci-proof+jwt","jwk":$jwk}"""))
        assertFalse(embedded.isValid)
        assertFalse(embedded.trustEstablished)
        assertTrue(embedded.errorMessages.toString().contains("Missing 'alg'"), embedded.errorMessages.toString())

        val publicJwk = Jwk.fromJsonObject(Json.parseToJsonElement(jwk).jsonObject)
        val managed = ManagedKeyInfo<JwkType>(
            alias = "managed-signing-key", providerId = "managed-provider",
            resolvedKeyInfo = ResolvedKeyInfo<JwkType>(key = publicJwk, keyVisibility = KeyVisibility.PUBLIC),
        ) as ManagedKeyInfo<KeyType>
        coEvery { identifiers.resolve(any<IdentifierOptsOrResult>()) } returns
            IdkResult.ok(ManagedIdentifierKeyResult(context = IdentifierContext(), keyInfo = managed, identifier = publicJwk))
        coEvery { signatures.isValidRawSignature(any(), any(), any()) } returns true
        val managedResult = verify(signed("""{"kid":"managed-signing-key"}"""))
        assertFalse(managedResult.isValid)
        coVerify(exactly = 0) { signatures.isValidRawSignature(any(), any(), any()) }
    }
}
