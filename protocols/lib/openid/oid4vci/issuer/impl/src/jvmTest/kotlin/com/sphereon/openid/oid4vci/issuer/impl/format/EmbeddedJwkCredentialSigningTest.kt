/* Copyright 2026 Sphereon International B.V. SPDX-License-Identifier: Apache-2.0 */
package com.sphereon.openid.oid4vci.issuer.impl.format

import at.asitplus.awesn1.serialization.DER
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.interop.convertDerECKeyBytesToJwk
import com.sphereon.crypto.core.interop.toSubjectPublicKeyInfo
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.jose.jws.*
import com.sphereon.crypto.jose.jws.command.*
import com.sphereon.crypto.resolution.managed.ManagedOptsAlias
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialDefinition
import com.sphereon.openid.oid4vci.common.model.CredentialRequest
import com.sphereon.openid.oid4vci.issuer.format.IssuanceContext
import com.sphereon.openid.oid4vci.issuer.format.SigningKeyMode
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerKeyIdResolver
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.encodeToByteArray
import kotlinx.serialization.json.*
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import kotlin.test.*

/** Real JCA signatures through the issuer handler; production JOSE DI composition is tested separately. */
class EmbeddedJwkCredentialSigningTest {
    @Test
    fun issuedCredentialEmbedsConfiguredPublicKeyAndSignatureVerifiesWithThatKey() = runTest {
        val keyPair = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val publicJwk = convertDerECKeyBytesToJwk(keyPair.public.encoded, null)
        val alias = "server-selected-issuer-key"
        val issuerInstanceId = "11111111-1111-4111-8111-111111111111"
        // The issuer credential signer reads the server-selected key's public material from the KMS.
        val publicMaterialResolver = object : IssuerKeyIdResolver {
            override suspend fun resolveDidVerificationMethodId(keyAlias: String, didMethod: String): IdkResult<String, IdkError> = error("Embedded JWK must not resolve a DID")
            override suspend fun resolvePublicJwk(keyAlias: String): IdkResult<JsonObject, IdkError> = error("Embedded JWK must not use metadata publication")
        }
        val signing = JcaJwtSigner(alias, keyPair)
        val handler = JwtVcJsonFormatHandler(
            signatureService = signing.asSignatureServiceFixture(),
            kms = TestKmsMock().also { it.putTestJwk(alias, publicJwk) },
            issuerKeyIdResolver = publicMaterialResolver,
        )
        val config = CredentialConfigurationSupported(
            format = "jwt_vc_json",
            credentialDefinition = CredentialDefinition(type = listOf("VerifiableCredential", "EmployeeCredential")),
        )
        val issued = handler.issueCredential(
            CredentialRequest(format = "jwt_vc_json"),
            IssuanceContext(
                subject = "did:example:holder",
                clientId = "wallet",
                issuerIdentifier = "https://issuer.example",
                credentialConfigurationId = "employee",
                credentialConfiguration = config,
                holderBindingKey = null,
                attributes = mapOf("name" to JsonPrimitive("Alice")),
                signingKeyAlias = alias,
                signingKeyMode = SigningKeyMode.fromConfig("jwk"),
                issuerInstanceId = issuerInstanceId,
            ),
        )
        assertTrue(issued.isOk, "${issued.errorOrNull()}")
        val parts = issued.value.credential.jsonPrimitive.content.split('.')
        assertEquals(3, parts.size)
        val header = Json.parseToJsonElement(decode(parts[0]).decodeToString()).jsonObject
        assertEquals("ES256", header["alg"]?.jsonPrimitive?.content)
        assertEquals("JWT", header["typ"]?.jsonPrimitive?.content)
        assertNull(header["kid"])
        assertNull(header["x5c"])
        val embedded = header.getValue("jwk").jsonObject
        assertEquals(setOf("kty", "crv", "x", "y"), embedded.keys)
        assertEquals(publicJwk.x, embedded["x"]?.jsonPrimitive?.content)
        assertEquals(publicJwk.y, embedded["y"]?.jsonPrimitive?.content)
        assertEquals(alias, signing.signedAlias)

        // Reconstruct solely from the JWT header, independently of the signing fixture's keypair.
        val headerKey = Json.decodeFromJsonElement(Jwk.serializer(), embedded)
        val verificationKey = KeyFactory.getInstance("EC").generatePublic(
            X509EncodedKeySpec(DER.encodeToByteArray(headerKey.toSubjectPublicKeyInfo())),
        )
        assertContentEquals(keyPair.public.encoded, verificationKey.encoded)
        val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
        verifier.initVerify(verificationKey)
        verifier.update("${parts[0]}.${parts[1]}".encodeToByteArray())
        assertTrue(verifier.verify(decode(parts[2])), "Actual credential signature must verify using embedded JWK")
        verifier.initVerify(verificationKey)
        verifier.update("${parts[0]}.${parts[1]}tampered".encodeToByteArray())
        assertFalse(verifier.verify(decode(parts[2])), "Modified signed payload must fail verification")
    }

    /** Test transport adapter with actual cryptography, rather than canned or recorded signatures. */
    private class JcaJwtSigner(private val expectedAlias: String, private val keyPair: KeyPair) : JwtService {
        var signedAlias: String? = null
        override val commands: JwtService.Commands get() = error("Unused command interface")
        override suspend fun createJwsCompact(args: CreateJwsArgs): IdkResult<JwtCompactResult, IdkError> {
            val alias = (args.issuer as ManagedOptsAlias).identifier
            assertEquals(expectedAlias, alias)
            assertTrue(args.opts.noIdentifierInHeader)
            signedAlias = alias
            val protected = buildJsonObject {
                args.opts.protectedHeader!!.forEach { (name, value) -> put(name, value) }
                assertNull(args.opts.protectedHeader!!["alg"], "Issuer mode must leave algorithm selection to signer")
                put("alg", "ES256")
            }
            val signingInput = "${encode(protected.toString().encodeToByteArray())}.${encode(args.payload.toString().encodeToByteArray())}"
            val signer = Signature.getInstance("SHA256withECDSAinP1363Format")
            signer.initSign(keyPair.private)
            signer.update(signingInput.encodeToByteArray())
            return Ok(JwtCompactResult("$signingInput.${encode(signer.sign())}"))
        }
        override suspend fun prepareJws(args: CreateJwsJsonArgs): IdkResult<PreparedJwsObject, IdkError> = error("Unused")
        override suspend fun createJwsJsonFlattened(args: CreateJwsJsonArgs): IdkResult<JwsJsonFlattened, IdkError> = error("Unused")
        override suspend fun createJwsJsonGeneral(args: CreateJwsJsonArgs): IdkResult<JwsJsonGeneral, IdkError> = error("Unused")
        override suspend fun verifyJws(args: VerifyJwsArgs): IdkResult<JwsValidationResult, IdkError> = error("Verification is independent")
        override fun assembleJwsGeneral(prepared: PreparedJwsObject, signatureBytes: ByteArray): JwsJsonGeneral = error("Unused")
        override fun assembleJwsFlattened(prepared: PreparedJwsObject, signatureBytes: ByteArray): JwsJsonFlattened = error("Unused")
        override fun assembleJwsCompact(prepared: PreparedJwsObject, signatureBytes: ByteArray): JwtCompactResult = error("Unused")
    }

    private companion object {
        fun encode(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
        fun decode(value: String): ByteArray = Base64.getUrlDecoder().decode(value)
    }
}
