/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.openid.oid4vp.holder.impl

import com.sphereon.core.api.Ok
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkErrorType
import com.sphereon.crypto.core.*
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.JwkType
import com.sphereon.crypto.core.sign.SignatureService
import com.sphereon.crypto.jose.jwe.JweService
import com.sphereon.crypto.jose.jws.JwtServiceImpl
import com.sphereon.crypto.jose.jws.command.*
import com.sphereon.crypto.resolution.IdentifierContext
import com.sphereon.crypto.resolution.IdentifierMethodDefaults
import com.sphereon.crypto.resolution.MultiIdentifierResolutionServiceImpl
import com.sphereon.crypto.resolution.extern.*
import com.sphereon.crypto.resolution.managed.ManagedIdentifierKeyResult
import com.sphereon.crypto.resolution.managed.ManagedOptsKeyInfo
import com.sphereon.crypto.resolution.managed.MultiManagedIdentifierService
import com.sphereon.ktor.http.client.FetchRequestUriCommandImpl
import com.sphereon.ktor.http.client.ParseUriQueryCommandImpl
import com.sphereon.ktor.http.client.provider.HttpClientFactory
import com.sphereon.oauth2.client.JarServiceImpl
import com.sphereon.oauth2.client.command.*
import com.sphereon.oauth2.client.impl.jar.MergeRequestObjectCommandImpl
import com.sphereon.openid.oid4vp.common.impl.UnavailableOid4vpRequestTrustMaterialProvider
import io.ktor.http.Parameters
import java.lang.reflect.Proxy
import java.net.URLEncoder
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.*
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Clock

/** Preserves an admitted DID result through real JAR merging and ES256 verification. */
class GovernedJarPublicVerificationTest {
    private val execution = TestExecutionContext.createExecution()
    private val key = generateKey()
    private val public = publicJwk(key)
    private val kid = "did:web:verifier.example#request-key"
    private val did = kid.substringBefore('#')
    private val clientId = "decentralized_identifier:$did"
    private val encoder = Base64.getUrlEncoder().withoutPadding()

    private fun resolved(jwk: Jwk = public, deactivated: Boolean = false): ExternalIdentifierResult.Did {
        val info = ResolvedKeyInfo<JwkType>(key = jwk, kid = kid, keyVisibility = KeyVisibility.PUBLIC)
        return ExternalIdentifierResult.Did(
            identifierOpts = ExternalIdentifierDidOpts(identifier = kid),
            jwks = arrayOf(info), keyInfo = info, did = did,
            didResolutionResult = DIDResolutionResult(didDocumentMetadata = mapOf("deactivated" to deactivated)),
            didParsed = null,
        )
    }

    private inner class Fixture(val admitted: ExternalIdentifierResult.Did = resolved(), val legacy: Boolean = false) {
        var externalCalls = 0
        var managedResolutionCalls = 0
        var signatureCalls = 0
        var decryptionCalls = 0

        private val managed = proxy(MultiManagedIdentifierService::class.java) { method, args ->
            when (method) {
                "getSupportedIdentifierMethods" -> emptyList<com.sphereon.crypto.resolution.IIdentifierMethod>()
                "isSupportedOpts" -> args!![0] is ManagedOptsKeyInfo
                "resolve" -> {
                    managedResolutionCalls++
                    check(legacy) { "Resolved public DID must not be resolved as a managed identifier" }
                    val supplied = args!![0] as ManagedOptsKeyInfo
                    assertSame(public, supplied.identifier.key)
                    @Suppress("UNCHECKED_CAST")
                    val managed = ManagedKeyInfo<JwkType>(alias = "legacy-managed-key", providerId = "legacy-provider",
                        resolvedKeyInfo = ResolvedKeyInfo<JwkType>(key = public)) as ManagedKeyInfo<KeyType>
                    Ok(ManagedIdentifierKeyResult(context = IdentifierContext(), keyInfo = managed, identifier = public))
                }
                else -> error("Unexpected managed resolution operation")
            }
        }
        private val signatures = proxy(SignatureService::class.java) { method, args ->
            signatureCalls++
            check(legacy) { "Resolved public DID must not enter the managed KMS verification seam" }
            check(method == "isValidRawSignature")
            Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initVerify(key.public)
                update(args!![1] as ByteArray)
                verify(args[2] as ByteArray)
            }
        }
        private val governedDid = object : ExternalIdentifierServiceAdapter<ExternalIdentifierResult.Did>(
            supportedIdentifierMethods = listOf(IdentifierMethodDefaults.DID), execution = execution,
            commandId = "test.governed-did.resolve",
        ) {
            // Like the native DID resolver, accept options, never an already-resolved result.
            override suspend fun supports(args: Any): Boolean = args is ExternalIdentifierDidOpts
            override suspend fun isSupportedIdentifier(identifier: Any): Boolean = identifier == kid
            override suspend fun resolve(opts: ExternalIdentifierOptsOrResult): IdkResult<ExternalIdentifierResult.Did, IdkErrorType> = execute(opts)
            override suspend fun doExecute(args: ExternalIdentifierOptsOrResult,
                applyDuring: (ExternalIdentifierOptsOrResult) -> ExternalIdentifierOptsOrResult,
            ): IdkResult<ExternalIdentifierResult.Did, IdkErrorType> {
                check(!legacy)
                val opts = applyDuring(args) as ExternalIdentifierDidOpts
                assertEquals(kid, opts.identifier)
                externalCalls++
                return Ok(admitted)
            }
        }
        private val external = MultiExternalIdentifierResolutionServiceImpl(execution, setOf(governedDid))
        val identifiers = MultiIdentifierResolutionServiceImpl(execution, managed, external)
        private val verify = VerifyJwsCommandImpl(execution, identifiers, signatures)
        private val jwt = JwtServiceImpl(lazyOf(unused(PrepareJwsCommand::class.java)), lazyOf(unused(CreateJwsCompactCommand::class.java)),
            lazyOf(unused(CreateJwsJsonFlattenedCommand::class.java)), lazyOf(unused(CreateJwsJsonGeneralCommand::class.java)), lazyOf<com.sphereon.crypto.jose.jws.command.VerifyJwsCommand>(verify))
        private val jwe = proxy(JweService::class.java) { _, _ ->
            decryptionCalls++
            error("Request object must refuse conflicting selectors before decryption")
        }
        val merge = MergeRequestObjectCommandImpl(execution, jwt, jwe)
        private val jar = JarServiceImpl(unused(CreateSignedJarCommand::class.java), unused(CreateEncryptedJarCommand::class.java),
            unused(ParseJarCommand::class.java), merge)
        private val factory = unused(HttpClientFactory::class.java)
        val parser = ParseAuthorizationRequestCommandImpl(execution, ParseUriQueryCommandImpl(execution),
            FetchRequestUriCommandImpl(execution, factory), jar, factory, external, jwt,
            UnavailableOid4vpRequestTrustMaterialProvider())

        fun assertNoManagedCalls() {
            assertEquals(0, managedResolutionCalls)
            assertEquals(0, signatureCalls)
        }
    }

    @Test
    fun governedDidJarUsesNativePublicVerificationWithoutManagedResolutionOrKms() = runTest {
        val fixture = Fixture()
        val parsed = fixture.parser.parseAuthorizationRequest(uri(signed()), null)
        assertTrue(parsed.isOk, "An admitted DID must survive native holder parsing and JAR verification")
        assertEquals(clientId, parsed.value.clientId)
        assertEquals(1, fixture.externalCalls)
        assertTrue(fixture.identifiers.resolve(fixture.admitted).isErr,
            "The actual resolver must refuse resolved results; verification must consume their provenance directly")
        assertEquals(1, fixture.externalCalls, "Only the original governed DID lookup may run")
        fixture.assertNoManagedCalls()
    }

    @Test
    fun invalidSignatureAndDifferentAdmittedPublicKeyFailWithoutManagedFallback() = runTest {
        val token = signed().split('.')
        val corrupted = Base64.getUrlDecoder().decode(token[2]).also { it[0] = (it[0].toInt() xor 1).toByte() }
        val tampered = "${token[0]}.${token[1]}.${encoder.encodeToString(corrupted)}"
        val invalidSignature = Fixture()
        assertTrue(invalidSignature.parser.parseAuthorizationRequest(uri(tampered), null).isErr)
        assertEquals(1, invalidSignature.externalCalls)
        invalidSignature.assertNoManagedCalls()
        val wrongKey = Fixture(resolved(publicJwk(generateKey())))
        assertTrue(wrongKey.parser.parseAuthorizationRequest(uri(signed()), null).isErr)
        assertEquals(1, wrongKey.externalCalls)
        wrongKey.assertNoManagedCalls()
    }

    @Test
    fun governedDidAdmissionAndKeyOperationGuardsRemainActive() = runTest {
        val signingOnly = Jwk.fromJsonObject(JsonObject(public.toJsonObject().jsonObject +
            ("key_ops" to JsonArray(listOf(JsonPrimitive("sign"))))))
        for (admitted in listOf(resolved(deactivated = true), resolved(signingOnly))) {
            val fixture = Fixture(admitted)
            assertTrue(fixture.parser.parseAuthorizationRequest(uri(signed()), null).isErr)
            fixture.assertNoManagedCalls()
        }
    }

    @Test
    fun conflictingVerificationSelectorsRefuseBeforeDecryptionOrVerification() = runTest {
        val fixture = Fixture()
        // Deliberately shaped as encrypted: the unused JWE service must never be reached.
        val result = fixture.merge.execute(MergeRequestObjectArgs(
            requestObjectJwt = "a.b.c.d.e", queryParameters = Parameters.Empty,
            verificationKey = ResolvedKeyInfo<JwkType>(key = public), verificationIdentifier = fixture.admitted,
        ))
        assertTrue(result.isErr)
        assertEquals(0, fixture.externalCalls)
        assertEquals(0, fixture.decryptionCalls)
        fixture.assertNoManagedCalls()
    }

    @Test
    fun legacyVerificationKeyRetainsManagedResolutionAndNativeSignatureServiceSeam() = runTest {
        val fixture = Fixture(legacy = true)
        val result = fixture.merge.execute(MergeRequestObjectArgs(
            requestObjectJwt = signed(), queryParameters = Parameters.Empty,
            verificationKey = ResolvedKeyInfo<JwkType>(key = public),
        ))
        assertTrue(result.isOk)
        assertEquals(1, fixture.managedResolutionCalls)
        assertEquals(1, fixture.signatureCalls)
        assertEquals(0, fixture.externalCalls)
    }

    private fun uri(token: String): String = "openid4vp://?request=" + URLEncoder.encode(token, Charsets.UTF_8)

    private fun signed(): String {
        val now = Clock.System.now().epochSeconds
        val header = buildJsonObject { put("alg", "ES256"); put("typ", "oauth-authz-req+jwt"); put("kid", kid) }
        val payload = buildJsonObject {
            put("client_id", clientId); put("response_type", "vp_token"); put("response_mode", "direct_post")
            put("response_uri", "https://verifier.example/response"); put("nonce", "nonce-12345678")
            put("iat", now); put("exp", now + 300); put("aud", "https://self-issued.me/v2")
            put("dcql_query", Json.parseToJsonElement("""{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["https://credentials.example/pid"]}}]}"""))
        }
        val input = encoder.encodeToString(header.toString().toByteArray()) + "." + encoder.encodeToString(payload.toString().toByteArray())
        val signer = Signature.getInstance("SHA256withECDSAinP1363Format")
        signer.initSign(key.private); signer.update(input.toByteArray())
        return "$input.${encoder.encodeToString(signer.sign())}"
    }

    private fun generateKey(): KeyPair = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()

    private fun publicJwk(pair: KeyPair): Jwk {
        val ec = pair.public as ECPublicKey
        fun coordinate(value: java.math.BigInteger): String {
            val bytes = value.toByteArray().takeLast(32).toByteArray()
            return Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32 - bytes.size) + bytes)
        }
        return Jwk.fromJsonObject(buildJsonObject {
            put("kty", "EC"); put("crv", "P-256")
            put("x", coordinate(ec.w.affineX)); put("y", coordinate(ec.w.affineY))
        })
    }

    private fun <T> proxy(type: Class<T>, call: (String, Array<out Any?>?) -> Any?): T = type.cast(
        Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { _, method, args -> call(method.name, args) })

    private fun <T> unused(type: Class<T>): T = proxy(type) { _, _ ->
        error("Unexpected operation outside admitted public JAR verification")
    }
}
