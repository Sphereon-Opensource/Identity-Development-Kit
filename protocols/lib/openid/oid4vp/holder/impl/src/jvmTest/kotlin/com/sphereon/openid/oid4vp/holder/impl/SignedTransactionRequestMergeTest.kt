/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.openid.oid4vp.holder.impl

import com.sphereon.core.api.Ok
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.crypto.core.ResolvedKeyInfo
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.JwkType
import com.sphereon.crypto.core.sign.SignatureService
import com.sphereon.crypto.jose.jwe.JweService
import com.sphereon.crypto.jose.jws.JwtServiceImpl
import com.sphereon.crypto.jose.jws.command.*
import com.sphereon.crypto.resolution.IdentifierService
import com.sphereon.crypto.resolution.extern.*
import com.sphereon.crypto.resolution.managed.ManagedOptsKeyInfo
import com.sphereon.ktor.http.client.ParseUriQueryCommandImpl
import com.sphereon.ktor.http.client.FetchRequestUriCommandImpl
import com.sphereon.ktor.http.client.provider.HttpClientFactory
import com.sphereon.oauth2.client.JarServiceImpl
import com.sphereon.oauth2.client.command.*
import com.sphereon.oauth2.client.impl.jar.MergeRequestObjectCommandImpl
import com.sphereon.openid.oid4vp.common.ParseTransactionDataArgs
import com.sphereon.openid.oid4vp.common.impl.ParseTransactionDataCommandImpl
import com.sphereon.openid.oid4vp.common.impl.UnavailableOid4vpRequestTrustMaterialProvider
import com.sphereon.openid.oid4vp.dcql.DcqlQuery
import java.lang.reflect.Proxy
import java.net.URLEncoder
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.*
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Clock

/** Native public JAR merge and real ES256 verification; only the admitted DID-key source is supplied. */
class SignedTransactionRequestMergeTest {
    private val execution = TestExecutionContext.createExecution()
    private val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val encoder = Base64.getUrlEncoder().withoutPadding()
    private val did = "did:web:verifier.example"
    private val kid = "$did#request-key"
    private val clientId = "decentralized_identifier:$did"
    private val vector = """{"type":"payment","credential_ids":["pid"],"transaction_data_hashes_alg":["sha-256"],"amount":"1.00"}""".encodeToByteArray().encodeToBase64Url()
    private val second = """{"type":"payment","credential_ids":["pid"],"transaction_data_hashes_alg":["sha-256"],"amount":"2.00"}""".encodeToByteArray().encodeToBase64Url()
    private val entries = JsonArray(listOf(JsonPrimitive(vector), JsonPrimitive(second)))
    private val dcql = Json.parseToJsonElement("""{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["https://credentials.example/pid"]}}]}""")
    private val public = publicJwk()
    private val keyInfo = ResolvedKeyInfo<JwkType>(key = public, kid = kid)

    private fun parser(): ParseAuthorizationRequestCommandImpl {
        val resolved = ExternalIdentifierResult.Jwk(ExternalIdentifierJwkOpts(public), arrayOf(keyInfo), keyInfo)
        val identifiers = IdentifierService::class.java.cast(Proxy.newProxyInstance(IdentifierService::class.java.classLoader,
            arrayOf(IdentifierService::class.java)) { _, method, args ->
            check(method.name == "resolve") { "Only native public-key resolution is expected" }
            val supplied = args!![0]
            if (supplied !== resolved) {
                val legacy = supplied as ManagedOptsKeyInfo
                assertSame(public, legacy.identifier.key)
            }
            Ok(resolved)
        })
        val external = MultiExternalIdentifierService::class.java.cast(Proxy.newProxyInstance(MultiExternalIdentifierService::class.java.classLoader,
            arrayOf(MultiExternalIdentifierService::class.java)) { _, method, args ->
            check(method.name == "resolve") { "Only exact admitted DID resolution is expected" }
            assertEquals(kid, (args!![0] as ExternalIdentifierDidOpts).identifier)
            Ok(resolved)
        })
        val verify = VerifyJwsCommandImpl(execution, identifiers, unused(SignatureService::class.java))
        val jwt = JwtServiceImpl(lazyOf(unused(PrepareJwsCommand::class.java)), lazyOf(unused(CreateJwsCompactCommand::class.java)),
            lazyOf(unused(CreateJwsJsonFlattenedCommand::class.java)), lazyOf(unused(CreateJwsJsonGeneralCommand::class.java)), lazyOf(verify))
        val merge = MergeRequestObjectCommandImpl(execution, jwt, unused(JweService::class.java))
        val jar = JarServiceImpl(unused(CreateSignedJarCommand::class.java), unused(CreateEncryptedJarCommand::class.java),
            unused(ParseJarCommand::class.java), merge)
        val factory = unused(HttpClientFactory::class.java)
        return ParseAuthorizationRequestCommandImpl(execution, ParseUriQueryCommandImpl(execution),
            FetchRequestUriCommandImpl(execution, factory), jar, factory, external, jwt,
            UnavailableOid4vpRequestTrustMaterialProvider())
    }

    @Test
    fun shouldExposeVerifiedLoginPromptOnce() = runTest {
        val parsed = parser().parseAuthorizationRequest(uri(signed(null, prompt = "login consent")), null)

        assertTrue(parsed.isOk)
        assertEquals("login consent", parsed.value.prompt)
        assertTrue("prompt" !in parsed.value.additionalParameters)
    }

    @Test
    fun shouldNotTreatOuterPromptAsSignedLogin() = runTest {
        val parsed = parser().parseAuthorizationRequest(uri(signed(null)) + "&prompt=login", null)

        assertTrue(parsed.isOk)
        assertEquals(null, parsed.value.prompt)
        assertTrue("prompt" !in parsed.value.additionalParameters)
    }

    @Test
    fun verifiedSignedArraySurvivesNativeMergeWithOriginalEntryOrderAndBytes() = runTest {
        val parsed = parser().parseAuthorizationRequest(uri(signed(entries)), null)
        assertTrue(parsed.isOk, "Native signed request must verify and merge")
        assertEquals(entries, assertIs<JsonArray>(parsed.value.additionalParameters["transaction_data"]))
        val tx = ParseTransactionDataCommandImpl(execution).execute(ParseTransactionDataArgs(
            parsed.value.additionalParameters.getValue("transaction_data").jsonArray.map { it.jsonPrimitive.content }))
        assertTrue(tx.isOk)
        assertEquals(listOf(vector, second), tx.value.entries.map { it.encoded })
        assertTrue(validateTransactionDataHolderBinding(Json.decodeFromJsonElement(DcqlQuery.serializer(), dcql), tx.value.entries).isOk)
    }

    @Test
    fun signedMalformedClaimsCannotBeReinterpretedAfterMergeFlattening() = runTest {
        val malformed = listOf(JsonNull, JsonPrimitive(entries.toString()), JsonObject(emptyMap()),
            JsonArray(listOf(JsonPrimitive(vector), JsonNull)), JsonArray(listOf(JsonPrimitive(vector), JsonPrimitive(123))),
            JsonArray(listOf(JsonPrimitive(vector), JsonObject(emptyMap()))))
        for (claim in malformed) {
            val parsed = parser().parseAuthorizationRequest(uri(signed(claim)), null)
            assertTrue(parsed.isErr, "Malformed signed transaction_data must fail closed")
        }
    }

    @Test
    fun outerQueryIsRetainedOnlyWhenSignedTransactionClaimIsAbsent() = runTest {
        val parsed = parser().parseAuthorizationRequest(uri(signed(null), entries.toString()), null)
        assertTrue(parsed.isOk)
        assertEquals(entries, parsed.value.additionalParameters["transaction_data"])
        val duplicate = parser().parseAuthorizationRequest(uri(signed(entries), entries.toString()), null)
        assertTrue(duplicate.isErr, "Native RFC9101 transaction_data duplication must remain refused")
        val nullDuplicate = parser().parseAuthorizationRequest(uri(signed(JsonNull), entries.toString()), null)
        assertTrue(nullDuplicate.isErr, "Signed null must never permit query replacement")
    }

    @Test
    fun signedInteractiveAuthorizationRequestKeepsItsSignedExpectedOriginsArrayWithoutRedirectUri() = runTest {
        val origins = JsonArray(listOf(JsonPrimitive("https://as.example")))
        val parsed = parser().parseAuthorizationRequest(uri(signed(null, origins)), null)
        assertTrue(parsed.isOk, "A signed ia_post request needs no redirect_uri: $parsed")
        assertEquals("ia_post", parsed.value.responseMode)
        assertEquals(origins, assertIs<JsonArray>(parsed.value.additionalParameters["expected_origins"]))
    }

    @Test
    fun invalidSignatureNeverReachesTypedClaimRestoration() = runTest {
        val parts = signed(entries).split('.')
        val signature = Base64.getUrlDecoder().decode(parts[2]).also { it[0] = (it[0].toInt() xor 1).toByte() }
        val invalid = "${parts[0]}.${parts[1]}.${encoder.encodeToString(signature)}"
        assertTrue(parser().parseAuthorizationRequest(uri(invalid), null).isErr)
    }

    private fun uri(jwt: String, queryTx: String? = null): String = "openid4vp://?request=" +
        URLEncoder.encode(jwt, Charsets.UTF_8) + (queryTx?.let { "&transaction_data=" + URLEncoder.encode(it, Charsets.UTF_8) } ?: "")

    private fun signed(tx: JsonElement?, interactiveAuthorizationOrigins: JsonArray? = null, prompt: String? = null): String {
        val now = Clock.System.now().epochSeconds
        val header = buildJsonObject { put("alg", "ES256"); put("typ", "oauth-authz-req+jwt"); put("kid", kid) }
        val payload = buildJsonObject {
            put("client_id", clientId); put("response_type", "vp_token")
            if (interactiveAuthorizationOrigins == null) {
                put("response_mode", "direct_post"); put("response_uri", "https://verifier.example/response")
            } else {
                put("response_mode", "ia_post"); put("expected_origins", interactiveAuthorizationOrigins)
            }
            prompt?.let { put("prompt", it) }
            put("nonce", "nonce-12345678")
            put("iat", now); put("exp", now + 300); put("aud", "https://self-issued.me/v2")
            put("dcql_query", dcql); tx?.let { put("transaction_data", it) }
        }
        val input = encoder.encodeToString(header.toString().toByteArray()) + "." + encoder.encodeToString(payload.toString().toByteArray())
        val signer = Signature.getInstance("SHA256withECDSAinP1363Format")
        signer.initSign(key.private); signer.update(input.toByteArray())
        return "$input.${encoder.encodeToString(signer.sign())}"
    }

    private fun publicJwk(): Jwk {
        val ec = key.public as ECPublicKey
        fun coordinate(n: java.math.BigInteger): String {
            val bytes = n.toByteArray().takeLast(32).toByteArray()
            return encoder.encodeToString(ByteArray(32 - bytes.size) + bytes)
        }
        return Jwk.fromJsonObject(buildJsonObject {
            put("kty", "EC"); put("crv", "P-256"); put("x", coordinate(ec.w.affineX)); put("y", coordinate(ec.w.affineY))
        })
    }

    private fun <T> unused(type: Class<T>): T = type.cast(Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { _, _, _ ->
        error("Unexpected operation outside native signed-request verification")
    })
}
