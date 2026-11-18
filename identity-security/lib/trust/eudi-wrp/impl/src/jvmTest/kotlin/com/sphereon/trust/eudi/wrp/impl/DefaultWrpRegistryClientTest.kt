/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.interop.getPublicKeyJwk
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.ktor.http.client.provider.HttpClientEngineType
import com.sphereon.ktor.http.client.provider.HttpClientFactory
import com.sphereon.ktor.http.client.provider.HttpClientOptions
import com.sphereon.ktor.http.client.provider.UrlValidationPolicy
import com.sphereon.ktor.http.client.provider.withCounterpartyEgress
import com.sphereon.trust.eudi.wrp.registry.WrpIntendedUseCheckQuery
import com.sphereon.trust.eudi.wrp.registry.WrpRegistryKeyResolver
import com.sphereon.trust.eudi.wrp.registry.WrpRegistryQuery
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class DefaultWrpRegistryClientTest {
    private val registry = "https://registrar.example.eu/api/"
    private val requested = mutableListOf<String>()
    private val policies = mutableListOf<UrlValidationPolicy?>()
    private val responses = mutableMapOf<String, Pair<HttpStatusCode, String>>()

    private val factory =
        object : HttpClientFactory {
            override fun createClient(options: HttpClientOptions): HttpClient {
                policies += options.urlValidation
                return HttpClient(
                    MockEngine { request ->
                        val url = request.url.toString()
                        requested += url
                        val (status, body) = responses[request.url.encodedPath] ?: (HttpStatusCode.NotFound to "")
                        respond(body, status, headersOf("x-jku-url", "https://registrar.example.eu/jwks.json"))
                    },
                )
            }

            override fun isSupportedOptions(options: HttpClientOptions): Boolean = true

            override fun getEngineTypesSupported(): List<HttpClientEngineType> = emptyList()

            override fun getEngineTypeDefault(): HttpClientEngineType = HttpClientEngineType.entries.first()
        }

    private class StaticKeys(
        private val keys: List<Jwk>,
    ) : WrpRegistryKeyResolver {
        var lastJku: String? = null

        override suspend fun resolveKeys(
            registryUri: String,
            protectedHeader: JsonObject,
            jkuUrl: String?,
        ): IdkResult<List<Jwk>, IdkError> {
            lastJku = jkuUrl
            return Ok(keys)
        }
    }

    private suspend fun signer(): Pair<TestKey, Jwk> {
        val key = TestPki.newKey()
        val cert = TestPki.certificate(TestPki.cn("Registrar"), TestPki.cn("Registrar CA"), key.spkiDer(), TestPki.newKey(), emptyList())
        return key to Jwk.from(cert.getPublicKeyJwk())
    }

    private suspend fun jws(
        key: TestKey,
        payload: String,
    ): String {
        val input = """{"alg":"ES256","typ":"JWT"}""".encodeToByteArray().encodeToBase64Url() + "." + payload.encodeToByteArray().encodeToBase64Url()
        return input + "." + key.signRaw(input.encodeToByteArray()).encodeToBase64Url()
    }

    @Test
    fun readsAndVerifiesEveryEndpoint() =
        runTest {
            val (key, jwk) = signer()
            val keys = StaticKeys(listOf(jwk))
            val client = DefaultWrpRegistryClient(factory, keys)
            val wrp = """{"tradeName":"Example","identifier":[{"identifier":"LEIXG-1","type":"http://data.europa.eu/eudi/id/LEI"}],"services":[{"serviceIdentifier":"age-check"}]}"""
            responses["/api/wrp"] = HttpStatusCode.OK to jws(key, """{"iss":"r","iat":1,"data":[$wrp],"pagination":{"has_next_page":false}}""")
            responses["/api/wrp/LEIXG-1"] = HttpStatusCode.OK to jws(key, """{"iss":"r","iat":1,"data":$wrp}""")
            responses["/api/wrp/LEIXG-1/services/age-check"] = HttpStatusCode.OK to jws(key, """{"iss":"r","iat":1,"data":$wrp}""")
            responses["/api/wrp/check-intended-use"] = HttpStatusCode.OK to jws(key, """{"iss":"r","iat":1,"data":{"isRegistered":true}}""")

            val list = client.list(registry, WrpRegistryQuery(identifier = "LEIXG-1", credentialFormat = "dc+sd-jwt", isIntermediary = false)).getOrThrow()
            assertEquals("Example", list.payload.data.single().tradeName)
            assertEquals("https://registrar.example.eu/jwks.json", list.jkuUrl)
            assertEquals("https://registrar.example.eu/jwks.json", keys.lastJku)
            assertTrue(requested.last().contains("credentialFormat=dc%2Bsd-jwt"), requested.last())
            assertTrue(requested.last().contains("isIntermediary=false"))

            assertEquals("LEIXG-1", client.get(registry, "LEIXG-1").getOrThrow().payload.data?.identifier?.single()?.identifier)
            assertEquals("age-check", client.getService(registry, "LEIXG-1", "age-check").getOrThrow().payload.data?.services?.single()?.serviceIdentifier)
            assertTrue(client.checkIntendedUse(registry, WrpIntendedUseCheckQuery(identifier = "LEIXG-1", intendedUseIdentifier = "iu-1")).getOrThrow().payload.data!!.isRegistered)
        }

    @Test
    fun rejectsResponsesThatDoNotVerify() =
        runTest {
            val (key, _) = signer()
            val (_, otherJwk) = signer()
            responses["/api/wrp/LEIXG-1"] = HttpStatusCode.OK to jws(key, """{"iss":"r","iat":1}""")
            val wrongKey = DefaultWrpRegistryClient(factory, StaticKeys(listOf(otherJwk))).get(registry, "LEIXG-1")
            assertEquals("wrp_registry_signature", wrongKey.error.code)
            val noKeys = DefaultWrpRegistryClient(factory, FailClosedWrpRegistryKeyResolver()).get(registry, "LEIXG-1")
            assertEquals("wrp_registry_keys_unavailable", noKeys.error.code)
            responses["/api/wrp/LEIXG-2"] = HttpStatusCode.OK to "not-a-jws"
            assertEquals("wrp_registry_response", DefaultWrpRegistryClient(factory, StaticKeys(emptyList())).get(registry, "LEIXG-2").error.code)
        }

    @Test
    fun mapsHttpErrors() =
        runTest {
            val client = DefaultWrpRegistryClient(factory, StaticKeys(emptyList()))
            assertEquals("wrp_registry_not_found", client.get(registry, "missing").error.code)
            responses["/api/wrp"] = HttpStatusCode.BadRequest to ""
            assertEquals("wrp_registry_bad_request", client.list(registry).error.code)
            responses["/api/wrp"] = HttpStatusCode.InternalServerError to ""
            assertEquals("wrp_registry_error", client.list(registry).error.code)
        }

    @Test
    fun counterpartyCallsUseTheCounterpartyEgressPolicy() =
        runTest {
            val (key, jwk) = signer()
            responses["/api/wrp/LEIXG-1"] = HttpStatusCode.OK to jws(key, """{"iss":"r","iat":1}""")
            val client = DefaultWrpRegistryClient(factory, StaticKeys(listOf(jwk)))
            assertTrue(client.get(registry, "LEIXG-1").isOk)
            assertTrue(withCounterpartyEgress { client.get(registry, "LEIXG-1") }.isOk)
            assertEquals<List<UrlValidationPolicy?>>(listOf(UrlValidationPolicy.BLOCK_PRIVATE, UrlValidationPolicy.COUNTERPARTY_EGRESS), policies)
        }
}
