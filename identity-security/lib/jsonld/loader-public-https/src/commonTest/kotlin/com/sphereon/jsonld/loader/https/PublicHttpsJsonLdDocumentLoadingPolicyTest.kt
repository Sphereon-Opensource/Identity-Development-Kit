/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.jsonld.loader.https

import com.sphereon.jsonld.JsonLdError
import com.sphereon.jsonld.loader.BuiltInOnlyJsonLdDocumentLoadingPolicy
import com.sphereon.jsonld.loader.DefaultBuiltInContextRegistry
import com.sphereon.jsonld.loader.DefaultLinkedDataDocumentLoader
import com.sphereon.jsonld.loader.JsonLdDocumentLoadingPolicy
import com.sphereon.jsonld.loader.NoOpIntegrityPinResolver
import com.sphereon.ktor.http.client.provider.UrlValidationPolicy
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class PublicHttpsJsonLdDocumentLoadingPolicyTest {
    private val registry = DefaultBuiltInContextRegistry()
    private val policy = PublicHttpsJsonLdDocumentLoadingPolicy(registry)

    @Test
    fun aPublicHttpsAddressAndTheBundledContextsAreAllowed() = runTest {
        assertTrue(policy.isAllowed(PUBLISHED_CONTEXT))
        assertTrue(policy.isAllowed("https://www.w3.org/ns/credentials/v2"))
    }

    @Test
    fun otherSchemesUserInfoQueriesFragmentsAndRelativeReferencesAreRefused() = runTest {
        listOf(
            "http://issuer.example.test/contexts/v1",
            "https://user@issuer.example.test/contexts/v1",
            "https://issuer.example.test/contexts/v1?download=1",
            "https://issuer.example.test/contexts/v1#terms",
            "/contexts/v1",
            "file:///etc/passwd",
            "https:///contexts/v1",
        ).forEach { assertFalse(policy.isAllowed(it), it) }
    }

    @Test
    fun theDefaultChainFetchesThePublishedContextThroughTheCounterpartyEgressPolicyAndCachesIt() = runTest {
        val host = StubContextHost(mapOf(PUBLISHED_CONTEXT to StubContextHost.Answer(CONTEXT_DOCUMENT, "application/ld+json")))
        val loader = loader(host, policy)

        val first = loader.loadDocument(PUBLISHED_CONTEXT)
        assertTrue(first.isOk, "the published context loads: ${if (first.isErr) first.error else ""}")
        assertEquals(Json.parseToJsonElement(CONTEXT_DOCUMENT), first.value.content)
        val second = loader.loadDocument(PUBLISHED_CONTEXT)
        assertTrue(second.isOk)

        assertEquals(1, host.requests.size, "a loaded context is served from the cache")
        assertEquals(listOf(UrlValidationPolicy.COUNTERPARTY_EGRESS), host.urlValidations.distinct(), "every client uses the counterparty egress policy")
    }

    @Test
    fun theBuiltInOnlyDefaultRefusesThePublishedContextWithoutARequest() = runTest {
        val host = StubContextHost(mapOf(PUBLISHED_CONTEXT to StubContextHost.Answer(CONTEXT_DOCUMENT, "application/ld+json")))
        val loaded = loader(host, BuiltInOnlyJsonLdDocumentLoadingPolicy(registry)).loadDocument(PUBLISHED_CONTEXT)

        assertTrue(loaded.isErr)
        assertIs<JsonLdError.DocumentNotAllowed>(loaded.error)
        assertTrue(host.requests.isEmpty())
    }

    @Test
    fun aBodyThatIsNotJsonLdOrTooLargeIsRefused() = runTest {
        val html = "https://issuer.example.test/contexts/page"
        val large = "https://issuer.example.test/contexts/large"
        val host = StubContextHost(
            mapOf(
                html to StubContextHost.Answer("<html></html>", "text/html"),
                large to StubContextHost.Answer("{\"@context\":{\"x\":\"${"a".repeat(600 * 1024)}\"}}", "application/ld+json"),
            ),
        )
        val loader = loader(host, policy)

        assertIs<JsonLdError.LoadingDocumentFailed>(loader.loadDocument(html).error)
        val tooLarge = assertIs<JsonLdError.LoadingDocumentFailed>(loader.loadDocument(large).error)
        assertTrue("byte limit" in tooLarge.reason, tooLarge.reason)
    }

    @Test
    fun aRedirectToANonHttpsAddressIsRefused() = runTest {
        val moved = "https://issuer.example.test/contexts/moved"
        val host = StubContextHost(
            mapOf(moved to StubContextHost.Answer("", "text/plain", HttpStatusCode.Found, mapOf(HttpHeaders.Location to "http://issuer.example.test/contexts/v1"))),
        )
        val refused = loader(host, policy).loadDocument(moved)

        assertIs<JsonLdError.DocumentNotAllowed>(refused.error)
        assertEquals(1, host.requests.size, "the insecure hop is never requested")
    }

    private fun loader(host: StubContextHost, policy: JsonLdDocumentLoadingPolicy) =
        DefaultLinkedDataDocumentLoader(
            httpClientFactory = host,
            cacheService = InMemoryCacheService(),
            builtInRegistry = registry,
            pinResolver = NoOpIntegrityPinResolver(),
            loadingPolicy = policy,
        )

    companion object {
        const val PUBLISHED_CONTEXT = "https://issuer.example.test/public/contexts/v1/context.jsonld"
        const val CONTEXT_DOCUMENT =
            """{"@context":{"@protected":true,"ex":"https://terms.example.test/v1#","Mapping":"ex:Mapping","mapping":{"@id":"ex:mapping","@type":"@id"}}}"""
    }
}
