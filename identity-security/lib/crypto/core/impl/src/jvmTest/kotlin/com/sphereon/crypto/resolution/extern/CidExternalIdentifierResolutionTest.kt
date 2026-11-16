/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0.
 */

package com.sphereon.crypto.resolution.extern

import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkErrorType
import com.sphereon.crypto.core.generic.Multikey
import com.sphereon.crypto.core.jose.JwaCurve
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.generateJwkThumbprint
import com.sphereon.di.context.createAnonymousSessionContext
import com.sphereon.ktor.http.client.provider.HttpClientFactory
import com.sphereon.ktor.http.client.provider.HttpClientOptions
import com.sphereon.ktor.http.client.provider.UrlValidationPolicy
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.client.plugins.HttpSend
import io.ktor.client.plugins.plugin
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.coroutines.Continuation
import kotlin.coroutines.intrinsics.COROUTINE_SUSPENDED
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.coroutines.suspendCoroutine

class CidExternalIdentifierResolutionTest {
    private val sessionContext = createAnonymousSessionContext("cid-resolver-test", "cid-resolver-test")
    private val issuer = "https://issuer.example/credentials"
    private val publicKey = Jwk(
        kty = JwaKeyType.OKP,
        crv = JwaCurve.Ed25519,
        x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    )
    private val method = "$issuer#key-${generateJwkThumbprint(publicKey)}"
    private val multikey = Multikey.fromPublicKey(publicKey).value

    @Test
    fun resolvesExactCidMethodWithBoundedDocumentAndProtectedHttpOptions() = runTest {
        var requestedUrl: String? = null
        var optionsSeen: HttpClientOptions? = null
        val factory = factory { options ->
            optionsSeen = options
            client(options, MockEngine { request ->
                requestedUrl = request.url.toString()
                respond(
                    content = cidDocument(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentLength, cidDocument().encodeToByteArray().size.toString()),
                )
            })
        }
        val result = service(factory).resolve(ExternalIdentifierCidOpts(issuer, method, publicKey))

        assertTrue(result.isOk, "valid issuer CID should resolve: $result")
        assertEquals(issuer, requestedUrl)
        assertEquals(UrlValidationPolicy.COUNTERPARTY_EGRESS, optionsSeen?.urlValidation)
        assertFalse(optionsSeen?.followRedirects ?: true)
        val cid = result.value
        assertEquals(issuer, cid.documentId)
        assertEquals(method, cid.verificationMethodId)
        assertEquals(issuer, cid.controller)
        assertEquals(listOf(method), cid.assertionMethod)
        assertEquals(publicKey, cid.keyInfo.key)
    }

    @Test
    fun refusesRedirectsAndOversizedCidDocuments() = runTest {
        val redirectRequests = mutableListOf<String>()
        val redirectService = service(factory { options ->
            client(options, MockEngine { request ->
                redirectRequests += request.url.toString()
                respond("", HttpStatusCode.Found, headersOf(HttpHeaders.Location, "https://elsewhere.example/controller"))
            })
        })
        assertTrue(redirectService.resolve(ExternalIdentifierCidOpts(issuer, method, publicKey)).isErr)
        assertEquals(listOf(issuer), redirectRequests, "redirect target must never be requested")

        val oversizedService = service(factory { options ->
            client(options, MockEngine {
                respond("{" + " ".repeat(CidExternalIdentifierResolutionServiceImpl.MAX_CID_DOCUMENT_BYTES), HttpStatusCode.OK)
            })
        })
        assertTrue(oversizedService.resolve(ExternalIdentifierCidOpts(issuer, method, publicKey)).isErr)
    }

    @Test
    fun unsafeDestinationIsRefusedByTheExistingCounterpartyEgressPolicy() = runTest {
        var networkRequests = 0
        val unsafeIssuer = "https://127.0.0.1/private"
        val unsafeMethod = "$unsafeIssuer#key-${generateJwkThumbprint(publicKey)}"
        val factory = factory { options ->
            val client = client(options, MockEngine {
                networkRequests++
                respond("{}", HttpStatusCode.OK)
            })
            options.urlValidation?.let { policy ->
                client.plugin(HttpSend).intercept { request ->
                    policy.validate(request.url.build())
                    execute(request)
                }
            }
            client
        }

        assertTrue(service(factory).resolve(ExternalIdentifierCidOpts(unsafeIssuer, unsafeMethod, publicKey)).isErr)
        assertEquals(0, networkRequests)
    }

    @Test
    fun appliesTransformedCanonicalOptionsBeforeValidatingAndFetchingTheDocument() = runTest {
        val transformedIssuer = "https://issuer.example/alternate"
        val transformedMethod = "$transformedIssuer#key-${generateJwkThumbprint(publicKey)}"
        var requestedUrl: String? = null
        var transformCalls = 0
        val service = service(factory { options ->
            client(options, MockEngine { request ->
                requestedUrl = request.url.toString()
                val document = cidDocument(transformedIssuer, transformedMethod)
                respond(document, HttpStatusCode.OK, headersOf(HttpHeaders.ContentLength, document.encodeToByteArray().size.toString()))
            })
        })

        val originalOptions = ExternalIdentifierCidOpts(issuer, method, publicKey)
        val result = executeWithDuring(service, originalOptions) { options ->
            transformCalls++
            ExternalIdentifierCidOpts(transformedIssuer, transformedMethod, publicKey)
        }

        assertTrue(result.isOk, "the transformed exact binding should be used: $result")
        assertEquals(1, transformCalls)
        assertEquals(transformedIssuer, requestedUrl)
        assertEquals(transformedMethod, result.value.verificationMethodId)
    }

    @Test
    fun propagatesCancellationFromClientCreationAndDocumentFetch() = runTest {
        val createCancellation = CancellationException("client creation cancelled")
        val createCancelled = factory { throw createCancellation }
        assertFailsWith<CancellationException> {
            service(createCancelled).resolve(ExternalIdentifierCidOpts(issuer, method, publicKey))
        }

        val fetchCancellation = CancellationException("document fetch cancelled")
        val fetchCancelled = factory { options ->
            client(options, MockEngine { throw fetchCancellation })
        }
        assertFailsWith<CancellationException> {
            service(fetchCancelled).resolve(ExternalIdentifierCidOpts(issuer, method, publicKey))
        }
    }

    @Test
    fun propagatesCancellationFromClosedClient() = runTest {
        val closedFactory = factory { options ->
            client(options, MockEngine { error("a closed client must not execute a request") }).also { it.close() }
        }

        assertFailsWith<CancellationException> {
            service(closedFactory).resolve(ExternalIdentifierCidOpts(issuer, method, publicKey))
        }
    }

    private fun service(factory: HttpClientFactory) =
        CidExternalIdentifierResolutionServiceImpl(execution(), factory)

    /**
     * Exercise the command's protected during-transform contract directly on the JVM. The public
     * `execute` API intentionally accepts only command args, and this service does not expose an
     * execution-extension constructor. Other tests cover the public resolver and egress path.
     */
    @Suppress("UNCHECKED_CAST")
    private suspend fun executeWithDuring(
        service: CidExternalIdentifierResolutionServiceImpl,
        args: ExternalIdentifierOptsOrResult,
        during: (ExternalIdentifierOptsOrResult) -> ExternalIdentifierOptsOrResult,
    ): IdkResult<ExternalIdentifierResult.Cid, IdkErrorType> = suspendCoroutine { continuation ->
        val method = service.javaClass.getDeclaredMethod(
            "doExecute",
            ExternalIdentifierOptsOrResult::class.java,
            Function1::class.java,
            Continuation::class.java,
        ).apply { isAccessible = true }
        try {
            val returned = method.invoke(service, args, during, continuation)
            if (returned !== COROUTINE_SUSPENDED) {
                continuation.resume(returned as IdkResult<ExternalIdentifierResult.Cid, IdkErrorType>)
            }
        } catch (failure: java.lang.reflect.InvocationTargetException) {
            continuation.resumeWithException(failure.targetException)
        } catch (failure: Throwable) {
            continuation.resumeWithException(failure)
        }
    }

    private fun execution(): SessionExecution {
        val execution = mockk<SessionExecution>(relaxed = true)
        every { execution.sessionContext } returns sessionContext
        return execution
    }

    private fun factory(client: (HttpClientOptions) -> HttpClient): HttpClientFactory {
        val factory = mockk<HttpClientFactory>()
        every { factory.createClient(any<HttpClientOptions>()) } answers { client(firstArg()) }
        return factory
    }

    private fun client(options: HttpClientOptions, engine: MockEngine) = HttpClient(engine) {
        options.additionalConfig?.invoke(this)
    }

    private fun cidDocument(controller: String = issuer, methodId: String = method): String =
        """{"@context":"${CidExternalIdentifierResolutionServiceImpl.CID_V1_CONTEXT}","id":"$controller","verificationMethod":[{"id":"$methodId","type":"Multikey","controller":"$controller","publicKeyMultibase":"$multikey"}],"assertionMethod":["$methodId"]}"""
}
