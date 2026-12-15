/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.ktor.http.client.provider

import com.sphereon.core.api.conf.MutableMapPropertySource
import com.sphereon.core.api.session.asCoreApiServiceGraph
import com.sphereon.core.defaults.app.staticMinimalTestAppGraph
import com.sphereon.di.context.PrincipalType
import com.sphereon.ktor.http.client.config.HttpClientProperties
import com.sphereon.ktor.http.client.config.HttpRetryProperties
import com.sphereon.ktor.http.client.config.HttpTimeoutProperties
import com.sphereon.ktor.http.client.config.toOptions
import com.sphereon.ktor.http.client.retry.HttpRetry
import com.sun.net.httpserver.HttpServer
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.request
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import java.io.IOException
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.measureTime

// A virtual clock advances the request deadline before OkHttp can perform real socket I/O.
internal fun runHttpTest(block: suspend TestScope.() -> Unit) = runTest {
    val scope = this
    withContext(Dispatchers.IO) { scope.block() }
}

internal fun TestScope.httpTestExecution() =
    staticMinimalTestAppGraph(this, "http-resilience", "test", "1.0.0").userContextManager
        .getAnonymous().sessionContextManager
        .createOrGetFromId("http-resilience-${System.nanoTime()}", principalType = PrincipalType.USER)
        .asCoreApiServiceGraph().serviceExecution

class HttpClientResilienceTest {
    @Test
    fun onlyReadMethodsAreRetriedAndEgressRefusalIsFinal() = runHttpTest {
        val session = httpTestExecution()
        for (method in listOf(HttpMethod.Get, HttpMethod.Head, HttpMethod.Post, HttpMethod.Put, HttpMethod.Patch, HttpMethod.Delete)) {
            var attempts = 0
            val client = HttpClient(MockEngine {
                if (++attempts == 1) throw SocketTimeoutException()
                respond("")
            }) { installHttpResilience(session, HttpClientOptions(retry = HttpRetryProperties(delayMs = 0))) }
            client.use {
                val send: suspend () -> Unit = { it.request("https://example.test/") { this.method = method } }
                if (method == HttpMethod.Get || method == HttpMethod.Head) {
                    send()
                    assertEquals(2, attempts)
                } else {
                    assertFailsWith<IOException> { send() }
                    assertEquals(1, attempts)
                }
            }
        }
        var blocked = 0
        HttpClient(MockEngine {
            blocked++
            throw IOException("network", BlockedEgressAddressException("blocked"))
        }) { installHttpResilience(session, HttpClientOptions()) }.use {
            assertFailsWith<IOException> { it.get("https://example.test/") }
            assertEquals(1, blocked)
        }
    }

    @Test
    fun signedReadsAndExplicitRetryBudgetsAreNotReplayed() = runHttpTest {
        val session = httpTestExecution()
        var attempts = 0
        HttpClient(MockEngine {
            attempts++
            respond("", HttpStatusCode.BadGateway)
        }) { installHttpResilience(session, HttpClientOptions(retry = HttpRetryProperties(delayMs = 0))) }.use { client ->
            client.get("https://example.test/") { headers.append("DPoP", "proof") }
            assertEquals(1, attempts)
            HttpRetry().withMaxRetries(0).execute { client.get("https://example.test/") }
            assertEquals(2, attempts)
            client.get("https://example.test/")
            assertEquals(5, attempts)
        }
    }

    @Test
    fun optionsCapRetryAfterAndLimitRetries() = runHttpTest {
        val session = httpTestExecution()
        val options = HttpClientProperties(
            timeout = HttpTimeoutProperties(requestMs = 500),
            retry = HttpRetryProperties(maxRetries = 1),
        ).toOptions()
        var attempts = 0
        HttpClient(MockEngine {
            attempts++
            respond("", HttpStatusCode.ServiceUnavailable, headersOf(HttpHeaders.RetryAfter, "3600"))
        }) { installHttpResilience(session, options) }.use {
            assertEquals(HttpStatusCode.ServiceUnavailable, it.get("https://example.test/").status)
            assertEquals(2, attempts)
        }
    }

    @Test
    fun slowPostUsesDefaultSocketWaitAndTenantOverrideWithoutReplay() = runHttpTest {
        val session = httpTestExecution()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val count = AtomicInteger()
        server.createContext("/") { exchange ->
            count.incrementAndGet()
            Thread.sleep(15_000)
            exchange.sendResponseHeaders(204, -1)
            exchange.close()
        }
        server.start()
        try {
            val url = "http://127.0.0.1:${server.address.port}/"
            val factory = HttpClientFactoryJvmImpl(session)
            factory.createClient(HttpClientOptions.createDefault()).use {
                assertEquals(HttpStatusCode.NoContent, it.post(url).status)
            }
            session.conf.tenant.addPropertySource(MutableMapPropertySource("tenant-test").apply {
                addProperty("http.client.timeout.socket.ms", "5000")
            })
            factory.createClient(HttpClientOptions.createDefault()).use {
                val wait = measureTime { assertFailsWith<IOException> { it.post(url) } }
                assertTrue(wait.inWholeMilliseconds in 4500..6000, "Tenant socket wait was $wait")
            }
            assertEquals(2, count.get())
        } finally {
            server.stop(0)
        }
    }
}
