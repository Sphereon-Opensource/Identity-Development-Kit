/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.ktor.http.client.provider

import com.sphereon.core.api.conf.MutableMapPropertySource
import com.sphereon.core.api.session.asCoreApiServiceGraph
import com.sphereon.core.defaults.app.staticMinimalTestAppGraph
import com.sphereon.di.context.PrincipalType
import com.sun.net.httpserver.HttpServer
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals

class HttpClientFactoryJvmKmsRetryTest {
    @Test
    fun tenantRetryBudgetAppliesOnlyToReads() = runTest {
        val session = staticMinimalTestAppGraph(this, "kms-http", "test", "1.0.0").userContextManager
            .getAnonymous().sessionContextManager
            .createOrGetFromId("kms-http-${System.nanoTime()}", principalType = PrincipalType.USER)
            .asCoreApiServiceGraph().serviceExecution
        session.conf.tenant.addPropertySource(MutableMapPropertySource("tenant-test").apply {
            addProperty("http.client.retry.max.retries", "1")
            addProperty("http.client.retry.delay.ms", "0")
        })
        val factory = HttpClientFactoryJvmKmsImpl(session, { error("No mTLS") }, { error("No keystore") })
        val requests = AtomicInteger()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { exchange ->
            requests.incrementAndGet()
            exchange.sendResponseHeaders(502, -1)
            exchange.close()
        }
        server.start()
        try {
            withContext(Dispatchers.IO) {
                val url = "http://127.0.0.1:${server.address.port}/"
                factory.createClient(HttpClientOptions.createDefault()).use {
                    assertEquals(HttpStatusCode.BadGateway, it.get(url).status)
                    assertEquals(2, requests.get())
                    assertEquals(HttpStatusCode.BadGateway, it.post(url).status)
                    assertEquals(3, requests.get())
                }
            }
        } finally {
            server.stop(0)
        }
    }
}
