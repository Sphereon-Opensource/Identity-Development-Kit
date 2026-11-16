package com.sphereon.ktor.server.inject

import com.sphereon.core.api.http.GenericHttpBody
import com.sphereon.core.api.http.GenericHttpResponse
import io.ktor.server.application.ApplicationCall
import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import io.ktor.server.routing.get
import io.ktor.server.routing.head
import io.ktor.server.routing.routing
import kotlinx.coroutines.runBlocking
import java.net.Socket
import java.nio.charset.StandardCharsets
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * An adapter's response headers that the engine writes from the content itself (Content-Length, Content-Type) must reach the
 * wire once. A HEAD answer that declared the representation's size went out with `Content-Length: <size>` and
 * `Content-Length: 0`, which HTTP clients refuse and a proxy turns into a 502/500.
 */
class GenericResponseEngineHeadersTest {
    private fun rawHeaders(port: Int, method: String, path: String): List<Pair<String, String>> =
        Socket("127.0.0.1", port).use { socket ->
            socket.getOutputStream().write("$method $path HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))
            val text = socket.getInputStream().readBytes().toString(StandardCharsets.ISO_8859_1)
            text.substringBefore("\r\n\r\n").split("\r\n").drop(1).map { it.substringBefore(':').trim().lowercase() to it.substringAfter(':').trim() }
        }

    private fun respondWith(call: ApplicationCall, response: GenericHttpResponse) = runBlocking { call.respondWithGenericResponse(response) }

    @Test
    fun aBodylessAnswerStatesTheDeclaredLengthOnceAndAByteAnswerItsOwnLength() {
        val server = embeddedServer(CIO, port = 0) {
            routing {
                head("/blob") {
                    respondWith(call, GenericHttpResponse(
                        statusCode = 200,
                        headers = mapOf("Content-Length" to "161236825", "Content-Type" to "application/octet-stream", "ETag" to "\"2\""),
                        bodyContent = GenericHttpBody.Empty,
                    ))
                }
                get("/blob") {
                    respondWith(call, GenericHttpResponse(
                        statusCode = 200,
                        headers = mapOf("Content-Length" to "999", "Content-Type" to "application/octet-stream"),
                        bodyContent = GenericHttpBody.Bytes(byteArrayOf(1, 2, 3)),
                    ))
                }
            }
        }.start(wait = false)
        try {
            val port = runBlocking { server.engine.resolvedConnectors().first().port }

            val head = rawHeaders(port, "HEAD", "/blob")
            assertEquals(listOf("161236825"), head.filter { it.first == "content-length" }.map { it.second }, "HEAD: $head")
            assertEquals(1, head.count { it.first == "content-type" }, "HEAD: $head")
            assertEquals(listOf("\"2\""), head.filter { it.first == "etag" }.map { it.second })

            val get = rawHeaders(port, "GET", "/blob")
            assertEquals(listOf("3"), get.filter { it.first == "content-length" }.map { it.second }, "GET: $get")
            assertEquals(1, get.count { it.first == "content-type" }, "GET: $get")
        } finally {
            server.stop(0, 0)
        }
    }
}
