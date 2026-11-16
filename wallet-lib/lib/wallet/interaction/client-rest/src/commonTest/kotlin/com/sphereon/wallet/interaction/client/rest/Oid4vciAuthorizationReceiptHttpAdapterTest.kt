package com.sphereon.wallet.interaction.client.rest

import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.core.api.http.describe.EndpointAuthPolicy
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class Oid4vciAuthorizationReceiptHttpAdapterTest {
    @Test
    fun responseRemainsInBrowserAndNeverAppearsInPageOrHeaders() {
        val secrets = listOf("private-code-<script>alert(1)</script>", "private-state", "https://private-issuer.example")
        val response = oid4vciAuthorizationReceipt(GenericHttpRequest("GET", "/callback",
            queryParameters = mapOf("code" to secrets[0], "state" to secrets[1], "iss" to secrets[2]),
            bodySupplier = { error("Receipt must not read a request body") }))
        assertEquals(200, response.statusCode)
        secrets.forEach { secret ->
            assertFalse(response.body.orEmpty().contains(secret))
            assertFalse(response.headers.values.any { it.contains(secret) })
        }
        assertEquals("no-store", response.headers["Cache-Control"])
        assertEquals("no-referrer", response.headers["Referrer-Policy"])
        assertEquals("default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            response.headers["Content-Security-Policy"])
        assertFalse(response.headers.containsKey("Location"))
        assertFalse(response.headers.containsKey("Set-Cookie"))
        assertFalse(response.body.orEmpty().contains("<script"))
        assertFalse(response.body.orEmpty().contains("http"))
    }

    @Test
    fun errorReceiptIsStaticAndMalformedResponsesAreRefusedWithoutReflection() {
        val failure = oid4vciAuthorizationReceipt(GenericHttpRequest("GET", "/callback",
            queryParameters = mapOf("state" to "state", "error" to "access_denied", "error_description" to "private-detail")))
        assertEquals(200, failure.statusCode)
        assertFalse(failure.body.orEmpty().contains("private-detail"))
        val invalid = listOf(emptyMap(), mapOf("state" to "state"), mapOf("code" to "code"),
            mapOf("state" to "state", "code" to "code", "error" to "error"),
            mapOf("state" to "state", "code" to ""),
            mapOf("state" to "state\r\n", "code" to "code"),
            mapOf("state" to "state", "code" to "x".repeat(16385)))
        invalid.forEach { parameters ->
            val response = oid4vciAuthorizationReceipt(GenericHttpRequest("GET", "/callback", queryParameters = parameters))
            assertEquals(400, response.statusCode)
            assertEquals("authorization_response_invalid", response.body)
            assertEquals("no-store", response.headers["Cache-Control"])
        }
        val wrongMethod = oid4vciAuthorizationReceipt(GenericHttpRequest("POST", "/callback"))
        assertEquals(405, wrongMethod.statusCode)
        assertEquals("GET", wrongMethod.headers["Allow"])
    }

    @Test
    fun onlyReceiptRouteIsPublicAndItDeclaresNoBusinessCommand() {
        val description = Oid4vciAuthorizationReceiptHttpAdapterDescriptorProvider().describe()
        val endpoint = description.endpoints.single()
        assertEquals("/api/wallet/interaction/v1/oid4vci/callback", endpoint.pathPattern)
        assertEquals(EndpointAuthPolicy.PUBLIC, endpoint.authPolicy)
        assertEquals(null, endpoint.commandId)
        assertEquals(0, endpoint.maxRequestBodyBytes)
        assertTrue(description.id != WalletInteractionHttpAdapter.ADAPTER_ID)
    }
}
