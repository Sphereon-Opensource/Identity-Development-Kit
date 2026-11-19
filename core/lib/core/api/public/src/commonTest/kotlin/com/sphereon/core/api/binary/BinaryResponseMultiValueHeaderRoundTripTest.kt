/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.core.api.binary

import com.sphereon.core.api.http.GenericHttpResponse
import kotlin.test.Test
import kotlin.test.assertEquals

class BinaryResponseMultiValueHeaderRoundTripTest {
    @Test
    fun separateSetCookieLinesSurviveTheBinaryRoundTrip() {
        val cookies = listOf("session=a; Path=/; HttpOnly", "device=b; Path=/; Max-Age=31536000")
        val response =
            GenericHttpResponse(
                statusCode = 302,
                headers = mapOf("Location" to "https://example.com/next"),
                body = "",
                multiValueHeaders = mapOf("Set-Cookie" to cookies),
            )

        val binary = BinaryResponse.fromGenericHttpResponse(response)
        assertEquals(mapOf("Set-Cookie" to cookies), binary.multiValueHeaders)
        assertEquals("https://example.com/next", binary.headers["Location"])

        val back = binary.toGenericHttpResponse()
        assertEquals(cookies, back.multiValueHeaders["Set-Cookie"])
        assertEquals(302, back.statusCode)
        assertEquals("https://example.com/next", back.headers["Location"])
    }

    @Test
    fun responseWithoutMultiValueHeadersKeepsAnEmptyView() {
        val binary = BinaryResponse.ok("{}")
        assertEquals(emptyMap(), binary.toGenericHttpResponse().multiValueHeaders)
        assertEquals(emptyMap(), binary.withHeaders(mapOf("X-Test" to "1")).multiValueHeaders)
    }
}
