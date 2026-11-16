package com.sphereon.core.api.auth

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class AccessTokenAuthorizationTest {
    @Test
    fun bearerAndExplicitDpopPreserveOnlyTheAccessToken() {
        assertNull(AuthContext.fromHeaders(emptyMap()).token)
        for (scheme in listOf("Bearer", "bearer", "BEARER")) {
            assertEquals("a.b.c", AuthContext.fromHeaders(mapOf("authorization" to "$scheme a.b.c")).token)
        }
        assertEquals("a.b.c", AuthContext.fromHeaders(mapOf("Authorization" to "DPoP a.b.c"), allowDpop = true).token)
        assertFailsWith<IllegalArgumentException> { AuthContext.fromHeaders(mapOf("Authorization" to "DPoP a.b.c")) }
    }

    @Test
    fun malformedAndUnsupportedAuthorizationNeverBecomeAnonymous() {
        for (header in listOf("", "Bearer", "Bearer ", "Bearer a b", "Basic abc", "Unknown a.b.c", "DPoP a.b.c\nInjected", "Bearer\ta.b.c")) {
            assertFailsWith<IllegalArgumentException>(header) {
                AuthContext.fromHeaders(mapOf("Authorization" to header), allowDpop = true)
            }
        }
    }
}
