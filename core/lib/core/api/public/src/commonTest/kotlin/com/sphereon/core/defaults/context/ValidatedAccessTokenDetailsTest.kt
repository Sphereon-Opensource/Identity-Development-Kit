package com.sphereon.core.defaults.context

import com.sphereon.core.api.session.currentTimeMillis
import com.sphereon.di.context.BasicSecuredDetails
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class ValidatedAccessTokenDetailsTest {
    private fun details(iat: Long = currentTimeMillis() / 1000 - 1, exp: Long? = currentTimeMillis() / 1000 + 60) =
        JwtClaimsInput(buildMap {
            put("iss", JsonPrimitive("https://issuer.example")); put("iat", JsonPrimitive(iat))
            put("authenticated_access_token", JsonPrimitive(true))
            exp?.let { put("exp", JsonPrimitive(it)) }
        }, "header.payload.signature").markValidated().toSecuredDetails()

    @Test
    fun validatedProjectionRetainsItsCurrentServerProvenance() {
        assertTrue(assertNotNull(details()).hasValidatedAccessToken())
    }

    @Test
    fun ordinaryBasicDetailsCannotClaimValidatedProvenance() {
        val now = currentTimeMillis()
        assertFalse(BasicSecuredDetails(jwt = "header.payload.signature", iss = "https://issuer.example", validFrom = now - 1000, validUntil = now + 60_000).hasValidatedAccessToken())
    }

    @Test
    fun expiredFutureIncompleteAndOverflowingProjectionsCannotAuthorize() {
        assertFalse(assertNotNull(details(exp = 1)).hasValidatedAccessToken())
        assertFalse(assertNotNull(details(iat = currentTimeMillis() / 1000 + 60)).hasValidatedAccessToken())
        assertFalse(assertNotNull(details(exp = null)).hasValidatedAccessToken())
        assertFalse(assertNotNull(details(exp = Long.MAX_VALUE)).hasValidatedAccessToken())
    }
}
