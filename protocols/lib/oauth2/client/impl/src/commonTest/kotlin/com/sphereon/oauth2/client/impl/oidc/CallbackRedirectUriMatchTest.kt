package com.sphereon.oauth2.client.impl.oidc

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class CallbackRedirectUriMatchTest {
    private val withQuery = "https://rp.example/cb?kind=issuer&instanceId=abc"

    @Test
    fun aRedirectUriWithAQueryMatchesWhenTheResponseFollowsIt() {
        assertTrue(callbackMatchesRedirectUri("$withQuery&code=c&state=s&iss=i", withQuery))
        assertTrue(callbackMatchesRedirectUri(withQuery, withQuery))
    }

    @Test
    fun aRedirectUriWithAQueryRejectsAnotherQuery() {
        assertFalse(callbackMatchesRedirectUri("https://rp.example/cb?kind=verifier&instanceId=abc&code=c", withQuery))
        assertFalse(callbackMatchesRedirectUri("https://rp.example/cb?code=c&state=s", withQuery))
        assertFalse(callbackMatchesRedirectUri("${withQuery}x&code=c", withQuery))
    }

    @Test
    fun aRedirectUriWithoutAQueryComparesTheUrlBeforeTheResponse() {
        assertTrue(callbackMatchesRedirectUri("https://rp.example/cb?code=c&state=s", "https://rp.example/cb"))
        assertFalse(callbackMatchesRedirectUri("https://rp.example/other?code=c", "https://rp.example/cb"))
    }
}
