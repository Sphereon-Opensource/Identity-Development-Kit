/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.core.api.service

import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ProtectedResourceTest {
    private val acme = mapOf("Host" to "acme.example.com", "X-Forwarded-Proto" to "https")

    @Test
    fun resourcePathEndsAtTheApiVersion() {
        assertEquals("/api/kms/v1", ProtectedResource.resourcePath("/api/kms/v1/keys/k1"))
        assertEquals("/api/kms/v1", ProtectedResource.resourcePath("/api/kms/v1"))
        assertEquals("/api/oid4vci/issuer/v2", ProtectedResource.resourcePath("/api/oid4vci/issuer/v2/offers?x=1"))
        assertEquals("", ProtectedResource.resourcePath("/health"))
        assertEquals("", ProtectedResource.resourcePath("/api/kms/keys"))
    }

    @Test
    fun suffixMustBeACompleteResourcePath() {
        assertTrue(ProtectedResource.isResourcePath(""))
        assertTrue(ProtectedResource.isResourcePath("/api/kms/v1"))
        assertTrue(ProtectedResource.isResourcePath("api/kms/v1"))
        assertFalse(ProtectedResource.isResourcePath("/api/kms/v1/keys"))
        assertFalse(ProtectedResource.isResourcePath("/api/kms"))
        assertFalse(ProtectedResource.isResourcePath("/api/../v1"))
        assertFalse(ProtectedResource.isResourcePath("/anything"))
    }

    @Test
    fun metadataUrlUsesTheExternalOriginAndPath() {
        assertEquals(
            "https://acme.example.com/.well-known/oauth-protected-resource/api/kms/v1",
            ProtectedResource.metadataUrl(acme, "/api/kms/v1/keys"),
        )
        assertEquals(
            "https://acme.example.com/.well-known/oauth-protected-resource",
            ProtectedResource.metadataUrl(acme, "/health"),
        )
        assertEquals(
            "https://acme.example.com/.well-known/oauth-protected-resource/gateway/api/kms/v1",
            ProtectedResource.metadataUrl(acme + ("X-Forwarded-Prefix" to "/gateway"), "/api/kms/v1/keys"),
        )
    }

    @Test
    fun metadataUrlRefusesUnsafeOrPlainHttpRequests() {
        assertNull(ProtectedResource.metadataUrl(mapOf("Host" to "acme.example.com"), "/api/kms/v1"))
        assertNull(ProtectedResource.metadataUrl(acme + ("Host" to "evil\"host"), "/api/kms/v1"))
        assertNull(ProtectedResource.origin(mapOf("X-Forwarded-Host" to "a b", "Host" to "acme.example.com")))
    }

    @Test
    fun contextCarriesTheMetadataUrlIntoAStepUpChallenge() = runTest {
        assertNull(ProtectedResourceMetadataContext.current())
        withContext(ProtectedResourceMetadataContext.forRequest(acme, "/api/kms/v1/keys")) {
            val challenge = StepUpChallenge.forAuthentication(
                AcrTable.standard("https://tenant.example/acr"),
                aal = AuthAssuranceLevel.AAL2,
                resourceMetadata = ProtectedResourceMetadataContext.current(),
            )
            assertTrue(
                challenge.wwwAuthenticate.endsWith(
                    "resource_metadata=\"https://acme.example.com/.well-known/oauth-protected-resource/api/kms/v1\"",
                ),
            )
        }
    }
}
