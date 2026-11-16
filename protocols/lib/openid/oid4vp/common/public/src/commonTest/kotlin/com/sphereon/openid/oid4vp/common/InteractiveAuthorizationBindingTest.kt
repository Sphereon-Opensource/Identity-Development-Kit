/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.openid.oid4vp.common

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class InteractiveAuthorizationBindingTest {
    private val endpoint = "https://as.example.com:8443/tenant/iae"

    @Test
    fun audiencesFollowTheFormatRules() {
        for (format in listOf(CredentialFormat.LDP_VC, CredentialFormat.JWT_VC_JSON, CredentialFormat.JWT_VC_JSON_LD, CredentialFormat.MSO_MDOC)) {
            assertEquals("ia:$endpoint", InteractiveAuthorizationBinding.holderBindingAudience(format.value, endpoint))
        }
        assertEquals("ia:https://as.example.com:8443", InteractiveAuthorizationBinding.holderBindingAudience(CredentialFormat.SD_JWT_VC.value, endpoint))
        assertNull(InteractiveAuthorizationBinding.holderBindingAudience("vc+jwt", endpoint))
    }

    @Test
    fun onlyUnambiguousHttpsEndpointsHaveAnOrigin() {
        assertEquals("https://as.example.com", InteractiveAuthorizationBinding.challengeOrigin("https://as.example.com:443/iae"))
        assertNull(InteractiveAuthorizationBinding.challengeOrigin("http://as.example.com/iae"))
        assertNull(InteractiveAuthorizationBinding.challengeOrigin("https://user@as.example.com/iae"))
        assertNull(InteractiveAuthorizationBinding.challengeOrigin("https://as..example.com/iae"))
        assertNull(InteractiveAuthorizationBinding.challengeOrigin("https://as.example.com:0443/iae"))
        assertNull(InteractiveAuthorizationBinding.holderBindingAudience(CredentialFormat.JWT_VC_JSON.value, "https://as.example.com/iae#x"))
    }

    @Test
    fun recognisesTheInteractiveAuthorizationResponseModes() {
        assertTrue(InteractiveAuthorizationBinding.isInteractiveAuthorizationResponseMode("ia_post"))
        assertTrue(InteractiveAuthorizationBinding.isInteractiveAuthorizationResponseMode("ia_post.jwt"))
        assertFalse(InteractiveAuthorizationBinding.isInteractiveAuthorizationResponseMode("direct_post"))
        assertFalse(InteractiveAuthorizationBinding.isInteractiveAuthorizationResponseMode(null))
    }
}
