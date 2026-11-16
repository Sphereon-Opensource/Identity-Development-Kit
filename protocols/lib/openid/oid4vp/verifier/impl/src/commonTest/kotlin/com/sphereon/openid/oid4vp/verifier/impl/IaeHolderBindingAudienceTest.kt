/* Copyright 2026 Sphereon International B.V. */
package com.sphereon.openid.oid4vp.verifier.impl

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/** OID4VCI 1.1 "Interactive Authorization Binding": the audience each Credential Format binds to the challenge endpoint. */
class IaeHolderBindingAudienceTest {
    private val endpoint = "https://as.example.com/tenant/iae"

    @Test
    fun dataIntegrityAndJwtVcBindTheFullEndpoint() {
        assertEquals("ia:$endpoint", iaeHolderBindingAudience("ldp_vc", endpoint))
        assertEquals("ia:$endpoint", iaeHolderBindingAudience("jwt_vc_json", endpoint))
        assertEquals("ia:$endpoint", iaeHolderBindingAudience("jwt_vc_json-ld", endpoint))
    }

    @Test
    fun sdJwtBindsTheDerivedOriginInTheKeyBindingJwt() {
        assertEquals("ia:https://as.example.com", iaeHolderBindingAudience("dc+sd-jwt", endpoint))
        assertEquals("ia:https://as.example.com:8443", iaeHolderBindingAudience("dc+sd-jwt", "https://as.example.com:8443/iae"))
        assertEquals("ia:https://as.example.com", iaeHolderBindingAudience("dc+sd-jwt", "https://as.example.com:443/iae"))
    }

    @Test
    fun mdocCarriesTheEndpointForItsHandoverTranscript() {
        assertEquals("ia:$endpoint", iaeHolderBindingAudience("mso_mdoc", endpoint))
    }

    @Test
    fun undefinedFormatsHaveNoBinding() {
        assertNull(iaeHolderBindingAudience("vc+sd-jwt", endpoint))
        assertNull(iaeHolderBindingAudience("dc+sd-jwt", "http://as.example.com/iae"))
    }
}
