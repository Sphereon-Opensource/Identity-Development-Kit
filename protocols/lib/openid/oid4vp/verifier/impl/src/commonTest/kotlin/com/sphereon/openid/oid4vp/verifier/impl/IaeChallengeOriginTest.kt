package com.sphereon.openid.oid4vp.verifier.impl

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class IaeChallengeOriginTest {
    @Test fun keepsOnlyCanonicalOriginButRetainsEndpointElsewhere() {
        assertEquals("https://issuer.example", iaeChallengeOrigin("https://issuer.example/as/challenge"))
        assertEquals("https://issuer.example", iaeChallengeOrigin("https://issuer.example:443/as/challenge"))
        assertEquals("https://issuer.example:8443", iaeChallengeOrigin("https://issuer.example:8443/as/challenge?x=y"))
    }
    @Test fun rejectsUntrustedOrAmbiguousUrlForms() {
        for (url in listOf("http://issuer.example/as", "https://user@issuer.example/as", "https://issuer.example/as#f",
            "https://issuer.example:00080/as", "https://issuer.example:99999/as", "https://issuer.example"))
            assertNull(iaeChallengeOrigin(url), url)
    }
}
