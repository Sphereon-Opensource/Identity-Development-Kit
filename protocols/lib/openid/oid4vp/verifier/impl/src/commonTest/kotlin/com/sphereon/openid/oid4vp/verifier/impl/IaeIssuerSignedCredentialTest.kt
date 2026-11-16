/* Copyright 2026 Sphereon International B.V. */
package com.sphereon.openid.oid4vp.verifier.impl

import com.sphereon.openid.oid4vc.common.CredentialFormat
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class IaeIssuerSignedCredentialTest {
    private val issuerSigned = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlIn0.c2ln"

    @Test
    fun anSdJwtPresentationYieldsOnlyItsIssuerSignedJwt() {
        val twoDisclosures = "$issuerSigned~WyJzYWx0IiwibmFtZSIsIkphbiJd~WyJzYWx0MiIsImVtYWlsIiwiaiJd~kb.header.sig"
        val oneDisclosure = "$issuerSigned~WyJzYWx0IiwibmFtZSIsIkphbiJd~kb.header.sig"
        assertEquals(issuerSigned, issuerSignedSdJwt(CredentialFormat.SD_JWT_VC, direct = true, twoDisclosures))
        assertEquals(issuerSigned, issuerSignedSdJwt(CredentialFormat.SD_JWT_VC, direct = true, oneDisclosure))
        assertEquals(issuerSigned, issuerSignedSdJwt(CredentialFormat.W3C_VC_SD_JWT, direct = true, oneDisclosure))
    }

    @Test
    fun otherFormatsAndEnvelopedOrMalformedPresentationsYieldNothing() {
        assertNull(issuerSignedSdJwt(CredentialFormat.SD_JWT_VC, direct = false, "$issuerSigned~kb.header.sig"))
        assertNull(issuerSignedSdJwt(CredentialFormat.VC_JWT, direct = true, issuerSigned))
        assertNull(issuerSignedSdJwt(CredentialFormat.SD_JWT_VC, direct = true, "no-tilde.at.all"))
        assertNull(issuerSignedSdJwt(CredentialFormat.SD_JWT_VC, direct = true, "only.two~kb.header.sig"))
    }
}
