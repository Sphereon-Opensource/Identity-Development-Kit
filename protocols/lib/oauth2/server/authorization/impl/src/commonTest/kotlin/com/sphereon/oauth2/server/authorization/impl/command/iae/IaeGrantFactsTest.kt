/* © 2026 Sphereon International B.V. */
package com.sphereon.oauth2.server.authorization.impl.command.iae

import com.sphereon.oauth2.server.authorization.command.IAE_GRANT_ID
import com.sphereon.oauth2.server.authorization.command.IAE_VERIFIED_CREDENTIAL_DIGEST
import com.sphereon.oauth2.server.authorization.impl.command.introspection.iaeClaimsForIntrospection
import com.sphereon.openid.oid4vp.verifier.VerifiedPresentation
import com.sphereon.openid.oid4vp.verifier.iae.IaeVerifiedCredential
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals

class IaeGrantFactsTest {
    private fun credential(json: String, issuer: String = "did:web:issuer.example") =
        IaeVerifiedCredential(
            credentialQueryId = "badge",
            credentialFormat = "dc+sd-jwt",
            credentialType = "https://issuer.example/vct/badge",
            issuer = issuer,
            verifiedPresentation = VerifiedPresentation(credential = Json.parseToJsonElement(json) as JsonObject),
        )

    @Test
    fun theDigestIgnoresKeyOrderButNotContent() {
        val a = iaeCredentialDigest(listOf(credential("""{"sub":"did:jwk:a","name":{"nl":"Jan","en":"Jan"}}""")))
        val reordered = iaeCredentialDigest(listOf(credential("""{"name":{"en":"Jan","nl":"Jan"},"sub":"did:jwk:a"}""")))
        val otherValue = iaeCredentialDigest(listOf(credential("""{"sub":"did:jwk:a","name":{"nl":"Piet","en":"Jan"}}""")))
        val otherIssuer = iaeCredentialDigest(listOf(credential("""{"sub":"did:jwk:a","name":{"nl":"Jan","en":"Jan"}}""", "did:web:other.example")))
        assertEquals(a, reordered)
        assertNotEquals(a, otherValue)
        assertNotEquals(a, otherIssuer)
    }

    @Test
    fun anSdJwtCountsByItsIssuerSignedPartWhateverTheHolderDisclosed() {
        fun sdJwt(json: String, issuerSigned: String, issuer: String = "did:web:issuer.example") =
            credential(json, issuer).copy(issuerSignedCredential = issuerSigned)
        val requested = iaeCredentialDigest(listOf(sdJwt("""{"vct":"badge","name":"Jan"}""", "h.p1.s")))
        // The same credential with an extra, unrequested disclosure: one credential, so one digest.
        val moreDisclosed = iaeCredentialDigest(listOf(sdJwt("""{"vct":"badge","name":"Jan","email":"jan@example.invalid"}""", "h.p1.s")))
        val otherCredential = iaeCredentialDigest(listOf(sdJwt("""{"vct":"badge","name":"Jan"}""", "h.p2.s")))
        val otherIssuer = iaeCredentialDigest(listOf(sdJwt("""{"vct":"badge","name":"Jan"}""", "h.p1.s", "did:web:other.example")))
        assertEquals(requested, moreDisclosed)
        assertNotEquals(requested, otherCredential)
        assertNotEquals(requested, otherIssuer)
        // Without an issuer-signed part the verified content counts, as before.
        assertNotEquals(requested, iaeCredentialDigest(listOf(credential("""{"vct":"badge","name":"Jan"}"""))))
    }

    @Test
    fun introspectionHidesTheGrantFactsUnlessAuthorized() {
        val stored = mapOf<String, Any>(IAE_GRANT_ID to "grant-1", IAE_VERIFIED_CREDENTIAL_DIGEST to "digest-1", "authorization_details" to "kept")
        val refused = iaeClaimsForIntrospection(stored, authorized = false)
        assertFalse(IAE_GRANT_ID in refused)
        assertFalse(IAE_VERIFIED_CREDENTIAL_DIGEST in refused)
        assertEquals("kept", refused["authorization_details"])
        assertEquals(stored, iaeClaimsForIntrospection(stored, authorized = true))
    }
}
