package com.sphereon.wallet.interaction.protocol.oid4vci

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class Oid4vciIaePkceTest {
    @Test
    fun generatesAFreshS256PairWhenTheLaunchSuppliesNone() {
        val first = iaePkce(Oid4vciHolderIssuanceOptions(signingKeyIds = emptyList()))
        val second = iaePkce(Oid4vciHolderIssuanceOptions(signingKeyIds = emptyList()))

        assertEquals("S256", first.method)
        assertEquals(43, first.verifier.length)
        assertTrue(first.verifier.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it in "-_" })
        assertNotEquals(first.verifier, second.verifier)
        assertNotEquals(first.verifier, first.challenge)
    }

    @Test
    fun derivesTheRfc7636ChallengeFromASuppliedVerifierAndIgnoresASuppliedChallenge() {
        // RFC 7636 appendix B test vector.
        val pkce =
            iaePkce(
                Oid4vciHolderIssuanceOptions(
                    signingKeyIds = emptyList(),
                    iaeCodeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
                    iaeCodeChallenge = "not-the-matching-challenge",
                    iaeCodeChallengeMethod = "plain",
                ),
            )

        assertEquals("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", pkce.verifier)
        assertEquals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", pkce.challenge)
        assertEquals("S256", pkce.method)
    }

    @Test
    fun rejectsASuppliedVerifierOutsideTheRfc7636Alphabet() {
        assertFailsWith<IllegalArgumentException> {
            iaePkce(Oid4vciHolderIssuanceOptions(signingKeyIds = emptyList(), iaeCodeVerifier = "short"))
        }
        assertFailsWith<IllegalArgumentException> {
            iaePkce(Oid4vciHolderIssuanceOptions(signingKeyIds = emptyList(), iaeCodeVerifier = "é".repeat(43)))
        }
    }
}
