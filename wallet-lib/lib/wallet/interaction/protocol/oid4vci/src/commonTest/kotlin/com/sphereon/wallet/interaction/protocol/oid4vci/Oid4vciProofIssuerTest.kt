package com.sphereon.wallet.interaction.protocol.oid4vci

import com.sphereon.oauth2.common.model.ClientAssertion
import com.sphereon.oauth2.common.model.ClientAuthenticationConfig
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * OID4VCI 1.0 appendix F.1: the proof `iss` MUST be omitted when the access token was obtained through anonymous access
 * to the token endpoint in the pre-authorized code flow. A wallet that authenticated as a client keeps naming itself.
 */
class Oid4vciProofIssuerTest {
    private fun token(anonymous: Boolean) =
        Oid4vciPrivateSessionState.TokenLeg(accessToken = "AT", anonymousPreAuthorizedAccess = anonymous)

    @Test
    fun anAnonymousPreAuthorizedRedemptionOmitsTheProofIssuer() {
        assertNull(proofIssuer("wallet-client", token(anonymous = true)))
    }

    @Test
    fun anAuthenticatedRedemptionNamesTheClientAsProofIssuer() {
        assertEquals("wallet-client", proofIssuer("wallet-client", token(anonymous = false)))
    }

    @Test
    fun aBareClientIdIsNotClientAuthentication() {
        assertFalse(Oid4vciTokenEndpointProofs().authenticatesClient())
        assertFalse(Oid4vciTokenEndpointProofs(dpopProofJwt = "dpop").authenticatesClient())
        assertFalse(Oid4vciTokenEndpointProofs(clientAuthentication = ClientAuthenticationConfig.None("wallet-client")).authenticatesClient())
    }

    @Test
    fun walletAttestationOrAClientAssertionAuthenticatesTheClient() {
        assertTrue(Oid4vciTokenEndpointProofs(clientAttestationJwt = "wia", clientAttestationPopJwt = "pop").authenticatesClient())
        assertTrue(
            Oid4vciTokenEndpointProofs(
                clientAuthentication =
                    ClientAuthenticationConfig.PrivateKeyJwt(
                        ClientAssertion(
                            clientId = "wallet-client",
                            assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                            assertion = "assertion",
                        ),
                    ),
            ).authenticatesClient(),
        )
    }
}
