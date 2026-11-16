package com.sphereon.wallet.interaction.protocol.oid4vci

import com.sphereon.oauth2.common.model.ClientAssertion
import com.sphereon.oauth2.common.model.ClientAuthenticationConfig
import com.sphereon.oauth2.common.model.ClientCredentials
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class Oid4vciTokenClientBindingTest {
    @Test
    fun absentAndAnonymousAuthenticationDoNotIdentifyTheConfiguredWallet() {
        val absent: ClientAuthenticationConfig? = null
        assertNull(absent.credentialProofClientId())
        assertNull(ClientAuthenticationConfig.Anonymous.credentialProofClientId())
    }

    @Test
    fun explicitlyIdentifiedPublicAndMutualTlsClientsKeepTheirActualIdentifier() {
        assertEquals("public-client", ClientAuthenticationConfig.None("public-client").credentialProofClientId())
        assertEquals("tls-client", ClientAuthenticationConfig.MutualTls("tls-client").credentialProofClientId())
    }

    @Test
    fun secretAndAssertionAuthenticationUseTheCredentialIdentity() {
        val credentials = ClientCredentials("secret-client", "secret")
        assertEquals("secret-client", ClientAuthenticationConfig.Basic(credentials).credentialProofClientId())
        assertEquals("secret-client", ClientAuthenticationConfig.Post(credentials).credentialProofClientId())
        val assertion = ClientAssertion("asserted-client", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "assertion")
        assertEquals("asserted-client", ClientAuthenticationConfig.PrivateKeyJwt(assertion).credentialProofClientId())
        assertEquals("asserted-client", ClientAuthenticationConfig.SecretJwt(assertion).credentialProofClientId())
    }
}
