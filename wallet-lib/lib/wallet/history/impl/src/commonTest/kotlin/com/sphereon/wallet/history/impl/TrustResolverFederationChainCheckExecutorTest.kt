/* © 2026 Sphereon International B.V. */
package com.sphereon.wallet.history.impl

import com.sphereon.wallet.history.WalletIdentityCheckKind
import com.sphereon.wallet.history.WalletIdentityCheckRequest
import com.sphereon.wallet.history.WalletPartyIdentifierTypes
import com.sphereon.wallet.interaction.WalletCounterpartyClientAuthentication
import com.sphereon.wallet.interaction.WalletCounterpartyRole
import com.sphereon.wallet.interaction.WalletCounterpartyTrustRequest
import com.sphereon.wallet.interaction.WalletCounterpartyTrustResolver
import com.sphereon.wallet.interaction.WalletCounterpartyTrustSummary
import com.sphereon.wallet.interaction.WalletProtocol
import com.sphereon.wallet.interaction.WalletTrustStatus
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class TrustResolverFederationChainCheckExecutorTest {
    private val entity = "https://issuer.example/oid4vci/issuer"

    private class RecordingResolver : WalletCounterpartyTrustResolver {
        val requests = mutableListOf<WalletCounterpartyTrustRequest>()

        override suspend fun resolve(input: WalletCounterpartyTrustRequest): WalletCounterpartyTrustSummary {
            requests += input
            return WalletCounterpartyTrustSummary(counterparty = input.counterparty, status = WalletTrustStatus.UNKNOWN)
        }
    }

    private fun request(roles: Set<WalletCounterpartyRole>) =
        WalletIdentityCheckRequest(
            walletUnitId = "wallet",
            kind = WalletIdentityCheckKind.FEDERATION_TRUST_CHAIN,
            identifierType = WalletPartyIdentifierTypes.FEDERATION_ENTITY,
            identifier = entity,
            partyId = "party-1",
            roles = roles,
        )

    @Test
    fun anIssuerEntityIsCheckedAsACredentialIssuer() =
        runTest {
            val resolver = RecordingResolver()

            TrustResolverFederationChainCheckExecutor(resolver).run(request(setOf(WalletCounterpartyRole.ISSUER)))

            val sent = resolver.requests.single()
            assertEquals(WalletCounterpartyRole.ISSUER, sent.counterparty.role)
            assertEquals(entity, sent.counterparty.identifier)
            assertEquals(WalletProtocol.OID4VCI, sent.protocol)
            assertNull(sent.clientAuthentication)
        }

    @Test
    fun aVerifierOrUnknownEntityIsCheckedAsAFederationVerifierClient() =
        runTest {
            for (roles in listOf(setOf(WalletCounterpartyRole.VERIFIER), emptySet(), setOf(WalletCounterpartyRole.ISSUER, WalletCounterpartyRole.VERIFIER))) {
                val resolver = RecordingResolver()

                TrustResolverFederationChainCheckExecutor(resolver).run(request(roles))

                val sent = resolver.requests.single()
                assertEquals(WalletCounterpartyRole.VERIFIER, sent.counterparty.role)
                assertEquals(WalletCounterpartyClientAuthentication.SCHEME_OPENID_FEDERATION, sent.clientAuthentication?.scheme)
            }
        }
}
