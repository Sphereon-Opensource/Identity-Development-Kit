/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history.impl

import com.sphereon.wallet.history.WalletIdentityCheckKind
import com.sphereon.wallet.history.WalletIdentityCheckRequest
import com.sphereon.wallet.history.WalletIdentityCheckVerdict
import com.sphereon.wallet.history.WalletPartyIdentifierTypes
import com.sphereon.wallet.history.WalletPartySourceKind
import com.sphereon.wallet.history.certificate
import com.sphereon.wallet.interaction.WalletAttributeSource
import com.sphereon.wallet.interaction.WalletAttributeSourceKind
import com.sphereon.wallet.interaction.WalletCounterpartyClientAuthentication
import com.sphereon.wallet.interaction.WalletCounterpartyOrganisation
import com.sphereon.wallet.interaction.WalletCounterpartyRole
import com.sphereon.wallet.interaction.WalletCounterpartySummary
import com.sphereon.wallet.interaction.WalletCounterpartyTrustRequest
import com.sphereon.wallet.interaction.WalletCounterpartyTrustResolver
import com.sphereon.wallet.interaction.WalletCounterpartyTrustSummary
import com.sphereon.wallet.interaction.WalletInteractionFlowKind
import com.sphereon.wallet.interaction.WalletInteractionSessionId
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletInteractionStatus
import com.sphereon.wallet.interaction.WalletProtocol
import com.sphereon.wallet.interaction.WalletTrustChain
import com.sphereon.wallet.interaction.WalletTrustChainHop
import com.sphereon.wallet.interaction.WalletTrustChainHopPosition
import com.sphereon.wallet.interaction.WalletTrustChainLinks
import com.sphereon.wallet.interaction.WalletTrustSource
import com.sphereon.wallet.interaction.WalletTrustSourceType
import com.sphereon.wallet.interaction.WalletTrustStatus
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** What the wallet treats as vouched for, and what the certificate checks accept as anchored. */
class WalletHistoryTrustTest {
    private val observer = WalletPartySourceObserver()

    @Test
    fun federationMetadataIsVouchedForOnlyAfterTheChainVerified() {
        val verified = observer.observe(federationState(WalletTrustStatus.TRUSTED, WalletTrustChainLinks.VERIFIED), 100)!!
        assertNotNull(verified.sources.firstOrNull { it.kind == WalletPartySourceKind.FEDERATION_ENTITY_METADATA })

        val untrusted = observer.observe(federationState(WalletTrustStatus.UNKNOWN, WalletTrustChainLinks.VERIFIED), 100)!!
        assertTrue(untrusted.sources.none { it.kind.vouched }, "an unrecognised federation entity vouches for nothing")

        val broken = observer.observe(federationState(WalletTrustStatus.TRUSTED, WalletTrustChainLinks.BROKEN), 100)!!
        assertTrue(broken.sources.none { it.kind == WalletPartySourceKind.FEDERATION_ENTITY_METADATA }, "a broken chain vouches for nothing")
    }

    @Test
    fun aSelfSignedOrUnanchoredCertificateIsNotVouchedFor() {
        val unanchored = observer.observe(certificateState(WalletTrustStatus.UNKNOWN, WalletCounterpartyClientAuthentication.SCHEME_X509_SAN_DNS), 100)!!
        val source = unanchored.sources.single { it.kind.certificate }
        assertEquals(WalletPartySourceKind.X509_CERTIFICATE_UNVERIFIED, source.kind)
        assertFalse(source.kind.vouched)
        assertNull(source.vouchedBy)
        assertEquals(WalletAttributeSourceKind.SELF_ASSERTED, source.attribution)
        // The certificate stays visible as an identifier, so the holder can still inspect it.
        assertTrue(unanchored.identifiers.any { it.type == WalletPartyIdentifierTypes.X509 })

        // Trusted through another mechanism: the certificate itself was never validated.
        val viaFederation = observer.observe(certificateState(WalletTrustStatus.TRUSTED, WalletCounterpartyClientAuthentication.SCHEME_OPENID_FEDERATION), 100)!!
        assertEquals(WalletPartySourceKind.X509_CERTIFICATE_UNVERIFIED, viaFederation.sources.single { it.kind.certificate }.kind)

        val anchored = observer.observe(certificateState(WalletTrustStatus.TRUSTED, WalletCounterpartyClientAuthentication.SCHEME_X509_SAN_DNS), 100)!!
        val vouched = anchored.sources.single { it.kind.certificate }
        assertEquals(WalletPartySourceKind.X509_CERTIFICATE, vouched.kind)
        // The vouching party is the trust domain that admitted it, not the CA name in the certificate.
        assertEquals("Verifier trust domain", vouched.vouchedBy)
        assertEquals("trust-domain:verifiers", vouched.vouchedByIdentifier)
    }

    @Test
    fun anUnlistedCertificateIsShownAsSelfDeclared() {
        val observation = observer.observe(certificateState(WalletTrustStatus.UNKNOWN, WalletCounterpartyClientAuthentication.SCHEME_X509_SAN_DNS), 100)!!
        val contact = WalletContactResolver.resolve(null.merge(observation))
        val name = contact.displayName!!
        assertFalse(name.vouched, "a name from a certificate on no trusted list is not vouched for")
        assertTrue(name.source == WalletPartySourceKind.X509_CERTIFICATE_UNVERIFIED || name.source == WalletPartySourceKind.CLIENT_METADATA)
    }

    @Test
    fun aCertificateOutsideTheTrustedListsIsNotTrustedHoweverItsNamesLink() =
        runTest {
            // The chain links by name (a self-signed leaf is its own issuer) but no trusted list holds it.
            val view = CertificateViewCheckExecutor(TrustedLeaves(emptySet()), SteppingClock()).run(request(WalletIdentityCheckKind.CERTIFICATE_VIEW)).getOrThrow()
            assertEquals(WalletIdentityCheckVerdict.WARNING, view.verdict)
            assertEquals("certificate.view.not_trusted", view.summary)
            assertTrue(view.sections.first { it.title == "trust" }.rows.any { it.label == "trust.status" && it.value == "UNKNOWN" })

            val trusted = CertificateViewCheckExecutor(TrustedLeaves(setOf(TEST_CERTIFICATE)), SteppingClock()).run(request(WalletIdentityCheckKind.CERTIFICATE_VIEW)).getOrThrow()
            assertEquals(WalletIdentityCheckVerdict.PASSED, trusted.verdict)
            assertTrue(trusted.sections.first { it.title == "trust" }.rows.any { it.label == "trust.source.eudi_trusted_list" && it.value == "NL trusted list" })
        }

    @Test
    fun theStatusCheckReportsTheTrustEvaluationResult() =
        runTest {
            val resolver = TrustedLeaves(setOf(TEST_CERTIFICATE))
            val trusted = CertificateStatusCheckExecutor(resolver, SteppingClock()).run(request(WalletIdentityCheckKind.CERTIFICATE_STATUS)).getOrThrow()
            assertEquals(WalletIdentityCheckVerdict.PASSED, trusted.verdict)
            assertEquals("certificate.status.trusted", trusted.summary)
            // The evaluation is the one an OID4VP request runs for an X.509 client identifier.
            val authentication = resolver.requests.single().clientAuthentication!!
            assertEquals(WalletCounterpartyClientAuthentication.SCHEME_X509_HASH, authentication.scheme)
            assertEquals(listOf(TEST_CERTIFICATE), authentication.certificateChain)
            assertEquals(WalletProtocol.OID4VP, resolver.requests.single().protocol)

            val withdrawn =
                CertificateStatusCheckExecutor(TrustedLeaves(emptySet(), blocked = setOf(TEST_CERTIFICATE)), SteppingClock())
                    .run(request(WalletIdentityCheckKind.CERTIFICATE_STATUS))
                    .getOrThrow()
            assertEquals(WalletIdentityCheckVerdict.FAILED, withdrawn.verdict)
            assertTrue(withdrawn.sections.single().rows.any { it.label == "trust.diagnostic" && it.value == "trusted_list_service_withdrawn" })

            val failing =
                object : WalletCounterpartyTrustResolver {
                    override suspend fun resolve(input: WalletCounterpartyTrustRequest): WalletCounterpartyTrustSummary = error("trusted list unreachable")
                }
            val unknown = CertificateStatusCheckExecutor(failing, SteppingClock()).run(request(WalletIdentityCheckKind.CERTIFICATE_STATUS)).getOrThrow()
            assertEquals(WalletIdentityCheckVerdict.WARNING, unknown.verdict)
        }

    private fun request(kind: WalletIdentityCheckKind): WalletIdentityCheckRequest =
        WalletIdentityCheckRequest(UNIT, kind, WalletPartyIdentifierTypes.X509, certificateThumbprint(TEST_CERTIFICATE), "verifier-party", listOf(TEST_CERTIFICATE))

    private fun federationState(
        status: WalletTrustStatus,
        links: WalletTrustChainLinks,
    ): WalletInteractionState {
        val issuer =
            WalletCounterpartySummary(
                role = WalletCounterpartyRole.ISSUER,
                identifier = "https://kw1c.example/oid4vci",
                displayName = "KW1C",
                displayNameSource = WalletAttributeSource(WalletAttributeSourceKind.SELF_ASSERTED),
                partyId = "kw1c",
            )
        return WalletInteractionState(
            sessionId = WalletInteractionSessionId("receive-1"),
            walletUnitId = UNIT,
            status = WalletInteractionStatus.Completed,
            flowKind = WalletInteractionFlowKind.CredentialReceive,
            protocol = WalletProtocol.OID4VCI,
            counterparty = issuer,
            trust =
                WalletCounterpartyTrustSummary(
                    counterparty = issuer,
                    status = status,
                    sources = listOf(WalletTrustSource(WalletTrustSourceType.OPENID_FEDERATION, "https://iedereenzorgt.example")),
                    trustChain =
                        WalletTrustChain(
                            hops =
                                listOf(
                                    WalletTrustChainHop("https://kw1c.example", WalletTrustChainHopPosition.LEAF, "KW1C", assertedBy = "IedereenZorgt"),
                                    WalletTrustChainHop("https://iedereenzorgt.example", WalletTrustChainHopPosition.ANCHOR, "IedereenZorgt"),
                                ),
                            links = links,
                        ),
                    organisation = WalletCounterpartyOrganisation(name = "Koning Willem I College", attestedBy = "IedereenZorgt"),
                ),
            terminal = true,
        )
    }

    private fun certificateState(
        status: WalletTrustStatus,
        scheme: String,
    ): WalletInteractionState {
        val verifier =
            WalletCounterpartySummary(
                role = WalletCounterpartyRole.VERIFIER,
                identifier = "x509_san_dns:verifier.example",
                displayName = "Verifier display name",
                displayNameSource = WalletAttributeSource(WalletAttributeSourceKind.SELF_ASSERTED),
                partyId = "verifier-party",
            )
        return WalletInteractionState(
            sessionId = WalletInteractionSessionId("share-1"),
            walletUnitId = UNIT,
            status = WalletInteractionStatus.Completed,
            flowKind = WalletInteractionFlowKind.CredentialPresent,
            protocol = WalletProtocol.OID4VP,
            counterparty = verifier,
            trust =
                WalletCounterpartyTrustSummary(
                    counterparty = verifier,
                    status = status,
                    sources = if (status == WalletTrustStatus.TRUSTED) listOf(WalletTrustSource(WalletTrustSourceType.TRUST_DOMAIN, "trust-domain:verifiers", displayName = "Verifier trust domain")) else emptyList(),
                    clientAuthentication = WalletCounterpartyClientAuthentication(scheme = scheme, identifier = "verifier.example", certificateChain = listOf(TEST_CERTIFICATE)),
                ),
            terminal = true,
        )
    }
}
