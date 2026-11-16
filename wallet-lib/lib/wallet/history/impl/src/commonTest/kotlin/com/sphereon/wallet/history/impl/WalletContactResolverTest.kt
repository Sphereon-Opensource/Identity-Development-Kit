/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history.impl

import com.sphereon.wallet.history.WalletIdentityCheckKind
import com.sphereon.wallet.history.WalletIdentityCheckVerdict
import com.sphereon.wallet.history.WalletPartyField
import com.sphereon.wallet.history.WalletPartyIdentifierObservation
import com.sphereon.wallet.history.WalletPartyIdentifierTypes
import com.sphereon.wallet.history.WalletPartyObservation
import com.sphereon.wallet.history.WalletPartySource
import com.sphereon.wallet.history.WalletPartySourceKind
import com.sphereon.wallet.history.WalletPartySourceValue
import com.sphereon.wallet.interaction.WalletAttributeSourceKind
import com.sphereon.wallet.interaction.WalletCounterpartyRole
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class WalletContactResolverTest {
    private val federation =
        WalletPartySource(
            kind = WalletPartySourceKind.FEDERATION_ENTITY_METADATA,
            attribution = WalletAttributeSourceKind.SUPERIOR_ATTESTED,
            vouchedBy = "IedereenZorgt",
            subjectIdentifier = "https://brabantzorg.example",
            readAtEpochSeconds = 100,
            values =
                listOf(
                    WalletPartySourceValue(WalletPartyField.ORGANIZATION_NAME, "organization_name", "Stichting BrabantZorg"),
                    WalletPartySourceValue(WalletPartyField.PRIVACY_POLICY, "policy_uri", "https://www.brabantzorg.example/privacy"),
                    WalletPartySourceValue(WalletPartyField.CONTACT, "contacts", "privacy@brabantzorg.example"),
                    WalletPartySourceValue(WalletPartyField.LOGO, "logo_uri", "https://www.brabantzorg.example/brand/heart.svg"),
                    WalletPartySourceValue(WalletPartyField.TRUST_MARK, "trust_marks", "Zorgaanbieder"),
                ),
        )
    private val client =
        WalletPartySource(
            kind = WalletPartySourceKind.CLIENT_METADATA,
            attribution = WalletAttributeSourceKind.SELF_ASSERTED,
            subjectIdentifier = "openid_federation:https://brabantzorg.example/oid4vp",
            readAtEpochSeconds = 100,
            values =
                listOf(
                    WalletPartySourceValue(WalletPartyField.DISPLAY_NAME, "client_name", "BrabantZorg verifier"),
                    WalletPartySourceValue(WalletPartyField.PRIVACY_POLICY, "policy_uri", "https://www.brabantzorg.example/privacy-wallet"),
                    WalletPartySourceValue(WalletPartyField.TERMS_OF_SERVICE, "tos_uri", "https://www.brabantzorg.example/terms"),
                    WalletPartySourceValue(WalletPartyField.LOGO, "logo_uri", "https://www.brabantzorg.example/logo.svg"),
                    WalletPartySourceValue(WalletPartyField.CONTACT, "contacts", "wallet@brabantzorg.example"),
                ),
        )
    private val certificate =
        WalletPartySource(
            kind = WalletPartySourceKind.X509_CERTIFICATE,
            attribution = WalletAttributeSourceKind.ACCESS_CERTIFICATE,
            vouchedBy = "Zorg-CA Access G2",
            subjectIdentifier = certificateThumbprint(TEST_CERTIFICATE),
            readAtEpochSeconds = 100,
            values =
                listOf(
                    WalletPartySourceValue(WalletPartyField.ORGANIZATION_NAME, "subject O", "Stichting BrabantZorg Zuid"),
                    WalletPartySourceValue(WalletPartyField.LOCALITY, "subject L", "'s-Hertogenbosch"),
                    WalletPartySourceValue(WalletPartyField.COUNTRY, "subject C", "NL"),
                ),
            certificateChain = listOf(TEST_CERTIFICATE),
        )

    @Test
    fun vouchedValuesWinAndDisagreementsStayAsAlternatives() {
        val profile = WalletContactResolver.resolve(null.merge(observation(listOf(client, certificate, federation))))

        assertEquals("Stichting BrabantZorg", profile.displayName?.value)
        assertEquals(WalletPartySourceKind.FEDERATION_ENTITY_METADATA, profile.displayName?.source)
        // Two vouched-for sources disagree on the organisation name: both are kept.
        assertEquals(listOf("Stichting BrabantZorg Zuid"), profile.displayName?.alternatives?.map { it.value })
        assertTrue(profile.displayName!!.differs)

        assertEquals("https://www.brabantzorg.example/privacy", profile.privacyPolicy?.value)
        assertTrue(profile.privacyPolicy!!.vouched)
        assertEquals(listOf(WalletPartySourceKind.CLIENT_METADATA), profile.privacyPolicy?.alternatives?.map { it.source })
        assertEquals("https://www.brabantzorg.example/terms", profile.termsOfService?.value)
        assertEquals(false, profile.termsOfService?.vouched)

        assertEquals(listOf("privacy@brabantzorg.example", "wallet@brabantzorg.example"), profile.contacts.map { it.value })
        assertEquals(listOf("'s-Hertogenbosch, NL"), profile.locations.map { it.value })
        assertEquals(WalletPartySourceKind.X509_CERTIFICATE, profile.locations.single().source)
        assertEquals(listOf("Zorgaanbieder"), profile.trustMarks.map { it.value })

        assertEquals("https://www.brabantzorg.example/brand/heart.svg", profile.logo.uri)
        assertEquals(WalletPartySourceKind.FEDERATION_ENTITY_METADATA, profile.logo.source)
        assertEquals(listOf(WalletPartySourceKind.CLIENT_METADATA), profile.logo.candidates.map { it.source })
    }

    @Test
    fun aSelfDeclaredOnlyContactIsMarkedAsSuch() {
        val profile = WalletContactResolver.resolve(null.merge(observation(listOf(client))))

        assertEquals("BrabantZorg verifier", profile.displayName?.value)
        assertEquals(false, profile.displayName?.vouched)
        assertEquals(false, profile.logo.vouched)
        assertTrue(profile.locations.isEmpty())
    }

    @Test
    fun aLaterReadReplacesItsSourceAndIdentifiersAccumulate() {
        val first = null.merge(observation(listOf(client, federation), at = 100))
        val updatedClient = client.copy(readAtEpochSeconds = 200, values = client.values.filterNot { it.field == WalletPartyField.TERMS_OF_SERVICE })
        val second =
            first.merge(
                observation(
                    listOf(updatedClient),
                    at = 200,
                    identifiers = listOf(WalletPartyIdentifierObservation(WalletPartyIdentifierTypes.DID, "did:web:brabantzorg.example")),
                    role = WalletCounterpartyRole.ISSUER,
                ),
            )

        assertEquals(2, second.sources.size)
        assertEquals(200, second.sources.first { it.kind == WalletPartySourceKind.CLIENT_METADATA }.readAtEpochSeconds)
        assertEquals(setOf(WalletCounterpartyRole.VERIFIER, WalletCounterpartyRole.ISSUER), second.roles)
        assertEquals(listOf(WalletPartyIdentifierTypes.VERIFIER, WalletPartyIdentifierTypes.DID), second.identifiers.map { it.type })
        assertEquals(100, second.firstSeenAtEpochSeconds)
        assertEquals(200, second.updatedAtEpochSeconds)
        assertEquals(null, WalletContactResolver.resolve(second).termsOfService)
    }

    @Test
    fun identityChecksRunOnDemandForTheContactsOwnIdentifiersAndKeepTheLastResult() =
        runTest {
            val clock = SteppingClock()
            val parties = InMemoryWalletPartySourceStore()
            val thumbprint = certificateThumbprint(TEST_CERTIFICATE)
            parties.record(
                observation(
                    listOf(certificate),
                    identifiers = listOf(WalletPartyIdentifierObservation(WalletPartyIdentifierTypes.X509, thumbprint)),
                ),
            ).getOrThrow()
            val results = InMemoryWalletIdentityCheckResultStore()
            val service = WalletIdentityCheckService(setOf(CertificateViewCheckExecutor(TrustedLeaves(setOf(TEST_CERTIFICATE)), clock)), results, parties, clock)

            val view = service.run(UNIT, "brabantzorg", WalletPartyIdentifierTypes.X509, thumbprint, WalletIdentityCheckKind.CERTIFICATE_VIEW).getOrThrow()
            assertEquals(WalletIdentityCheckVerdict.PASSED, view.verdict)
            assertEquals("certificate.view.trusted", view.summary)
            assertEquals(listOf("sphereon.com"), view.path.map { it.name })
            assertTrue(view.sections.first { it.title == "subject" }.rows.any { it.label == "dn.o" && it.value == "Sphereon ID Tech" })

            // No executor for the status check: the result says so and is still kept with its time.
            val status = service.run(UNIT, "brabantzorg", WalletPartyIdentifierTypes.X509, thumbprint, WalletIdentityCheckKind.CERTIFICATE_STATUS).getOrThrow()
            assertEquals(WalletIdentityCheckVerdict.UNAVAILABLE, status.verdict)
            assertEquals(2, service.list(UNIT, "brabantzorg").getOrThrow().size)

            // An identifier of another party is refused.
            assertTrue(service.run(UNIT, "brabantzorg", WalletPartyIdentifierTypes.DID, "did:web:other.example", WalletIdentityCheckKind.DID_RESOLUTION).isErr)

            assertEquals(1, service.runAll(UNIT, "brabantzorg").getOrThrow().size)
        }

    private fun observation(
        sources: List<WalletPartySource>,
        at: Long = 100,
        identifiers: List<WalletPartyIdentifierObservation> =
            listOf(WalletPartyIdentifierObservation(WalletPartyIdentifierTypes.VERIFIER, "openid_federation:https://brabantzorg.example/oid4vp", primary = true)),
        role: WalletCounterpartyRole = WalletCounterpartyRole.VERIFIER,
    ): WalletPartyObservation =
        WalletPartyObservation(
            walletUnitId = UNIT,
            partyId = "brabantzorg",
            role = role,
            identifiers = identifiers,
            sources = sources,
            observedAtEpochSeconds = at,
        )
}
