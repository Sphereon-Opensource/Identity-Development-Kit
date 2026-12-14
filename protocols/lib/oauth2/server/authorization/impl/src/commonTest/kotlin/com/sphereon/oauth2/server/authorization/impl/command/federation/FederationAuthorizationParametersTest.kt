/*
 * Copyright 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0.
 */

package com.sphereon.oauth2.server.authorization.impl.command.federation

import com.sphereon.core.api.service.AcrRow
import com.sphereon.core.api.service.AcrTable
import com.sphereon.core.api.service.HttpsAcrAalVocabulary
import com.sphereon.core.api.service.OutgoingAcrMapping
import com.sphereon.oauth2.server.authorization.command.federation.InitiateProviderAuthenticationArgs
import com.sphereon.oauth2.server.authorization.config.FederationProviderConfig
import com.sphereon.oauth2.server.authorization.provider.AuthenticationError
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class FederationAuthorizationParametersTest {
    private val vocabulary = HttpsAcrAalVocabulary("https://as.example/acr")
    private val aal2 = vocabulary.acrFor(com.sphereon.core.api.service.AuthAssuranceLevel.AAL2)

    private fun provider(vararg outgoing: OutgoingAcrMapping) = FederationProviderConfig(
        id = "provider",
        name = "Corporate IdP",
        issuerUrl = "https://idp.example",
        clientId = "client",
        outgoingAcr = outgoing.toList(),
    )

    @Test
    fun forcedReauthenticationRequestsFreshUpstreamLogin() {
        val parameters = federationAuthorizationParameters(args(forceReauth = true), nonce = "nonce", upstreamAcrValues = emptyList())
        assertEquals("login", parameters["prompt"])
    }

    @Test
    fun ordinaryFederationDoesNotForceUpstreamLogin() {
        val parameters = federationAuthorizationParameters(args(forceReauth = false), nonce = "nonce", upstreamAcrValues = emptyList())
        assertFalse("prompt" in parameters)
    }

    @Test
    fun aMappedDemandSendsTheProvidersOwnValues() {
        val config = provider(
            OutgoingAcrMapping(AcrRow.AAL1, listOf("urn:idp:loa:1")),
            OutgoingAcrMapping(AcrRow.AAL2, listOf("urn:idp:mfa", "urn:idp:loa:2")),
        )

        val values = upstreamAcrValues(listOf(aal2), config, vocabulary)

        assertTrue(values.isOk)
        assertEquals(listOf("urn:idp:mfa", "urn:idp:loa:2"), values.value)
        val parameters = federationAuthorizationParameters(args(acrValues = listOf(aal2)), nonce = "nonce", upstreamAcrValues = values.value)
        assertEquals("urn:idp:mfa urn:idp:loa:2", parameters["acr_values"])
    }

    @Test
    fun aDemandIsSentAsItsSingleRowSoPhrUsesThePhrEntry() {
        val config = provider(
            OutgoingAcrMapping(AcrRow.AAL2, listOf("urn:idp:mfa")),
            OutgoingAcrMapping(AcrRow.PHR, listOf("urn:idp:phishing-resistant")),
        )

        val values = upstreamAcrValues(listOf(AcrTable.PHR_URI), config, vocabulary)

        assertEquals(listOf("urn:idp:phishing-resistant"), values.value)
    }

    @Test
    fun anUnmappedDemandFailsClosedWithoutAWeakerRequest() {
        val config = provider(OutgoingAcrMapping(AcrRow.AAL2, listOf("urn:idp:mfa")))

        val values = upstreamAcrValues(listOf(AcrTable.PHRH), config, vocabulary)

        assertTrue(values.isErr)
        assertIs<AuthenticationError.UnmetAuthenticationRequirements>(values.error)
    }

    @Test
    fun aDemandWithNoOutgoingMappingAtAllFailsClosed() {
        val values = upstreamAcrValues(listOf(aal2), provider(), vocabulary)

        assertIs<AuthenticationError.UnmetAuthenticationRequirements>(values.error)
    }

    @Test
    fun noDemandSendsNoAcrValues() {
        val values = upstreamAcrValues(emptyList(), provider(OutgoingAcrMapping(AcrRow.AAL2, listOf("urn:idp:mfa"))), vocabulary)

        assertEquals(emptyList(), values.value)
        val parameters = federationAuthorizationParameters(args(), nonce = "nonce", upstreamAcrValues = values.value)
        assertFalse("acr_values" in parameters)
    }

    @Test
    fun theClientsRawAcrValuesAreNeverForwarded() {
        // The client asks in the server's vocabulary; the provider only ever sees its own values
        val config = provider(OutgoingAcrMapping(AcrRow.AAL2, listOf("urn:idp:mfa")))
        val values = upstreamAcrValues(listOf(aal2), config, vocabulary).value

        val parameters = federationAuthorizationParameters(args(acrValues = listOf(aal2)), nonce = "nonce", upstreamAcrValues = values)

        assertFalse(parameters.getValue("acr_values").contains(aal2))
        // Without a computed value nothing is sent, whatever the client asked for
        val unmapped = federationAuthorizationParameters(args(acrValues = listOf(aal2)), nonce = "nonce", upstreamAcrValues = emptyList())
        assertFalse("acr_values" in unmapped)
    }

    @Test
    fun anUnknownClientValueFailsClosed() {
        val config = provider(OutgoingAcrMapping(AcrRow.AAL2, listOf("urn:idp:mfa")))

        val values = upstreamAcrValues(listOf("urn:client:made-up"), config, vocabulary)

        assertIs<AuthenticationError.UnmetAuthenticationRequirements>(values.error)
    }

    @Test
    fun theTransactionsDemandWinsOverTheRequestThatStartsTheFederation() {
        // A federation link without acr_values cannot drop the demand the client made at /authorize
        assertEquals(listOf(aal2), federationDemand(transactionAcrValues = listOf(aal2), argsAcrValues = emptyList()))
        assertEquals(listOf(aal2), federationDemand(transactionAcrValues = listOf(aal2), argsAcrValues = listOf("urn:other")))
        // Only a transaction without any demand falls back to the caller's
        assertEquals(listOf(aal2), federationDemand(transactionAcrValues = null, argsAcrValues = listOf(aal2)))
    }

    @Test
    fun aMappedIdentityLevelIsAskedForAlongsideTheAuthenticationDemand() {
        val config = provider(
            OutgoingAcrMapping(AcrRow.AAL2, listOf("urn:idp:mfa")),
            OutgoingAcrMapping(AcrRow.EIDAS_SUBSTANTIAL, listOf("urn:idp:loa:substantial")),
        )

        val both = upstreamAcrValues(listOf(aal2), config, vocabulary, requiredIdentityAssurance = "substantial")
        assertEquals(listOf("urn:idp:mfa", "urn:idp:loa:substantial"), both.value)

        // The eIDAS URI form names the same level; with no authentication demand only the identity value is sent
        val identityOnly = upstreamAcrValues(emptyList(), config, vocabulary, requiredIdentityAssurance = AcrTable.EIDAS_SUBSTANTIAL)
        assertEquals(listOf("urn:idp:loa:substantial"), identityOnly.value)
    }

    @Test
    fun anUnmappedIdentityLevelDoesNotFailAndLeavesItToLocalVerification() {
        val config = provider(OutgoingAcrMapping(AcrRow.AAL2, listOf("urn:idp:mfa")))

        val authOnly = upstreamAcrValues(listOf(aal2), config, vocabulary, requiredIdentityAssurance = "high")
        assertTrue(authOnly.isOk)
        assertEquals(listOf("urn:idp:mfa"), authOnly.value)

        val nothing = upstreamAcrValues(emptyList(), config, vocabulary, requiredIdentityAssurance = "high")
        assertTrue(nothing.isOk)
        assertEquals(emptyList(), nothing.value)

        // An unmapped authentication demand still fails closed, whatever the identity level
        val unmappedAuth = upstreamAcrValues(listOf(AcrTable.PHRH), config, vocabulary, requiredIdentityAssurance = "high")
        assertIs<AuthenticationError.UnmetAuthenticationRequirements>(unmappedAuth.error)
    }

    private fun args(forceReauth: Boolean = false, acrValues: List<String> = emptyList()) =
        InitiateProviderAuthenticationArgs(
            sessionId = "session",
            returnUrl = "https://as.example/authorize/callback?session_id=session",
            providerId = "provider",
            forceReauth = forceReauth,
            acrValues = acrValues,
        )
}
