/* © 2026 Sphereon International B.V. */
package com.sphereon.oauth2.server.authorization.impl.command.iae

import com.sphereon.oauth2.server.authorization.model.IaeInteractionTypes
import com.sphereon.oauth2.server.authorization.model.IaeSession
import com.sphereon.oauth2.server.authorization.model.IaeSessionStatus
import com.sphereon.openid.oid4vp.verifier.VerifiedPresentation
import com.sphereon.openid.oid4vp.verifier.iae.IaeVerifiedCredential
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse

/** An Interactive Authorization code carries the offer's issuer_state, as an ordinary authorization code does. */
class IaeAuthorizationCodeIssuerStateTest {
    private fun session(issuerState: String?) =
        IaeSession(
            sessionId = "session-1",
            authSession = "auth-1",
            clientId = "wallet",
            responseType = "code",
            interactionTypesSupported = listOf(IaeInteractionTypes.OPENID4VP_PRESENTATION),
            status = IaeSessionStatus.INTERACTION_REQUIRED,
            createdAt = 0,
            expiresAt = 600,
            issuerState = issuerState,
        )

    private val subject = IaeSubject(subject = "jan", issuer = "did:web:issuer.example", credentialType = "badge")
    private val credentials =
        listOf(
            IaeVerifiedCredential(
                credentialQueryId = "badge",
                credentialFormat = "dc+sd-jwt",
                verifiedPresentation = VerifiedPresentation(credential = Json.parseToJsonElement("""{"vct":"badge"}""") as JsonObject),
            ),
        )

    @Test
    fun theCodeCarriesTheIssuerStateTheWalletSent() {
        val data = HandleIaeFollowUpCommandImpl.authorizationCodeData(session("offer-state-1"), "GiftCard", subject, credentials)
        assertEquals("offer-state-1", data["issuer_state"])
        assertEquals(listOf("GiftCard"), data["credential_configuration_ids"])
    }

    @Test
    fun withoutAnIssuerStateTheCodeNamesNone() {
        val data = HandleIaeFollowUpCommandImpl.authorizationCodeData(session(null), "GiftCard", subject, credentials)
        assertFalse("issuer_state" in data)
    }

    @Test
    fun aStoredChallengeKeepsItsIssuerState() {
        val stored = Json.encodeToString(IaeSession.serializer(), session("offer-state-1"))
        assertEquals("offer-state-1", Json.decodeFromString(IaeSession.serializer(), stored).issuerState)
        // A challenge stored before the field existed still reads.
        val legacy = Json.encodeToString(IaeSession.serializer(), session(null))
        assertFalse("issuerState" in legacy)
        assertEquals(null, Json.decodeFromString(IaeSession.serializer(), legacy).issuerState)
    }
}
