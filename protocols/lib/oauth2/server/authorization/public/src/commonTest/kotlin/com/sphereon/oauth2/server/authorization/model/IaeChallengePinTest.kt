package com.sphereon.oauth2.server.authorization.model

import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class IaeChallengePinTest {
    @Test fun verifierBindingSurvivesSessionSerialization() {
        val pin = IaeChallengePin("server", "giftcard", "verifier", "employee", 3,
            "https://issuer.example/as/authorization_challenge")
        val session = IaeSession(
            sessionId = "session", authSession = "secret", clientId = "wallet", redirectUri = "",
            responseType = "code", interactionTypesSupported = emptyList(),
            status = IaeSessionStatus.INTERACTION_REQUIRED, createdAt = 100, expiresAt = 200,
            challengePin = pin,
        )
        val encoded = Json.encodeToString(IaeSession.serializer(), session)
        assertEquals(pin, Json.decodeFromString(IaeSession.serializer(), encoded).challengePin)
        val old = Json.encodeToString(IaeSession.serializer(), session.copy(challengePin = null))
        assertNull(Json.decodeFromString(IaeSession.serializer(), old).challengePin)
    }
}
