/*
 * © 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0.
 */
package com.sphereon.oauth2.server.authorization.impl.command.iae

import com.sphereon.oauth2.server.authorization.model.IaeSession
import com.sphereon.oauth2.server.authorization.model.IaeSessionStatus
import com.sphereon.openid.oid4vc.common.CredentialFormat
import com.sphereon.openid.oid4vp.verifier.iae.IaeVerifiedCredential
import com.sphereon.openid.oid4vp.verifier.VerifiedPresentation
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class CredentialIaeSubjectResolverTest {
    private val session =
        IaeSession(
            sessionId = "s",
            authSession = "a",
            clientId = "wallet",
            responseType = "code",
            interactionTypesSupported = emptyList(),
            status = IaeSessionStatus.INTERACTION_REQUIRED,
            createdAt = 0,
            expiresAt = 1,
        )

    private fun json(text: String): JsonObject = Json.parseToJsonElement(text) as JsonObject

    private fun matched(
        format: CredentialFormat,
        credential: String,
        presentation: String? = null,
        type: String? = null,
        holder: String? = null,
    ) = IaeVerifiedCredential(
        credentialQueryId = "q",
        credentialFormat = format.value,
        issuer = "https://issuer.example",
        credentialType = type,
        verifiedPresentation = VerifiedPresentation(json(credential), presentation = presentation?.let(::json), holder = holder),
    )

    @Test
    fun sdJwtUsesTheCredentialSubjectWithItsIssuerAndType() =
        runTest {
            val subject =
                CredentialIaeSubjectResolver
                    .resolve(session, listOf(matched(CredentialFormat.SD_JWT_VC, """{"sub":"user-1","vct":"urn:badge"}""", type = "urn:badge")))
                    .value
            assertEquals(IaeSubject("user-1", "https://issuer.example", "urn:badge"), subject)
        }

    @Test
    fun sdJwtWithoutSubUsesTheHolderKeyThumbprint() =
        runTest {
            val credential =
                """{"cnf":{"jwk":{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}}}"""
            val subject = CredentialIaeSubjectResolver.resolve(session, listOf(matched(CredentialFormat.SD_JWT_VC, credential))).value
            assertTrue(subject!!.subject.startsWith("urn:ietf:params:oauth:jwk-thumbprint:sha-256:"))
        }

    @Test
    fun vcdmUsesTheAuthenticatedHolderAndNeverAnAssertedOne() =
        runTest {
            val bound =
                matched(CredentialFormat.LDP_VC, """{"credentialSubject":{"id":"did:example:holder"}}""", holder = "did:example:holder")
            assertEquals("did:example:holder", CredentialIaeSubjectResolver.resolve(session, listOf(bound)).value?.subject)

            // Neither a credentialSubject.id nor a presentation `holder` member counts without an authenticated holder.
            val asserted =
                matched(
                    CredentialFormat.LDP_VC,
                    """{"credentialSubject":{"id":"did:example:victim"}}""",
                    presentation = """{"holder":"did:example:victim"}""",
                )
            assertNull(CredentialIaeSubjectResolver.resolve(session, listOf(asserted)).value)
        }

    @Test
    fun aCredentialWithoutIssuerOrFromAnotherIssuerIdentifiesNoOne() =
        runTest {
            val noIssuer = matched(CredentialFormat.SD_JWT_VC, """{"sub":"user-1"}""").copy(issuer = null)
            assertNull(CredentialIaeSubjectResolver.resolve(session, listOf(noIssuer)).value)
            val otherIssuer =
                matched(CredentialFormat.SD_JWT_VC, """{"sub":"user-1"}""").copy(issuer = "https://other.example")
            assertNull(CredentialIaeSubjectResolver.resolve(session, listOf(matched(CredentialFormat.SD_JWT_VC, """{"sub":"user-1"}"""), otherIssuer)).value)
        }

    @Test
    fun mdocAndDisagreeingPresentationsIdentifyNoOne() =
        runTest {
            assertNull(CredentialIaeSubjectResolver.resolve(session, listOf(matched(CredentialFormat.MSO_MDOC, """{"org.iso.18013.5.1":{}}"""))).value)
            val disagreeing =
                listOf(
                    matched(CredentialFormat.SD_JWT_VC, """{"sub":"user-1"}"""),
                    matched(CredentialFormat.SD_JWT_VC, """{"sub":"user-2"}"""),
                )
            assertNull(CredentialIaeSubjectResolver.resolve(session, disagreeing).value)
        }

}
