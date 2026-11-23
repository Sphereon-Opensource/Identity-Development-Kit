/* © 2026 Sphereon International B.V. */
package com.sphereon.openid.oid4vci.issuer.impl.format

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialDefinition
import com.sphereon.openid.oid4vci.issuer.format.IssuanceContext
import com.sphereon.openid.oid4vci.issuer.impl.command.failOfferEndedBy
import com.sphereon.openid.oid4vci.issuer.store.CredentialIssuanceSessionStore
import com.sphereon.openid.oid4vci.issuer.store.IssuanceFailureCause
import com.sphereon.openid.oid4vci.issuer.store.IssuanceSession
import com.sphereon.openid.oid4vci.issuer.store.IssuanceSessionStatus
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Instant

/**
 * A governed profile that refuses the offered data refuses every later credential request of the offer too, so the offer
 * ends at once and whoever follows its status learns of the refusal. A refusal that may pass on a later request keeps the
 * offer open.
 */
class GovernedTransformRefusalEndsOfferTest {
    @Test
    fun aTransformerRefusalOfTheDocumentEndsTheOffer() =
        runTest {
            for (category in listOf(ErrorCategory.VALIDATION, ErrorCategory.UNPROCESSABLE_ENTITY)) {
                val refusal = transform(Err(refusalOf(category)))
                assertTrue(refusal.isErr)
                assertEquals("EXAMPLE_PROFILE_REFUSED", refusal.error.code, "the transformer's own code reaches the wallet")
                assertTrue(refusal.error.endsOffer, "a $category refusal ends the offer")
            }
        }

    @Test
    fun aTransformerFailureOfAnotherCategoryKeepsTheOfferOpen() =
        runTest {
            for (category in listOf(ErrorCategory.UNAVAILABLE, ErrorCategory.INTERNAL, ErrorCategory.RATE_LIMITED)) {
                val failure = transform(Err(refusalOf(category)))
                assertTrue(failure.isErr)
                assertFalse(failure.error.endsOffer, "a $category failure may pass on a later request")
            }
        }

    @Test
    fun aRefusalThatEndsTheOfferFailsItsIssuanceSession() =
        runTest {
            val store = MapSessionStore(offerSession(IssuanceSessionStatus.CREDENTIAL_REQUESTED))
            failOfferEndedBy(store, "offer-session", transform(Err(refusalOf(ErrorCategory.VALIDATION))).error)
            assertEquals(IssuanceSessionStatus.FAILED, store.sessions.getValue("offer-session").status)
            assertEquals(IssuanceFailureCause.OFFER_CONTENT, store.sessions.getValue("offer-session").failureCause, "the offered data is at fault")
        }

    @Test
    fun aRefusalOfTheIssuersOwnConfigurationEndsTheOfferAsAConfigurationFailure() =
        runTest {
            val marked = MapSessionStore(offerSession(IssuanceSessionStatus.CREDENTIAL_REQUESTED))
            failOfferEndedBy(marked, "offer-session", refusalOf(ErrorCategory.VALIDATION).endingOffer(IssuanceFailureCause.ISSUER_CONFIGURATION))
            assertEquals(IssuanceSessionStatus.FAILED, marked.sessions.getValue("offer-session").status)
            assertEquals(IssuanceFailureCause.ISSUER_CONFIGURATION, marked.sessions.getValue("offer-session").failureCause)

            // A signing configuration refusal ends the offer wherever it was raised.
            for (code in listOf("invalid_ldp_vc_signing", "invalid_signing_verification_method")) {
                val signing = MapSessionStore(offerSession(IssuanceSessionStatus.CREDENTIAL_REQUESTED))
                failOfferEndedBy(signing, "offer-session", IdkError.fromString(code = code, message = "an explicit Data Integrity cryptosuite is required"))
                assertEquals(IssuanceFailureCause.ISSUER_CONFIGURATION, signing.sessions.getValue("offer-session").failureCause, code)
            }

            // A failed session keeps the cause it failed with.
            failOfferEndedBy(marked, "offer-session", transform(Err(refusalOf(ErrorCategory.VALIDATION))).error)
            assertEquals(IssuanceFailureCause.ISSUER_CONFIGURATION, marked.sessions.getValue("offer-session").failureCause)
            assertEquals(1, marked.updates)
        }

    @Test
    fun anyOtherRefusalOrAFinalSessionLeavesTheStatusAlone() =
        runTest {
            val requested = MapSessionStore(offerSession(IssuanceSessionStatus.CREDENTIAL_REQUESTED))
            failOfferEndedBy(requested, "offer-session", refusalOf(ErrorCategory.VALIDATION))
            failOfferEndedBy(requested, "offer-session", transform(Err(refusalOf(ErrorCategory.UNAVAILABLE))).error)
            assertEquals(IssuanceSessionStatus.CREDENTIAL_REQUESTED, requested.sessions.getValue("offer-session").status)
            assertEquals(0, requested.updates)

            val issued = MapSessionStore(offerSession(IssuanceSessionStatus.CREDENTIAL_ISSUED))
            failOfferEndedBy(issued, "offer-session", transform(Err(refusalOf(ErrorCategory.VALIDATION))).error)
            assertEquals(IssuanceSessionStatus.CREDENTIAL_ISSUED, issued.sessions.getValue("offer-session").status)

            // A request without an offer-bound session has nothing to end.
            failOfferEndedBy(requested, null, transform(Err(refusalOf(ErrorCategory.VALIDATION))).error)
            assertEquals(0, requested.updates)
        }

    private suspend fun transform(answer: IdkResult<JsonObject, IdkError>): IdkResult<JsonObject, IdkError> =
        applyGovernedVcdmTransform(
            transformer = recordingGovernedTransformer { answer },
            unsigned = JsonObject(mapOf("id" to JsonPrimitive("urn:uuid:credential"))),
            context = context(),
            issuer = "https://issuer.example.com",
            now = Instant.fromEpochSeconds(1_700_000_000),
            errorCode = "invalid_vcdm_credential",
        ) { Ok(Unit) }

    private fun refusalOf(category: ErrorCategory) =
        IdkError(code = "EXAMPLE_PROFILE_REFUSED", message = IdkError.Message(i18nKey = "example.profile.refused", defaultMessage ="The award cannot be expressed"), category = category)

    private fun context() =
        IssuanceContext(
            subject = "did:example:holder123",
            clientId = "client-1",
            issuerIdentifier = "https://issuer.example.com",
            credentialConfigurationId = "ExampleCredential",
            credentialConfiguration =
                CredentialConfigurationSupported(
                    format = "vc",
                    credentialDefinition = CredentialDefinition(type = listOf("VerifiableCredential", "ExampleCredential")),
                ),
            holderBindingKey = null,
            attributes = emptyMap(),
        )

    private fun offerSession(status: IssuanceSessionStatus) =
        IssuanceSession(
            sessionId = "offer-session",
            instanceId = "issuer",
            issuerId = "issuer",
            credentialConfigurationIds = listOf("ExampleCredential"),
            issuerState = "offer-state",
            status = status,
            createdAt = 0,
            expiresAt = Long.MAX_VALUE,
        )

    private class MapSessionStore(vararg sessions: IssuanceSession) : CredentialIssuanceSessionStore {
        val sessions = sessions.associateBy { it.sessionId }.toMutableMap()
        var updates = 0

        override suspend fun create(session: IssuanceSession): IdkResult<IssuanceSession, IdkError> = Ok(session.also { sessions[it.sessionId] = it })

        override suspend fun get(sessionId: String): IdkResult<IssuanceSession?, IdkError> = Ok(sessions[sessionId])

        override suspend fun getByIssuerState(state: String): IdkResult<IssuanceSession?, IdkError> = Ok(sessions.values.firstOrNull { it.issuerState == state })

        override suspend fun findByCredentialConfigurationId(configId: String): IdkResult<IssuanceSession?, IdkError> = Ok(null)

        override suspend fun update(session: IssuanceSession): IdkResult<IssuanceSession, IdkError> {
            updates++
            sessions[session.sessionId] = session
            return Ok(session)
        }
    }
}
