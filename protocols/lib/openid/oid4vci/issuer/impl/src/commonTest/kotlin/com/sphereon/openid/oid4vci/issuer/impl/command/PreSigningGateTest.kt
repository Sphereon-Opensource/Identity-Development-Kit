/*
 * (c) 2026 Sphereon International B.V.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.sphereon.openid.oid4vci.issuer.impl.command

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationGrant
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationServerDeployment
import com.sphereon.openid.oid4vci.issuer.bridge.ValidatedTokenContext
import com.sphereon.openid.oid4vci.issuer.hook.CredentialRequestPrincipal
import com.sphereon.openid.oid4vci.issuer.hook.PreSigningReservation
import com.sphereon.openid.oid4vci.issuer.hook.RecipientIdentifierClaim
import com.sphereon.openid.oid4vci.issuer.hook.SigningClaimOutcome
import kotlinx.serialization.json.Json
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The gate that stands between a verified credential request and the signer for an invitation-bound session. */
class PreSigningGateTest {
    private val token = "secret-invitation-token-value"

    private val principal =
        CredentialRequestPrincipal(
            authorizationServerId = "as-1",
            authorizationServerIssuer = "https://as.example",
            authorizationServerDeployment = Oid4vciAuthorizationServerDeployment.HOSTED,
            subject = "subject-a",
            grant = Oid4vciAuthorizationGrant.AUTHORIZATION_CODE,
        )

    private class RecordingReservation(
        private val answer: () -> IdkResult<SigningClaimOutcome, IdkError> = { Ok(SigningClaimOutcome.CLAIMED) },
    ) : PreSigningReservation {
        val calls = mutableListOf<Pair<String, String>>()
        val claimPrincipals = mutableListOf<CredentialRequestPrincipal?>()
        val reservePrincipals = mutableListOf<CredentialRequestPrincipal>()
        val reserveOnlyCalls = mutableListOf<Pair<String, String>>()
        var reserveAnswer: IdkResult<Unit, IdkError> = Ok(Unit)

        override suspend fun reserve(boundUsageToken: String, sessionId: String, principal: CredentialRequestPrincipal): IdkResult<Unit, IdkError> {
            reserveOnlyCalls += boundUsageToken to sessionId
            reservePrincipals += principal
            return reserveAnswer
        }

        override suspend fun claimSigning(boundUsageToken: String, sessionId: String, principal: CredentialRequestPrincipal?): IdkResult<SigningClaimOutcome, IdkError> {
            calls += boundUsageToken to sessionId
            claimPrincipals += principal
            return answer()
        }

        val released = mutableListOf<Pair<String, String>>()
        override suspend fun release(boundUsageToken: String, sessionId: String): IdkResult<Unit, IdkError> {
            released += boundUsageToken to sessionId
            return Ok(Unit)
        }
    }

    private fun key(x: String): JsonElement =
        JsonObject(mapOf("kty" to JsonPrimitive("EC"), "crv" to JsonPrimitive("P-256"), "x" to JsonPrimitive(x), "y" to JsonPrimitive("y-coordinate")))

    @Test
    fun aFailedReservationRefusesTheRequestAndNamesNeitherTheTokenNorTheSession() = runTest {
        val reservation = RecordingReservation { Err(IdkError.ALREADY_EXISTS_ERROR(message = "invitation $token is already redeemed")) }

        val result = claimBeforeSigning(token, "session-1", listOf(key("a")), { principal }, reservation)

        assertTrue(result.isErr)
        assertEquals(1, reservation.calls.size)
        val rendered = "${result.error.code} ${result.error.message.defaultMessage}"
        assertTrue(token !in rendered, "the refusal must not echo the token: $rendered")
        assertEquals(PRE_SIGNING_REFUSED_CODE, result.error.code)
    }

    @Test
    fun aClaimThatIsHeldOrRefusedRefusesTheImmediateRequest() = runTest {
        listOf(SigningClaimOutcome.IN_PROGRESS, SigningClaimOutcome.REFUSED).forEach { outcome ->
            val reservation = RecordingReservation { Ok(outcome) }

            val result = claimBeforeSigning(token, "session-1", listOf(key("a")), { principal }, reservation)

            assertTrue(result.isErr, "$outcome must refuse a request that cannot wait")
            assertEquals(PRE_SIGNING_REFUSED_CODE, result.error.code)
            assertTrue(token !in result.error.message.defaultMessage)
        }
    }

    @Test
    fun reservingForADeferralTakesNoClaimAndUsesTheSameIdentityAsTheClaim() = runTest {
        val reservation = RecordingReservation()

        reserveForDeferral(token, "session-1", listOf(key("a")), { principal }, reservation).getOrElse { error(it) }
        val claimedId = claimBeforeSigning(token, "session-1", listOf(key("a")), { principal }, reservation).getOrElse { error(it) }

        assertTrue(reservation.reserveOnlyCalls.size == 1)
        assertEquals(1, reservation.calls.size)
        assertEquals(reservation.reserveOnlyCalls.single(), reservation.calls.single(), "the poll's claim finds the reservation of the request")
        assertEquals(claimedId, reservation.calls.single().second)
    }

    @Test
    fun aRefusedDeferralReservationIsRefusedWithoutTheToken() = runTest {
        val reservation = RecordingReservation().apply {
            reserveAnswer = Err(IdkError.ALREADY_EXISTS_ERROR(message = "usage token $token is already redeemed"))
        }

        val result = reserveForDeferral(token, "session-1", listOf(key("a")), { principal }, reservation)

        assertTrue(result.isErr)
        assertEquals(PRE_SIGNING_REFUSED_CODE, result.error.code)
        assertTrue(token !in "${result.error.code} ${result.error.message.defaultMessage}")
        assertTrue(reservation.calls.isEmpty(), "no signing claim is taken for a deferral")
    }

    @Test
    fun aSessionWithoutAUsageTokenReservesNothingForADeferral() = runTest {
        val reservation = RecordingReservation()

        reserveForDeferral(null, "session-1", listOf(key("a")), { principal }, reservation).getOrElse { error(it) }

        assertTrue(reservation.reserveOnlyCalls.isEmpty())
    }

    @Test
    fun aBoundDeferralWithoutAReservationBoundIsRefused() = runTest {
        assertTrue(reserveForDeferral(token, "session-1", listOf(key("a")), { principal }, reservation = null).isErr)
    }

    @Test
    fun theStoredProofsGiveThePollTheIdentityOfTheFirstRequest() = runTest {
        val reservation = RecordingReservation()
        val firstKeys = listOf(key("a"))
        // The key as the deferred store hands it back.
        val storedKeys = listOf(Json.parseToJsonElement(firstKeys.single().toString()))

        val first = claimBeforeSigning(token, "session-1", firstKeys, { principal }, reservation).getOrElse { error(it) }
        val polled = claimSigningAtPoll(token, "session-1", storedKeys, reservation).getOrElse { error(it) }

        assertEquals(first, polled.reservationId)
        assertEquals(reservation.calls[0], reservation.calls[1])
    }

    @Test
    fun aPollReportsABusyOrRefusedClaimAndFailsClosedWhenItCannotDecide() = runTest {
        listOf(SigningClaimOutcome.IN_PROGRESS, SigningClaimOutcome.REFUSED).forEach { outcome ->
            val polled = claimSigningAtPoll(token, "session-1", listOf(key("a")), RecordingReservation { Ok(outcome) })
            assertEquals(outcome, polled.getOrElse { error(it) }.outcome)
        }
        val unavailable = claimSigningAtPoll(token, "session-1", listOf(key("a")), RecordingReservation { Err(IdkError.INVALID_STATE(message = "down")) })
        assertTrue(unavailable.isErr)
        assertTrue(claimSigningAtPoll(token, "session-1", listOf(key("a")), reservation = null).isErr)
    }

    @Test
    fun thePrincipalReachesTheClaimAndTheReservationUnchanged() = runTest {
        val reservation = RecordingReservation()

        claimBeforeSigning(token, "session-1", listOf(key("a")), { principal }, reservation).getOrElse { error(it) }
        reserveForDeferral(token, "session-1", listOf(key("a")), { principal }, reservation).getOrElse { error(it) }

        assertEquals(listOf<CredentialRequestPrincipal?>(principal), reservation.claimPrincipals)
        assertEquals(listOf(principal), reservation.reservePrincipals)
    }

    @Test
    fun theDeferredPollClaimsWithoutAPrincipal() = runTest {
        val reservation = RecordingReservation()

        claimSigningAtPoll(token, "session-1", listOf(key("a")), reservation).getOrElse { error(it) }

        assertEquals(listOf<CredentialRequestPrincipal?>(null), reservation.claimPrincipals)
    }

    @Test
    fun thePrincipalIsBuiltFromTheTokenTheSnapshotAndTheGrantAndNeverFails() {
        val tokenContext =
            ValidatedTokenContext(
                authorizationServerId = " ",
                authorizationServerIssuer = "https://as.example",
                subject = "subject-a",
                clientId = "wallet",
                scope = null,
                credentialConfigurationIds = emptyList(),
            )

        val withoutSnapshot = credentialRequestPrincipal(tokenContext, snapshot = null, grant = Oid4vciAuthorizationGrant.PRE_AUTHORIZED_CODE, designated = emailOnly)

        assertNull(withoutSnapshot.authorizationServerId, "a blank token value becomes null")
        assertEquals("https://as.example", withoutSnapshot.authorizationServerIssuer)
        assertNull(withoutSnapshot.authorizationServerDeployment, "no snapshot, no deployment")
        assertEquals("subject-a", withoutSnapshot.subject)
        assertEquals(Oid4vciAuthorizationGrant.PRE_AUTHORIZED_CODE, withoutSnapshot.grant)
    }

    private fun tokenContextWith(claims: Map<String, JsonElement>?) =
        ValidatedTokenContext(
            authorizationServerId = "as-1",
            authorizationServerIssuer = "https://as.example",
            subject = "subject-a",
            clientId = "wallet",
            scope = null,
            credentialConfigurationIds = emptyList(),
            userinfoClaims = claims,
        )

    private val emailOnly = listOf(RecipientIdentifierClaim("email", "email"))

    private fun identifiersOf(
        claims: Map<String, JsonElement>?,
        designated: List<RecipientIdentifierClaim> = emailOnly,
    ): Map<String, String> =
        credentialRequestPrincipal(tokenContextWith(claims), snapshot = null, grant = Oid4vciAuthorizationGrant.AUTHORIZATION_CODE, designated = designated).identifiers

    private fun emailOf(claims: Map<String, JsonElement>?): String? = identifiersOf(claims)["email"]

    @Test
    fun aVerifiedEmailIsCarriedAsTheEmailIdentifierWhenTheVerifiedFlagIsTrueOrTheStringTrue() {
        val address = "invitee@example.org"

        assertEquals(address, emailOf(mapOf("email" to JsonPrimitive(address), "email_verified" to JsonPrimitive(true))))
        assertEquals(address, emailOf(mapOf("email" to JsonPrimitive(address), "email_verified" to JsonPrimitive("true"))))
    }

    @Test
    fun noEmailIsCarriedUnlessItIsAStringMarkedVerified() {
        val address = JsonPrimitive("invitee@example.org")
        assertNull(emailOf(null))
        assertNull(emailOf(emptyMap()))
        assertNull(emailOf(mapOf("email_verified" to JsonPrimitive(true))))
        assertNull(emailOf(mapOf("email" to JsonPrimitive(42), "email_verified" to JsonPrimitive(true))))
        assertNull(emailOf(mapOf("email" to JsonPrimitive(" "), "email_verified" to JsonPrimitive(true))))
        assertNull(emailOf(mapOf("email" to JsonObject(emptyMap()), "email_verified" to JsonPrimitive(true))))
        assertNull(emailOf(mapOf("email" to address)))
        assertNull(emailOf(mapOf("email" to address, "email_verified" to JsonPrimitive(false))))
        assertNull(emailOf(mapOf("email" to address, "email_verified" to JsonPrimitive("false"))))
        assertNull(emailOf(mapOf("email" to address, "email_verified" to JsonPrimitive("yes"))))
        assertNull(emailOf(mapOf("email" to address, "email_verified" to JsonPrimitive(1))))
        assertNull(emailOf(mapOf("email" to address, "email_verified" to JsonObject(emptyMap()))))
    }

    @Test
    fun aDesignatedClaimIsCarriedUnderItsIdentifierTypeWithoutAVerifiedCompanion() {
        val claims = mapOf("eduperson_principal_name" to JsonPrimitive("user@uni.example"))

        val carried = identifiersOf(claims, listOf(RecipientIdentifierClaim("eduperson_principal_name", "eppn")))

        assertEquals(mapOf("eppn" to "user@uni.example"), carried)
    }

    @Test
    fun aDesignatedClaimWhoseVerifiedCompanionIsPresentAndNotTrueIsDropped() {
        val designated = listOf(RecipientIdentifierClaim("eduperson_principal_name", "eppn"))
        val name = JsonPrimitive("user@uni.example")

        assertEquals(emptyMap(), identifiersOf(mapOf("eduperson_principal_name" to name, "eduperson_principal_name_verified" to JsonPrimitive(false)), designated))
        assertEquals(emptyMap(), identifiersOf(mapOf("eduperson_principal_name" to name, "eduperson_principal_name_verified" to JsonPrimitive("maybe")), designated))
        assertEquals(
            mapOf("eppn" to "user@uni.example"),
            identifiersOf(mapOf("eduperson_principal_name" to name, "eduperson_principal_name_verified" to JsonPrimitive(true)), designated),
        )
    }

    @Test
    fun aStringTrueCompanionOnANonEmailClaimCountsAndANullCompanionDoesNot() {
        val designated = listOf(RecipientIdentifierClaim("eduperson_principal_name", "eppn"))
        val name = JsonPrimitive("user@uni.example")

        assertEquals(
            mapOf("eppn" to "user@uni.example"),
            identifiersOf(mapOf("eduperson_principal_name" to name, "eduperson_principal_name_verified" to JsonPrimitive("true")), designated),
        )
        assertEquals(emptyMap(), identifiersOf(mapOf("eduperson_principal_name" to name, "eduperson_principal_name_verified" to JsonNull), designated))
    }

    @Test
    fun aFalsePhoneNumberVerifiedCompanionDropsThePhoneNumber() {
        val designated = listOf(RecipientIdentifierClaim("phone_number", "phone_number"))

        assertEquals(
            emptyMap(),
            identifiersOf(mapOf("phone_number" to JsonPrimitive("+31612345678"), "phone_number_verified" to JsonPrimitive(false)), designated),
        )
    }

    @Test
    fun twoDesignatedClaimsSharingAnIdentifierTypeKeepTheFirst() {
        val designated = listOf(RecipientIdentifierClaim("email", "mail"), RecipientIdentifierClaim("alt_email", "mail"))
        val claims = mapOf("email" to JsonPrimitive("first@example.org"), "email_verified" to JsonPrimitive(true), "alt_email" to JsonPrimitive("second@example.org"))

        assertEquals(mapOf("mail" to "first@example.org"), identifiersOf(claims, designated))
    }

    @Test
    fun phoneNumberNeedsItsVerifiedCompanionToo() {
        val designated = listOf(RecipientIdentifierClaim("phone_number", "phone_number"))

        assertEquals(emptyMap(), identifiersOf(mapOf("phone_number" to JsonPrimitive("+31612345678")), designated))
        assertEquals(
            mapOf("phone_number" to "+31612345678"),
            identifiersOf(mapOf("phone_number" to JsonPrimitive("+31612345678"), "phone_number_verified" to JsonPrimitive(true)), designated),
        )
    }

    @Test
    fun anUndesignatedClaimIsNotCarried() {
        val claims =
            mapOf(
                "email" to JsonPrimitive("invitee@example.org"),
                "email_verified" to JsonPrimitive(true),
                "eduperson_principal_name" to JsonPrimitive("user@uni.example"),
            )

        assertEquals(emptyMap(), identifiersOf(claims, designated = emptyList()))
        assertEquals(mapOf("email" to "invitee@example.org"), identifiersOf(claims))
    }

    @Test
    fun theUpstreamIssuerAndSubjectAreCopiedFromTheTokenContext() {
        val context =
            ValidatedTokenContext(
                authorizationServerId = "as-1",
                authorizationServerIssuer = "https://as.example",
                subject = "subject-a",
                clientId = "wallet",
                scope = null,
                credentialConfigurationIds = emptyList(),
                upstreamIssuer = "https://idp.example",
                upstreamSubject = "upstream-sub",
            )

        val built = credentialRequestPrincipal(context, snapshot = null, grant = Oid4vciAuthorizationGrant.AUTHORIZATION_CODE, designated = emailOnly)

        assertEquals("https://idp.example", built.upstreamIssuer)
        assertEquals("upstream-sub", built.upstreamSubject)
        assertNull(credentialRequestPrincipal(tokenContextWith(null), snapshot = null, grant = Oid4vciAuthorizationGrant.AUTHORIZATION_CODE, designated = emailOnly).upstreamIssuer)
    }

    @Test
    fun theDesignatedClaimsDoNotChangeTheOtherPrincipalFields() {
        val claims = mapOf("email" to JsonPrimitive("invitee@example.org"), "email_verified" to JsonPrimitive(true))

        val built = credentialRequestPrincipal(tokenContextWith(claims), snapshot = null, grant = Oid4vciAuthorizationGrant.AUTHORIZATION_CODE, designated = emailOnly)

        assertEquals("as-1", built.authorizationServerId)
        assertEquals("subject-a", built.subject)
        assertEquals(Oid4vciAuthorizationGrant.AUTHORIZATION_CODE, built.grant)
    }

    @Test
    fun aPrincipalNeverPrintsAnIdentifierValueOrTheUpstreamSubject() {
        val printed =
            principal.copy(identifiers = mapOf("email" to "invitee@example.org"), upstreamIssuer = "https://idp.example", upstreamSubject = "upstream-sub-value").toString()

        assertTrue("invitee@example.org" !in printed)
        assertTrue("upstream-sub-value" !in printed)
        assertTrue("subject-a" !in printed, "the token subject value is not printed")
        assertTrue("subject=present" in printed)
        assertTrue("subject=blank" in principal.copy(subject = " ").toString())
        assertTrue("email" in printed, "the identifier type is named")
        assertTrue("upstreamSubject=present" in printed)
        assertTrue("upstreamSubject=absent" in principal.toString())
    }

    @Test
    fun aBoundSessionIsRefusedWhenNoReservationIsBound() = runTest {
        val result = claimBeforeSigning(token, "session-1", listOf(key("a")), { principal }, reservation = null)

        assertTrue(result.isErr, "a session bound to an invitation must never sign without a reservation")
        assertEquals(PRE_SIGNING_REFUSED_CODE, result.error.code)
        assertTrue(token !in result.error.message.defaultMessage)
    }

    @Test
    fun aSessionWithoutAnInvitationIsNotAffectedByAMissingReservation() = runTest {
        val unbound = RecordingReservation()

        assertEquals(null, claimBeforeSigning(null, "session-1", listOf(key("a")), { principal }, reservation = null).getOrElse { error(it) })
        assertNull(claimBeforeSigning(null, "session-1", listOf(key("a")), { principal }, unbound).getOrElse { error(it) })
        assertTrue(unbound.calls.isEmpty(), "no invitation, nothing to reserve")
    }

    @Test
    fun thePrincipalIsBuiltOnlyForABoundSessionWithAReservation() = runTest {
        var built = 0
        val counted: suspend () -> CredentialRequestPrincipal = {
            built++
            principal
        }

        claimBeforeSigning(null, "session-1", listOf(key("a")), counted, RecordingReservation()).getOrElse { error(it) }
        reserveForDeferral(null, "session-1", listOf(key("a")), counted, RecordingReservation()).getOrElse { error(it) }
        admitBeforeRecording(null, "session-1", counted, RecordingReservation()).getOrElse { error(it) }
        claimBeforeSigning(token, "session-1", listOf(key("a")), counted, reservation = null)
        reserveForDeferral(token, "session-1", listOf(key("a")), counted, reservation = null)
        admitBeforeRecording(token, "session-1", counted, reservation = null)
        assertEquals(0, built, "no bound usage token or no reservation: the principal and its designated claims are not read")

        claimBeforeSigning(token, "session-1", listOf(key("a")), counted, RecordingReservation()).getOrElse { error(it) }
        assertEquals(1, built)
    }

    @Test
    fun anUnverifiedClaimMappedOntoEmailIsNotCarried() {
        val designated = listOf(RecipientIdentifierClaim("mail", "email"))
        val address = JsonPrimitive("invitee@example.org")

        assertEquals(emptyMap(), identifiersOf(mapOf("mail" to address), designated), "no companion: an email identifier needs proof")
        assertEquals(emptyMap(), identifiersOf(mapOf("mail" to address, "mail_verified" to JsonPrimitive(false)), designated))
        assertEquals(emptyMap(), identifiersOf(mapOf("mail" to address, "email_verified" to JsonPrimitive(true)), designated), "only the claim's own companion counts")
        assertEquals(mapOf("email" to "invitee@example.org"), identifiersOf(mapOf("mail" to address, "mail_verified" to JsonPrimitive(true)), designated))
    }

    @Test
    fun anUnverifiedClaimMappedOntoPhoneNumberIsNotCarried() {
        val designated = listOf(RecipientIdentifierClaim("mobile", "phone_number"))
        val number = JsonPrimitive("+31600000000")

        assertEquals(emptyMap(), identifiersOf(mapOf("mobile" to number), designated))
        assertEquals(mapOf("phone_number" to "+31600000000"), identifiersOf(mapOf("mobile" to number, "mobile_verified" to JsonPrimitive("true")), designated))
    }

    @Test
    fun aRetryBySameSessionAndHolderKeyReservesTheSameIdentity() = runTest {
        val reservation = RecordingReservation()

        val first = claimBeforeSigning(token, "session-1", listOf(key("a")), { principal }, reservation).getOrElse { error(it) }
        val retry = claimBeforeSigning(token, "session-1", listOf(key("a")), { principal }, reservation).getOrElse { error(it) }

        assertEquals(first, retry)
        assertEquals(2, reservation.calls.size)
        assertEquals(reservation.calls[0], reservation.calls[1], "the reservation sees one idempotent identity")
        assertEquals(token, reservation.calls[0].first)
    }

    @Test
    fun aRetryBySameSessionWithADifferentHolderKeyReservesAnotherIdentity() = runTest {
        val reservation = RecordingReservation()

        val first = claimBeforeSigning(token, "session-1", listOf(key("a")), { principal }, reservation).getOrElse { error(it) }
        val other = claimBeforeSigning(token, "session-1", listOf(key("b")), { principal }, reservation).getOrElse { error(it) }

        assertNotEquals(first, other, "a second key is a second reservation, which a single-use invitation refuses")
    }

    @Test
    fun aSessionWithoutProofsReservesBySessionAlone() = runTest {
        val reservation = RecordingReservation()

        val id = claimBeforeSigning(token, "session-1", emptyList(), { principal }, reservation).getOrElse { error(it) }

        assertEquals("session-1", id)
    }

    @Test
    fun proofsBeyondBatchSizeAreRefused() {
        assertTrue(proofCountRefusal(proofCount = 3, batchSize = 2, boundUsageToken = null) != null)
        assertNull(proofCountRefusal(proofCount = 2, batchSize = 2, boundUsageToken = null))
        assertTrue(proofCountRefusal(proofCount = 2, batchSize = null, boundUsageToken = null) != null, "without advertised batching a second proof is refused")
        assertNull(proofCountRefusal(proofCount = 1, batchSize = null, boundUsageToken = null))
    }

    @Test
    fun anInvitationBoundSessionYieldsOneCredentialWhateverTheBatchSize() {
        val refusal = proofCountRefusal(proofCount = 2, batchSize = 10, boundUsageToken = token)
        assertTrue(refusal != null, "one invitation, one credential")
        assertTrue(token !in refusal.message.defaultMessage)
        assertNull(proofCountRefusal(proofCount = 1, batchSize = 10, boundUsageToken = token))
        assertNull(proofCountRefusal(proofCount = 1, batchSize = null, boundUsageToken = token))
    }
}
