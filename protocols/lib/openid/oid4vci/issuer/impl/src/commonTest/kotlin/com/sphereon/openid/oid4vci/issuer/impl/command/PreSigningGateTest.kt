/*
 * (c) 2026 Sphereon International B.V.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.sphereon.openid.oid4vci.issuer.impl.command

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vci.issuer.hook.PreSigningReservation
import com.sphereon.openid.oid4vci.issuer.hook.SigningClaimOutcome
import kotlinx.serialization.json.Json
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonElement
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

    private class RecordingReservation(
        private val answer: () -> IdkResult<SigningClaimOutcome, IdkError> = { Ok(SigningClaimOutcome.CLAIMED) },
    ) : PreSigningReservation {
        val calls = mutableListOf<Pair<String, String>>()
        val reserveOnlyCalls = mutableListOf<Pair<String, String>>()
        var reserveAnswer: IdkResult<Unit, IdkError> = Ok(Unit)

        override suspend fun reserve(boundUsageToken: String, sessionId: String): IdkResult<Unit, IdkError> {
            reserveOnlyCalls += boundUsageToken to sessionId
            return reserveAnswer
        }

        override suspend fun claimSigning(boundUsageToken: String, sessionId: String): IdkResult<SigningClaimOutcome, IdkError> {
            calls += boundUsageToken to sessionId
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

        val result = claimBeforeSigning(token, "session-1", listOf(key("a")), reservation)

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

            val result = claimBeforeSigning(token, "session-1", listOf(key("a")), reservation)

            assertTrue(result.isErr, "$outcome must refuse a request that cannot wait")
            assertEquals(PRE_SIGNING_REFUSED_CODE, result.error.code)
            assertTrue(token !in result.error.message.defaultMessage)
        }
    }

    @Test
    fun reservingForADeferralTakesNoClaimAndUsesTheSameIdentityAsTheClaim() = runTest {
        val reservation = RecordingReservation()

        reserveForDeferral(token, "session-1", listOf(key("a")), reservation).getOrElse { error(it) }
        val claimedId = claimBeforeSigning(token, "session-1", listOf(key("a")), reservation).getOrElse { error(it) }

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

        val result = reserveForDeferral(token, "session-1", listOf(key("a")), reservation)

        assertTrue(result.isErr)
        assertEquals(PRE_SIGNING_REFUSED_CODE, result.error.code)
        assertTrue(token !in "${result.error.code} ${result.error.message.defaultMessage}")
        assertTrue(reservation.calls.isEmpty(), "no signing claim is taken for a deferral")
    }

    @Test
    fun aSessionWithoutAUsageTokenReservesNothingForADeferral() = runTest {
        val reservation = RecordingReservation()

        reserveForDeferral(null, "session-1", listOf(key("a")), reservation).getOrElse { error(it) }

        assertTrue(reservation.reserveOnlyCalls.isEmpty())
    }

    @Test
    fun aBoundDeferralWithoutAReservationBoundIsRefused() = runTest {
        assertTrue(reserveForDeferral(token, "session-1", listOf(key("a")), reservation = null).isErr)
    }

    @Test
    fun theStoredProofsGiveThePollTheIdentityOfTheFirstRequest() = runTest {
        val reservation = RecordingReservation()
        val firstKeys = listOf(key("a"))
        // The key as the deferred store hands it back.
        val storedKeys = listOf(Json.parseToJsonElement(firstKeys.single().toString()))

        val first = claimBeforeSigning(token, "session-1", firstKeys, reservation).getOrElse { error(it) }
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
    fun aBoundSessionIsRefusedWhenNoReservationIsBound() = runTest {
        val result = claimBeforeSigning(token, "session-1", listOf(key("a")), reservation = null)

        assertTrue(result.isErr, "a session bound to an invitation must never sign without a reservation")
        assertEquals(PRE_SIGNING_REFUSED_CODE, result.error.code)
        assertTrue(token !in result.error.message.defaultMessage)
    }

    @Test
    fun aSessionWithoutAnInvitationIsNotAffectedByAMissingReservation() = runTest {
        val unbound = RecordingReservation()

        assertEquals(null, claimBeforeSigning(null, "session-1", listOf(key("a")), reservation = null).getOrElse { error(it) })
        assertNull(claimBeforeSigning(null, "session-1", listOf(key("a")), unbound).getOrElse { error(it) })
        assertTrue(unbound.calls.isEmpty(), "no invitation, nothing to reserve")
    }

    @Test
    fun aRetryBySameSessionAndHolderKeyReservesTheSameIdentity() = runTest {
        val reservation = RecordingReservation()

        val first = claimBeforeSigning(token, "session-1", listOf(key("a")), reservation).getOrElse { error(it) }
        val retry = claimBeforeSigning(token, "session-1", listOf(key("a")), reservation).getOrElse { error(it) }

        assertEquals(first, retry)
        assertEquals(2, reservation.calls.size)
        assertEquals(reservation.calls[0], reservation.calls[1], "the reservation sees one idempotent identity")
        assertEquals(token, reservation.calls[0].first)
    }

    @Test
    fun aRetryBySameSessionWithADifferentHolderKeyReservesAnotherIdentity() = runTest {
        val reservation = RecordingReservation()

        val first = claimBeforeSigning(token, "session-1", listOf(key("a")), reservation).getOrElse { error(it) }
        val other = claimBeforeSigning(token, "session-1", listOf(key("b")), reservation).getOrElse { error(it) }

        assertNotEquals(first, other, "a second key is a second reservation, which a single-use invitation refuses")
    }

    @Test
    fun aSessionWithoutProofsReservesBySessionAlone() = runTest {
        val reservation = RecordingReservation()

        val id = claimBeforeSigning(token, "session-1", emptyList(), reservation).getOrElse { error(it) }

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
