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

    private class RecordingReservation(private val answer: () -> IdkResult<Unit, IdkError> = { Ok(Unit) }) : PreSigningReservation {
        val calls = mutableListOf<Pair<String, String>>()
        override suspend fun reserve(boundUsageToken: String, sessionId: String): IdkResult<Unit, IdkError> {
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

        val result = reserveBeforeSigning(token, "session-1", listOf(key("a")), reservation)

        assertTrue(result.isErr)
        assertEquals(1, reservation.calls.size)
        val rendered = "${result.error.code} ${result.error.message.defaultMessage}"
        assertTrue(token !in rendered, "the refusal must not echo the token: $rendered")
        assertEquals(PRE_SIGNING_REFUSED_CODE, result.error.code)
    }

    @Test
    fun aDeferralForABoundSessionIsRefusedWithAReasonCodeAndNoTokenOrSession() {
        val refusal = deferralRefusal()

        assertEquals(com.sphereon.openid.oid4vci.common.model.Oid4vciErrors.INVALID_CREDENTIAL_REQUEST, refusal.code)
        assertTrue(token !in refusal.message.defaultMessage)
    }

    @Test
    fun aBoundSessionIsRefusedWhenNoReservationIsBound() = runTest {
        val result = reserveBeforeSigning(token, "session-1", listOf(key("a")), reservation = null)

        assertTrue(result.isErr, "a session bound to an invitation must never sign without a reservation")
        assertEquals(PRE_SIGNING_REFUSED_CODE, result.error.code)
        assertTrue(token !in result.error.message.defaultMessage)
    }

    @Test
    fun aSessionWithoutAnInvitationIsNotAffectedByAMissingReservation() = runTest {
        val unbound = RecordingReservation()

        assertEquals(null, reserveBeforeSigning(null, "session-1", listOf(key("a")), reservation = null).getOrElse { error(it) })
        assertNull(reserveBeforeSigning(null, "session-1", listOf(key("a")), unbound).getOrElse { error(it) })
        assertTrue(unbound.calls.isEmpty(), "no invitation, nothing to reserve")
    }

    @Test
    fun aRetryBySameSessionAndHolderKeyReservesTheSameIdentity() = runTest {
        val reservation = RecordingReservation()

        val first = reserveBeforeSigning(token, "session-1", listOf(key("a")), reservation).getOrElse { error(it) }
        val retry = reserveBeforeSigning(token, "session-1", listOf(key("a")), reservation).getOrElse { error(it) }

        assertEquals(first, retry)
        assertEquals(2, reservation.calls.size)
        assertEquals(reservation.calls[0], reservation.calls[1], "the invitation service sees one idempotent identity")
        assertEquals(token, reservation.calls[0].first)
    }

    @Test
    fun aRetryBySameSessionWithADifferentHolderKeyReservesAnotherIdentity() = runTest {
        val reservation = RecordingReservation()

        val first = reserveBeforeSigning(token, "session-1", listOf(key("a")), reservation).getOrElse { error(it) }
        val other = reserveBeforeSigning(token, "session-1", listOf(key("b")), reservation).getOrElse { error(it) }

        assertNotEquals(first, other, "a second key is a second reservation, which a single-use invitation refuses")
    }

    @Test
    fun aSessionWithoutProofsReservesBySessionAlone() = runTest {
        val reservation = RecordingReservation()

        val id = reserveBeforeSigning(token, "session-1", emptyList(), reservation).getOrElse { error(it) }

        assertEquals("session-1", id)
    }

    @Test
    fun proofsBeyondBatchSizeAreRefused() {
        assertTrue(proofCountRefusal(proofCount = 3, batchSize = 2, boundUsageToken = null) != null)
        assertNull(proofCountRefusal(proofCount = 2, batchSize = 2, boundUsageToken = null))
        assertNull(proofCountRefusal(proofCount = 4, batchSize = null, boundUsageToken = null), "an unbound session without advertised batching is unchanged")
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
