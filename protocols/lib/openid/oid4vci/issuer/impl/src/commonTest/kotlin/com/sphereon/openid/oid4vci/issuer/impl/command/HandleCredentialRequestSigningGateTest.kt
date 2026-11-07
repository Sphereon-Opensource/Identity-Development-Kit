/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.openid.oid4vci.issuer.impl.command

import com.sphereon.core.api.Err
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vci.issuer.format.CredentialEnvelope
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciCompletenessLifecycleResult
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuancePhase
import com.sphereon.openid.oid4vci.issuer.store.IssuanceSessionStatus
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Drives the whole credential request through the real command, with only its collaborators faked. */
class HandleCredentialRequestSigningGateTest {
    @Test
    fun aRefusedReservationNeverReachesTheSigner() = runTest {
        val harness = HandleCredentialRequestHarness().also { it.reservation.refuseEverything = true }
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isErr)
        assertEquals(PRE_SIGNING_REFUSED_CODE, result.error.code)
        assertEquals(0, harness.handler.issueCalls, "nothing may be signed")
        assertFalse(harness.boundToken in result.error.toString(), "the refusal must not echo the invitation token")
    }

    @Test
    fun twoProofsOnAnInvitationBoundSessionAreRefusedBeforeAnythingIsReservedOrSigned() = runTest {
        val harness = HandleCredentialRequestHarness()
        harness.start()

        val result = harness.request("holder-a", "holder-b")

        assertTrue(result.isErr)
        assertEquals(0, harness.handler.issueCalls)
        assertTrue(harness.reservation.reserveCalls.isEmpty(), "a refused request spends no reservation")
    }

    @Test
    fun alreadyIssuedInvitationBoundSessionIsRefused() = runTest {
        val harness = HandleCredentialRequestHarness(sessionStatus = IssuanceSessionStatus.CREDENTIAL_ISSUED)
        harness.reservation.refuseEverything = true // the invitation reports its one issuance as done
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isErr)
        assertEquals(0, harness.handler.issueCalls)
        assertEquals(1, harness.reservation.reserveCalls.size, "the request asked for the reservation and was refused")
    }

    @Test
    fun aHandlerErrorGivesTheClaimBackAndTheRetryIssuesTheCredential() = runTest {
        val harness = HandleCredentialRequestHarness()
        harness.handler.answers =
            listOf(
                { Err(IdkError.INVALID_STATE(message = "signer unavailable")) },
                { com.sphereon.core.api.Ok(CredentialEnvelope(credential = JsonPrimitive("signed"), format = "dc+sd-jwt")) },
            )
        harness.start()

        val first = harness.request("holder-a")
        val retry = harness.request("holder-a")

        assertTrue(first.isErr)
        assertEquals(1, harness.reservation.releaseCalls.size, "the claim of the failed attempt is given back")
        assertTrue(retry.isOk, "the retry may sign: ${retry.errorOrNull()?.code}")
        assertEquals(2, harness.handler.issueCalls)
        assertEquals(1, harness.reservation.releaseCalls.size, "a delivered credential keeps its claim")
    }

    @Test
    fun aFailureAfterTheSessionIsMarkedIssuedDoesNotGiveTheClaimBack() = runTest {
        val hook = ScriptedLifecycleHook(failPhase = Oid4vciIssuancePhase.POST_ISSUANCE)
        val harness = HandleCredentialRequestHarness(lifecycleHook = hook)
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isErr, "the post-issuance phase failed")
        assertEquals(1, harness.handler.issueCalls)
        assertTrue(harness.sessions.updated.any { it.status == IssuanceSessionStatus.CREDENTIAL_ISSUED })
        assertTrue(harness.reservation.releaseCalls.isEmpty(), "a credential exists, so the claim stays spent")
    }

    @Test
    fun aCompletenessDeferralOnABoundSessionIsRefusedAndWritesNothing() = runTest {
        val hook = ScriptedLifecycleHook(completeness = Oid4vciCompletenessLifecycleResult(shouldDefer = true))
        val harness = HandleCredentialRequestHarness(lifecycleHook = hook)
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isErr)
        assertEquals(0, harness.handler.issueCalls)
        assertTrue(harness.reservation.reserveCalls.isEmpty())
        assertTrue(harness.deferred.created.isEmpty(), "no pending deferred entry")
        assertTrue(harness.sessions.updated.none { it.status == IssuanceSessionStatus.DEFERRED }, "the session is not marked deferred")
    }

    @Test
    fun aDeferredAnswerFromTheSignerOnABoundSessionIsRefusedAndWritesNothing() = runTest {
        val harness = HandleCredentialRequestHarness()
        harness.handler.answers = listOf({ com.sphereon.core.api.Ok(CredentialEnvelope(credential = JsonPrimitive(""), format = "dc+sd-jwt", deferred = true)) })
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isErr)
        assertTrue(harness.deferred.created.isEmpty(), "no pending deferred entry")
        assertTrue(harness.sessions.updated.none { it.status == IssuanceSessionStatus.DEFERRED })
        assertEquals(1, harness.reservation.releaseCalls.size, "nothing was delivered, so the claim is given back")
    }
}
