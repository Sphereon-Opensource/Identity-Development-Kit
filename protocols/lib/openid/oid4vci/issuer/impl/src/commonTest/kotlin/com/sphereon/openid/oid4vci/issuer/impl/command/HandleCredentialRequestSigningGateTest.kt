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
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationGrant
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationServerDeployment
import com.sphereon.openid.oid4vci.issuer.format.CredentialEnvelope
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciCompletenessLifecycleResult
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuancePhase
import com.sphereon.openid.oid4vci.issuer.store.IssuanceSessionStatus
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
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
    fun aReservationThatRefusesTheTokenSubjectIssuesNothingAndAnswersCredentialRequestDenied() = runTest {
        val harness = HandleCredentialRequestHarness().also { it.reservation.refusedSubject = "holder-subject" }
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isErr)
        assertEquals(PRE_SIGNING_REFUSED_CODE, result.error.code)
        assertEquals("credential_request_denied", result.error.code)
        assertEquals(0, harness.handler.issueCalls)
        assertTrue(harness.reservation.releaseCalls.isEmpty())
    }

    @Test
    fun thePrincipalCarriesTheSubjectTheAuthorizationServerAndTheSnapshotDeploymentAndGrant() = runTest {
        val harness = HandleCredentialRequestHarness()
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isOk, "${result.errorOrNull()?.code}")
        val principal = harness.reservation.claimPrincipals.single()
        assertEquals(harness.principal, principal)
        assertEquals("holder-subject", principal?.subject)
        assertEquals("https://as.example", principal?.authorizationServerIssuer)
        assertEquals(Oid4vciAuthorizationServerDeployment.HOSTED, principal?.authorizationServerDeployment)
        assertEquals(Oid4vciAuthorizationGrant.AUTHORIZATION_CODE, principal?.grant)
    }

    @Test
    fun aPreAuthorizedSessionStillIssuesAndItsPrincipalNamesThePreAuthorizedGrant() = runTest {
        val harness = HandleCredentialRequestHarness(preAuthorized = true)
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isOk, "${result.errorOrNull()?.code}")
        assertEquals(Oid4vciAuthorizationGrant.PRE_AUTHORIZED_CODE, harness.reservation.claimPrincipals.single()?.grant)
    }

    @Test
    fun theVerifiedEmailReachesAdmissionAndTheClaimAndTheRefusalNamesNoEmail() = runTest {
        val harness = HandleCredentialRequestHarness()
        harness.userinfoClaims = verifiedEmailClaims()
        harness.expectedIdentifiers = mapOf("email" to ADDRESS)
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isOk, "${result.errorOrNull()?.code}")
        assertEquals(ADDRESS, harness.reservation.claimPrincipals.single()?.identifiers?.get("email"))
        assertEquals(listOf(ADDRESS), harness.reservation.admitPrincipals.map { principal -> principal.identifiers["email"] })
        assertEquals(harness.principal, harness.reservation.claimPrincipals.single())
        assertFalse(ADDRESS in harness.principal.toString(), "a principal never prints the email")
        assertTrue("email" in harness.principal.toString(), "the identifier type is named")
    }

    @Test
    fun aRefusedRequestNamesNoEmail() = runTest {
        val harness = HandleCredentialRequestHarness().also { it.reservation.refusedSubject = "holder-subject" }
        harness.userinfoClaims = verifiedEmailClaims()
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isErr)
        assertFalse(ADDRESS in result.error.toString(), "the refusal must not echo the email")
    }

    @Test
    fun theVerifiedEmailReachesTheDeferralReservation() = runTest {
        val hook = ScriptedLifecycleHook(completeness = Oid4vciCompletenessLifecycleResult(shouldDefer = true))
        val harness = HandleCredentialRequestHarness(lifecycleHook = hook)
        harness.userinfoClaims = verifiedEmailClaims()
        harness.expectedIdentifiers = mapOf("email" to ADDRESS)
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isOk)
        assertEquals(listOf(ADDRESS), harness.reservation.reservePrincipals.map { principal -> principal.identifiers["email"] })
    }

    private fun verifiedEmailClaims() = mapOf("email" to JsonPrimitive(ADDRESS), "email_verified" to JsonPrimitive(true))

    @Test
    fun aDeferralReservationReceivesThePrincipal() = runTest {
        val hook = ScriptedLifecycleHook(completeness = Oid4vciCompletenessLifecycleResult(shouldDefer = true))
        val harness = HandleCredentialRequestHarness(lifecycleHook = hook)
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isOk)
        assertEquals(listOf(harness.principal), harness.reservation.reservePrincipals)
    }

    @Test
    fun twoProofsOnAnInvitationBoundSessionAreRefusedBeforeAnythingIsReservedOrSigned() = runTest {
        val harness = HandleCredentialRequestHarness()
        harness.start()

        val result = harness.request("holder-a", "holder-b")

        assertTrue(result.isErr)
        assertEquals(0, harness.handler.issueCalls)
        assertTrue(harness.reservation.claimCalls.isEmpty() && harness.reservation.reserveCalls.isEmpty(), "a refused request spends no reservation")
    }

    @Test
    fun alreadyIssuedInvitationBoundSessionIsRefused() = runTest {
        val harness = HandleCredentialRequestHarness(sessionStatus = IssuanceSessionStatus.CREDENTIAL_ISSUED)
        harness.reservation.refuseEverything = true // the invitation reports its one issuance as done
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isErr)
        assertEquals(0, harness.handler.issueCalls)
        assertEquals(1, harness.reservation.claimCalls.size, "the request asked for the claim and was refused")
    }

    @Test
    fun aHandlerErrorGivesTheClaimBackAndTheRetryIssuesTheCredential() = runTest {
        val harness = HandleCredentialRequestHarness()
        harness.handler.answers =
            listOf(
                { Err(IdkError.INVALID_STATE(message = "signer unavailable")) },
                { Ok(CredentialEnvelope(credential = JsonPrimitive("signed"), format = "dc+sd-jwt")) },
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
    fun aCompletenessDeferralOnABoundSessionReservesAndTakesNoClaim() = runTest {
        val hook = ScriptedLifecycleHook(completeness = Oid4vciCompletenessLifecycleResult(shouldDefer = true))
        val harness = HandleCredentialRequestHarness(lifecycleHook = hook)
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isOk, "the request is deferred: ${result.errorOrNull()?.code}")
        assertEquals(0, harness.handler.issueCalls)
        assertEquals(1, harness.reservation.reserveCalls.size, "the usage token is reserved when the issuer commits to deferring")
        assertTrue(harness.reservation.claimCalls.isEmpty(), "the signing claim is taken when the poll signs")
        assertTrue(harness.reservation.releaseCalls.isEmpty())
        assertEquals(1, harness.deferred.created.size)
        assertTrue(harness.sessions.updated.any { it.status == IssuanceSessionStatus.DEFERRED })
    }

    @Test
    fun aRefusedDeferralReservationWritesNoEntry() = runTest {
        val hook = ScriptedLifecycleHook(completeness = Oid4vciCompletenessLifecycleResult(shouldDefer = true))
        val harness = HandleCredentialRequestHarness(lifecycleHook = hook).also { it.reservation.refuseEverything = true }
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isErr)
        assertEquals(PRE_SIGNING_REFUSED_CODE, result.error.code)
        assertTrue(harness.deferred.created.isEmpty(), "no pending deferred entry")
        assertTrue(harness.sessions.updated.none { it.status == IssuanceSessionStatus.DEFERRED }, "the session is not marked deferred")
    }

    @Test
    fun aDeferralForARefusedSubjectWritesNoEntryAndLeavesTheSessionNotDeferred() = runTest {
        val hook = ScriptedLifecycleHook(completeness = Oid4vciCompletenessLifecycleResult(shouldDefer = true))
        val harness = HandleCredentialRequestHarness(lifecycleHook = hook).also { it.reservation.refusedSubject = "holder-subject" }
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isErr)
        assertEquals(PRE_SIGNING_REFUSED_CODE, result.error.code)
        assertTrue(harness.deferred.created.isEmpty(), "no pending deferred entry")
        assertTrue(harness.sessions.updated.none { session -> session.status == IssuanceSessionStatus.DEFERRED }, "the session is not marked deferred")
        assertTrue(harness.reservation.reserveCalls.isEmpty(), "nothing is reserved for the refused subject")
    }

    @Test
    fun aSecondWalletIsRefusedAtItsFirstRequestWhileTheFirstWaits() = runTest {
        val hook = ScriptedLifecycleHook(completeness = Oid4vciCompletenessLifecycleResult(shouldDefer = true))
        val harness = HandleCredentialRequestHarness(lifecycleHook = hook)
        harness.start()

        val first = harness.request("holder-a")
        val second = harness.request("holder-b")

        assertTrue(first.isOk)
        assertTrue(second.isErr, "one usage token is reserved to the first wallet")
        assertEquals(2, harness.reservation.reserveCalls.size)
        assertEquals(1, harness.deferred.created.size, "the second wallet gets no transaction")
    }

    @Test
    fun aHandlerDeferralOnABoundSessionGivesTheClaimBackAndKeepsTheReservation() = runTest {
        val harness = HandleCredentialRequestHarness()
        harness.handler.answers = deferredAnswer()
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isOk, "the request is deferred: ${result.errorOrNull()?.code}")
        assertEquals(1, harness.deferred.created.size)
        assertEquals(1, harness.reservation.claimCalls.size)
        assertEquals(1, harness.reservation.releaseCalls.size, "nothing was delivered, so the claim is given back for the poll")
        assertTrue(harness.sessions.updated.none { it.status == IssuanceSessionStatus.CREDENTIAL_ISSUED })
    }

    @Test
    fun aThrowingSignerGivesTheClaimBack() = runTest {
        val harness = HandleCredentialRequestHarness()
        harness.handler.answers = listOf({ throw IllegalStateException("signer crashed") })
        harness.start()

        runCatching { harness.request("holder-a") }

        assertEquals(1, harness.reservation.releaseCalls.size, "an exception must not leave the claim held")
    }

    @Test
    fun aCancelledRequestGivesTheClaimBackEvenWhenReleaseSuspends() = runTest {
        val harness = HandleCredentialRequestHarness()
        harness.reservation.yieldOnRelease = true
        val signing = CompletableDeferred<Unit>()
        harness.handler.onIssue = {
            signing.complete(Unit)
            awaitCancellation()
        }
        harness.start()

        val job = launch { harness.request("holder-a") }
        signing.await()
        job.cancelAndJoin()

        assertEquals(1, harness.reservation.releaseCalls.size, "the wallet disconnected mid-signing, so the claim is given back")
    }

    private fun HandleCredentialRequestHarness.storedHolderKeys(): List<String?> =
        deferred.created
            .single()
            .verifiedProofs
            .map { ((it.holderBindingKey as JsonObject)["x"] as JsonPrimitive).content }

    private fun deferredAnswer() =
        listOf({ Ok(CredentialEnvelope(credential = JsonPrimitive(""), format = "dc+sd-jwt", deferred = true)) })

    @Test
    fun aDeferredResponseStoresTheVerifiedProofsOnTheSinglePath() = runTest {
        val harness = HandleCredentialRequestHarness(bound = false)
        harness.handler.answers = deferredAnswer()
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isOk)
        assertEquals(listOf<String?>("holder-a"), harness.storedHolderKeys())
    }

    @Test
    fun aDeferredResponseStoresEveryVerifiedProofOnTheBatchPath() = runTest {
        val harness = HandleCredentialRequestHarness(bound = false)
        harness.handler.answers = deferredAnswer()
        harness.start()

        val result = harness.request("holder-a", "holder-b")

        assertTrue(result.isOk)
        assertEquals(listOf<String?>("holder-a", "holder-b"), harness.storedHolderKeys())
    }

    @Test
    fun aCompletenessDeferralStoresTheVerifiedProofs() = runTest {
        val hook = ScriptedLifecycleHook(completeness = Oid4vciCompletenessLifecycleResult(shouldDefer = true))
        val harness = HandleCredentialRequestHarness(lifecycleHook = hook, bound = false)
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isOk)
        assertEquals(listOf<String?>("holder-a"), harness.storedHolderKeys())
    }

    private companion object {
        const val ADDRESS = "invitee@example.org"
    }
}
