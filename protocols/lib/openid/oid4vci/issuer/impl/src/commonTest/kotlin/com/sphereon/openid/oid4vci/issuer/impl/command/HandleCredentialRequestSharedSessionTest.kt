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

import com.sphereon.openid.oid4vci.issuer.store.IssuanceSessionStatus
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * One issuance session shared by two signed-in users, as the cached invitation offer gives: the session is the same for
 * both, so what the second user is issued must not carry anything the first user presented.
 */
class HandleCredentialRequestSharedSessionTest {
    private val subjectA = "subject-a"
    private val subjectB = "subject-b"

    @Test
    fun theSecondSubjectIsIssuedAfterTheFirstIsRefusedAndCarriesNothingOfTheFirst() = runTest {
        val hook = ScriptedLifecycleHook()
        val harness = HandleCredentialRequestHarness(lifecycleHook = hook)
        harness.reservation.refusedSubject = subjectA
        harness.start()

        harness.tokenSubject = subjectA
        val refused = harness.request("holder-key-a")
        assertTrue(hook.phaseArgs.isEmpty(), "no phase is recorded for the refused subject")
        val phasesOfFirstRequest = hook.phaseArgs.size
        harness.tokenSubject = subjectB
        val issued = harness.request("holder-key-b")

        assertTrue(refused.isErr)
        assertEquals(PRE_SIGNING_REFUSED_CODE, refused.error.code)
        assertTrue(issued.isOk, "the recipient is issued after the other user was refused: ${issued.errorOrNull()?.code}")
        assertEquals(1, harness.handler.issueCalls, "only the second subject's credential is signed")

        assertEquals(listOf(subjectA, subjectB), harness.reservation.admitPrincipals.map { principal -> principal.subject })
        assertEquals(listOf(subjectB), harness.reservation.claimPrincipals.map { principal -> principal?.subject }, "the refused subject never reaches the claim")
        assertTrue(harness.sessions.updated.any { it.status == IssuanceSessionStatus.CREDENTIAL_ISSUED })

        val context = harness.handler.contexts.single()
        assertEquals(subjectB, context.subject)
        assertTrue(subjectA !in context.toString(), "the signing context carries nothing of the first subject")
        assertFalse("holder-key-a" in context.toString())
        val phasesOfSecondRequest = hook.phaseArgs.drop(phasesOfFirstRequest)
        assertTrue(phasesOfSecondRequest.isNotEmpty())
        phasesOfSecondRequest.forEach { args ->
            assertTrue(subjectA !in args.toString(), "phase ${args.phase} carries nothing of the first subject")
            assertFalse("holder-key-a" in args.toString(), "phase ${args.phase} carries nothing of the first holder key")
        }
        assertTrue(harness.reservation.releaseCalls.isEmpty(), "the refused request held no claim to give back")
    }

    @Test
    fun aRefusedSubjectLeavesNothingInTheSharedPipelineSessionAndTheNextSubjectIsIssued() = runTest {
        val hook = AccumulatingLifecycleHook()
        val harness = HandleCredentialRequestHarness(lifecycleHook = hook)
        harness.reservation.refusedSubject = subjectA
        harness.start()

        harness.tokenSubject = subjectA
        val refused = harness.request("holder-key-a")

        assertTrue(refused.isErr)
        assertEquals(PRE_SIGNING_REFUSED_CODE, refused.error.code)
        assertTrue(hook.bag.isEmpty(), "no phase is recorded for the refused subject: ${hook.bag}")
        assertEquals(0, hook.completenessReads, "completeness is not evaluated for the refused subject")
        assertEquals(0, harness.handler.issueCalls)

        harness.tokenSubject = subjectB
        val issued = harness.request("holder-key-b")

        assertTrue(issued.isOk, "the recipient is issued: ${issued.errorOrNull()?.code}")
        assertTrue(hook.bag.isNotEmpty())
        hook.bag.forEach { rendered ->
            assertFalse(subjectA in rendered, "the shared bag carries nothing of the refused subject")
            assertFalse("holder-key-a" in rendered, "the shared bag carries nothing of the refused holder key")
        }
        assertEquals(listOf(subjectA, subjectB), harness.reservation.admitPrincipals.map { principal -> principal.subject })
    }

    @Test
    fun theAdmissionRunsBeforeTheFirstPhaseIsRecorded() = runTest {
        val hook = ScriptedLifecycleHook()
        val harness = HandleCredentialRequestHarness(lifecycleHook = hook)
        val phasesAtAdmission = mutableListOf<Int>()
        harness.reservation.onAdmit = { phasesAtAdmission += hook.phaseArgs.size }
        harness.start()

        val issued = harness.request("holder-key-a")

        assertTrue(issued.isOk, "${issued.errorOrNull()?.code}")
        assertEquals(listOf(0), phasesAtAdmission, "the admission is asked once, before any phase is recorded")
        assertTrue(hook.phaseArgs.isNotEmpty())
    }

    @Test
    fun aSessionWithoutABoundUsageTokenAsksNoAdmission() = runTest {
        val harness = HandleCredentialRequestHarness(bound = false)
        harness.start()

        val issued = harness.request("holder-key-a")

        assertTrue(issued.isOk, "${issued.errorOrNull()?.code}")
        assertTrue(harness.reservation.admitPrincipals.isEmpty())
    }
}
