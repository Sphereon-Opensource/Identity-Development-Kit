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

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vci.common.model.CredentialNotification
import com.sphereon.openid.oid4vci.common.model.CredentialNotificationEvent
import com.sphereon.openid.oid4vci.issuer.command.HandleNotificationArgs
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciCompletenessLifecycleArgs
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciCompletenessLifecycleResult
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuanceLifecycleHook
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuancePhase
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciLifecycleFieldKeys
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciPhaseLifecycleArgs
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciPhaseLifecycleResult
import com.sphereon.openid.oid4vci.issuer.store.IssuanceSessionStatus
import com.sphereon.openid.oid4vci.issuer.store.NotificationReceipt
import com.sphereon.openid.oid4vci.issuer.store.NotificationSessionIdentity
import com.sphereon.openid.oid4vci.issuer.store.NotificationStateStore
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The FAILED phase: recorded once for an issuance that ends without a credential, after the Wallet's answer was decided,
 * and never changing that answer.
 */
class IssuanceFailedPhaseTest {
    @Test
    fun aRefusedCredentialRequestRecordsTheFailedPhaseOnceWithTheFailure() = runTest {
        val hook = ScriptedLifecycleHook()
        val harness = HandleCredentialRequestHarness(lifecycleHook = hook).also { it.reservation.refuseEverything = true }
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isErr)
        assertEquals(PRE_SIGNING_REFUSED_CODE, result.error.code)
        val failed = hook.phaseArgs.filter { it.phase == Oid4vciIssuancePhase.FAILED }
        assertEquals(1, failed.size, "the failure is recorded once")
        assertEquals(Oid4vciIssuancePhase.FAILED, hook.phases.last(), "it is recorded after every other phase of the request")
        val failure = failed.single().fields.getValue(Oid4vciLifecycleFieldKeys.FAILURE).jsonObject
        assertEquals(JsonPrimitive("credential"), failure["endpoint"])
        assertEquals(JsonPrimitive(PRE_SIGNING_REFUSED_CODE), failure["error"])
        assertNull(failure["event"], "an absent member is left out")
        assertEquals(HandleCredentialRequestHarness.CORRELATION_ID, failed.single().correlationId)
        assertEquals(harness.sessionId, failed.single().protocolSessionId)
        assertEquals(HandleCredentialRequestHarness.CONFIG_ID, failed.single().credentialConfigurationId)
    }

    @Test
    fun aFailingFailedPhaseDoesNotChangeWhatTheWalletIsAnswered() = runTest {
        val reference = HandleCredentialRequestHarness(lifecycleHook = ScriptedLifecycleHook()).also { it.reservation.refuseEverything = true }
        reference.start()
        val expected = reference.request("holder-a")

        val hook = ScriptedLifecycleHook(failPhase = Oid4vciIssuancePhase.FAILED)
        val harness = HandleCredentialRequestHarness(lifecycleHook = hook).also { it.reservation.refuseEverything = true }
        harness.start()
        val result = harness.request("holder-a")

        assertTrue(result.isErr)
        assertEquals(expected.error.code, result.error.code)
        assertEquals(expected.error.message.defaultMessage, result.error.message.defaultMessage)
        assertEquals(1, hook.phases.count { it == Oid4vciIssuancePhase.FAILED }, "a failure of the FAILED phase is not reported again")
    }

    @Test
    fun aThrowingFailedPhaseDoesNotChangeWhatTheWalletIsAnswered() = runTest {
        val hook = ThrowingFailedPhaseHook()
        val harness = HandleCredentialRequestHarness(lifecycleHook = hook).also { it.reservation.refuseEverything = true }
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isErr)
        assertEquals(PRE_SIGNING_REFUSED_CODE, result.error.code)
        assertEquals(1, hook.failedCalls)
    }

    @Test
    fun aRequestRefusedForAnotherHolderRecordsNoFailedPhase() = runTest {
        val hook = ScriptedLifecycleHook()
        val harness = HandleCredentialRequestHarness(lifecycleHook = hook).also { it.reservation.refusedSubject = "holder-subject" }
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isErr)
        assertTrue(hook.phases.none { it == Oid4vciIssuancePhase.FAILED }, "a refusal of another holder does not end this issuance")
    }

    @Test
    fun anIssuedCredentialRecordsNoFailedPhase() = runTest {
        val hook = ScriptedLifecycleHook()
        val harness = HandleCredentialRequestHarness(lifecycleHook = hook)
        harness.start()

        val result = harness.request("holder-a")

        assertTrue(result.isOk, "${result.errorOrNull()?.code}")
        assertTrue(hook.phases.none { it == Oid4vciIssuancePhase.FAILED })
    }

    @Test
    fun aCredentialFailureNotificationRecordsTheReceiptAndThenTheFailedPhase() = runTest {
        val hook = ScriptedLifecycleHook(failPhase = Oid4vciIssuancePhase.FAILED)
        val harness = HandleCredentialRequestHarness(lifecycleHook = hook, sessionStatus = IssuanceSessionStatus.CREDENTIAL_ISSUED)
        harness.start()
        val notifications = ReceivingNotificationStore(harness.sessionId)
        val command = harness.notificationCommand(notifications)

        val first = command.execute(notification(CredentialNotificationEvent.CREDENTIAL_FAILURE, "signature did not verify"))
        val repeat = command.execute(notification(CredentialNotificationEvent.CREDENTIAL_FAILURE, "signature did not verify"))

        assertTrue(first.isOk, "a failing FAILED phase does not change the answer: ${first.errorOrNull()?.code}")
        assertTrue(repeat.isOk)
        assertEquals(listOf(Oid4vciIssuancePhase.NOTIFICATION_RECEIPT, Oid4vciIssuancePhase.FAILED), hook.phases, "a repeated notification records nothing")
        val failure = hook.phaseArgs.last().fields.getValue(Oid4vciLifecycleFieldKeys.FAILURE).jsonObject
        assertEquals(
            JsonObject(
                mapOf(
                    "endpoint" to JsonPrimitive("notification"),
                    "errorDescription" to JsonPrimitive("signature did not verify"),
                    "event" to JsonPrimitive("credential_failure"),
                ),
            ),
            failure,
        )
    }

    @Test
    fun aCredentialAcceptedNotificationRecordsNoFailedPhase() = runTest {
        val hook = ScriptedLifecycleHook()
        val harness = HandleCredentialRequestHarness(lifecycleHook = hook, sessionStatus = IssuanceSessionStatus.CREDENTIAL_ISSUED)
        harness.start()
        val command = harness.notificationCommand(ReceivingNotificationStore(harness.sessionId))

        val result = command.execute(notification(CredentialNotificationEvent.CREDENTIAL_ACCEPTED, null))

        assertTrue(result.isOk, "${result.errorOrNull()?.code}")
        assertEquals(listOf(Oid4vciIssuancePhase.NOTIFICATION_RECEIPT), hook.phases)
    }

    @Test
    fun aCredentialDeletedNotificationRecordsTheFailedPhase() = runTest {
        val hook = ScriptedLifecycleHook()
        val harness = HandleCredentialRequestHarness(lifecycleHook = hook, sessionStatus = IssuanceSessionStatus.CREDENTIAL_ISSUED)
        harness.start()
        val command = harness.notificationCommand(ReceivingNotificationStore(harness.sessionId))

        val result = command.execute(notification(CredentialNotificationEvent.CREDENTIAL_DELETED, null))

        assertTrue(result.isOk, "${result.errorOrNull()?.code}")
        assertEquals(listOf(Oid4vciIssuancePhase.NOTIFICATION_RECEIPT, Oid4vciIssuancePhase.FAILED), hook.phases)
        val failure = hook.phaseArgs.last().fields.getValue(Oid4vciLifecycleFieldKeys.FAILURE).jsonObject
        assertEquals(JsonPrimitive("credential_deleted"), failure["event"])
        assertNull(failure["errorDescription"])
    }

    private fun notification(event: CredentialNotificationEvent, description: String?) =
        HandleNotificationArgs(
            accessToken = "opaque-access-token",
            notification = CredentialNotification(notificationId = NOTIFICATION_ID, event = event, eventDescription = description),
        )

    /** Answers the notification of one session; only its first receipt is new. */
    private class ReceivingNotificationStore(
        private val protocolSessionId: String,
    ) : NotificationStateStore {
        private val received = mutableSetOf<String>()

        override suspend fun registerNotification(notificationId: String, protocolSessionId: String, instanceId: String, ttlSeconds: Long): IdkResult<Unit, IdkError> =
            Ok(Unit)

        override suspend fun getNotificationIdentity(notificationId: String): IdkResult<NotificationSessionIdentity?, IdkError> =
            Ok(NotificationSessionIdentity(protocolSessionId, INSTANCE_ID))

        override suspend fun recordNotification(notificationId: String, event: CredentialNotificationEvent): IdkResult<NotificationReceipt?, IdkError> =
            Ok(NotificationReceipt(protocolSessionId, INSTANCE_ID, firstReceipt = received.add(notificationId)))
    }

    /** A lifecycle whose FAILED phase throws instead of answering. */
    private class ThrowingFailedPhaseHook : Oid4vciIssuanceLifecycleHook {
        var failedCalls = 0

        override suspend fun evaluateCompleteness(args: Oid4vciCompletenessLifecycleArgs): IdkResult<Oid4vciCompletenessLifecycleResult, IdkError> =
            Ok(Oid4vciCompletenessLifecycleResult())

        override suspend fun recordPhase(args: Oid4vciPhaseLifecycleArgs): IdkResult<Oid4vciPhaseLifecycleResult, IdkError> {
            if (args.phase == Oid4vciIssuancePhase.FAILED) {
                failedCalls++
                error("the FAILED phase broke")
            }
            return Ok(Oid4vciPhaseLifecycleResult())
        }
    }

    private companion object {
        const val NOTIFICATION_ID = "notification-1"
        const val INSTANCE_ID = "00000000-0000-4000-8000-000000000001"
    }
}
