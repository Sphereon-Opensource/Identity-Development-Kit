/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.openid.oid4vci.issuer.store

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class FailReceivedCredentialTest {
    @Test
    fun anIssuedOrDeferredSessionFailsWithTheWalletReportedCause() = runTest {
        listOf(IssuanceSessionStatus.CREDENTIAL_ISSUED, IssuanceSessionStatus.DEFERRED).forEach { status ->
            val store = InMemoryStore(session("session-${status.name.lowercase()}", status))

            val failed = assertNotNull(store.failReceivedCredential("session-${status.name.lowercase()}").value, status.name)

            assertEquals(IssuanceSessionStatus.FAILED, failed.status)
            assertEquals(IssuanceFailureCause.WALLET_REPORTED_FAILURE, failed.failureCause)
            assertEquals(failed, store.get(failed.sessionId).value)
        }
    }

    @Test
    fun aSessionThatDidNotIssueOrAlreadyEndedKeepsItsStatus() = runTest {
        listOf(
            IssuanceSessionStatus.CREDENTIAL_REQUESTED,
            IssuanceSessionStatus.COMPLETED,
            IssuanceSessionStatus.EXPIRED,
            IssuanceSessionStatus.FAILED,
        ).forEach { status ->
            val original = session("session", status)
            val store = InMemoryStore(original)

            assertNull(store.failReceivedCredential("session").value, status.name)
            assertEquals(original, store.get("session").value)
        }
        assertNull(InMemoryStore().failReceivedCredential("missing").value)
    }

    @Test
    fun anIssuedOrDeferredSessionCompletesWhenTheWalletAcceptedTheCredential() = runTest {
        listOf(IssuanceSessionStatus.CREDENTIAL_ISSUED, IssuanceSessionStatus.DEFERRED).forEach { status ->
            val store = InMemoryStore(session("session", status))

            val completed = assertNotNull(store.completeReceivedCredential("session").value, status.name)

            assertEquals(IssuanceSessionStatus.COMPLETED, completed.status)
            assertNull(completed.failureCause)
        }
        listOf(IssuanceSessionStatus.CREDENTIAL_REQUESTED, IssuanceSessionStatus.FAILED, IssuanceSessionStatus.EXPIRED).forEach { status ->
            val original = session("session", status)
            val store = InMemoryStore(original)

            assertNull(store.completeReceivedCredential("session").value, status.name)
            assertEquals(original, store.get("session").value)
        }
    }

    private fun session(id: String, status: IssuanceSessionStatus) =
        IssuanceSession(
            sessionId = id,
            instanceId = "issuer-instance",
            issuerId = "issuer",
            credentialConfigurationIds = listOf("config"),
            issuerState = id,
            status = status,
            createdAt = 1,
            expiresAt = Long.MAX_VALUE,
        )

    private class InMemoryStore(vararg sessions: IssuanceSession) : CredentialIssuanceSessionStore {
        private val byId = sessions.associateBy { it.sessionId }.toMutableMap()

        override suspend fun create(session: IssuanceSession): IdkResult<IssuanceSession, IdkError> = Ok(session.also { byId[it.sessionId] = it })

        override suspend fun get(sessionId: String): IdkResult<IssuanceSession?, IdkError> = Ok(byId[sessionId])

        override suspend fun getByIssuerState(state: String): IdkResult<IssuanceSession?, IdkError> = Ok(byId.values.firstOrNull { it.issuerState == state })

        override suspend fun findByCredentialConfigurationId(configId: String): IdkResult<IssuanceSession?, IdkError> =
            Ok(byId.values.firstOrNull { configId in it.credentialConfigurationIds })

        override suspend fun update(session: IssuanceSession): IdkResult<IssuanceSession, IdkError> = Ok(session.also { byId[it.sessionId] = it })
    }
}
