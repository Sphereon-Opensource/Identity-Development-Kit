/* © 2026 Sphereon International B.V. */
package com.sphereon.openid.oid4vci.issuer.impl.command

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vci.issuer.bridge.ValidatedTokenContext
import com.sphereon.openid.oid4vci.issuer.iae.IaeGrantIssuance
import com.sphereon.openid.oid4vci.issuer.iae.IaeGrantIssuanceOwner
import com.sphereon.openid.oid4vci.issuer.iae.IaeGrantIssuanceRequest
import com.sphereon.openid.oid4vci.issuer.store.CredentialIssuanceSessionStore
import com.sphereon.openid.oid4vci.issuer.store.IssuanceSession
import com.sphereon.openid.oid4vci.issuer.store.IssuanceSessionStatus
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class IaeGrantIssuanceClaimsTest {
    private class RecordingOwner : IaeGrantIssuanceOwner {
        val requests = mutableListOf<IaeGrantIssuanceRequest>()

        override suspend fun governs(tenantId: String, issuerInstanceId: String, credentialConfigurationId: String): IdkResult<Boolean, IdkError> = Ok(true)

        override suspend fun resolveOrCreate(request: IaeGrantIssuanceRequest): IdkResult<IaeGrantIssuance, IdkError> {
            requests += request
            return Ok(IaeGrantIssuance(mapOf("amount" to JsonPrimitive(50), "redemptionId" to JsonPrimitive("r-1"))))
        }
    }

    private fun token(grant: String? = "session_grant-0123456789", digest: String? = "d".repeat(43), configs: List<String> = listOf("gift")) =
        ValidatedTokenContext(
            subject = "holder",
            clientId = "wallet",
            scope = null,
            credentialConfigurationIds = configs,
            interactiveAuthorizationGrantId = grant,
            interactiveAuthorizationCredentialDigest = digest,
        )

    @Test
    fun anInteractiveAuthorizationTokenGetsTheOwnersClaimsForItsGrant() =
        runTest {
            val owner = RecordingOwner()
            val claims = iaeGrantClaims(owner, "tenant", "issuer", "gift", token(), emptyMap()).value
            assertEquals(JsonPrimitive(50), claims["amount"])
            val request = owner.requests.single()
            assertEquals("session_grant-0123456789", request.grantId)
            assertEquals("d".repeat(43), request.credentialDigest)
            assertEquals("issuer", request.issuerInstanceId)
        }

    @Test
    fun aTokenWithoutAGrantOrForAnotherConfigurationIsRefusedBeforeTheOwnerIsAsked() =
        runTest {
            val owner = RecordingOwner()
            assertTrue(iaeGrantClaims(owner, "tenant", "issuer", "gift", token(grant = null), emptyMap()).isErr)
            assertTrue(iaeGrantClaims(owner, "tenant", "issuer", "gift", token(digest = null), emptyMap()).isErr)
            assertTrue(iaeGrantClaims(owner, "tenant", "issuer", "gift", token(configs = listOf("gift", "other")), emptyMap()).isErr)
            assertTrue(iaeGrantClaims(owner, "tenant", null, "gift", token(), emptyMap()).isErr)
            assertTrue(owner.requests.isEmpty())
        }

    @Test
    fun anotherSourceCannotSupplyAClaimTheOwnerOwns() =
        runTest {
            val injected = mapOf("amount" to JsonPrimitive(5000))
            assertTrue(iaeGrantClaims(RecordingOwner(), "tenant", "issuer", "gift", token(), injected).isErr)
        }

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

    private fun offerSession(status: IssuanceSessionStatus) =
        IssuanceSession(
            sessionId = "offer-session",
            instanceId = "issuer",
            issuerId = "issuer",
            credentialConfigurationIds = listOf("gift"),
            issuerState = "offer-state",
            status = status,
            createdAt = 0,
            expiresAt = Long.MAX_VALUE,
        )

    private val limitReached =
        IdkError.fromString(message = "The presented credential already completed the allowed number of grants", code = "iae_grant_limit_reached", category = ErrorCategory.FORBIDDEN)

    @Test
    fun aFinalOwnerRefusalStoresTheOfferSessionAsFailed() =
        runTest {
            val store = MapSessionStore(offerSession(IssuanceSessionStatus.CREDENTIAL_REQUESTED))
            failRefusedIaeIssuance(store, "offer-session", limitReached)
            assertEquals(IssuanceSessionStatus.FAILED, store.sessions.getValue("offer-session").status)
        }

    @Test
    fun anotherErrorOrAFinalSessionLeavesTheStatusAlone() =
        runTest {
            val requested = MapSessionStore(offerSession(IssuanceSessionStatus.CREDENTIAL_REQUESTED))
            failRefusedIaeIssuance(requested, "offer-session", IdkError.fromString(message = "storage down", code = "iae_grant_storage_failure"))
            assertEquals(IssuanceSessionStatus.CREDENTIAL_REQUESTED, requested.sessions.getValue("offer-session").status)

            for (final in listOf(IssuanceSessionStatus.CREDENTIAL_ISSUED, IssuanceSessionStatus.DEFERRED, IssuanceSessionStatus.EXPIRED, IssuanceSessionStatus.FAILED)) {
                val store = MapSessionStore(offerSession(final))
                failRefusedIaeIssuance(store, "offer-session", limitReached)
                assertEquals(final, store.sessions.getValue("offer-session").status)
                assertEquals(0, store.updates)
            }

            // A wallet-initiated request has no offer session to fail.
            val none = MapSessionStore()
            failRefusedIaeIssuance(none, null, limitReached)
            assertEquals(0, none.updates)
        }
}
