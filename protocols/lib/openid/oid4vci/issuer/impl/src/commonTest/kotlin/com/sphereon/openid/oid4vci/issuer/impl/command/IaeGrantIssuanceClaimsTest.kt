/* © 2026 Sphereon International B.V. */
package com.sphereon.openid.oid4vci.issuer.impl.command

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vci.issuer.bridge.ValidatedTokenContext
import com.sphereon.openid.oid4vci.issuer.iae.IaeGrantIssuance
import com.sphereon.openid.oid4vci.issuer.iae.IaeGrantIssuanceOwner
import com.sphereon.openid.oid4vci.issuer.iae.IaeGrantIssuanceRequest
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
}
