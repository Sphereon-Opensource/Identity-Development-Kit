/* © 2026 Sphereon International B.V. */
package com.sphereon.oauth2.server.authorization.command

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import kotlinx.serialization.json.JsonObject

/**
 * Internal trusted adapter to the verifier, scoped by the authenticated tenant and hosted authorization server. The
 * verifier, query and challenge endpoint come from the tenant's configuration and the server itself, never from the
 * wallet.
 */
interface IaeInitialChallengeVerifier {
    suspend fun create(
        authorizationServerId: String,
        credentialConfigurationId: String,
        verifierId: String,
        queryId: String,
        challengeEndpoint: String,
        operationId: String,
        nonce: String,
    ): IdkResult<IaeCreatedVerifierChallenge, IdkError>
}

/** Result of the trusted verifier command, carrying a signed request and immutable binding. */
data class IaeCreatedVerifierChallenge(
    val verifierId: String,
    val verifierSessionId: String,
    val queryId: String,
    val queryVersion: Int,
    val nonce: String,
    val challengeEndpoint: String,
    val request: JsonObject,
)
