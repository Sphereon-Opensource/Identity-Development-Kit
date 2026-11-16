package com.sphereon.openid.oid4vp.verifier.iae

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.ServiceCommand
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject

/**
 * The presentation request of an OID4VCI 1.1 Interactive Authorization challenge.
 *
 * Only the authorization server's in-process requester workload runs this command (see the shipped policy), with
 * values it resolved from the tenant's own configuration: the credential configuration names [verifierId] and
 * [queryId], and [challengeEndpoint] is the authorization server's own authorization challenge endpoint. The tenant
 * comes from the command session, never from these args.
 */
@Serializable
data class CreateIaeVerifierRequestArgs(
    val authorizationServerInstanceId: String,
    val credentialConfigurationId: String,
    val verifierId: String,
    val queryId: String,
    val challengeEndpoint: String,
    val operationId: String,
    val nonce: String,
)
@Serializable
data class CreatedIaeVerifierRequest(
    val verifierInstanceId: String,
    val sessionCorrelationId: String,
    val queryId: String,
    val queryVersion: Int,
    val nonce: String,
    val request: JsonObject,
    /** The authorization challenge endpoint the request is bound to (`expected_origins`, `ia:` audience). */
    val challengeEndpoint: String,
)
interface CreateIaeVerifierRequestCommand : ServiceCommand<CreateIaeVerifierRequestArgs, CreatedIaeVerifierRequest, IdkError> {
    override val commandId: String get() = COMMAND_ID
    companion object {
        const val COMMAND_ID = "oid4vp.iae.create"

        /**
         * The only principal this command runs for: the authorization server's in-process workload that creates the
         * presentation request from the tenant's Interactive Authorization configuration. Any other caller is refused
         * by the command itself, whatever the deployed policy admits.
         */
        const val REQUESTER_PRINCIPAL_ID = "interactive-authorization-requester"
    }
}
