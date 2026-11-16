/*
 * © 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0.
 */
package com.sphereon.oauth2.server.authorization.impl.command.iae

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.session.AppCommandInvoker
import com.sphereon.core.defaults.context.DefaultTenantInputString
import com.sphereon.di.context.ClassifiedPrincipalInput
import com.sphereon.di.context.PrincipalInputString
import com.sphereon.di.context.PrincipalType
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.server.authorization.command.IaeCreatedVerifierChallenge
import com.sphereon.oauth2.server.authorization.command.IaeInitialChallengeVerifier
import com.sphereon.openid.oid4vp.verifier.iae.CreateIaeVerifierRequestArgs
import com.sphereon.openid.oid4vp.verifier.iae.CreateIaeVerifierRequestCommand
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding

/**
 * The workload identity under which the authorization server asks its verifier for the Interactive Authorization
 * presentation request.
 *
 * The challenge endpoint runs in the wallet's session, which may be anonymous: the wallet is authenticated by the
 * challenge protocol itself (client, PKCE, `auth_session`) and, once the presentation verifies, the authorization code
 * is what admits issuance. Which verifier, query and credential configuration belong together is the tenant's own
 * Interactive Authorization configuration, so creating that request is the authorization server's decision, never the
 * wallet's, and it must not be authorized as the wallet.
 */
object InteractiveAuthorizationRequester {
    const val PRINCIPAL_ID: String = CreateIaeVerifierRequestCommand.REQUESTER_PRINCIPAL_ID

    /** Correlation prefix of an elevated run. */
    const val CORRELATION_PREFIX: String = "interactive-authorization-requester:"
}

/** The requester principal, classified as a workload so policy never treats it as a human or anonymous caller. */
internal object InteractiveAuthorizationRequesterPrincipalInput : PrincipalInputString, ClassifiedPrincipalInput {
    override val principal: String = InteractiveAuthorizationRequester.PRINCIPAL_ID
    override val principalType: PrincipalType = PrincipalType.WORKLOAD
}

/**
 * The authorization server's bridge to its verifier for the initial Interactive Authorization request.
 *
 * It runs exactly the verifier's Interactive Authorization request command as the in-process workload
 * [InteractiveAuthorizationRequester.PRINCIPAL_ID], bound to the tenant of the calling session (the request's tenant),
 * never to anything in the arguments. The workload session is opened in this process without a token, so policy sees
 * `principal_origin=in_process`. The verifier runs in the same process, or in its own service when routing sends the
 * command there; that service then sees this service's workload token and admits it as the requester. The follow-up
 * verifies the presentation against the verifier session this request creates. Without the verifier's command the
 * bridge refuses the request.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<IaeInitialChallengeVerifier>())
@ContributesBinding(SessionScope::class, binding = binding<IaeInitialChallengeVerifier?>())
class VerifierIaeInitialChallengeVerifier(
    private val execution: SessionExecution,
    private val invoker: AppCommandInvoker,
    private val createRequest: CreateIaeVerifierRequestCommand? = null,
) : IaeInitialChallengeVerifier {
    override suspend fun create(
        authorizationServerId: String,
        credentialConfigurationId: String,
        verifierId: String,
        queryId: String,
        challengeEndpoint: String,
        operationId: String,
        nonce: String,
    ): IdkResult<IaeCreatedVerifierChallenge, IdkError> {
        // The verifier's command runs in this process, or in the verifier service when routing sends it there.
        val command =
            createRequest
                ?: (invoker.resolve(CreateIaeVerifierRequestCommand.COMMAND_ID) as? CreateIaeVerifierRequestCommand)
                ?: return Err(IdkError.INVALID_STATE(message = "IA verifier is not available in this service"))
        val tenantId = execution.tenantId.takeUnless(String::isBlank)
            ?: return Err(IdkError.INVALID_STATE(message = "IA requires a resolved tenant"))
        val created =
            invoker
                .execute(
                    tenantInput = DefaultTenantInputString(tenantId),
                    principalInput = InteractiveAuthorizationRequesterPrincipalInput,
                    command = command,
                    input =
                        CreateIaeVerifierRequestArgs(
                            authorizationServerInstanceId = authorizationServerId,
                            credentialConfigurationId = credentialConfigurationId,
                            verifierId = verifierId,
                            queryId = queryId,
                            challengeEndpoint = challengeEndpoint,
                            operationId = operationId,
                            nonce = nonce,
                        ),
                    correlationId = InteractiveAuthorizationRequester.CORRELATION_PREFIX + execution.sessionContext.correlationId,
                ).getOrElse { return Err(it) }
        return Ok(
            IaeCreatedVerifierChallenge(
                verifierId = created.verifierInstanceId,
                verifierSessionId = created.sessionCorrelationId,
                queryId = created.queryId,
                queryVersion = created.queryVersion,
                nonce = created.nonce,
                challengeEndpoint = created.challengeEndpoint,
                request = created.request,
            ),
        )
    }
}
