/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.openid.oid4vci.holder.impl

import com.sphereon.ktor.http.client.provider.withCounterpartyEgress
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.di.session.SessionScope
import com.sphereon.openid.oid4vci.holder.ExchangeAuthorizationCodeArgs
import com.sphereon.openid.oid4vci.holder.ExchangeAuthorizationCodeCommand
import com.sphereon.openid.oid4vci.holder.TokenResponseWithContext
import com.sphereon.oauth2.client.command.ExchangeTokenArgs
import com.sphereon.oauth2.client.command.ExchangeTokenCommand
import com.sphereon.oauth2.common.command.ApplyClientAuthenticationArgs
import com.sphereon.oauth2.common.command.ApplyClientAuthenticationCommand
import com.sphereon.oauth2.common.model.ClientAuthenticationConfig
import com.sphereon.oauth2.common.model.TokenRequest
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding

import dev.zacsweers.metro.ExposeImplBinding
/**
 * Exchanges an authorization code for tokens at the OAuth 2.0 token endpoint.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<ExchangeAuthorizationCodeCommand>())
@ExposeImplBinding
class ExchangeAuthorizationCodeCommandImpl(
    execution: SessionExecution,
    private val applyClientAuthenticationCommand: ApplyClientAuthenticationCommand,
    private val exchangeTokenCommand: ExchangeTokenCommand,
) : TypedServiceCommandAdapter<ExchangeAuthorizationCodeArgs, TokenResponseWithContext, IdkError>(
        commandId = ExchangeAuthorizationCodeCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<ExchangeAuthorizationCodeArgs>(),
        outputTypeToken = typeToken<TokenResponseWithContext>(),
    ),
    ExchangeAuthorizationCodeCommand {
    override val commandId: String get() = ExchangeAuthorizationCodeCommand.COMMAND_ID

    override suspend fun supports(args: Any): Boolean = args is ExchangeAuthorizationCodeArgs

    // Everything a holder command fetches runs under the counterparty egress rule, also in the components shared with servers.
    override suspend fun doExecute(
        args: ExchangeAuthorizationCodeArgs,
        applyDuring: (ExchangeAuthorizationCodeArgs) -> ExchangeAuthorizationCodeArgs,
    ): IdkResult<TokenResponseWithContext, IdkError> = withCounterpartyEgress { executeUnderEgressRule(args, applyDuring) }

    private suspend fun executeUnderEgressRule(
        args: ExchangeAuthorizationCodeArgs,
        applyDuring: (ExchangeAuthorizationCodeArgs) -> ExchangeAuthorizationCodeArgs,
    ): IdkResult<TokenResponseWithContext, IdkError> {
        val applied = applyDuring(args)

        log.debug("Exchanging authorization code at: ${applied.tokenEndpoint}")

        // RFC 6749 section 4.1.3: a client that does not authenticate sends its client_id. With neither a configured
        // authentication nor a client attestation (which names the client itself), the request is a public client's.
        val configuredAuthentication =
            applied.clientAuthentication
                ?: applied.clientId
                    ?.takeIf { it.isNotBlank() && applied.clientAttestationJwt == null }
                    ?.let { ClientAuthenticationConfig.None(it) }
        val clientAuthentication =
            configuredAuthentication?.let {
                applyClientAuthenticationCommand
                    .execute(ApplyClientAuthenticationArgs(config = it, tokenEndpoint = applied.tokenEndpoint))
                    .getOrElse { error -> return Err(error) }
            }
        val authBody = clientAuthentication?.bodyParameters.orEmpty()

        val tokenResponse =
            exchangeTokenCommand
                .execute(
                    ExchangeTokenArgs(
                        tokenEndpoint = applied.tokenEndpoint,
                        request =
                            TokenRequest(
                                grantType = AUTHORIZATION_CODE_GRANT_TYPE,
                                code = applied.code,
                                codeVerifier = applied.codeVerifier,
                                redirectUri = applied.redirectUri,
                                clientId = authBody["client_id"] ?: applied.clientId,
                                clientSecret = authBody["client_secret"],
                                clientAssertionType = authBody["client_assertion_type"],
                                clientAssertion = authBody["client_assertion"],
                                dpop = applied.dpopProofJwt,
                                additionalParameters = additionalAuthParameters(authBody),
                                additionalHeaders =
                                    buildMap {
                                        applied.clientAttestationJwt?.let { put("OAuth-Client-Attestation", it) }
                                        applied.clientAttestationPopJwt?.let { put("OAuth-Client-Attestation-PoP", it) }
                                        clientAuthentication?.headers?.forEach { (key, value) -> put(key, value) }
                                    },
                                tokenEndpointAuthMethod = configuredAuthentication?.tokenEndpointAuthMethod(),
                            ),
                    ),
                )
                .getOrElse { return Err(it) }

        log.debug("Successfully obtained access token from: ${applied.tokenEndpoint}")
        return Ok(tokenResponseWithContext(tokenResponse))
    }

    companion object {
        const val AUTHORIZATION_CODE_GRANT_TYPE = "authorization_code"
    }
}
