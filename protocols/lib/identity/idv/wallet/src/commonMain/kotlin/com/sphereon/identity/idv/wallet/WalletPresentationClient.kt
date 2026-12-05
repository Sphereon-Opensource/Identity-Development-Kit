/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.sphereon.identity.idv.wallet

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.encodeUrlComponent
import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.core.api.http.command.HttpEndpointCommand
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.session.AppCommandInvoker
import com.sphereon.core.defaults.context.DefaultTenantInputString
import com.sphereon.di.context.ClassifiedPrincipalInput
import com.sphereon.di.context.PrincipalInputString
import com.sphereon.di.context.PrincipalType
import com.sphereon.di.session.SessionScope
import com.sphereon.openid.oid4vp.universal.CreateAuthRequestServiceCommand
import com.sphereon.openid.oid4vp.universal.CreateAuthorizationRequestInput
import com.sphereon.openid.oid4vp.universal.CreateAuthorizationRequestOutput
import com.sphereon.openid.oid4vp.universal.GetAuthRequestStatusInput
import com.sphereon.openid.oid4vp.universal.GetAuthRequestStatusServiceCommand
import com.sphereon.openid.oid4vp.universal.GetAuthorizationRequestStatusOutput
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlin.coroutines.cancellation.CancellationException

/**
 * The verifier's universal OID4VP commands as the wallet IDV method uses them: create a presentation
 * request on a verifier instance and read its status.
 */
interface WalletPresentationClient {
    suspend fun create(
        tenantId: String,
        input: CreateAuthorizationRequestInput,
    ): IdkResult<CreateAuthorizationRequestOutput, IdkError>

    suspend fun status(
        tenantId: String,
        correlationId: String,
    ): IdkResult<GetAuthorizationRequestStatusOutput, IdkError>

    /**
     * Hands the verifier a wallet's Digital Credentials API response (the encrypted `dc_api.jwt`
     * `response`) that the person's browser returned to the step.
     */
    suspend fun submitDigitalCredentialsResponse(
        tenantId: String,
        response: String,
    ): IdkResult<Unit, IdkError> = Err(IdkError.SERVICE_UNAVAILABLE_ERROR(message = "The verifier cannot take Digital Credentials API responses here"))
}

/** The workload identity under which an IDV run asks a verifier for a presentation. */
object WalletPresentationRequester {
    const val PRINCIPAL_ID: String = "idv-wallet-presentation-requester"

    /** Correlation prefix of a requester call. */
    const val CORRELATION_PREFIX: String = "idv-wallet-presentation-requester:"
}

/** Command id of the verifier's public OID4VP response endpoint (`POST /oid4vp/auth/response`). */
private const val DIRECT_POST_RESPONSE_COMMAND_ID: String = "oid4vp.directpost.response"

private object WalletPresentationRequesterPrincipalInput : PrincipalInputString, ClassifiedPrincipalInput {
    override val principal: String = WalletPresentationRequester.PRINCIPAL_ID
    override val principalType: PrincipalType = PrincipalType.WORKLOAD
}

/**
 * [WalletPresentationClient] over command invocation. The commands are resolved through the invoker,
 * so transport routing decides where they run: in process when the verifier shares the service, or in
 * the verifier service when `oid4vp.universal` is routed there. The person running the verification is
 * often anonymous; which query is asked is the tenant's configured method, so each call runs as the
 * [WalletPresentationRequester] workload bound to the tenant of the current session.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<WalletPresentationClient>())
class InvokerWalletPresentationClient(
    private val execution: SessionExecution,
    private val invoker: AppCommandInvoker,
) : WalletPresentationClient {
    override suspend fun create(
        tenantId: String,
        input: CreateAuthorizationRequestInput,
    ): IdkResult<CreateAuthorizationRequestOutput, IdkError> {
        val command = resolve(CreateAuthRequestServiceCommand.COMMAND_ID) as? CreateAuthRequestServiceCommand ?: return Err(unavailable())
        return run(tenantId) { invoker.execute(DefaultTenantInputString(tenantId), WalletPresentationRequesterPrincipalInput, command, input, correlation()) }
    }

    override suspend fun status(
        tenantId: String,
        correlationId: String,
    ): IdkResult<GetAuthorizationRequestStatusOutput, IdkError> {
        val command = resolve(GetAuthRequestStatusServiceCommand.COMMAND_ID) as? GetAuthRequestStatusServiceCommand ?: return Err(unavailable())
        return run(tenantId) {
            invoker.execute(
                DefaultTenantInputString(tenantId),
                WalletPresentationRequesterPrincipalInput,
                command,
                GetAuthRequestStatusInput(correlationId = correlationId),
                correlation(),
            )
        }
    }

    /**
     * Posts the response to the verifier's public response endpoint command, as a browser relaying a
     * `dc_api.jwt` response would. The endpoint finds the verifier session from the JWE `kid`.
     */
    override suspend fun submitDigitalCredentialsResponse(
        tenantId: String,
        response: String,
    ): IdkResult<Unit, IdkError> {
        val command = resolve(DIRECT_POST_RESPONSE_COMMAND_ID) as? HttpEndpointCommand ?: return Err(unavailable())
        val request = GenericHttpRequest(
            method = "POST",
            path = "/auth/response",
            headers = mapOf("Content-Type" to "application/x-www-form-urlencoded"),
            bodySupplier = { "response=" + response.encodeUrlComponent() },
        )
        return run(tenantId) {
            command.execute(request).flatMap { answer ->
                if (answer.statusCode in 200..299) {
                    Ok(Unit)
                } else {
                    Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "The verifier refused the wallet response (HTTP ${answer.statusCode})"))
                }
            }
        }
    }

    /** A routing configuration that names a missing transport throws; that is "not available", not a crash. */
    private fun resolve(commandId: String): Any? =
        try {
            invoker.resolve(commandId)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            execution.log.warn("Wallet IDV verifier command '$commandId' cannot be resolved: ${failure::class.simpleName}")
            null
        }

    private fun correlation(): String = WalletPresentationRequester.CORRELATION_PREFIX + execution.sessionContext.correlationId

    private suspend fun <T : Any> run(
        tenantId: String,
        block: suspend () -> IdkResult<T, IdkError>,
    ): IdkResult<T, IdkError> {
        if (tenantId.isBlank()) return Err(unavailable())
        return try {
            block()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            Err(IdkError.SERVICE_UNAVAILABLE_ERROR(message = "The verifier could not be reached"))
        }
    }

    private fun unavailable(): IdkError = IdkError.SERVICE_UNAVAILABLE_ERROR(message = "The verifier is not available in this service")
}
