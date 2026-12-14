/*
 * © 2026 Sphereon International B.V.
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

// Role-neutral OAuth REST capability. Executable server startup remains in services-oauth2-as-rest.
package com.sphereon.oauth2.server.authorization.impl.http.command.federation

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.http.GenericHttpResponse
import com.sphereon.oauth2.server.authorization.command.CreateAuthorizationErrorResponseArgs
import com.sphereon.oauth2.server.authorization.command.CreateAuthorizationErrorResponseCommand
import com.sphereon.oauth2.server.authorization.impl.http.command.authorization.renderAuthorizationDeliveryResponse
import com.sphereon.oauth2.server.authorization.model.AuthorizationSession
import com.sphereon.oauth2.server.authorization.provider.AuthenticationError

/**
 * Ends the authorization of [pending] when its upstream sign-in cannot be started.
 *
 * The pending transaction exists only after the client and its redirect URI were validated, so the failure goes back
 * to that redirect URI with `error`, `error_description` and the client's `state`, in the transaction's response mode
 * (RFC 6749 section 4.1.2.1). An IdP that cannot be asked for the demanded assurance ends the authorization with
 * `unmet_authentication_requirements` (OpenID Connect Core 1.0 errata 2, section 3.1.2.6), as the standard authorize
 * flow does. Any other failure is a `server_error` whose description names no internal detail.
 */
internal suspend fun redirectFederatedSignInFailure(
    pending: AuthorizationSession,
    failure: AuthenticationError,
    createAuthorizationErrorResponseCommand: CreateAuthorizationErrorResponseCommand,
): IdkResult<GenericHttpResponse, IdkError> {
    val unmet = failure is AuthenticationError.UnmetAuthenticationRequirements
    val response =
        createAuthorizationErrorResponseCommand.execute(
            CreateAuthorizationErrorResponseArgs(
                error = if (unmet) UNMET_AUTHENTICATION_REQUIREMENTS else SERVER_ERROR,
                errorDescription = if (unmet) failure.description else "The sign-in with the identity provider could not be started",
                state = pending.state,
                redirectUri = pending.redirectUri,
                responseMode = pending.responseMode,
                clientId = pending.clientId,
            ),
        )
    if (response.isErr) return Err(response.error)
    return Ok(
        renderAuthorizationDeliveryResponse(
            response.value.responseMode,
            response.value.redirectUri,
            response.value.formPostHtml,
        ),
    )
}

private const val UNMET_AUTHENTICATION_REQUIREMENTS = "unmet_authentication_requirements"
private const val SERVER_ERROR = "server_error"
