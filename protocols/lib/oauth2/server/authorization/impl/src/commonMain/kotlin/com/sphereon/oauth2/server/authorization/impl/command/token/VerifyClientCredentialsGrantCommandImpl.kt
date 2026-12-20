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

package com.sphereon.oauth2.server.authorization.impl.command.token

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.common.config.OAuth2ServerInstanceIdProvider
import com.sphereon.oauth2.common.config.OAuth2ServersConfigProvider
import com.sphereon.oauth2.common.model.GrantType
import com.sphereon.oauth2.server.authorization.authzdetails.AuthorizationDetailsEndpoint
import com.sphereon.oauth2.server.authorization.authzdetails.AuthorizationDetailsGrantContext
import com.sphereon.oauth2.server.authorization.authzdetails.AuthorizationDetailsRequestContext
import com.sphereon.oauth2.server.authorization.claims.TokenSubjectKind
import com.sphereon.oauth2.server.authorization.impl.authzdetails.AuthorizationDetailsProcessor
import com.sphereon.oauth2.server.authorization.impl.config.NoActiveServerInstance
import com.sphereon.oauth2.server.authorization.impl.config.UnconfiguredServersConfigProvider
import com.sphereon.oauth2.server.authorization.impl.config.activeServerKey
import kotlinx.serialization.json.JsonObject
import com.sphereon.oauth2.server.authorization.command.VerifiedClientCredentialsGrant
import com.sphereon.oauth2.server.authorization.command.VerifiedClientAuthorization
import com.sphereon.oauth2.server.authorization.command.VerifyClientCredentialsGrantArgs
import com.sphereon.oauth2.server.authorization.command.VerifyClientCredentialsGrantCommand
import com.sphereon.oauth2.server.authorization.error.AuthorizationServerError
import com.sphereon.oauth2.server.authorization.impl.command.clientauth.toVerifiedClientAuthorization
import com.sphereon.oauth2.server.authorization.storage.ClientRegistry
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName

import dev.zacsweers.metro.ExposeImplBinding
/**
 * Implementation of VerifyClientCredentialsGrantCommand
 *
 * Verifies client_credentials grant requests according to RFC 6749 Section 4.4.
 *
 * The client_credentials grant type is used when the client is requesting access
 * to protected resources under its control (not on behalf of a user).
 *
 * Verification steps:
 * 1. Verify client is registered
 * 2. Verify client is authorized to use client_credentials grant
 * 3. Verify requested scope (if provided) is allowed for this client
 * 4. Return verified grant data
 *
 * Security considerations:
 * - Client authentication is REQUIRED
 * - Only confidential clients should be allowed to use this grant
 * - No user (subject) is involved - token is issued to the client itself
 * - Scope should be restricted based on client registration
 */
@Inject
@SingleIn(SessionScope::class)
@OptIn(ExperimentalObjCName::class)
@ObjCName("VerifyClientCredentialsGrantCommandImpl", exact = true)
@ExposeImplBinding
class VerifyClientCredentialsGrantCommandImpl(
    execution: SessionExecution,
    private val clientRegistry: ClientRegistry,
    private val asInstanceIdProvider: OAuth2ServerInstanceIdProvider = NoActiveServerInstance,
    private val configProvider: OAuth2ServersConfigProvider = UnconfiguredServersConfigProvider,
    private val authorizationDetailsProcessor: AuthorizationDetailsProcessor = AuthorizationDetailsProcessor.standalone(),
) : TypedServiceCommandAdapter<VerifyClientCredentialsGrantArgs, VerifiedClientCredentialsGrant, IdkError>(
        commandId = VerifyClientCredentialsGrantCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<VerifyClientCredentialsGrantArgs>(),
        outputTypeToken = typeToken<VerifiedClientCredentialsGrant>(),
    ),
    VerifyClientCredentialsGrantCommand {
    override val commandId: String get() = VerifyClientCredentialsGrantCommand.COMMAND_ID

    override suspend fun supports(args: Any): Boolean = args is VerifyClientCredentialsGrantArgs

    override suspend fun doExecute(
        args: VerifyClientCredentialsGrantArgs,
        applyDuring: (VerifyClientCredentialsGrantArgs) -> VerifyClientCredentialsGrantArgs,
    ): IdkResult<VerifiedClientCredentialsGrant, IdkError> {
        val applied = applyDuring(args)
        return executeInternal(applied, null).mapError { IdkError.fromDTO(it) }
    }

    internal suspend fun verifyWithTrustedClientAuthorization(
        args: VerifyClientCredentialsGrantArgs,
        clientAuthorization: VerifiedClientAuthorization,
    ): IdkResult<VerifiedClientCredentialsGrant, IdkError> =
        executeInternal(args, clientAuthorization).mapError { IdkError.fromDTO(it) }

    private suspend fun executeInternal(
        args: VerifyClientCredentialsGrantArgs,
        clientAuthorization: VerifiedClientAuthorization?,
    ): IdkResult<VerifiedClientCredentialsGrant, AuthorizationServerError> {
        val clientId = args.clientId
        val requestedScope = args.requestedScope
        val requestedAudience = args.requestedAudience
        if (clientAuthorization != null && clientAuthorization.clientId != clientId) {
            return Err(AuthorizationServerError.InvalidClient(details = "Authenticated client does not match requested client"))
        }
        val client =
            clientAuthorization
                ?: clientRegistry
                    .getClient(clientId)
                    .getOrElse { error ->
                        return Err(
                            AuthorizationServerError.ServerError(
                                details = "Failed to retrieve client registration: $error",
                                exception = null,
                            ),
                        )
                    }?.toVerifiedClientAuthorization()

        if (client == null) {
            return Err(
                AuthorizationServerError.InvalidClient(
                    details = "Client not found",
                    exception = null,
                ),
            )
        }

        // Verify client is authorized to use client_credentials grant
        if (GrantType.CLIENT_CREDENTIALS !in client.grantTypes) {
            return Err(
                AuthorizationServerError.UnauthorizedClient(
                    clientId = clientId,
                ),
            )
        }

        // Verify scope if provided
        // If client has allowedScopes configured, validate that all requested scopes are permitted
        val grantedScope =
            if (requestedScope != null && requestedScope.isNotBlank()) {
                val requestedScopes = requestedScope.split(" ").map { it.trim() }.filter { it.isNotEmpty() }
                val allowedScopes = client.allowedScopes
                if (allowedScopes != null) {
                    val disallowed = requestedScopes.filter { it !in allowedScopes }
                    if (disallowed.isNotEmpty()) {
                        return Err(
                            AuthorizationServerError.InvalidScope(
                                scope = disallowed.joinToString(" "),
                                allowedScopes = allowedScopes,
                            ),
                        )
                    }
                }
                requestedScope
            } else {
                requestedScope
            }

        val normalizedRequestedAudience = requestedAudience.map(String::trim).filter(String::isNotEmpty).distinct()
        val defaultAudience = client.defaultAccessTokenAudience?.trim()?.takeIf(String::isNotEmpty)
        val allowedAudiences = client.allowedAccessTokenAudiences.map(String::trim).filter(String::isNotEmpty).toSet()

        val grantedAudience =
            if (normalizedRequestedAudience.isEmpty()) {
                listOf(
                    defaultAudience
                        ?: return Err(
                            AuthorizationServerError.InvalidTarget(
                                audience = "",
                                reason = "No audience was requested and this client has no default access-token audience",
                            ),
                        ),
                )
            } else {
                val unregistered = normalizedRequestedAudience.filter { it != defaultAudience && it !in allowedAudiences }
                if (unregistered.isNotEmpty()) {
                    return Err(
                        AuthorizationServerError.InvalidTarget(
                            audience = unregistered.joinToString(" "),
                            reason = "Requested audience is not registered for this client",
                        ),
                    )
                }
                normalizedRequestedAudience
            }

        val principalRoles = client.principalRoles.map(String::trim).filter(String::isNotEmpty).distinct()
        val additionalClaims =
            buildMap<String, Any> {
                client.tenantId?.let { put(TENANT_ID_CLAIM, it) }
                if (principalRoles.isNotEmpty()) put(ROLES_CLAIM, principalRoles)
                // Lets a resource server tell a workload token from a user token with the same client id; the
                // platform's BFF OAuth-client facade admits only client_credentials tokens.
                put(GRANT_TYPE_CLAIM, CLIENT_CREDENTIALS_GRANT_TYPE)
            }

        // RFC 9396 section 6: without an authorization request, the client's policy decides. The details are
        // validated against the client registration and then authorized for the client as the subject.
        val authorizationDetails =
            grantAuthorizationDetails(args.requestedAuthorizationDetails, clientId, grantedScope, grantedAudience)
                .getOrElse { return Err(it) }

        // Return verified grant
        // Note: subject is the client_id itself (no user involved)
        return Ok(
            VerifiedClientCredentialsGrant(
                subject = clientId, // In client_credentials, the client IS the subject
                clientId = clientId,
                scope = grantedScope,
                audience = grantedAudience,
                additionalClaims = additionalClaims,
                authorizationDetails = authorizationDetails,
            ),
        )
    }

    private suspend fun grantAuthorizationDetails(
        raw: String?,
        clientId: String,
        grantedScope: String?,
        audience: List<String>,
    ): IdkResult<List<JsonObject>, AuthorizationServerError> {
        if (raw.isNullOrBlank()) return Ok(emptyList())
        val registration =
            clientRegistry
                .getClient(clientId)
                .getOrElse { error -> return Err(AuthorizationServerError.ServerError(details = "Failed to retrieve client registration: $error")) }
                ?: return Err(AuthorizationServerError.InvalidClient(details = "Client not found"))
        val tenantId = runCatching { execution.tenantId }.getOrNull()?.takeIf { it.isNotBlank() && it != "anonymous" }
        val serverId = activeServerKey(asInstanceIdProvider, configProvider)
        val scopes = grantedScope?.split(" ")?.filter(String::isNotBlank)?.toSet().orEmpty()
        val requested =
            authorizationDetailsProcessor
                .validateRequest(
                    raw,
                    AuthorizationDetailsRequestContext(
                        endpoint = AuthorizationDetailsEndpoint.TOKEN,
                        tenantId = tenantId,
                        serverId = serverId,
                        client = registration,
                        grantType = GrantType.CLIENT_CREDENTIALS.value,
                        scopes = scopes,
                        resources = audience,
                    ),
                ).getOrElse { return Err(it) }
        return authorizationDetailsProcessor.authorize(
            requested,
            AuthorizationDetailsGrantContext(
                tenantId = tenantId,
                serverId = serverId,
                clientId = clientId,
                subject = clientId,
                subjectKind = TokenSubjectKind.CLIENT,
                grantType = GrantType.CLIENT_CREDENTIALS.value,
                scopes = scopes,
                audience = audience,
            ),
        )
    }

    private companion object {
        const val TENANT_ID_CLAIM = "tenant_id"
        const val ROLES_CLAIM = "roles"
        const val GRANT_TYPE_CLAIM = "gty"
        const val CLIENT_CREDENTIALS_GRANT_TYPE = "client_credentials"
    }
}
