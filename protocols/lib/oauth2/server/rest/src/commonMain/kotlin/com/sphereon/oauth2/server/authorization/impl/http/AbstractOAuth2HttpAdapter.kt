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
package com.sphereon.oauth2.server.authorization.impl.http

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.http.GenericHttpResponse
import com.sphereon.core.api.http.command.CommandBackedHttpAdapter
import com.sphereon.core.api.http.command.HttpEndpointCommandRegistry
import com.sphereon.core.api.http.command.ResolvedHttpRequest
import com.sphereon.core.api.http.command.RoutableSlugLookup
import com.sphereon.core.api.http.command.TenantPathPolicy
import com.sphereon.core.api.http.describe.HttpAdapterMount
import com.sphereon.core.api.session.commandStage
import com.sphereon.di.context.MutableResolvedTenantIdProvider
import com.sphereon.oauth2.common.config.MutableOAuth2ServerInstanceIdProvider
import com.sphereon.oauth2.common.config.OAuth2ServerInstanceResolver
import kotlinx.serialization.json.Json

/**
 * Shared base for the per-area OAuth2 AS [CommandBackedHttpAdapter] subclasses (discovery, token,
 * authorization, userinfo, federation, internal). Resolves the active authorization server
 * instance id from the request via [asInstanceResolver] and publishes it on
 * [asInstanceIdProvider] for the duration of [doExecute] so downstream session-scoped
 * collaborators (e.g. user authentication providers) can scope config under
 * `${OAuth2ServerInstanceConfig.CONFIG_PREFIX}.<asId>` without taking the id as a method
 * argument.
 *
 * A request under an issuer path that hosts no server resolves to not-found and is answered with
 * HTTP 404. Any other resolver failure means the deployment config is broken, so the helper
 * short-circuits with an RFC 6749 §5.2 `server_error` (HTTP 500) instead of routing to a guessed AS.
 */
abstract class AbstractOAuth2HttpAdapter(
    id: String,
    execution: SessionExecution,
    mount: HttpAdapterMount,
    endpointCommandRegistry: HttpEndpointCommandRegistry,
    private val asInstanceResolver: OAuth2ServerInstanceResolver,
    private val asInstanceIdProvider: MutableOAuth2ServerInstanceIdProvider,
    slugLookup: RoutableSlugLookup,
    tenantIdProvider: MutableResolvedTenantIdProvider,
    /**
     * Per RFC 8414 §3 / RFC 8615 the well-known endpoints place the issuer path
     * AS A SUFFIX after the well-known name (`/.well-known/openid-configuration/<issuer-path>`),
     * while the issuer-path-relative endpoints (authorize, token, par, jwks-at-issuer,
     * callbacks) put it as a leading prefix (`/<issuer-path>/authorize`).
     *
     * Concrete subclasses pass the right policy. `WellKnownSuffix(2)` for
     * discovery / federation entity statements; `LeadingSlug(2)` for the rest.
     * Default is `WellKnownSuffix(2)` because the most common AS adapter served
     * here is discovery — explicit subclasses for token/auth/par override.
     */
    tenantPathPolicy: TenantPathPolicy = TenantPathPolicy.WellKnownSuffix(maxDepth = 2),
) : CommandBackedHttpAdapter(
        id = id,
        execution = execution,
        endpointCommandRegistry = endpointCommandRegistry,
        mount = mount,
        tenantPathPolicy = tenantPathPolicy,
    ) {
    override val routableSlugLookup: RoutableSlugLookup = slugLookup
    override val resolvedTenantIdProvider: MutableResolvedTenantIdProvider = tenantIdProvider

    private val errorJson =
        Json {
            prettyPrint = false
            ignoreUnknownKeys = true
        }

    override suspend fun doExecute(
        args: ResolvedHttpRequest,
        applyDuring: (ResolvedHttpRequest) -> ResolvedHttpRequest,
    ): IdkResult<GenericHttpResponse, IdkError> {
        // Resolve against the ingress path even when a mount prefix was normalized.
        val resolutionRequest =
            if (args.request.path == args.route.normalizedPath) {
                args.request.copy(path = args.route.originalPath)
            } else {
                args.request
            }
        val resolution = commandStage(STAGE_AS_INSTANCE_RESOLUTION) { asInstanceResolver.resolve(resolutionRequest) }
        if (resolution.isErr) {
            // A path that names no hosted server is a client addressing error; anything else means
            // the deployment configuration cannot route the request.
            return if (resolution.error.code == NOT_FOUND_CODE) {
                Ok(oauth2ErrorResponse(404, "not_found", resolution.error.message.defaultMessage, errorJson))
            } else {
                Ok(oauth2ErrorResponse(500, "server_error", resolution.error.message.defaultMessage, errorJson))
            }
        }
        asInstanceIdProvider.setCurrentAsInstanceId(resolution.value)
        // Command-backed endpoint handlers also resolve issuer/base URLs from the request. Keep
        // the original ingress path when the dispatcher normalized a mounted route; otherwise a
        // hosted `/as/<slug>` discovery request can resolve the tenant default AS downstream.
        val effectiveArgs =
            if (args.request.path == args.route.normalizedPath) {
                args.copy(request = resolutionRequest)
            } else {
                args
            }
        return try {
            val result = super.doExecute(effectiveArgs, applyDuring)
            commandStage(STAGE_SECURITY_HEADERS) { result.withSecurityHeadersOnSuccess() }
        } finally {
            asInstanceIdProvider.clearCurrentAsInstanceId()
        }
    }

    /**
     * Apply [securityHeadersFor] to every successful response leaving the AS, choosing the
     * category from the response's `Content-Type`. Errors propagate as-is — the OAuth2 error
     * helpers already apply their own headers, so an early-return error response is still
     * defended.
     */
    private fun IdkResult<GenericHttpResponse, IdkError>.withSecurityHeadersOnSuccess(): IdkResult<GenericHttpResponse, IdkError> =
        if (isOk) {
            val category = value.responseCategoryFromContentType()
            Ok(value.withSecurityHeaders(category))
        } else {
            this
        }
}

private val NOT_FOUND_CODE: String = IdkError.NOT_FOUND_ERROR().code

/** Stage names reported inside a stage timing scope; see [com.sphereon.core.api.session.CommandStageLog]. */
internal const val STAGE_AS_INSTANCE_RESOLUTION: String = "as-instance-resolution"
internal const val STAGE_SECURITY_HEADERS: String = "security-headers"
