/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.oauth2.server.resource.command

import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.http.command.HttpEndpointCommand
import com.sphereon.core.api.http.describe.EndpointAuthPolicy
import com.sphereon.core.api.http.describe.HttpEndpointDescriptor
import com.sphereon.core.api.http.describe.HttpMethod
import com.sphereon.core.api.http.describe.MediaType
import com.sphereon.core.api.service.ProtectedResource
import com.sphereon.core.api.service.ServiceCommand
import com.sphereon.core.compat.JsExportCompat
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.server.resource.model.ProtectedResourceMetadata
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.OptionalBinding
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName

/**
 * Arguments of [GetProtectedResourceMetadataCommand].
 *
 * @property tenantId The tenant the request was addressed to, resolved from the request host. Never the session's
 *   active tenant.
 * @property resource The resource identifier the metadata describes (RFC 9728 section 3.3).
 */
@JsExportCompat
data class GetProtectedResourceMetadataArgs(
    val tenantId: String,
    val resource: String,
)

/**
 * Builds the RFC 9728 metadata of a protected resource of a tenant: the resource identifier, the authorization servers
 * that issue tokens for it and the way it accepts a bearer token.
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("GetProtectedResourceMetadataCommand", exact = true)
@JsExportCompat
interface GetProtectedResourceMetadataCommand :
    ServiceCommand<GetProtectedResourceMetadataArgs, ProtectedResourceMetadata, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "oauth2.resource.get-protected-resource-metadata"
    }
}

/**
 * HTTP shell over [GetProtectedResourceMetadataCommand] for `GET /.well-known/oauth-protected-resource{/path}`. The path
 * suffix is the resource path (RFC 9728 section 3.1): no suffix for the origin, `/api/kms/v1` for that API.
 */
@JsExportCompat
interface ProtectedResourceMetadataHttpEndpointCommand : HttpEndpointCommand {
    companion object {
        const val COMMAND_ID = "oauth2.resource.protected-resource-metadata-endpoint"
        const val ADAPTER_ID = "oauth2.resource.protected-resource-metadata-http"
        const val RESOURCE_PATH_PATTERN = "${ProtectedResource.WELL_KNOWN_PATH}/{resource...}"

        val ENDPOINT =
            HttpEndpointDescriptor(
                method = HttpMethod.GET,
                pathPatterns = listOf(ProtectedResource.WELL_KNOWN_PATH, RESOURCE_PATH_PATTERN),
                produces = setOf(MediaType.ApplicationJson),
                operationId = "getProtectedResourceMetadata",
                commandId = COMMAND_ID,
                handlerCommandId = COMMAND_ID,
                tags = setOf("ProtectedResource"),
                summary = "RFC 9728 OAuth 2.0 Protected Resource Metadata",
                // A client reads this document before it holds a token, so it takes no credentials.
                authPolicy = EndpointAuthPolicy.PUBLIC,
            )
    }
}

/**
 * The authorization servers that issue tokens for a tenant's protected resources. The assembly binds it from the
 * tenant's authorization-server configuration; without a binding the metadata names no authorization server.
 */
fun interface ProtectedResourceAuthorizationServers {
    /** Issuer identifiers of the tenant's authorization servers, as their own metadata states them. */
    suspend fun authorizationServers(tenantId: String): List<String>
}

/** Optional binding of [ProtectedResourceAuthorizationServers]; null when the assembly binds none. */
@ContributesTo(SessionScope::class)
interface ProtectedResourceAuthorizationServersOptionalProvider {
    @OptionalBinding val protectedResourceAuthorizationServers: ProtectedResourceAuthorizationServers? get() = null
}
