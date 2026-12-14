/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.oauth2.server.resource.metadata

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.core.api.http.GenericHttpResponse
import com.sphereon.core.api.http.HttpAdapter
import com.sphereon.core.api.http.command.CommandBackedHttpAdapter
import com.sphereon.core.api.http.command.HttpEndpointCommand
import com.sphereon.core.api.http.command.HttpEndpointCommandAdapter
import com.sphereon.core.api.http.command.HttpEndpointCommandRegistry
import com.sphereon.core.api.http.describe.HttpAdapterDescription
import com.sphereon.core.api.http.describe.HttpAdapterDescriptorProvider
import com.sphereon.core.api.http.describe.HttpAdapterMount
import com.sphereon.core.api.service.ProtectedResource
import com.sphereon.core.api.service.ServiceCommand
import com.sphereon.core.api.service.SessionScopedCommandRegistry
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.server.resource.command.GetProtectedResourceMetadataArgs
import com.sphereon.oauth2.server.resource.command.GetProtectedResourceMetadataCommand
import com.sphereon.oauth2.server.resource.command.ProtectedResourceAuthorizationServers
import com.sphereon.oauth2.server.resource.command.ProtectedResourceMetadataHttpEndpointCommand
import com.sphereon.oauth2.server.resource.model.ProtectedResourceMetadata
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesIntoMap
import dev.zacsweers.metro.ContributesIntoSet
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.ExposeImplBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.IntoMap
import dev.zacsweers.metro.Provides
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.StringKey
import dev.zacsweers.metro.binding
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json

/*
 * RFC 9728 protected resource metadata. These classes depend on the core API only, so every assembly that serves
 * protected resources gets the endpoint from this module without the token validation stack of the resource server.
 */

/** Builds a tenant's resource metadata from the request-resolved tenant and the tenant's authorization servers. */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class GetProtectedResourceMetadataCommandImpl(
    execution: SessionExecution,
    private val authorizationServers: ProtectedResourceAuthorizationServers? = null,
) : TypedServiceCommandAdapter<GetProtectedResourceMetadataArgs, ProtectedResourceMetadata, IdkError>(
        commandId = GetProtectedResourceMetadataCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<GetProtectedResourceMetadataArgs>(),
        outputTypeToken = typeToken<ProtectedResourceMetadata>(),
    ),
    GetProtectedResourceMetadataCommand {
    override val commandId: String get() = GetProtectedResourceMetadataCommand.COMMAND_ID

    override suspend fun supports(args: Any): Boolean = args is GetProtectedResourceMetadataArgs

    override suspend fun doExecute(
        args: GetProtectedResourceMetadataArgs,
        applyDuring: (GetProtectedResourceMetadataArgs) -> GetProtectedResourceMetadataArgs,
    ): IdkResult<ProtectedResourceMetadata, IdkError> {
        val applied = applyDuring(args)
        if (applied.tenantId.isBlank()) return Err(IdkError.NOT_FOUND_ERROR(message = "No tenant serves this resource"))
        if (!applied.resource.startsWith("https://") && !applied.resource.startsWith("http://")) {
            return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "The resource identifier must be an absolute URL"))
        }
        val issuers = authorizationServers?.authorizationServers(applied.tenantId).orEmpty()
            .map(String::trim)
            .filter { it.startsWith("https://") || it.startsWith("http://") }
            .distinct()
        return Ok(
            ProtectedResourceMetadata(
                resource = applied.resource,
                authorizationServers = issuers.takeIf { it.isNotEmpty() },
                // The transport reads the token from the Authorization header only (RFC 6750 section 2.1).
                bearerMethodsSupported = listOf(ProtectedResourceMetadata.BEARER_METHOD_HEADER),
            ),
        )
    }
}

/**
 * `GET /.well-known/oauth-protected-resource{/path}`. The tenant comes from the request host (resolved before routing),
 * the resource from the request origin and the path suffix. A suffix that is not a complete resource path is not found.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoMap(SessionScope::class, binding = binding<HttpEndpointCommand>())
@StringKey(ProtectedResourceMetadataHttpEndpointCommand.COMMAND_ID)
class ProtectedResourceMetadataHttpEndpointCommandImpl(
    execution: SessionExecution,
    private val getProtectedResourceMetadataCommand: GetProtectedResourceMetadataCommand,
) : HttpEndpointCommandAdapter(
        id = ProtectedResourceMetadataHttpEndpointCommand.COMMAND_ID,
        execution = execution,
        endpoint = ProtectedResourceMetadataHttpEndpointCommand.ENDPOINT,
    ),
    ProtectedResourceMetadataHttpEndpointCommand {
    override suspend fun doExecute(
        args: GenericHttpRequest,
        applyDuring: (GenericHttpRequest) -> GenericHttpRequest,
    ): IdkResult<GenericHttpResponse, IdkError> {
        val request = applyDuring(args)
        val path = (request.originalPath ?: request.path).substringBefore('?')
        if (path != ProtectedResource.WELL_KNOWN_PATH && !path.startsWith(ProtectedResource.WELL_KNOWN_PATH + "/")) {
            return Ok(problem(404, "not_found", "Not found"))
        }
        val suffix = path.removePrefix(ProtectedResource.WELL_KNOWN_PATH).trimEnd('/')
        if (!ProtectedResource.isResourcePath(suffix)) return Ok(problem(404, "not_found", "No protected resource at this path"))
        val tenantId = request.resolvedTenantId?.takeIf(String::isNotBlank)
            ?: return Ok(problem(404, "not_found", "No tenant serves this host"))
        val origin = ProtectedResource.origin(request.headers)
            ?: return Ok(problem(400, "invalid_request", "The request has no usable Host header"))
        // The suffix already is the path the client formed the URL from (a proxy prefix included), so it is used as is.
        val resource = origin + suffix
        val result = getProtectedResourceMetadataCommand.execute(GetProtectedResourceMetadataArgs(tenantId = tenantId, resource = resource))
        if (result.isErr) {
            return when (result.error.code) {
                "NOT_FOUND_ERROR" -> Ok(problem(404, "not_found", result.error.message.defaultMessage))
                "ILLEGAL_ARGUMENT_ERROR" -> Ok(problem(400, "invalid_request", result.error.message.defaultMessage))
                else -> Err(result.error)
            }
        }
        return Ok(
            GenericHttpResponse(
                statusCode = 200,
                headers = mapOf("Content-Type" to "application/json", "Cache-Control" to "max-age=300"),
                body = METADATA_JSON.encodeToString(ProtectedResourceMetadata.serializer(), result.value),
            ),
        )
    }

    private fun problem(status: Int, error: String, description: String): GenericHttpResponse =
        GenericHttpResponse(
            statusCode = status,
            headers = mapOf("Content-Type" to "application/json", "Cache-Control" to "no-store"),
            body = buildString {
                append("{\"error\":")
                append(METADATA_JSON.encodeToString(String.serializer(), error))
                append(",\"error_description\":")
                append(METADATA_JSON.encodeToString(String.serializer(), description))
                append('}')
            },
        )

    internal companion object {
        val METADATA_JSON = Json {
            encodeDefaults = false
            explicitNulls = false
        }
    }
}

/** Session adapter that resolves the metadata endpoint the AppScope route catalog selected. */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoMap(SessionScope::class, binding = binding<HttpAdapter>())
@StringKey(ProtectedResourceMetadataHttpEndpointCommand.ADAPTER_ID)
class ProtectedResourceMetadataHttpAdapter(
    execution: SessionExecution,
    endpointCommandRegistry: HttpEndpointCommandRegistry,
) : CommandBackedHttpAdapter(
        id = ProtectedResourceMetadataHttpEndpointCommand.ADAPTER_ID,
        execution = execution,
        mount = PROTECTED_RESOURCE_METADATA_MOUNT,
        endpointCommandRegistry = endpointCommandRegistry,
    )

/** AppScope route declaration of the metadata endpoint; the host, not the path, selects the tenant. */
@Inject
@SingleIn(AppScope::class)
@ContributesIntoSet(AppScope::class, binding = binding<HttpAdapterDescriptorProvider>())
class ProtectedResourceMetadataHttpAdapterDescriptorProvider : HttpAdapterDescriptorProvider {
    override val id: String = ProtectedResourceMetadataHttpEndpointCommand.ADAPTER_ID

    override fun describe(): HttpAdapterDescription =
        HttpAdapterDescription(
            id = id,
            mount = PROTECTED_RESOURCE_METADATA_MOUNT,
            endpoints = listOf(ProtectedResourceMetadataHttpEndpointCommand.ENDPOINT),
        )
}

private val PROTECTED_RESOURCE_METADATA_MOUNT = HttpAdapterMount(serverPrefix = "", adapterBasePath = "/")

@ContributesTo(SessionScope::class)
interface ProtectedResourceMetadataCommandDescriptors {
    @Provides @IntoMap
    @StringKey(GetProtectedResourceMetadataCommand.COMMAND_ID)
    fun getProtectedResourceMetadata(impl: GetProtectedResourceMetadataCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides
    fun getProtectedResourceMetadataCommand(registry: SessionScopedCommandRegistry): GetProtectedResourceMetadataCommand =
        registry.get(GetProtectedResourceMetadataCommand.COMMAND_ID) as? GetProtectedResourceMetadataCommand
            ?: error("No binding for ${GetProtectedResourceMetadataCommand.COMMAND_ID}")
}
