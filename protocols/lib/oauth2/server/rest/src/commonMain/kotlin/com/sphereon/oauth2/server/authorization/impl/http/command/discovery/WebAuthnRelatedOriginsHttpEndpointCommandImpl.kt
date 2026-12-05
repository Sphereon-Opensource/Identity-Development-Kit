/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.oauth2.server.authorization.impl.http.command.discovery

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.core.api.http.GenericHttpResponse
import com.sphereon.core.api.http.command.HttpEndpointCommand
import com.sphereon.core.api.http.command.HttpEndpointCommandAdapter
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.common.config.OAuth2ServersConfigProvider
import com.sphereon.oauth2.common.config.forPublicDiscoveryRouting
import com.sphereon.oauth2.server.authorization.command.discovery.WebAuthnRelatedOriginsHttpEndpointCommand
import com.sphereon.oauth2.server.authorization.impl.http.effectiveScheme
import dev.zacsweers.metro.ContributesIntoMap
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.StringKey
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

@Inject
@SingleIn(SessionScope::class)
@ContributesIntoMap(SessionScope::class, binding = binding<HttpEndpointCommand>())
@StringKey(WebAuthnRelatedOriginsHttpEndpointCommand.COMMAND_ID)
class WebAuthnRelatedOriginsHttpEndpointCommandImpl(
    execution: SessionExecution,
    private val configProvider: OAuth2ServersConfigProvider,
) : HttpEndpointCommandAdapter(
    id = WebAuthnRelatedOriginsHttpEndpointCommand.COMMAND_ID,
    execution = execution,
    endpoint = WebAuthnRelatedOriginsHttpEndpointCommand.ENDPOINT,
), WebAuthnRelatedOriginsHttpEndpointCommand {
    override suspend fun doExecute(
        args: GenericHttpRequest,
        applyDuring: (GenericHttpRequest) -> GenericHttpRequest,
    ): IdkResult<GenericHttpResponse, IdkError> {
        val request = applyDuring(args)
        val current = configProvider.forPublicDiscoveryRouting()
        val policy = current.serverConfig.webAuthn
        val rpId = policy.rpId
        val host = request.headers.entries.singleOrNull { it.key.equals("Host", ignoreCase = true) }?.value?.removeSuffix(":443")
        if (!policy.enabled || rpId.isNullOrBlank() || !host.equals(rpId, ignoreCase = true) || request.effectiveScheme(current) != "https" || policy.relatedOrigins.isEmpty() ||
            !policy.relatedOrigins.all { it in policy.allowedOrigins && HTTPS_ORIGIN.matches(it) }) {
            return Ok(GenericHttpResponse(statusCode = 404, headers = mapOf("Cache-Control" to "no-store")))
        }
        val document = JsonObject(mapOf("origins" to JsonArray(policy.relatedOrigins.sorted().map(::JsonPrimitive))))
        return Ok(GenericHttpResponse(
            statusCode = 200, headers = mapOf("Content-Type" to "application/json", "Cache-Control" to "max-age=300"),
            body = document.toString(),
        ))
    }

    private companion object {
        val HTTPS_ORIGIN = Regex("https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?")
    }
}
