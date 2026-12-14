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

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.conf.AppConfigService
import com.sphereon.core.api.conf.ConfigLevel
import com.sphereon.core.api.conf.ConfigService
import com.sphereon.core.api.conf.PrincipalConfigService
import com.sphereon.core.api.conf.TenantConfigService
import com.sphereon.core.api.context.ContextConfig
import com.sphereon.core.api.context.IdkScope
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkErrorType
import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.core.api.http.GenericHttpResponse
import com.sphereon.core.api.log.AsyncLogService
import com.sphereon.core.api.log.LogMessage
import com.sphereon.core.api.log.LogService
import com.sphereon.core.api.log.LoggerConfig
import com.sphereon.core.api.log.SessionLogManager
import com.sphereon.core.api.log.SessionLogService
import com.sphereon.core.api.session.CommandLifecycleInterceptorChain
import com.sphereon.core.api.session.EmptyInterceptorChain
import com.sphereon.di.context.NoOpSessionContext
import com.sphereon.di.session.SessionContext
import com.sphereon.di.session.SessionContextManager
import com.sphereon.oauth2.server.resource.command.GetProtectedResourceMetadataArgs
import com.sphereon.oauth2.server.resource.command.GetProtectedResourceMetadataCommand
import com.sphereon.oauth2.server.resource.command.ProtectedResourceAuthorizationServers
import com.sphereon.oauth2.server.resource.command.ProtectedResourceMetadataHttpEndpointCommand
import com.sphereon.oauth2.server.resource.model.ProtectedResourceMetadata
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ProtectedResourceMetadataEndpointTest {
    private val acmeHeaders = mapOf("Host" to "acme.example.com", "X-Forwarded-Proto" to "https")

    /** Records the tenant it is asked about, so a test can show which tenant the endpoint used. */
    private class RecordingAuthorizationServers(private val byTenant: Map<String, List<String>>) : ProtectedResourceAuthorizationServers {
        val asked = mutableListOf<String>()

        override suspend fun authorizationServers(tenantId: String): List<String> {
            asked += tenantId
            return byTenant[tenantId].orEmpty()
        }
    }

    private val servers = RecordingAuthorizationServers(
        mapOf(
            "acme" to listOf("https://acme.example.com/as/main", "https://acme.example.com/as/main", "not a url"),
            "globex" to listOf("https://globex.example.com"),
        ),
    )

    private val command = GetProtectedResourceMetadataCommandImpl(TestSessionExecution, servers)
    private val endpoint = ProtectedResourceMetadataHttpEndpointCommandImpl(TestSessionExecution, command)

    private suspend fun get(path: String, tenantId: String? = "acme", headers: Map<String, String> = acmeHeaders): GenericHttpResponse {
        val request = GenericHttpRequest(method = "GET", path = path, headers = headers, resolvedTenantId = tenantId)
        assertTrue(endpoint.supports(request), "the endpoint must match $path")
        val result: IdkResult<GenericHttpResponse, *> = endpoint.execute(request)
        assertTrue(result.isOk, "the endpoint answers with a response, got ${if (result.isErr) result.error else ""}")
        return result.value
    }

    private fun body(response: GenericHttpResponse): JsonObject = Json.parseToJsonElement(response.body!!).jsonObject

    @Test
    fun commandBuildsMetadataFromTheTenantsAuthorizationServers() = runTest {
        val result = command.execute(GetProtectedResourceMetadataArgs(tenantId = "acme", resource = "https://acme.example.com/api/kms/v1"))
        assertTrue(result.isOk)
        val metadata = result.value
        assertEquals("https://acme.example.com/api/kms/v1", metadata.resource)
        assertEquals(listOf("https://acme.example.com/as/main"), metadata.authorizationServers)
        assertEquals(listOf("header"), metadata.bearerMethodsSupported)
        assertNull(metadata.scopesSupported)
        assertEquals(listOf("acme"), servers.asked)
    }

    @Test
    fun commandLeavesOutAuthorizationServersWhenNoneAreConfigured() = runTest {
        val unbound = GetProtectedResourceMetadataCommandImpl(TestSessionExecution, null)
        val result = unbound.execute(GetProtectedResourceMetadataArgs(tenantId = "acme", resource = "https://acme.example.com"))
        assertTrue(result.isOk)
        assertNull(result.value.authorizationServers)
        assertFalse(
            ProtectedResourceMetadataHttpEndpointCommandImpl.METADATA_JSON
                .encodeToString(ProtectedResourceMetadata.serializer(), result.value)
                .contains("authorization_servers"),
        )
    }

    @Test
    fun commandRefusesARelativeResource() = runTest {
        assertTrue(command.execute(GetProtectedResourceMetadataArgs(tenantId = "acme", resource = "/api/kms/v1")).isErr)
    }

    @Test
    fun endpointWithoutPathSuffixDescribesTheOrigin() = runTest {
        val response = get("/.well-known/oauth-protected-resource")
        assertEquals(200, response.statusCode)
        assertEquals("application/json", response.contentType)
        val json = body(response)
        assertEquals("https://acme.example.com", json["resource"]!!.jsonPrimitive.content)
        assertEquals("https://acme.example.com/as/main", json["authorization_servers"]!!.jsonArray.single().jsonPrimitive.content)
        assertEquals("header", json["bearer_methods_supported"]!!.jsonArray.single().jsonPrimitive.content)
        assertFalse("scopes_supported" in json)
    }

    @Test
    fun endpointWithPathSuffixDescribesThatApi() = runTest {
        val json = body(get("/.well-known/oauth-protected-resource/api/kms/v1"))
        assertEquals("https://acme.example.com/api/kms/v1", json["resource"]!!.jsonPrimitive.content)
    }

    @Test
    fun endpointTakesTheTenantFromTheRequest() = runTest {
        val json = body(
            get(
                "/.well-known/oauth-protected-resource/api/kms/v1",
                tenantId = "globex",
                headers = mapOf("Host" to "globex.example.com", "X-Forwarded-Proto" to "https"),
            ),
        )
        assertEquals("https://globex.example.com/api/kms/v1", json["resource"]!!.jsonPrimitive.content)
        assertEquals("https://globex.example.com", json["authorization_servers"]!!.jsonArray.single().jsonPrimitive.content)
        assertEquals(listOf("globex"), servers.asked)
    }

    @Test
    fun endpointWithoutARequestTenantIsNotFound() = runTest {
        assertEquals(404, get("/.well-known/oauth-protected-resource", tenantId = null).statusCode)
        assertTrue(servers.asked.isEmpty())
    }

    @Test
    fun endpointRefusesASuffixThatIsNoResourcePath() = runTest {
        assertEquals(404, get("/.well-known/oauth-protected-resource/api/kms/v1/keys").statusCode)
        assertEquals(404, get("/.well-known/oauth-protected-resource/anything").statusCode)
    }

    @Test
    fun endpointRefusesAForgedHost() = runTest {
        assertEquals(400, get("/.well-known/oauth-protected-resource", headers = mapOf("Host" to "evil\"host")).statusCode)
    }

    @Test
    fun endpointIsPublicAndUsesAThreePartCommandId() {
        val descriptor = ProtectedResourceMetadataHttpEndpointCommand.ENDPOINT
        assertEquals(com.sphereon.core.api.http.describe.EndpointAuthPolicy.PUBLIC, descriptor.authPolicy)
        assertEquals(3, ProtectedResourceMetadataHttpEndpointCommand.COMMAND_ID.split('.').size)
        assertEquals(3, GetProtectedResourceMetadataCommand.COMMAND_ID.split('.').size)
        assertEquals(
            listOf("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/{resource...}"),
            descriptor.pathPatterns,
        )
    }
}

private object TestSessionExecution : SessionExecution {
    override val sessionContextManager: SessionContextManager get() = error("unused")
    override val sessionContext: SessionContext = NoOpSessionContext
    override val log: SessionLogService = TestSessionLogService
    override val conf: ContextConfig = TestContextConfig
    override val interceptorChain: CommandLifecycleInterceptorChain = EmptyInterceptorChain
}

private object TestContextConfig : ContextConfig {
    override val app: AppConfigService get() = error("unused")
    override val tenant: TenantConfigService get() = error("unused")
    override val principal: PrincipalConfigService get() = error("unused")
    override fun conf(level: ConfigLevel): ConfigService = error("unused")
}

private object TestSessionLogService : SessionLogService {
    override val sessionContext: SessionContext = NoOpSessionContext
    override val id: String = "protected-resource-metadata-test"
    override val scope: IdkScope = IdkScope.SESSION
    override val isEnabled: Boolean = false
    override val logManager: SessionLogManager get() = kotlin.error("unused")
    override suspend fun setConfig(config: LoggerConfig): LogService = this
    override fun executeAsync(message: LogMessage): IdkResult<Unit, IdkErrorType> = Ok(Unit)
    override fun toAsync(): AsyncLogService = kotlin.error("unused")
}
