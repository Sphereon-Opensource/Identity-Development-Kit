/*
 * Copyright 2023-2026 Sphereon International B.V.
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

package com.sphereon.oauth2.server.authorization.impl.command.discovery

import com.sphereon.core.api.cache.DefaultCacheManager
import com.sphereon.core.api.cache.MapCacheBackend
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyType
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.resolution.managed.ManagedOptsKeyInfo
import com.sphereon.oauth2.common.config.AuthorizationServerMode
import com.sphereon.oauth2.common.config.DefaultOAuth2ServerInstanceIdProvider
import com.sphereon.oauth2.common.config.FeaturePolicy
import com.sphereon.oauth2.common.config.OAuth2ServerInstanceConfig
import com.sphereon.oauth2.common.config.OAuth2ServersConfig
import com.sphereon.oauth2.server.authorization.command.BuildServerMetadataArgs
import com.sphereon.oauth2.server.authorization.impl.config.OAuth2ServersConfigBinder
import com.sphereon.oauth2.server.authorization.impl.config.TestSessionExecution
import com.sphereon.oauth2.server.authorization.impl.config.TypeAwarePrincipalConfigService
import com.sphereon.oauth2.server.authorization.impl.testutil.OAuth2ServerTestContext
import com.sphereon.oauth2.server.authorization.impl.testutil.StubBuildSignedAuthorizationServerMetadataCommand
import com.sphereon.oauth2.server.authorization.impl.testutil.TestOAuth2ServersConfigProvider
import com.sphereon.oauth2.server.authorization.impl.testutil.fixedSigningIdentifierResolver
import com.sphereon.oauth2.server.authorization.impl.testutil.newBuildServerMetadataCommand
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.oauth2.server.authorization.provider.DiscoveryMetadataContext
import com.sphereon.oauth2.server.authorization.provider.DiscoveryMetadataContributor
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class BuildServerMetadataCommandImplTest {
    private val ctx = OAuth2ServerTestContext("discovery-test", this)

    @Test
    fun anonymousDiscoveryReusesMetadataAcrossRequestsAndRebuildsAfterConfigChange() = runTest {
        val issuerKey = "${OAuth2ServerInstanceConfig.CONFIG_PREFIX}.default.issuer"
        val properties = TypeAwarePrincipalConfigService(mapOf(issuerKey to "https://auth.example.com"))
        val manager = DefaultCacheManager().apply { registerBackend(MapCacheBackend()) }
        val metadataCache = HostedDiscoveryMetadataCache(manager)
        fun command(tenantId: String): BuildServerMetadataCommandImpl {
            val execution = object : SessionExecution by TestSessionExecution(properties, tenantId = tenantId) {
                override fun isAnonymous(): Boolean = true
            }
            val instanceIds = DefaultOAuth2ServerInstanceIdProvider()
            return BuildServerMetadataCommandImpl(
                execution = execution,
                configProvider = OAuth2ServersConfigBinder(execution, instanceIds),
                asInstanceIdProvider = instanceIds,
                signingIdentifierResolver = fixedSigningIdentifierResolver(
                    ManagedOptsKeyInfo(KeyInfo<KeyType>(signatureAlgorithm = SignatureAlgorithm.RSA_SHA256, alias = "key")),
                ),
                grantHandlers = emptyMap(),
                kmsProviderRegistry = ctx.kmsProviderRegistry,
                metadataContributors = emptySet(),
                buildSignedMetadata = StubBuildSignedAuthorizationServerMetadataCommand(ctx.execution),
                hostedDiscoveryMetadataCache = metadataCache,
            )
        }

        val args = BuildServerMetadataArgs()
        assertEquals("https://auth.example.com", command("tenant-a").execute(args).value.issuer)
        val loaded = properties.propertyReadCount
        assertEquals("https://auth.example.com", command("tenant-a").execute(args).value.issuer)
        assertEquals(loaded, properties.propertyReadCount)

        assertEquals("https://auth.example.com", command("tenant-b").execute(args).value.issuer)
        assertTrue(properties.propertyReadCount > loaded)

        properties.putProperty(issuerKey, "https://new-auth.example.com")
        assertEquals("https://new-auth.example.com", command("tenant-a").execute(args).value.issuer)
    }

    @Test
    fun contributedMembersAreAddedForTheTenantButNeverReplaceTheServersOwn() = runTest {
        val seen = mutableListOf<DiscoveryMetadataContext>()
        val assurance =
            object : DiscoveryMetadataContributor {
                override val id: String = "a-assurance"

                override suspend fun contribute(context: DiscoveryMetadataContext): IdkResult<Map<String, JsonElement>, IdkError> {
                    seen += context
                    return Ok(
                        mapOf(
                            "acr_values_supported" to JsonArray(listOf(JsonPrimitive("urn:nist:sp:800-63:aal2"))),
                            "verified_claims_supported" to JsonPrimitive(true),
                            "issuer" to JsonPrimitive("https://evil.example"),
                        ),
                    )
                }
            }
        val later =
            object : DiscoveryMetadataContributor {
                override val id: String = "b-later"

                override suspend fun contribute(context: DiscoveryMetadataContext): IdkResult<Map<String, JsonElement>, IdkError> =
                    Ok(mapOf("acr_values_supported" to JsonArray(emptyList())))
            }
        val failing =
            object : DiscoveryMetadataContributor {
                override val id: String = "c-failing"

                override suspend fun contribute(context: DiscoveryMetadataContext): IdkResult<Map<String, JsonElement>, IdkError> =
                    throw IllegalStateException("store down")
            }
        val config = OAuth2ServerInstanceConfig(issuer = "https://auth.example.com")
        val execution = TestSessionExecution(TypeAwarePrincipalConfigService(emptyMap()), tenantId = "tenant-a")
        val command =
            BuildServerMetadataCommandImpl(
                execution = execution,
                configProvider = TestOAuth2ServersConfigProvider(OAuth2ServersConfig(servers = mapOf("default" to config))),
                asInstanceIdProvider = DefaultOAuth2ServerInstanceIdProvider(),
                signingIdentifierResolver = fixedSigningIdentifierResolver(
                    ManagedOptsKeyInfo(KeyInfo<KeyType>(signatureAlgorithm = SignatureAlgorithm.RSA_SHA256, alias = "key")),
                ),
                grantHandlers = emptyMap(),
                kmsProviderRegistry = ctx.kmsProviderRegistry,
                metadataContributors = setOf(failing, later, assurance),
                buildSignedMetadata = StubBuildSignedAuthorizationServerMetadataCommand(ctx.execution),
            )
        val metadata = command.execute(BuildServerMetadataArgs()).value
        assertEquals("https://auth.example.com", metadata.issuer)
        assertEquals(JsonArray(listOf(JsonPrimitive("urn:nist:sp:800-63:aal2"))), metadata.additionalMetadata["acr_values_supported"])
        assertEquals(JsonPrimitive(true), metadata.additionalMetadata["verified_claims_supported"])
        assertNull(metadata.additionalMetadata["issuer"])
        assertEquals("tenant-a", seen.single().tenantId)
        val json = Json.encodeToString(com.sphereon.oauth2.common.model.AuthorizationServerMetadata.serializer(), metadata)
        assertTrue(json.contains("\"acr_values_supported\":[\"urn:nist:sp:800-63:aal2\"]"), json)
    }

    @Test
    fun testMetadataReflectsConfig() =
        runTest {
            val config =
                OAuth2ServerInstanceConfig(
                    issuer = "https://auth.example.com",
                    grantTypesEnabled = setOf("authorization_code", "client_credentials"),
                    responseTypesSupported = setOf("code"),
                    tokenEndpointAuthMethodsSupported = setOf("client_secret_basic", "client_secret_post"),
                    pkce = FeaturePolicy.REQUIRED,
                    introspection = FeaturePolicy.SUPPORTED,
                    revocation = FeaturePolicy.SUPPORTED,
                    par = FeaturePolicy.DISABLED,
                    dpop = FeaturePolicy.DISABLED,
                )
            val configProvider =
                TestOAuth2ServersConfigProvider(
                    OAuth2ServersConfig(servers = mapOf("default" to config)),
                )
            val command = ctx.newBuildServerMetadataCommand(configProvider)

            val result = command.execute(BuildServerMetadataArgs())

            assertTrue(result.isOk)
            val metadata = result.value
            assertEquals("https://auth.example.com", metadata.issuer)
            assertEquals("https://auth.example.com/token", metadata.tokenEndpoint)
            assertEquals("https://auth.example.com/authorize", metadata.authorizationEndpoint)
            assertTrue(metadata.grantTypesSupported!!.contains("authorization_code"))
            assertTrue(metadata.grantTypesSupported!!.contains("client_credentials"))
            assertEquals(listOf("code"), metadata.responseTypesSupported)
            assertEquals(listOf("client_secret_basic", "client_secret_post"), metadata.tokenEndpointAuthMethodsSupported)
        }

    @Test
    fun testDisabledFeaturesOmitEndpoints() =
        runTest {
            val config =
                OAuth2ServerInstanceConfig(
                    issuer = "https://auth.example.com",
                    introspection = FeaturePolicy.DISABLED,
                    revocation = FeaturePolicy.DISABLED,
                    par = FeaturePolicy.DISABLED,
                    dpop = FeaturePolicy.DISABLED,
                    pkce = FeaturePolicy.DISABLED,
                )
            val configProvider =
                TestOAuth2ServersConfigProvider(
                    OAuth2ServersConfig(servers = mapOf("default" to config)),
                )
            val command = ctx.newBuildServerMetadataCommand(configProvider)

            val result = command.execute(BuildServerMetadataArgs())

            assertTrue(result.isOk)
            val metadata = result.value
            assertNull(metadata.introspectionEndpoint)
            assertNull(metadata.revocationEndpoint)
            assertNull(metadata.pushedAuthorizationRequestEndpoint)
            assertNull(metadata.dpopSigningAlgValuesSupported)
            assertNull(metadata.codeChallengeMethodsSupported)
        }

    @Test
    fun testEnabledFeaturesIncludeEndpoints() =
        runTest {
            val config =
                OAuth2ServerInstanceConfig(
                    issuer = "https://auth.example.com",
                    introspection = FeaturePolicy.SUPPORTED,
                    revocation = FeaturePolicy.SUPPORTED,
                    par = FeaturePolicy.SUPPORTED,
                    pkce = FeaturePolicy.SUPPORTED,
                )
            val configProvider =
                TestOAuth2ServersConfigProvider(
                    OAuth2ServersConfig(servers = mapOf("default" to config)),
                )
            val command = ctx.newBuildServerMetadataCommand(configProvider)

            val result = command.execute(BuildServerMetadataArgs())

            assertTrue(result.isOk)
            val metadata = result.value
            assertNotNull(metadata.introspectionEndpoint)
            assertNotNull(metadata.revocationEndpoint)
            assertNotNull(metadata.pushedAuthorizationRequestEndpoint)
            assertNotNull(metadata.codeChallengeMethodsSupported)
            assertEquals("https://auth.example.com/introspect", metadata.introspectionEndpoint)
            assertEquals("https://auth.example.com/revoke", metadata.revocationEndpoint)
            assertEquals("https://auth.example.com/par", metadata.pushedAuthorizationRequestEndpoint)
        }

    @Test
    fun testParRequiredSetsFlag() =
        runTest {
            val config =
                OAuth2ServerInstanceConfig(
                    issuer = "https://auth.example.com",
                    par = FeaturePolicy.REQUIRED,
                )
            val configProvider =
                TestOAuth2ServersConfigProvider(
                    OAuth2ServersConfig(servers = mapOf("default" to config)),
                )
            val command = ctx.newBuildServerMetadataCommand(configProvider)

            val result = command.execute(BuildServerMetadataArgs())

            assertTrue(result.isOk)
            assertEquals(true, result.value.requirePushedAuthorizationRequests)
        }

    @Test
    fun testWalletInstanceAttestationMetadataReflectsConfig() =
        runTest {
            val config =
                OAuth2ServerInstanceConfig(
                    issuer = "https://auth.example.com",
                    attestation = FeaturePolicy.SUPPORTED,
                    walletInstanceAttestation = FeaturePolicy.REQUIRED,
                    preferredClientStatusPeriodSeconds = 900,
                )
            val configProvider =
                TestOAuth2ServersConfigProvider(
                    OAuth2ServersConfig(servers = mapOf("default" to config)),
                )
            val command = ctx.newBuildServerMetadataCommand(configProvider)

            val result = command.execute(BuildServerMetadataArgs())

            assertTrue(result.isOk)
            assertEquals(true, result.value.walletInstanceAttestationRequired)
            assertEquals(900, result.value.preferredClientStatusPeriod)
            assertTrue(result.value.tokenEndpointAuthMethodsSupported!!.contains("attest_jwt_client_auth"))
        }

    @Test
    fun testExternalServerReturnsError() =
        runTest {
            val config =
                OAuth2ServerInstanceConfig(
                    mode = AuthorizationServerMode.EXTERNAL,
                    issuer = "https://external-as.example.com",
                )
            val configProvider =
                TestOAuth2ServersConfigProvider(
                    OAuth2ServersConfig(servers = mapOf("default" to config)),
                )
            val command = ctx.newBuildServerMetadataCommand(configProvider)

            val result = command.execute(BuildServerMetadataArgs())

            assertTrue(result.isErr)
        }

    @Test
    fun testNamedServerLookup() =
        runTest {
            val primary =
                OAuth2ServerInstanceConfig(
                    issuer = "https://primary.example.com",
                    revocation = FeaturePolicy.SUPPORTED,
                )
            val secondary =
                OAuth2ServerInstanceConfig(
                    issuer = "https://secondary.example.com",
                    revocation = FeaturePolicy.DISABLED,
                )
            val configProvider =
                TestOAuth2ServersConfigProvider(
                    OAuth2ServersConfig(servers = mapOf("primary" to primary, "secondary" to secondary)),
                )
            val command = ctx.newBuildServerMetadataCommand(configProvider)

            val result1 = command.execute(BuildServerMetadataArgs(serverId = "primary"))
            assertTrue(result1.isOk)
            assertNotNull(result1.value.revocationEndpoint)

            val result2 = command.execute(BuildServerMetadataArgs(serverId = "secondary"))
            assertTrue(result2.isOk)
            assertNull(result2.value.revocationEndpoint)
        }

    @Test
    fun testUnknownServerReturnsError() =
        runTest {
            val configProvider = TestOAuth2ServersConfigProvider()
            val command = ctx.newBuildServerMetadataCommand(configProvider)

            val result = command.execute(BuildServerMetadataArgs(serverId = "nonexistent"))

            assertTrue(result.isErr)
        }

    @Test
    fun testLogoutEnabledAdvertisesLogoutEndpoints() =
        runTest {
            // logout advertisement is gated on a dedicated `logout` FeaturePolicy,
            // not `oidc` — OIDF Basic OP leaves `logout` off by default while keeping `oidc` on.
            val config =
                OAuth2ServerInstanceConfig(
                    issuer = "https://auth.example.com",
                    oidc = FeaturePolicy.SUPPORTED,
                    logout = FeaturePolicy.SUPPORTED,
                )
            val configProvider =
                TestOAuth2ServersConfigProvider(
                    OAuth2ServersConfig(servers = mapOf("default" to config)),
                )
            val command = ctx.newBuildServerMetadataCommand(configProvider)

            val result = command.execute(BuildServerMetadataArgs())

            assertTrue(result.isOk)
            val metadata = result.value
            assertEquals("https://auth.example.com/logout", metadata.endSessionEndpoint)
            assertEquals(true, metadata.backchannelLogoutSupported)
            assertEquals(true, metadata.backchannelLogoutSessionSupported)
            assertEquals(true, metadata.frontchannelLogoutSupported)
            assertEquals(true, metadata.frontchannelLogoutSessionSupported)
        }

    @Test
    fun testOidcEnabledButLogoutDisabledOmitsLogoutEndpoints() =
        runTest {
            // OIDF Basic OP shape: OIDC on (UserInfo / ID token), logout off.
            val config =
                OAuth2ServerInstanceConfig(
                    issuer = "https://auth.example.com",
                    oidc = FeaturePolicy.SUPPORTED,
                    logout = FeaturePolicy.DISABLED,
                )
            val configProvider =
                TestOAuth2ServersConfigProvider(
                    OAuth2ServersConfig(servers = mapOf("default" to config)),
                )
            val command = ctx.newBuildServerMetadataCommand(configProvider)

            val result = command.execute(BuildServerMetadataArgs())

            assertTrue(result.isOk)
            val metadata = result.value
            assertNull(metadata.endSessionEndpoint, "end_session_endpoint must be absent when logout is disabled")
            assertNull(metadata.backchannelLogoutSupported)
            assertNull(metadata.backchannelLogoutSessionSupported)
            assertNull(metadata.frontchannelLogoutSupported)
            assertNull(metadata.frontchannelLogoutSessionSupported)
        }

    @Test
    fun testOidcDisabledOmitsLogoutEndpoints() =
        runTest {
            val config =
                OAuth2ServerInstanceConfig(
                    issuer = "https://auth.example.com",
                    oidc = FeaturePolicy.DISABLED,
                )
            val configProvider =
                TestOAuth2ServersConfigProvider(
                    OAuth2ServersConfig(servers = mapOf("default" to config)),
                )
            val command = ctx.newBuildServerMetadataCommand(configProvider)

            val result = command.execute(BuildServerMetadataArgs())

            assertTrue(result.isOk)
            val metadata = result.value
            assertNull(metadata.endSessionEndpoint)
            assertNull(metadata.backchannelLogoutSupported)
            assertNull(metadata.backchannelLogoutSessionSupported)
            assertNull(metadata.frontchannelLogoutSupported)
        }

    @Test
    fun testBaseUrlOverride() =
        runTest {
            // No `issuer` configured, so the per-request `baseUrlOverride` (resolved by the HTTP
            // shell from `Host` + `X-Forwarded-Proto`) is what discovery uses for outbound URLs.
            val config = OAuth2ServerInstanceConfig()
            val configProvider =
                TestOAuth2ServersConfigProvider(
                    OAuth2ServersConfig(servers = mapOf("default" to config)),
                )
            val command = ctx.newBuildServerMetadataCommand(configProvider)

            val result =
                command.execute(
                    BuildServerMetadataArgs(baseUrlOverride = "https://public.example.com"),
                )

            assertTrue(result.isOk)
            assertEquals("https://public.example.com", result.value.issuer)
            assertEquals("https://public.example.com/token", result.value.tokenEndpoint)
        }

    @Test
    fun testBaseUrlOverrideWinsOverConfiguredIssuer() =
        runTest {
            val config = OAuth2ServerInstanceConfig(issuer = "https://configured.example.com")
            val configProvider =
                TestOAuth2ServersConfigProvider(
                    OAuth2ServersConfig(servers = mapOf("default" to config)),
                )
            val command = ctx.newBuildServerMetadataCommand(configProvider)

            val result =
                command.execute(
                    BuildServerMetadataArgs(baseUrlOverride = "https://public.example.com"),
                )

            assertTrue(result.isOk)
            assertEquals("https://public.example.com", result.value.issuer)
            assertEquals("https://public.example.com/token", result.value.tokenEndpoint)
            assertEquals("https://public.example.com/authorize", result.value.authorizationEndpoint)
        }
}
