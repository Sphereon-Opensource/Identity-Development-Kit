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

package com.sphereon.oauth2.server.authorization.impl.config

import com.sphereon.core.api.cache.DefaultCacheManager
import com.sphereon.core.api.cache.MapCacheBackend
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.oauth2.common.config.AuthorizationServerMode
import com.sphereon.oauth2.common.config.DefaultOAuth2ServerInstanceIdProvider
import com.sphereon.oauth2.common.config.OAuth2ServerInstanceConfig
import com.sphereon.oauth2.common.config.OAuth2ServersConfig
import com.sphereon.oauth2.common.config.forPublicDiscovery
import com.sphereon.oauth2.common.config.forPublicDiscoveryRouting
import com.sphereon.oauth2.common.config.isEnabled
import com.sphereon.oauth2.server.authorization.impl.command.discovery.HostedDiscoveryMetadataCache
import com.sphereon.oauth2.server.authorization.signing.CapturedAsServerConfig
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Verifies that [OAuth2ServersConfigBinder.discoverServerIds] (exercised indirectly through
 * [OAuth2ServersConfigBinder.getConfig]) discovers configured server ids via a keyspace scan
 * over `oauth2.servers.*`.
 *
 * The contract under test:
 *  1. every id with at least one property under `oauth2.servers.<id>.<...>` appears in the
 *     resulting servers map, regardless of the operator's chosen id name (`production`,
 *     `auth-eu`, `staging-rp`, etc.);
 *  2. multiple properties under the same id deduplicate to a single map entry;
 *  3. the reserved `oauth2.servers.default-server` sibling key, which selects which discovered
 *     id is the default, never appears in the discovered set as a server named `default-server`;
 *  4. an empty keyspace falls back to the built-in `default` server entry so a fresh deployment
 *     still has a usable [OAuth2ServersConfig].
 */
class OAuth2ServersConfigBinderDiscoveryTest {
    private val prefix = OAuth2ServerInstanceConfig.CONFIG_PREFIX

    @Test
    fun publicDiscoveryViewSkipsSecretsAndLeavesFullConfigurationAvailable() {
        val server = "$prefix.default"
        val binder = newBinder(
            mapOf(
                "$server.issuer" to "https://as.example",
                "$server.oidc" to "SUPPORTED",
                "$server.client-secret" to "synthetic-test-value",
                "$server.internal-clients.worker.client-id" to "internal-client",
                "$server.internal-clients.worker.client-secret" to "synthetic-test-client-secret",
            ),
        )
        val projected = binder.forPublicDiscovery().serverConfig
        assertEquals("https://as.example", projected.issuer)
        assertTrue(projected.oidc.isEnabled)
        assertNull(projected.clientSecret)
        assertTrue(projected.internalClients.isEmpty())

        val complete = binder.serverConfig
        assertEquals("synthetic-test-value", complete.clientSecret)
        assertEquals("internal-client", complete.internalClients.getValue("worker").clientId)
    }

    @Test
    fun publicRoutingSkipsConfigurationReadsAcrossRequestsUntilRevisionChanges() = runTest {
        val issuer = "$prefix.default.issuer"
        val server = "$prefix.default"
        val properties = TypeAwarePrincipalConfigService(
            mapOf(
                issuer to "https://old-as.example",
                "$server.oidc" to "SUPPORTED",
                "$server.trust-forwarded-headers" to true,
                "$server.client-secret" to "synthetic-test-value",
            ),
        )
        val otherTenant = TypeAwarePrincipalConfigService(mapOf(issuer to "https://other-as.example"))
        val manager = DefaultCacheManager().apply { registerBackend(MapCacheBackend()) }
        val cache = HostedDiscoveryMetadataCache(manager)
        fun binder(
            tenantId: String,
            config: TypeAwarePrincipalConfigService = properties,
            anonymous: Boolean = true,
        ): OAuth2ServersConfigBinder {
            val execution = object : SessionExecution by TestSessionExecution(config, tenantId = tenantId) {
                override fun isAnonymous(): Boolean = anonymous
            }
            return OAuth2ServersConfigBinder(execution, DefaultOAuth2ServerInstanceIdProvider(), cache)
        }

        val initial = binder("tenant-a").forPublicDiscoveryRouting().serverConfig
        assertEquals("https://old-as.example", initial.issuer)
        assertTrue(initial.oidc.isEnabled)
        assertTrue(initial.trustForwardedHeaders)
        assertNull(initial.clientSecret)
        val reads = properties.propertyReadCount

        val warm = binder("tenant-a").forPublicDiscoveryRouting()
        assertEquals(initial, warm.serverConfig)
        assertEquals(reads, properties.propertyReadCount)
        assertEquals("https://other-as.example", binder("tenant-b", otherTenant).forPublicDiscoveryRouting().serverConfig.issuer)
        val principalConfig = TypeAwarePrincipalConfigService(mapOf(issuer to "https://principal-as.example"))
        assertEquals(
            "https://principal-as.example",
            binder("tenant-a", principalConfig, anonymous = false).forPublicDiscoveryRouting().serverConfig.issuer,
        )

        properties.putProperty(issuer, "https://new-as.example")
        val updated = binder("tenant-a").forPublicDiscoveryRouting().serverConfig
        assertEquals("https://new-as.example", updated.issuer)
        assertTrue(properties.propertyReadCount > reads)
        assertEquals(updated, warm.reloadConfig().getDefaultServer())
    }

    private fun distinctIssuerHostedBinder() = newBinder(
        mapOf(
            "$prefix.default-server" to "primary",
            "$prefix.primary.mode" to "HOSTED",
            "$prefix.primary.issuer" to "https://as.example/primary",
            "$prefix.hosted-slug.mode" to "HOSTED",
            "$prefix.hosted-slug.issuer" to "https://as.example/tenant-a",
        ),
        normalizeKeys = true,
    )

    @Test
    fun normalizedNonDefaultHostedSlugKeepsItsWholeConfiguration() {
        val binder = newBinder(mapOf(
            "$prefix.default-server" to "primary",
            "$prefix.primary.issuer" to "https://tenant.example/as/primary",
            "$prefix.wallet-proxy.issuer" to "https://tenant.example/as/wallet-proxy",
            "$prefix.wallet-proxy.mode" to "HOSTED",
            "$prefix.wallet-proxy.oidc" to "REQUIRED",
            "$prefix.wallet-proxy.user-provider.mode" to "federated",
        ), normalizeKeys = true)
        assertEquals(setOf("primary", "wallet-proxy"), binder.getConfig().servers.keys)
        assertEquals("https://tenant.example/as/wallet-proxy", binder.getServer("wallet-proxy")?.issuer)
        assertEquals(binder.getServer("wallet-proxy"), binder.getServer("wallet.proxy"))
        assertTrue(requireNotNull(binder.getServer("wallet-proxy")).oidc.isEnabled)
    }

    @Test
    fun realBinderRootLookupResolvesUniqueNormalizedSlugWithDistinctIssuerPath() {
        val binder = distinctIssuerHostedBinder()
        val root = binder.getConfig()

        assertEquals(setOf("primary", "hosted.slug"), root.servers.keys)
        assertEquals("https://as.example/tenant-a", binder.getServer("hosted-slug")?.issuer)
        val selectedFromRoot = assertNotNull(root.getServer("hosted-slug"))
        assertEquals("https://as.example/tenant-a", selectedFromRoot.issuer)
        assertEquals(binder.getServer("hosted-slug"), selectedFromRoot)
    }

    @Test
    fun capturedSelectionUsesTheUniqueBoundRootKeyForDistinctIssuerPath() {
        val binder = distinctIssuerHostedBinder()
        val root = binder.getConfig()
        assertEquals(setOf("primary", "hosted.slug"), root.servers.keys)
        assertEquals("https://as.example/tenant-a", binder.getServer("hosted-slug")?.issuer)

        val attempt = runCatching { CapturedAsServerConfig.select(root, "hosted-slug") }
        assertTrue(attempt.isSuccess, "unique normalized hosted slug must bind to the captured root server")
        val captured = attempt.getOrThrow()

        assertEquals("hosted.slug", captured.serverKey)
        assertEquals("https://as.example/tenant-a", captured.server?.issuer)
        assertEquals(root.getServer("hosted-slug"), captured.server)
    }

    @Test
    fun exactRootKeyWinsBeforeNormalizedAliasEvenWhenTheyCollide() {
        val exact = OAuth2ServerInstanceConfig(mode = AuthorizationServerMode.HOSTED, issuer = "https://as.example/exact")
        val other = OAuth2ServerInstanceConfig(mode = AuthorizationServerMode.HOSTED, issuer = "https://as.example/other")
        val root = OAuth2ServersConfig(defaultServer = "hosted-slug", servers = mapOf("hosted-slug" to exact, "hosted.slug" to other))

        val captured = CapturedAsServerConfig.select(root, "hosted-slug")

        assertEquals(exact, root.getServer("hosted-slug"))
        assertEquals("hosted-slug", captured.serverKey)
        assertEquals(exact, captured.server)
    }

    @Test
    fun ambiguousNonExactNormalizedAliasCannotSelectEitherHostedServer() {
        val first = OAuth2ServerInstanceConfig(mode = AuthorizationServerMode.HOSTED, issuer = "https://as.example/first")
        val second = OAuth2ServerInstanceConfig(mode = AuthorizationServerMode.HOSTED, issuer = "https://as.example/second")
        val root = OAuth2ServersConfig(defaultServer = "hosted-slug", servers = mapOf("hosted-slug" to first, "hosted.slug" to second))

        assertNull(root.getServer("hosted_slug"))
        assertFailsWith<IllegalStateException> { CapturedAsServerConfig.select(root, "hosted_slug") }
    }

    @Test
    fun uniqueNormalizedExternalAliasRemainsIneligibleForHostedCapture() {
        val binder = newBinder(
            mapOf(
                "$prefix.default-server" to "primary",
                "$prefix.primary.mode" to "HOSTED",
                "$prefix.primary.issuer" to "https://as.example/primary",
                "$prefix.hosted-slug.mode" to "EXTERNAL",
                "$prefix.hosted-slug.issuer" to "https://as.example/tenant-a",
            ),
            normalizeKeys = true,
        )
        val root = binder.getConfig()
        assertEquals(setOf("primary", "hosted.slug"), root.servers.keys)
        assertEquals(AuthorizationServerMode.EXTERNAL, binder.getServer("hosted-slug")?.mode)
        assertEquals(AuthorizationServerMode.EXTERNAL, root.getServer("hosted-slug")?.mode)

        assertFailsWith<IllegalArgumentException> { CapturedAsServerConfig.select(root, "hosted-slug") }
    }

    @Test
    fun configuredMissingBlankAndImplicitDefaultSelectionsStayFailClosed() {
        val hosted = OAuth2ServerInstanceConfig(mode = AuthorizationServerMode.HOSTED, issuer = "https://as.example/exact")
        val configured = OAuth2ServersConfig(defaultServer = "exact", servers = mapOf("exact" to hosted))
        assertFailsWith<IllegalArgumentException> { CapturedAsServerConfig.select(configured, null) }
        assertFailsWith<IllegalArgumentException> { CapturedAsServerConfig.select(configured, " ") }
        assertFailsWith<IllegalStateException> { CapturedAsServerConfig.select(configured, "missing") }
        val synthesized = OAuth2ServersConfig(explicitlyConfigured = false)
        assertFailsWith<IllegalArgumentException> { CapturedAsServerConfig.select(synthesized, "default") }
    }

    @Test
    fun discoversOperatorChosenServerIdsViaKeyspaceScan() {
        val properties =
            mapOf<String, Any>(
                "$prefix.production.mode" to "HOSTED",
                "$prefix.production.issuer" to "https://auth.example.com",
                "$prefix.auth-eu.mode" to "HOSTED",
                "$prefix.auth-eu.issuer-template" to "https://auth.eu.example.com/{tenant-id}",
                "$prefix.staging-rp.mode" to "EXTERNAL",
                "$prefix.staging-rp.issuer" to "https://staging.example.com",
            )
        val binder = newBinder(properties)

        val config = binder.getConfig()
        assertEquals(setOf("production", "auth-eu", "staging-rp"), config.servers.keys)
        assertNotNull(config.servers["production"])
        assertNotNull(config.servers["auth-eu"])
        assertNotNull(config.servers["staging-rp"])
    }

    @Test
    fun reservedDefaultServerKeyIsNotDiscoveredAsAServerId() {
        val properties =
            mapOf<String, Any>(
                "$prefix.default-server" to "production",
                "$prefix.production.mode" to "HOSTED",
                "$prefix.production.issuer" to "https://auth.example.com",
            )
        val binder = newBinder(properties)

        val config = binder.getConfig()
        // The reserved "default-server" sibling key selects which id is default; it is not itself
        // a server id and must not appear in the servers map.
        assertEquals(setOf("production"), config.servers.keys)
        assertNull(config.servers["default-server"], "default-server must not be discovered as a server id")
        assertEquals("production", config.defaultServer)
    }

    @Test
    fun normalizedReservedDefaultServerKeyIsNotDiscoveredAsDefaultServerId() {
        val properties =
            mapOf<String, Any>(
                "$prefix.default.server" to "production",
                "$prefix.production.mode" to "HOSTED",
                "$prefix.production.issuer" to "https://auth.example.com",
            )
        val binder = newBinder(properties)

        val config = binder.getConfig()
        assertEquals(setOf("production"), config.servers.keys)
        assertNull(config.servers["default"], "normalized default.server selector must not create a default server id")
        assertEquals("production", config.defaultServer)
    }

    @Test
    fun deduplicatesMultiplePropertiesUnderTheSameServerId() {
        val properties =
            mapOf<String, Any>(
                "$prefix.production.mode" to "HOSTED",
                "$prefix.production.issuer" to "https://auth.example.com",
                "$prefix.production.access-token-lifetime-seconds" to 1800,
                "$prefix.production.session.idle-ttl-seconds" to 600,
            )
        val binder = newBinder(properties)

        val config = binder.getConfig()
        assertEquals(setOf("production"), config.servers.keys)
    }

    @Test
    fun emptyKeyspaceFallsBackToBuiltInDefaultServer() {
        val binder = newBinder(emptyMap())
        val config = binder.getConfig()

        // No properties means the binder must still provide a working default server entry so
        // resolveIssuer / getDefaultServer don't crash on a fresh deployment.
        assertTrue(config.servers.isNotEmpty(), "default server map must not be empty for an unconfigured binder")
        assertEquals("default", config.defaultServer)
    }

    @Test
    fun defaultServerSelectorRecoversWhenPrefixSnapshotIsStaleEmpty() {
        val properties =
            mapOf<String, Any>(
                "$prefix.default-server" to "phase168830",
                "$prefix.phase168830.mode" to "HOSTED",
                "$prefix.phase168830.issuer" to "https://phase168830.saas.localtest.me",
                "$prefix.phase168830.oidc" to "SUPPORTED",
            )
        val binder =
            newBinder(
                properties,
                subPropertiesOverride = { _, _, _ -> emptyMap() },
            )

        val config = binder.getConfig()
        assertEquals(setOf("phase168830"), config.servers.keys)
        assertEquals("phase168830", config.defaultServer)
        assertEquals("https://phase168830.saas.localtest.me", config.getDefaultServer().issuer)
        assertTrue(config.getDefaultServer().oidc.isEnabled)
    }

    @Test
    fun defaultServerSelectorRemainsAuthoritativeForNormalizedSlugSegments() {
        val serverId = "tenant-alpha"
        val properties =
            mapOf<String, Any>(
                "$prefix.default-server" to serverId,
                "$prefix.$serverId.mode" to "HOSTED",
                "$prefix.$serverId.issuer" to "https://tenant-alpha.saas.localtest.me",
            )
        val binder = newBinder(properties, normalizeKeys = true)

        val config = binder.getConfig()
        assertEquals(setOf(serverId), config.servers.keys)
        assertEquals(serverId, config.defaultServer)
        assertEquals("https://tenant-alpha.saas.localtest.me", config.getDefaultServer().issuer)
    }

    private fun newBinder(
        properties: Map<String, Any>,
        subPropertiesOverride: ((Set<String>, Boolean, Map<String, Any>) -> Map<String, Any>)? = null,
        normalizeKeys: Boolean = false,
    ): OAuth2ServersConfigBinder {
        val configService = TypeAwarePrincipalConfigService(properties, subPropertiesOverride, normalizeKeys)
        val execution = TestSessionExecution(configService)
        return OAuth2ServersConfigBinder(execution, com.sphereon.oauth2.common.config.DefaultOAuth2ServerInstanceIdProvider())
    }
}
