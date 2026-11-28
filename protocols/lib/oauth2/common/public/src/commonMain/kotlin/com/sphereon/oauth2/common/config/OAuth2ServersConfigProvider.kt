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

package com.sphereon.oauth2.common.config

import com.sphereon.core.compat.JsExportCompat
import com.sphereon.core.compat.JsExportIgnoreCompat
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.OptionalBinding

/**
 * Provider for OAuth2 authorization server configuration.
 *
 * Implementations resolve configuration from the App-Tenant-Principal hierarchy.
 *
 * The [serverConfig] property provides the active/default configuration profile
 * for the current context. Commands should use this rather than resolving
 * server IDs manually.
 */
@JsExportCompat
interface OAuth2ServersConfigProvider {
    /**
     * The active server configuration profile.
     *
     * This is the resolved default server config, acting as the current
     * config profile. Commands and handlers should use this property for
     * all config lookups (lifetimes, feature policies, auth methods, etc.).
     */
    val serverConfig: OAuth2ServerInstanceConfig
        get() = getDefaultServer()

    fun getConfig(): OAuth2ServersConfig

    /**
     * Reads the configuration again from its backing stores, bypassing any snapshot they serve
     * from, and returns it. Used when a request names a server the current view does not contain,
     * which happens while a server created moments ago has not reached this process's snapshot yet.
     * A provider without a snapshot keeps the default.
     */
    @JsExportIgnoreCompat
    suspend fun reloadConfig(): OAuth2ServersConfig = getConfig()

    fun getServer(id: String): OAuth2ServerInstanceConfig?

    fun getDefaultServer(): OAuth2ServerInstanceConfig

    /**
     * Resolve the effective issuer for a server instance.
     *
     * Resolution order:
     * 1. Explicit `issuer` on the config (takes precedence)
     * 2. `issuerTemplate` with `{tenant-id}` interpolated
     */
    fun resolveIssuer(
        serverId: String,
        tenantId: String,
    ): String
}

/** Optional configuration view for routing and building public discovery documents. */
interface OAuth2PublicDiscoveryConfigProvider {
    fun publicDiscoveryView(): OAuth2ServersConfigProvider

    /** Captures the issuer selection and public URL settings for a discovery request. */
    suspend fun publicDiscoveryRoutingView(): OAuth2ServersConfigProvider = publicDiscoveryView()
}

/** Providers with a single configuration view keep their existing behavior. */
fun OAuth2ServersConfigProvider.forPublicDiscovery(): OAuth2ServersConfigProvider =
    (this as? OAuth2PublicDiscoveryConfigProvider)?.publicDiscoveryView() ?: this

suspend fun OAuth2ServersConfigProvider.forPublicDiscoveryRouting(): OAuth2ServersConfigProvider =
    (this as? OAuth2PublicDiscoveryConfigProvider)?.publicDiscoveryRoutingView() ?: this

/**
 * Exposes [OAuth2ServersConfigProvider] as an optional graph accessor so that consumers declaring
 * `OAuth2ServersConfigProvider? = null` constructor parameters resolve cleanly under the Metro
 * `nullable type key`. The IDK
 * [com.sphereon.oauth2.server.authorization.impl.config.OAuth2ServersConfigBinder] adds a second
 * `@ContributesBinding(SessionScope::class, binding = binding<OAuth2ServersConfigProvider?>())`
 * so this default `null` body is overridden whenever the oauth2-server-impl module is on the
 * classpath.
 */
@ContributesTo(SessionScope::class)
interface OAuth2ServersConfigProviderOptionalProvider {
    @OptionalBinding
    val optionalOAuth2ServersConfigProvider: OAuth2ServersConfigProvider? get() = null
}
