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

import com.sphereon.oauth2.common.config.OAuth2ServerInstanceConfig
import com.sphereon.oauth2.common.config.OAuth2ServerInstanceIdProvider
import com.sphereon.oauth2.common.config.OAuth2ServersConfig
import com.sphereon.oauth2.common.config.OAuth2ServersConfigProvider

/**
 * The configuration key of the authorization server that handles the current request, as token minting selects it.
 *
 * The HTTP adapter sets the active server id at the entry of every endpoint, and access-token minting refuses a
 * configured deployment without one, so whenever a token is minted this returns the key. The id is matched to the
 * configured key the same way minting matches it, so a normalised alias yields the canonical key. Null only when no
 * server is active, which in a configured deployment means no token can be minted either.
 */
internal fun activeServerKey(
    asInstanceIdProvider: OAuth2ServerInstanceIdProvider,
    configProvider: OAuth2ServersConfigProvider,
): String? {
    val active = asInstanceIdProvider.currentAsInstanceId()?.takeIf { it.isNotBlank() } ?: return null
    return runCatching { configProvider.getConfig().matchedServerKey(active) }.getOrNull() ?: active
}

/** Configuration of a process without any configured authorization server, for direct construction outside DI. */
internal object UnconfiguredServersConfigProvider : OAuth2ServersConfigProvider {
    private val config = OAuth2ServersConfig(explicitlyConfigured = false)

    override fun getConfig(): OAuth2ServersConfig = config

    override fun getServer(id: String): OAuth2ServerInstanceConfig? = config.getServer(id)

    override fun getDefaultServer(): OAuth2ServerInstanceConfig = config.getDefaultServer()

    override fun resolveIssuer(
        serverId: String,
        tenantId: String,
    ): String = error("No authorization server is configured")
}

/** An [OAuth2ServerInstanceIdProvider] with no active server. */
internal object NoActiveServerInstance : OAuth2ServerInstanceIdProvider {
    override fun currentAsInstanceId(): String? = null
}
