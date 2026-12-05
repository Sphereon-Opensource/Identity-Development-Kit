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

import com.sphereon.core.api.conf.ConfigLevel
import com.sphereon.core.api.conf.PrincipalConfigService
import com.sphereon.core.api.conf.PropertyKeyNormalizerImpl
import com.sphereon.core.api.conf.configContentRevision
import com.sphereon.core.api.conf.reloadFromBackingSources
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.di.context.IdentityConstants
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.common.config.AuthorizationServerMode
import com.sphereon.oauth2.common.config.ClientRegistrySourcePrecedence
import com.sphereon.oauth2.common.config.FeaturePolicy
import com.sphereon.oauth2.common.config.InternalClientConfig
import com.sphereon.oauth2.common.config.OAuth2ServerInstanceConfig
import com.sphereon.oauth2.common.config.OAuth2ServerInstanceIdProvider
import com.sphereon.oauth2.common.config.OAuth2ServersConfig
import com.sphereon.oauth2.common.config.OAuth2ServersConfigProvider
import com.sphereon.oauth2.common.config.OAuth2PublicDiscoveryConfigProvider
import com.sphereon.oauth2.common.config.SessionConfig
import com.sphereon.oauth2.common.config.TokenFormat
import com.sphereon.oauth2.common.config.WebAuthnLoginConfig
import com.sphereon.oauth2.common.model.GrantType
import com.sphereon.oauth2.server.authorization.impl.command.discovery.HostedDiscoveryMetadataCache
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.atomicfu.locks.SynchronizedObject
import kotlinx.atomicfu.locks.synchronized
import kotlin.jvm.JvmOverloads
import kotlin.reflect.KClass
import kotlin.time.TimeSource

/**
 * Binds OAuth2 server configuration from IDK's ConfigService.
 *
 * Configuration uses the prefix "oauth2.servers":
 *
 * ```properties
 * sphereon.app.oauth2.servers.default-server=primary
 * sphereon.app.oauth2.servers.primary.mode=HOSTED
 * sphereon.app.oauth2.servers.primary.issuer=https://auth.example.com
 * sphereon.app.oauth2.servers.primary.access-token-lifetime-seconds=1800
 * sphereon.app.oauth2.servers.primary.revocation=SUPPORTED
 * ```
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<OAuth2ServersConfigProvider>())
@ContributesBinding(SessionScope::class, binding = binding<OAuth2ServersConfigProvider?>())
class OAuth2ServersConfigBinder @JvmOverloads constructor(
    private val execution: SessionExecution,
    private val asInstanceIdProvider: OAuth2ServerInstanceIdProvider,
    private val hostedDiscoveryCache: HostedDiscoveryMetadataCache? = null,
) : OAuth2ServersConfigProvider, OAuth2PublicDiscoveryConfigProvider {
    private val keyNormalizer = PropertyKeyNormalizerImpl.Default
    private val configCacheLock = SynchronizedObject()
    private var cachedConfig: RevisionedServersConfig? = null
    private var cachedDiscoveryConfig: RevisionedServersConfig? = null

    private val discoveryView: OAuth2ServersConfigProvider by lazy { DiscoveryView() }

    override fun publicDiscoveryView(): OAuth2ServersConfigProvider = discoveryView

    override suspend fun publicDiscoveryRoutingView(): OAuth2ServersConfigProvider {
        val cache = hostedDiscoveryCache?.routing ?: return discoveryView
        if (!execution.isAnonymous()) return discoveryView
        val tenantId = execution.tenantId.takeUnless { it.isBlank() || it == IdentityConstants.ANONYMOUS_TENANT_ID }
            ?: return discoveryView
        val principalConfig = configService
        suspend fun loadRouting(reload: Boolean): OAuth2ServersConfig {
            if (reload) {
                principalConfig.reloadFromBackingSources()
            } else {
                val revision = principalConfig.configContentRevision(refresh = false)
                val cached = cache.getTenant(tenantId, revision.toString())
                if (cached != null && principalConfig.configContentRevision(refresh = false) == revision) return cached
            }
            val entry = resolveConfig(publicDiscovery = true)
            val routing = entry.config.copy(
                servers = entry.config.servers.mapValues { (_, config) ->
                    OAuth2ServerInstanceConfig(
                        mode = config.mode,
                        issuer = config.issuer,
                        issuerTemplate = config.issuerTemplate,
                        oidc = config.oidc,
                        trustForwardedHeaders = config.trustForwardedHeaders,
                    )
                },
            )
            if (principalConfig.configContentRevision(refresh = false) == entry.revision) {
                cache.putTenant(tenantId, entry.revision.toString(), routing)
            }
            return routing
        }
        return DiscoveryView(loadRouting(reload = false)) { loadRouting(reload = true) }
    }

    private inner class DiscoveryView(
        private var preparedRouting: OAuth2ServersConfig? = null,
        private val reloadRouting: (suspend () -> OAuth2ServersConfig)? = null,
    ) : OAuth2ServersConfigProvider {
        override fun getConfig(): OAuth2ServersConfig = preparedRouting ?: resolveConfig(publicDiscovery = true).config

        override suspend fun reloadConfig(): OAuth2ServersConfig {
            reloadRouting?.let { reload ->
                return reload().also { preparedRouting = it }
            }
            configService.reloadFromBackingSources()
            return getConfig()
        }

        override fun getServer(id: String): OAuth2ServerInstanceConfig? = getConfig().getServer(id)

        override val serverConfig: OAuth2ServerInstanceConfig
            get() = selectActiveServer(getConfig())

        override fun getDefaultServer(): OAuth2ServerInstanceConfig = getConfig().getDefaultServer()

        override fun resolveIssuer(serverId: String, tenantId: String): String =
            requireNotNull(getServer(serverId)) { "OAuth2 server '$serverId' not found in configuration" }
                .resolveIssuer(serverId, tenantId)
    }

    private val configService: PrincipalConfigService
        get() = execution.conf.conf(ConfigLevel.PRINCIPAL) as PrincipalConfigService

    private val prefix: String
        get() = OAuth2ServerInstanceConfig.CONFIG_PREFIX

    /**
     * Resolves the principal view once per content revision for this request.
     *
     * Token handling consults the server configuration from DPoP, client-registry, grant, and
     * signing stages. Re-scanning the same principal property view in every stage is both
     * redundant and expensive for a large internal-client registry. The binder is SessionScope,
     * so this cache cannot cross a principal boundary or extend secret lifetime beyond the
     * request. A content-revision change within the request invalidates it immediately.
     */
    override fun getConfig(): OAuth2ServersConfig = resolveConfig(publicDiscovery = false).config

    private fun resolveConfig(publicDiscovery: Boolean): RevisionedServersConfig {
        while (true) {
            val principalConfig = configService
            val refreshStarted = TimeSource.Monotonic.markNow()
            val refreshedRevision = principalConfig.configContentRevision()
            val revisionRefreshMs = refreshStarted.elapsedNow().inWholeMilliseconds
            val resolved =
                synchronized(configCacheLock) {
                    // Invalidation can race the refresh above. Never bind or publish a config for
                    // a revision that is no longer current.
                    if (principalConfig.configContentRevision(refresh = false) != refreshedRevision) {
                        return@synchronized null
                    }
                    (if (publicDiscovery) cachedDiscoveryConfig else cachedConfig)
                        ?.takeIf { it.revision == refreshedRevision }
                        ?: run {
                            val bindStarted = TimeSource.Monotonic.markNow()
                            val loaded = loadConfig(publicDiscovery)
                            reportBind(revisionRefreshMs, bindStarted.elapsedNow().inWholeMilliseconds, loaded.servers.size)
                            if (principalConfig.configContentRevision(refresh = false) != refreshedRevision) {
                                null
                            } else {
                                val entry = RevisionedServersConfig(refreshedRevision, loaded)
                                if (publicDiscovery) cachedDiscoveryConfig = entry else cachedConfig = entry
                                entry
                            }
                        }
                }
            if (resolved != null) return resolved
        }
    }

    /**
     * One debug line per actual bind: how long the revision refresh before it and the bind took, and
     * how many servers were bound. Numbers only. A failed log write never fails the bind.
     */
    private fun reportBind(
        revisionRefreshMs: Long,
        bindMs: Long,
        servers: Int,
    ) {
        try {
            execution.log.debug {
                "$SERVERS_CONFIG_TIMING_TOKEN revisionRefreshMs=$revisionRefreshMs bindMs=$bindMs servers=$servers"
            }
        } catch (_: Exception) {
            // Timing is best effort.
        }
    }

    override suspend fun reloadConfig(): OAuth2ServersConfig {
        configService.reloadFromBackingSources()
        return getConfig()
    }

    override fun getServer(id: String): OAuth2ServerInstanceConfig? = getConfig().getServer(id)

    override val serverConfig: OAuth2ServerInstanceConfig
        get() = selectActiveServer(getConfig())

    private fun selectActiveServer(root: OAuth2ServersConfig): OAuth2ServerInstanceConfig {
        val activeId = asInstanceIdProvider.currentAsInstanceId() ?: return root.getDefaultServer()
        return requireNotNull(root.getServer(activeId)) {
            "Active OAuth2 server '$activeId' not found in configuration"
        }
    }

    override fun getDefaultServer(): OAuth2ServerInstanceConfig = getConfig().getDefaultServer()

    override fun resolveIssuer(
        serverId: String,
        tenantId: String,
    ): String {
        val server =
            getConfig().getServer(serverId)
                ?: error("OAuth2 server '$serverId' not found in configuration")
        return server.resolveIssuer(serverId, tenantId)
    }

    private fun loadConfig(publicDiscovery: Boolean): OAuth2ServersConfig {
        // One scan of the oauth2.servers.* keyspace per bind. It discovers the server ids and
        // answers every later read of this bind; the map is dropped when this call returns.
        val principalConfig = configService
        val keyspace =
            ServersKeyspace(
                service = principalConfig,
                root = prefix,
                scanned = principalConfig.getSubProperties(prefixes = setOf(prefix), stripPrefix = true),
            )
        val defaultServer =
            keyspace.getPropertyAsString(
                "$prefix.default-server",
                null,
            )
                ?: keyspace.getPropertyAsString(
                    "$prefix.default.server",
                    null,
                )
                ?: "default"

        val serverIds = discoverServerIds(defaultServer, keyspace.scanned)

        val servers =
            if (serverIds.isEmpty()) {
                mapOf("default" to OAuth2ServerInstanceConfig())
            } else {
                serverIds.associateWith { id -> loadServerConfig(id, keyspace, publicDiscovery) }
            }

        return OAuth2ServersConfig(
            defaultServer = defaultServer,
            servers = servers,
            explicitlyConfigured = serverIds.isNotEmpty(),
        )
    }

    /**
     * Discovers configured server ids from the bind's scan of every property under the
     * `oauth2.servers.` keyspace ([stripped], prefix removed). Property sources normalize
     * hyphenated ids into dotted segments, so issuer values are used to recover the canonical
     * slug spelling (for example `wallet-proxy`).
     *
     * For a property map of the form
     * ```
     * oauth2.servers.default-server = production
     * oauth2.servers.production.issuer = https://auth.example.com
     * oauth2.servers.production.mode  = HOSTED
     * oauth2.servers.auth-eu.issuer   = https://auth.eu.example.com
     * ```
     * the scan strips the `oauth2.servers.` prefix, identifies configured instance prefixes,
     * deduplicates, and
     * filters out the reserved [DEFAULT_SERVER_KEY] segment (which selects the default server,
     * not a server named `default-server`). The remaining set is the discovered server ids.
     *
     * The reserved [DEFAULT_SERVER_KEY] is the only sibling-of-server-id key under
     * `oauth2.servers.`; every other key path is `oauth2.servers.<id>.<...>` per the
     * [OAuth2ServerInstanceConfig] property layout.
     */
    private fun discoverServerIds(
        defaultServer: String,
        stripped: Map<String, Any>,
    ): Set<String> {
        if (stripped.isEmpty()) {
            val selectedDefault = defaultServer.trim().takeIf { it.isNotEmpty() && it != "default" }
            if (selectedDefault != null) {
                return setOf(selectedDefault)
            }
            return if (DEFAULT_SERVER_PROBE_KEYS.any { configService.containsProperty("$prefix.default.$it") }) {
                setOf("default")
            } else {
                emptySet()
            }
        }
        val normalizedDefaultServer = keyNormalizer.normalize(defaultServer)
        // Property sources normalize hyphens in instance IDs into dots. An issuer leaf
        // identifies the whole instance prefix; taking its first segment loses non-default
        // hosted servers such as `wallet-proxy`. Where the issuer path supplies that same
        // identifier, retain its original spelling for downstream instance selection.
        val issuerIds = stripped.entries.mapNotNull { (key, value) ->
            val suffix = listOf(".issuer-template", ".issuer.template", ".issuer").firstOrNull(key::endsWith)
                ?: return@mapNotNull null
            val keyId = key.removeSuffix(suffix)
            val pathId = value.toString().substringBefore('?').substringBefore('#').trimEnd('/').substringAfterLast('/')
            val id = if (keyNormalizer.normalize(pathId) == keyNormalizer.normalize(keyId)) pathId else keyId
            keyNormalizer.normalize(keyId) to id
        }.toMap()
        val issuerPrefixes = issuerIds.entries
            .sortedByDescending { it.key.length }
            .map { (key, issuer) -> "$key." to issuer }
        return stripped.keys
            .asSequence()
            .filterNot { it == DEFAULT_SERVER_KEY || it == NORMALIZED_DEFAULT_SERVER_KEY || keyNormalizer.normalize(it) == keyNormalizer.normalize("acr-aal-base-uri") }
            .map { key ->
                if (normalizedDefaultServer.isNotBlank() && (key == normalizedDefaultServer || key.startsWith("$normalizedDefaultServer."))) {
                    defaultServer
                } else {
                    val normalizedKey = keyNormalizer.normalize(key)
                    issuerPrefixes.firstOrNull { (prefix, _) -> normalizedKey.startsWith(prefix) }
                        ?.second
                        ?: key.substringBefore('.')
                }
            }.filter { it.isNotEmpty() }
            .toSet()
    }

    private companion object {
        /**
         * Reserved sibling key under `oauth2.servers.` that selects which discovered server id is
         * the default. Excluded from the discovered-id set so an operator's
         * `oauth2.servers.default-server=production` does not synthesise a phantom server named
         * `default-server`.
         */
        const val DEFAULT_SERVER_KEY = "default-server"
        const val SERVERS_CONFIG_TIMING_TOKEN = "OAUTH2_SERVERS_CONFIG_TIMING"

        /** Former `webauthn` server keys; see [reportRetiredWebAuthnKeys]. */
        val RETIRED_WEBAUTHN_KEYS = listOf("attestation-policy", "user-verification", "allowed-transports", "backup-state-policy")
        const val NORMALIZED_DEFAULT_SERVER_KEY = "default.server"
        const val CLIENT_ID_SUFFIX = ".client.id"
        const val CLIENT_SECRET_SUFFIX = ".client.secret"
        const val GRANT_TYPES_SUFFIX = ".grant.types"
        const val TENANT_ID_SUFFIX = ".tenant.id"
        const val DEFAULT_ACCESS_TOKEN_AUDIENCE_SUFFIX = ".default.access.token.audience"
        const val ALLOWED_ACCESS_TOKEN_AUDIENCES_SUFFIX = ".allowed.access.token.audiences"
        val DEFAULT_SERVER_PROBE_KEYS =
            setOf(
                "mode",
                "issuer",
                "issuer-template",
                "access-token-lifetime-seconds",
                "grant-types-enabled",
                "response-types-supported",
                "scopes-supported",
                "oidc",
                "par",
                "wallet-instance-attestation",
                "introspection",
                "revocation",
                "trust-forwarded-headers",
            )
    }

    private data class RevisionedServersConfig(
        val revision: Long,
        val config: OAuth2ServersConfig,
    )

    /**
     * One bind's view of the `oauth2.servers` keyspace, taken from a single sub-properties scan.
     *
     * The methods mirror the config service calls the binder makes and answer them from [scanned]
     * instead of resolving every key through the layered property sources again. An instance is
     * created per bind inside [loadConfig] and is never stored, so nothing outlives the bind.
     *
     * Read semantics follow the config service:
     * - A key resolves by its exact spelling first, then by its normalized spelling, because the
     *   config service normalizes a requested key while a scan may present either spelling. For
     *   a normalized spelling the first scanned entry wins, as the highest-precedence source does.
     * - A typed read converts only canonical forms that the config service converts the same way
     *   in every implementation: a value already of the requested type, a plain decimal string
     *   for Int or Long, and exactly `true` or `false` for Boolean. Any other form goes to the
     *   config service as a single read, so its own conversion decides the result as before.
     * - A string read returns a scanned string as is. Any other value type goes to the config
     *   service as a single read.
     * - A key that is absent from the scan returns the given default.
     *
     * An empty scan answers nothing: every read then goes to the config service, as before. This
     * keeps the behaviour for a property view whose bulk snapshot is empty while single keys still
     * resolve.
     *
     * Secrets are never answered from the scan: [getSecretAsString] always reads through the
     * config service.
     */
    private class ServersKeyspace(
        private val service: PrincipalConfigService,
        private val root: String,
        val scanned: Map<String, Any>,
    ) {
        private val keyNormalizer = PropertyKeyNormalizerImpl.Default
        private val fromScan = scanned.isNotEmpty()
        private val normalizedKeys = scanned.keys.associateWith(keyNormalizer::normalize)
        private val byNormalizedKey: Map<String, Any> =
            buildMap {
                for ((key, normalizedKey) in normalizedKeys) {
                    if (!containsKey(normalizedKey)) {
                        put(normalizedKey, scanned.getValue(key))
                    }
                }
            }

        fun getPropertyAsString(
            key: String,
            defaultValue: String?,
        ): String? {
            if (!fromScan) return service.getPropertyAsString(key, defaultValue)
            val relative = relativeKey(key) ?: return service.getPropertyAsString(key, defaultValue)
            val value = scannedValue(relative) ?: return defaultValue
            return value as? String ?: service.getPropertyAsString(key, defaultValue)
        }

        fun <T : Any> getProperty(
            key: String,
            targetType: KClass<T>,
            defaultValue: T?,
        ): T? {
            if (!fromScan) return service.getProperty(key, targetType, defaultValue)
            val relative = relativeKey(key) ?: return service.getProperty(key, targetType, defaultValue)
            val value = scannedValue(relative) ?: return defaultValue
            return canonicalValue(value, targetType) ?: service.getProperty(key, targetType, defaultValue)
        }

        fun getSubProperties(
            prefixes: Set<String>,
            stripPrefix: Boolean,
        ): Map<String, Any> {
            if (!fromScan || !stripPrefix || prefixes.size != 1) return service.getSubProperties(prefixes, stripPrefix)
            val relativePrefix = relativeKey(prefixes.single()) ?: return service.getSubProperties(prefixes, stripPrefix)
            val normalizedPrefix = keyNormalizer.normalize(relativePrefix)
            val relativeTree = "$relativePrefix."
            val normalizedTree = "$normalizedPrefix."
            val result = LinkedHashMap<String, Any>()
            for ((key, normalizedKey) in normalizedKeys) {
                val remainder =
                    remainderUnder(key, relativePrefix, relativeTree)
                        ?: remainderUnder(normalizedKey, normalizedPrefix, normalizedTree)
                        ?: continue
                if (!result.containsKey(remainder)) {
                    result[remainder] = scanned.getValue(key)
                }
            }
            return result
        }

        fun getSecretAsString(key: String): String? = service.getPropertyAsString(key, null)

        private fun scannedValue(relative: String): Any? = scanned[relative] ?: byNormalizedKey[keyNormalizer.normalize(relative)]

        private fun relativeKey(key: String): String? = if (key.startsWith("$root.")) key.substring(root.length + 1) else null

        private fun remainderUnder(
            key: String,
            prefix: String,
            subtreePrefix: String,
        ): String? =
            when {
                key.startsWith(subtreePrefix) -> key.substring(subtreePrefix.length)
                key == prefix -> ""
                else -> null
            }

        @Suppress("UNCHECKED_CAST")
        private fun <T : Any> canonicalValue(
            value: Any,
            targetType: KClass<T>,
        ): T? =
            when (targetType) {
                String::class -> value as? String
                Int::class -> value as? Int ?: (value as? String)?.toIntOrNull()
                Long::class -> value as? Long ?: (value as? String)?.toLongOrNull()
                Boolean::class -> value as? Boolean ?: (value as? String)?.toBooleanStrictOrNull()
                else -> null
            } as T?
    }

    private fun loadServerConfig(
        id: String,
        keyspace: ServersKeyspace,
        publicDiscovery: Boolean,
    ): OAuth2ServerInstanceConfig {
        val serverPrefix = "$prefix.$id"
        val defaults = OAuth2ServerInstanceConfig()

        return OAuth2ServerInstanceConfig(
            mode =
                keyspace
                    .getPropertyAsString("$serverPrefix.mode", null)
                    ?.let { runCatching { AuthorizationServerMode.valueOf(it.uppercase()) }.getOrNull() }
                    ?: defaults.mode,
            issuerTemplate = keyspace.getPropertyAsString("$serverPrefix.issuer-template", null),
            clientRegistrySourcePrecedence =
                ClientRegistrySourcePrecedence
                    .fromConfigValue(keyspace.getPropertyAsString("$serverPrefix.client-registry-source-precedence", null))
                    ?: defaults.clientRegistrySourcePrecedence,
            acrAalBaseUri = keyspace.getPropertyAsString(com.sphereon.core.api.service.HttpsAcrAalVocabulary.TENANT_CONFIG_KEY, defaults.acrAalBaseUri) ?: defaults.acrAalBaseUri,
            issuer = keyspace.getPropertyAsString("$serverPrefix.issuer", null),
            // When the AS has no configured issuer, outbound URLs fall back to the request's
            // `X-Forwarded-Proto`/`Host`. Honoring those headers is only safe behind a trusted
            // proxy, so deployments that terminate at an untrusted edge set this false and rely
            // on a configured issuer or a per-tenant OAUTH2_AUTHORIZATION_SERVER binding instead.
            // Default stays true (correct for a single trusted gateway); this binder makes the
            // knob live so a hardened deployment can turn it off.
            trustForwardedHeaders =
                keyspace.getProperty(
                    "$serverPrefix.trust-forwarded-headers",
                    Boolean::class,
                    defaults.trustForwardedHeaders,
                ) ?: defaults.trustForwardedHeaders,
            accessTokenLifetimeSeconds =
                keyspace.getProperty(
                    "$serverPrefix.access-token-lifetime-seconds",
                    Int::class,
                    defaults.accessTokenLifetimeSeconds,
                ) ?: defaults.accessTokenLifetimeSeconds,
            refreshTokenLifetimeSeconds =
                keyspace.getProperty(
                    "$serverPrefix.refresh-token-lifetime-seconds",
                    Int::class,
                    defaults.refreshTokenLifetimeSeconds,
                ) ?: defaults.refreshTokenLifetimeSeconds,
            authorizationCodeLifetimeSeconds =
                keyspace.getProperty(
                    "$serverPrefix.authorization-code-lifetime-seconds",
                    Int::class,
                    defaults.authorizationCodeLifetimeSeconds,
                ) ?: defaults.authorizationCodeLifetimeSeconds,
            tokenFormat =
                keyspace
                    .getPropertyAsString("$serverPrefix.token-format", null)
                    ?.let { runCatching { TokenFormat.valueOf(it.uppercase()) }.getOrNull() }
                    ?: defaults.tokenFormat,
            refreshTokenRotation =
                keyspace.getProperty(
                    "$serverPrefix.refresh-token-rotation",
                    Boolean::class,
                    defaults.refreshTokenRotation,
                ) ?: defaults.refreshTokenRotation,
            refreshTokenRetryGracePeriodSeconds =
                keyspace.getProperty(
                    "$serverPrefix.refresh-token-retry-grace-period-seconds",
                    Int::class,
                    defaults.refreshTokenRetryGracePeriodSeconds,
                ) ?: defaults.refreshTokenRetryGracePeriodSeconds,
            grantTypesEnabled =
                keyspace
                    .getPropertyAsString("$serverPrefix.grant-types-enabled", null)
                    ?.split(",")
                    ?.map { it.trim() }
                    ?.toSet()
                    ?: defaults.grantTypesEnabled,
            responseTypesSupported =
                keyspace
                    .getPropertyAsString("$serverPrefix.response-types-supported", null)
                    ?.split(",")
                    ?.map { it.trim() }
                    ?.toSet()
                    ?: defaults.responseTypesSupported,
            scopesSupported =
                keyspace
                    .getPropertyAsString("$serverPrefix.scopes-supported", null)
                    ?.split(",")
                    ?.mapNotNull { it.trim().takeIf { value -> value.isNotEmpty() } },
            authorizationDetailsTypesSupported =
                keyspace
                    .getPropertyAsString("$serverPrefix.authorization-details-types-supported", null)
                    ?.split(",")
                    ?.mapNotNull { it.trim().takeIf { value -> value.isNotEmpty() } }
                    ?.takeIf { it.isNotEmpty() },
            // OpenID Connect
            oidc = readFeaturePolicy(keyspace, "$serverPrefix.oidc", defaults.oidc),
            requireRedirectUriInPushedAuthorizationRequests =
                keyspace.getProperty(
                    "$serverPrefix.require-redirect-uri-in-pushed-authorization-requests",
                    Boolean::class,
                    defaults.requireRedirectUriInPushedAuthorizationRequests,
                ) ?: defaults.requireRedirectUriInPushedAuthorizationRequests,
            // OIDC RP-Initiated Logout 1.0 + Front-Channel Logout 1.0 + Back-Channel Logout 1.0
            logout = readFeaturePolicy(keyspace, "$serverPrefix.logout", defaults.logout),
            idTokenLifetimeSeconds =
                keyspace.getProperty(
                    "$serverPrefix.id-token-lifetime-seconds",
                    Int::class,
                    defaults.idTokenLifetimeSeconds,
                ) ?: defaults.idTokenLifetimeSeconds,
            // Optional knob (deviates from OIDC §5.4 — see model docs):
            // `embed-userinfo-claims-in-id-token: true` forces all projected user
            // claims into the id_token in addition to the standard /userinfo response.
            embedUserinfoClaimsInIdToken =
                keyspace.getProperty(
                    "$serverPrefix.embed-userinfo-claims-in-id-token",
                    Boolean::class,
                    defaults.embedUserinfoClaimsInIdToken,
                ) ?: defaults.embedUserinfoClaimsInIdToken,
            subjectTypesSupported =
                keyspace
                    .getPropertyAsString("$serverPrefix.subject-types-supported", null)
                    ?.split(",")
                    ?.map { it.trim() }
                    ?: defaults.subjectTypesSupported,
            claimsSupported =
                keyspace
                    .getPropertyAsString("$serverPrefix.claims-supported", null)
                    ?.split(",")
                    ?.map { it.trim() },
            userinfoSigningAlgValuesSupported =
                keyspace
                    .getPropertyAsString("$serverPrefix.userinfo-signing-alg-values-supported", null)
                    ?.split(",")
                    ?.map { it.trim() }
                    ?.toSet(),
            introspection = readFeaturePolicy(keyspace, "$serverPrefix.introspection", defaults.introspection),
            revocation = readFeaturePolicy(keyspace, "$serverPrefix.revocation", defaults.revocation),
            par = readFeaturePolicy(keyspace, "$serverPrefix.par", defaults.par),
            federationAutomaticRegistrationMode = readFederationRegistrationMode(keyspace, "$serverPrefix.federation-automatic-registration-mode", defaults.federationAutomaticRegistrationMode),
            tokenExchange = readFeaturePolicy(keyspace, "$serverPrefix.token-exchange", defaults.tokenExchange),
            // RFC 8628 (Device Authorization Grant): feature gate plus the two timing knobs that
            // shape the issued device-authorization record (`expires_in`, `interval`).
            deviceFlow = readFeaturePolicy(keyspace, "$serverPrefix.device-flow", defaults.deviceFlow),
            deviceCodeLifetimeSeconds =
                keyspace.getProperty(
                    "$serverPrefix.device-code-lifetime-seconds",
                    Int::class,
                    defaults.deviceCodeLifetimeSeconds,
                ) ?: defaults.deviceCodeLifetimeSeconds,
            devicePollIntervalSeconds =
                keyspace.getProperty(
                    "$serverPrefix.device-poll-interval-seconds",
                    Int::class,
                    defaults.devicePollIntervalSeconds,
                ) ?: defaults.devicePollIntervalSeconds,
            pkce = readFeaturePolicy(keyspace, "$serverPrefix.pkce", defaults.pkce),
            dpop = readFeaturePolicy(keyspace, "$serverPrefix.dpop", defaults.dpop),
            dpopNonceRequired =
                keyspace.getProperty(
                    "$serverPrefix.dpop-nonce-required",
                    Boolean::class,
                    defaults.dpopNonceRequired,
                ) ?: defaults.dpopNonceRequired,
            iae = readFeaturePolicy(keyspace, "$serverPrefix.iae", defaults.iae),
            pkceMethodsSupported =
                keyspace
                    .getPropertyAsString("$serverPrefix.pkce-methods-supported", null)
                    ?.split(",")
                    ?.map { it.trim() }
                    ?.toSet()
                    ?: defaults.pkceMethodsSupported,
            tokenEndpointAuthMethodsSupported =
                keyspace
                    .getPropertyAsString("$serverPrefix.token-endpoint-auth-methods-supported", null)
                    ?.split(",")
                    ?.map { it.trim() }
                    ?.toSet()
                    ?: defaults.tokenEndpointAuthMethodsSupported,
            introspectionEndpointAuthMethodsSupported =
                keyspace
                    .getPropertyAsString("$serverPrefix.introspection-endpoint-auth-methods-supported", null)
                    ?.split(",")
                    ?.map { it.trim() }
                    ?.toSet()
                    ?: defaults.introspectionEndpointAuthMethodsSupported,
            revocationEndpointAuthMethodsSupported =
                keyspace
                    .getPropertyAsString("$serverPrefix.revocation-endpoint-auth-methods-supported", null)
                    ?.split(",")
                    ?.map { it.trim() }
                    ?.toSet()
                    ?: defaults.revocationEndpointAuthMethodsSupported,
            dpopSigningAlgValuesSupported =
                keyspace
                    .getPropertyAsString("$serverPrefix.dpop-signing-alg-values-supported", null)
                    ?.split(",")
                    ?.map { it.trim() }
                    ?.toSet(),
            // signing-key-alias removed (P0-K4): the AS now owns a SigningKeyStore SPI; per-
            // server signing-key configuration moved to that store and is no longer
            // expressed via this config field.
            signingAlgorithmsSupported =
                keyspace
                    .getPropertyAsString("$serverPrefix.signing-algorithms-supported", null)
                    ?.split(",")
                    ?.map { it.trim() }
                    ?.toSet(),
            idTokenSigningAlgValuesSupported =
                keyspace
                    .getPropertyAsString("$serverPrefix.id-token-signing-alg-values-supported", null)
                    ?.split(",")
                    ?.map { it.trim() }
                    ?.toSet(),
            requestObjectSigningAlgValuesSupported =
                keyspace
                    .getPropertyAsString("$serverPrefix.request-object-signing-alg-values-supported", null)
                    ?.split(",")
                    ?.map { it.trim() }
                    ?.toSet(),
            // EXTERNAL mode fields
            tokenEndpointAuthMethod = keyspace.getPropertyAsString("$serverPrefix.token-endpoint-auth-method", null),
            clientId = keyspace.getPropertyAsString("$serverPrefix.client-id", null),
            // Secret: read through the config service, as before, not from the keyspace scan.
            clientSecret = if (publicDiscovery) null else keyspace.getSecretAsString("$serverPrefix.client-secret"),
            tokenEndpoint = keyspace.getPropertyAsString("$serverPrefix.token-endpoint", null),
            introspectionEndpoint = keyspace.getPropertyAsString("$serverPrefix.introspection-endpoint", null),
            revocationEndpoint = keyspace.getPropertyAsString("$serverPrefix.revocation-endpoint", null),
            jwksUri = keyspace.getPropertyAsString("$serverPrefix.jwks-uri", null),
            internalClients = if (publicDiscovery) emptyMap() else loadInternalClients(serverPrefix, keyspace),
            // OAuth2 Attestation-Based Client Authentication
            // (draft-ietf-oauth-attestation-based-client-auth). Discovery hides the surface
            // entirely until [attestation] is opted in; [attestationChallengeRequired] toggles
            // the /attestation-challenge endpoint and forces the verifier to demand a fresh
            // server-issued nonce in the PoP. The two `*-signing-alg-values-supported` lists
            // cap which JOSE algs the AS will accept on the attestation and PoP JWTs.
            attestation = readFeaturePolicy(keyspace, "$serverPrefix.attestation", defaults.attestation),
            attestationChallengeRequired =
                keyspace.getProperty(
                    "$serverPrefix.attestation-challenge-required",
                    Boolean::class,
                    defaults.attestationChallengeRequired,
                ) ?: defaults.attestationChallengeRequired,
            clientAttestationSigningAlgValuesSupported =
                keyspace
                    .getPropertyAsString("$serverPrefix.client-attestation-signing-alg-values-supported", null)
                    ?.split(",")
                    ?.map { it.trim() }
                    ?.toSet(),
            clientAttestationPopSigningAlgValuesSupported =
                keyspace
                    .getPropertyAsString("$serverPrefix.client-attestation-pop-signing-alg-values-supported", null)
                    ?.split(",")
                    ?.map { it.trim() }
                    ?.toSet(),
            attestationMaxLifetimeSeconds =
                keyspace.getProperty(
                    "$serverPrefix.attestation-max-lifetime-seconds",
                    Int::class,
                    defaults.attestationMaxLifetimeSeconds,
                ) ?: defaults.attestationMaxLifetimeSeconds,
            attestationPopMaxAgeSeconds =
                keyspace.getProperty(
                    "$serverPrefix.attestation-pop-max-age-seconds",
                    Int::class,
                    defaults.attestationPopMaxAgeSeconds,
                ) ?: defaults.attestationPopMaxAgeSeconds,
            attestationPopJtiReplayWindowSeconds =
                keyspace.getProperty(
                    "$serverPrefix.attestation-pop-jti-replay-window-seconds",
                    Int::class,
                    defaults.attestationPopJtiReplayWindowSeconds,
                ) ?: defaults.attestationPopJtiReplayWindowSeconds,
            walletInstanceAttestation = readFeaturePolicy(keyspace, "$serverPrefix.wallet-instance-attestation", defaults.walletInstanceAttestation),
            preferredClientStatusPeriodSeconds =
                keyspace.getProperty(
                    "$serverPrefix.preferred-client-status-period-seconds",
                    Int::class,
                    defaults.preferredClientStatusPeriodSeconds,
                ) ?: defaults.preferredClientStatusPeriodSeconds,
            // RFC 8705 (OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access
            // Tokens). [mtls] gates discovery's `mtls_endpoint_aliases` and the AS's acceptance
            // of `tls_client_auth` / `self_signed_tls_client_auth`. The bound flag is the
            // server-wide default for cnf.x5t#S256 binding on issued access tokens; per-client
            // opt-in on [ClientRegistration.tlsClientCertificateBoundAccessTokens] overrides.
            // [mtlsEndpointHostOverride] is the hostname inserted into `mtls_endpoint_aliases`
            // when the operator deploys a separate TLS-terminating front door.
            mtls = readFeaturePolicy(keyspace, "$serverPrefix.mtls", defaults.mtls),
            tlsClientCertificateBoundAccessTokens =
                keyspace.getProperty(
                    "$serverPrefix.tls-client-certificate-bound-access-tokens",
                    Boolean::class,
                    defaults.tlsClientCertificateBoundAccessTokens,
                ) ?: defaults.tlsClientCertificateBoundAccessTokens,
            mtlsEndpointHostOverride =
                keyspace.getPropertyAsString("$serverPrefix.mtls-endpoint-host-override", null),
            // OIDF JARM (https://openid.net/specs/oauth-v2-jarm.html)
            jarm = readFeaturePolicy(keyspace, "$serverPrefix.jarm", defaults.jarm),
            authorizationSigningAlgValuesSupported =
                keyspace
                    .getPropertyAsString("$serverPrefix.authorization-signing-alg-values-supported", null)
                    ?.split(",")
                    ?.map { it.trim() }
                    ?.toSet(),
            authorizationEncryptionAlgValuesSupported =
                keyspace
                    .getPropertyAsString("$serverPrefix.authorization-encryption-alg-values-supported", null)
                    ?.split(",")
                    ?.map { it.trim() }
                    ?.toSet(),
            authorizationEncryptionEncValuesSupported =
                keyspace
                    .getPropertyAsString("$serverPrefix.authorization-encryption-enc-values-supported", null)
                    ?.split(",")
                    ?.map { it.trim() }
                    ?.toSet(),
            jarmExpirationSeconds =
                keyspace.getProperty(
                    "$serverPrefix.jarm-expiration-seconds",
                    Long::class,
                    defaults.jarmExpirationSeconds,
                ) ?: defaults.jarmExpirationSeconds,
            // RFC 9101 JAR feature gate + request_uri pre-registration policy.
            jar = readFeaturePolicy(keyspace, "$serverPrefix.jar", defaults.jar),
            requireRequestUriRegistration =
                keyspace.getProperty(
                    "$serverPrefix.require-request-uri-registration",
                    Boolean::class,
                    defaults.requireRequestUriRegistration,
                ) ?: defaults.requireRequestUriRegistration,
            session = loadSessionConfig(serverPrefix, keyspace),
            webAuthn = loadWebAuthnConfig(serverPrefix, keyspace),
            login = loadLoginConfig(serverPrefix, keyspace),
            // Optional plain-text login-page notice (demo test-account hint, maintenance banner).
            // Unset in production → null → the renderer emits no notice markup.
            loginNotice = keyspace.getPropertyAsString("$serverPrefix.login-notice", null),
        )
    }

    private fun loadLoginConfig(
        serverPrefix: String,
        keyspace: ServersKeyspace,
    ): com.sphereon.oauth2.common.config.LoginPageConfig {
        val defaults = com.sphereon.oauth2.common.config.LoginPageConfig()
        val interaction =
            keyspace
                .getPropertyAsString("$serverPrefix.login.interaction", defaults.interaction.name)
                ?.trim()
                ?.uppercase()
                ?.let { value ->
                    runCatching { com.sphereon.oauth2.common.config.LoginInteraction.valueOf(value) }.getOrNull()
                } ?: defaults.interaction
        val renderer =
            keyspace
                .getPropertyAsString("$serverPrefix.login.renderer", defaults.renderer.name)
                ?.trim()
                ?.uppercase()
                ?.let { value ->
                    runCatching { com.sphereon.oauth2.common.config.LoginRenderer.valueOf(value) }.getOrNull()
                } ?: defaults.renderer
        val defaultMethod =
            keyspace
                .getPropertyAsString("$serverPrefix.login.default-method", defaults.defaultMethod.name)
                ?.trim()
                ?.uppercase()
                ?.let { value ->
                    runCatching { com.sphereon.oauth2.common.config.LoginMethod.valueOf(value) }.getOrNull()
                } ?: defaults.defaultMethod
        return com.sphereon.oauth2.common.config.LoginPageConfig(
            interaction = interaction,
            renderer = renderer,
            themeResolutionEnabled =
                keyspace.getProperty(
                    "$serverPrefix.login.theme-resolution-enabled",
                    Boolean::class,
                    defaults.themeResolutionEnabled,
                ) ?: defaults.themeResolutionEnabled,
            showPasswordForm =
                keyspace.getProperty(
                    "$serverPrefix.login.methods.password",
                    Boolean::class,
                    defaults.showPasswordForm,
                ) ?: defaults.showPasswordForm,
            showFederation =
                keyspace.getProperty(
                    "$serverPrefix.login.methods.federation",
                    Boolean::class,
                    defaults.showFederation,
                ) ?: defaults.showFederation,
            showWallet =
                keyspace.getProperty(
                    "$serverPrefix.login.methods.wallet",
                    Boolean::class,
                    defaults.showWallet,
                ) ?: defaults.showWallet,
            walletAuthorizationUrl =
                keyspace
                    .getPropertyAsString("$serverPrefix.login.wallet.authorization-url", defaults.walletAuthorizationUrl)
                    ?.trim()
                    ?.takeIf(String::isNotEmpty),
            defaultMethod = defaultMethod,
        )
    }

    private fun loadSessionConfig(
        serverPrefix: String,
        keyspace: ServersKeyspace,
    ): SessionConfig {
        val defaults = SessionConfig()
        return SessionConfig(
            idleTtlSeconds =
                keyspace.getProperty(
                    "$serverPrefix.session.idle-ttl-seconds",
                    Int::class,
                    defaults.idleTtlSeconds,
                ) ?: defaults.idleTtlSeconds,
            absoluteTtlSeconds =
                keyspace.getProperty(
                    "$serverPrefix.session.absolute-ttl-seconds",
                    Int::class,
                    defaults.absoluteTtlSeconds,
                ) ?: defaults.absoluteTtlSeconds,
        )
    }

    private fun loadWebAuthnConfig(
        serverPrefix: String,
        keyspace: ServersKeyspace,
    ): WebAuthnLoginConfig {
        val defaults = WebAuthnLoginConfig()
        val webAuthnPrefix = "$serverPrefix.webauthn"
        reportRetiredWebAuthnKeys(webAuthnPrefix, keyspace)
        return WebAuthnLoginConfig(
            enabled =
                keyspace.getProperty(
                    "$webAuthnPrefix.enabled",
                    Boolean::class,
                    defaults.enabled,
                ) ?: defaults.enabled,
            rpId = keyspace.getPropertyAsString("$webAuthnPrefix.rp-id", null),
            allowedOrigins =
                keyspace
                    .getPropertyAsString("$webAuthnPrefix.allowed-origins", null)
                    ?.split(",")
                    ?.map(String::trim)
                    ?.filter(String::isNotEmpty)
                    ?.toSet()
                    ?: defaults.allowedOrigins,
            relatedOrigins = keyspace.getPropertyAsString("$webAuthnPrefix.related-origins", null)
                ?.split(",")?.map(String::trim)?.filter(String::isNotEmpty)?.toSet().orEmpty(),
            challengeTtlSeconds =
                keyspace.getProperty(
                    "$webAuthnPrefix.challenge-ttl-seconds",
                    Long::class,
                    defaults.challengeTtlSeconds,
                ) ?: defaults.challengeTtlSeconds,
            level3PrfEnabled =
                keyspace.getProperty(
                    "$webAuthnPrefix.level3-prf-enabled",
                    Boolean::class,
                    defaults.level3PrfEnabled,
                ) ?: defaults.level3PrfEnabled,
        )
    }

    /**
     * Attestation, transports, backup state and user verification of passkey sign-in no longer come from server
     * configuration: user verification is always required, and the rest is checked on every assertion against the
     * account passkey settings. A deployment that still sets the old keys is told so instead of having them ignored
     * without notice. A failed log write never fails the bind.
     */
    private fun reportRetiredWebAuthnKeys(webAuthnPrefix: String, keyspace: ServersKeyspace) {
        val present = RETIRED_WEBAUTHN_KEYS.filter { keyspace.getPropertyAsString("$webAuthnPrefix.$it", null) != null }
        if (present.isEmpty()) return
        try {
            execution.log.warn(
                "$webAuthnPrefix: ${present.joinToString()} no longer apply and are ignored. User verification is always " +
                    "required; accepted passkey kinds, attestation and backup state come from the account passkey settings.",
            )
        } catch (_: Exception) {
            // The notice is best effort.
        }
    }

    private fun loadInternalClients(
        serverPrefix: String,
        keyspace: ServersKeyspace,
    ): Map<String, InternalClientConfig> {
        val clients = mutableMapOf<String, InternalClientConfig>()
        val internalClientsPrefix = "$serverPrefix.internal-clients"
        val roleKeys =
            keyspace
                .getSubProperties(setOf(internalClientsPrefix), stripPrefix = true)
                .keys
                .asSequence()
                .map { keyNormalizer.normalize(it) }
                .mapNotNull { key ->
                    when {
                        key.endsWith(CLIENT_ID_SUFFIX) -> key.removeSuffix(CLIENT_ID_SUFFIX)
                        key.endsWith(CLIENT_SECRET_SUFFIX) -> key.removeSuffix(CLIENT_SECRET_SUFFIX)
                        key.endsWith(GRANT_TYPES_SUFFIX) -> key.removeSuffix(GRANT_TYPES_SUFFIX)
                        key.endsWith(TENANT_ID_SUFFIX) -> key.removeSuffix(TENANT_ID_SUFFIX)
                        key.endsWith(DEFAULT_ACCESS_TOKEN_AUDIENCE_SUFFIX) -> key.removeSuffix(DEFAULT_ACCESS_TOKEN_AUDIENCE_SUFFIX)
                        key.endsWith(ALLOWED_ACCESS_TOKEN_AUDIENCES_SUFFIX) -> key.removeSuffix(ALLOWED_ACCESS_TOKEN_AUDIENCES_SUFFIX)
                        else -> null
                    }?.takeIf { it.isNotBlank() }
                }.distinct()
                .sorted()
        for (roleKey in roleKeys) {
            val clientId = keyspace.getPropertyAsString("$internalClientsPrefix.$roleKey.client-id", null)
            // Secret: read through the config service, as before, not from the keyspace scan. A
            // client is bound only when both values are present, so it is read only for a role
            // that has a client id.
            val clientSecret = clientId?.let { keyspace.getSecretAsString("$internalClientsPrefix.$roleKey.client-secret") }
            if (clientId != null && clientSecret != null) {
                clients[roleKey] =
                    InternalClientConfig(
                        clientId = clientId,
                        clientSecret = clientSecret,
                        grantTypes =
                            keyspace
                                .getPropertyAsString("$internalClientsPrefix.$roleKey.grant-types", null)
                                ?.split(",")
                                ?.map(String::trim)
                                ?.filter(String::isNotEmpty)
                                ?.mapNotNull { configured -> GrantType.entries.firstOrNull { it.value == configured } }
                                ?.toSet()
                                ?.takeIf { it.isNotEmpty() }
                                ?: setOf(GrantType.CLIENT_CREDENTIALS),
                        tenantId =
                            keyspace
                                .getPropertyAsString("$internalClientsPrefix.$roleKey.tenant-id", null)
                                ?.trim()
                                ?.takeIf { it.isNotEmpty() },
                        defaultAccessTokenAudience =
                            keyspace
                                .getPropertyAsString("$internalClientsPrefix.$roleKey.default-access-token-audience", null)
                                ?.trim()
                                ?.takeIf { it.isNotEmpty() },
                        allowedAccessTokenAudiences =
                            keyspace
                                .getPropertyAsString("$internalClientsPrefix.$roleKey.allowed-access-token-audiences", null)
                                ?.split(",")
                                ?.map(String::trim)
                                ?.filter(String::isNotEmpty)
                                ?.toSet()
                                .orEmpty(),
                        tokenExchangeAuthority =
                            keyspace
                                .getSubProperties(setOf("$internalClientsPrefix.$roleKey.token-exchange"), stripPrefix = true)
                                .entries
                                .associate { (key, value) -> keyNormalizer.normalize(key) to value.toString().trim() },
                    )
            }
        }
        return clients
    }

    private fun readFederationRegistrationMode(
        keyspace: ServersKeyspace,
        key: String, default: com.sphereon.oauth2.common.config.FederatedAuthorizationRequestMode,
    ): com.sphereon.oauth2.common.config.FederatedAuthorizationRequestMode {
        val raw = keyspace.getPropertyAsString(key, null) ?: return default
        return com.sphereon.oauth2.common.config.FederatedAuthorizationRequestMode.entries.singleOrNull { it.name == raw.trim().uppercase() }
            ?: error("Unsupported federation automatic-registration mode for $key")
    }

    private fun readFeaturePolicy(
        keyspace: ServersKeyspace,
        key: String,
        default: FeaturePolicy,
    ): FeaturePolicy =
        keyspace
            .getPropertyAsString(key, null)
            ?.let { runCatching { FeaturePolicy.valueOf(it.uppercase()) }.getOrNull() }
            ?: default
}
