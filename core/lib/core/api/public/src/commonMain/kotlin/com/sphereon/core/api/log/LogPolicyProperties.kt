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

package com.sphereon.core.api.log

import com.sphereon.core.api.conf.CommandConfigScope
import com.sphereon.core.api.conf.CommandScopedConfigBinder
import com.sphereon.core.api.conf.ConfigLevel
import com.sphereon.core.api.conf.PropertySource
import com.sphereon.core.api.conf.PropertySources
import com.sphereon.core.api.conf.StaticProtectedEnvPropertySourceObject
import com.sphereon.core.api.conf.commandPropertyResolver
import com.sphereon.core.api.conf.getConfig
import com.sphereon.core.api.conf.revisionedPropertySource
import com.sphereon.core.api.conf.toCommandScopedBinder
import com.sphereon.core.api.context.ContextConfig
import com.sphereon.core.api.context.IdkScope
import com.sphereon.core.compat.JsExportCompat
import com.sphereon.di.context.UserScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import kotlinx.atomicfu.atomic
import kotlinx.serialization.Serializable
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName

/**
 * Serializable log policy configuration that can be bound from properties.
 *
 * Property layout (all lowercase):
 * ```properties
 * # Global log policy (bare keys)
 * logging.policy.min.level=INFO
 * logging.policy.by.scope.app=INFO
 * logging.policy.by.scope.session=DEBUG
 * logging.policy.by.module.kms=TRACE
 *
 * # Per-command log levels via cmd.* scoping (preferred for dotted patterns):
 * cmd.kms.keys.get.logging.policy.min.level=TRACE
 * cmd.oid4vp.default.default.logging.policy.min.level=DEBUG
 * ```
 *
 * For command-level log overrides, prefer the `cmd.*` scoping mechanism over
 * `by.command` maps, since command IDs contain dots that conflict with property key
 * separators. The `by.module` map works well for simple single-segment keys.
 */
@JsExportCompat
@Serializable
data class LogPolicyProperties(
    val minLevel: LogLevel? = null,
    val by: LogPolicyByProperties? = null,
    val disabled: LogPolicyDisabledProperties? = null,
) {
    companion object {
        const val CONFIG_SUFFIX = "logging.policy"
    }
}

@JsExportCompat
@Serializable
data class LogPolicyByProperties(
    val scope: Map<String, String> = emptyMap(),
    val module: Map<String, String> = emptyMap(),
    val service: Map<String, String> = emptyMap(),
    val command: Map<String, String> = emptyMap(),
)

@JsExportCompat
@Serializable
data class LogPolicyDisabledProperties(
    val scopes: List<String> = emptyList(),
    val servicePatterns: List<String> = emptyList(),
    val commandPatterns: List<String> = emptyList(),
)

/**
 * Convert config-driven [LogPolicyProperties] to the runtime [LogPolicy].
 *
 * - `by.scope` entries map to [LogPolicy.minLevelByScope]
 * - `by.module` entries become service patterns with `module.*` wildcard
 * - `by.service` entries map to [LogPolicy.minLevelByServicePattern]
 * - `by.command` entries map to [LogPolicy.minLevelByCommandPattern]
 */
fun LogPolicyProperties.toLogPolicy(): LogPolicy {
    val byProps = by ?: LogPolicyByProperties()
    val disabledProps = disabled ?: LogPolicyDisabledProperties()

    val minLevelByScope =
        byProps.scope
            .mapNotNull { (scopeStr, levelStr) ->
                val scope = IdkScope.entries.find { it.name.equals(scopeStr, ignoreCase = true) }
                val level = parseLogLevel(levelStr)
                if (scope != null && level != null) {
                    scope to level
                } else {
                    null
                }
            }.toMap()

    val minLevelByServicePattern =
        buildMap<String, LogLevel> {
            byProps.module.forEach { (module, levelStr) ->
                val level = parseLogLevel(levelStr)
                if (level != null) {
                    put("$module.*", level)
                }
            }
            byProps.service.forEach { (pattern, levelStr) ->
                val level = parseLogLevel(levelStr)
                if (level != null) {
                    put(pattern, level)
                }
            }
        }

    val minLevelByCommandPattern =
        byProps.command
            .mapNotNull { (pattern, levelStr) ->
                val level = parseLogLevel(levelStr)
                if (level != null) {
                    pattern to level
                } else {
                    null
                }
            }.toMap()

    val disabledScopes =
        disabledProps.scopes
            .mapNotNull { scopeStr ->
                IdkScope.entries.find { it.name.equals(scopeStr, ignoreCase = true) }
            }.toSet()

    return LogPolicy(
        minLevelByScope = minLevelByScope,
        minLevelByServicePattern = minLevelByServicePattern,
        minLevelByCommandPattern = minLevelByCommandPattern,
        disabledScopes = disabledScopes,
        disabledServicePatterns = disabledProps.servicePatterns.toSet(),
        disabledCommandPatterns = disabledProps.commandPatterns.toSet(),
    )
}

private fun parseLogLevel(str: String): LogLevel? = LogLevel.entries.find { it.name.equals(str, ignoreCase = true) }

/**
 * Resolves [LogPolicy] from configuration with optional command-scope overlay.
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("LogPolicyConfigResolver", exact = true)
interface LogPolicyConfigResolver {
    fun resolve(): LogPolicy

    fun resolve(scope: CommandConfigScope): LogPolicy
}

@Inject
@SingleIn(UserScope::class)
@ContributesBinding(UserScope::class)
class LogPolicyConfigResolverImpl(
    private val contextConfig: ContextConfig,
) : LogPolicyConfigResolver {
    private val globalPolicy = atomic<CachedPolicy?>(null)

    override fun resolve(): LogPolicy {
        val config = contextConfig.principal
        val sources = config.getPropertySources(includeParents = true)
        val revisions = sources.policyRevisions(config.level, refresh = true)
        val cached = globalPolicy.value
        if (revisions != null && cached != null && cached.matches(config.level, revisions)) {
            return cached.policy
        }

        val binder = CommandScopedConfigBinder(config.commandPropertyResolver(sources), CommandConfigScope.GLOBAL)
        val (properties, literalInputs) =
            binder.getGlobalConfigWithLiteralInputs(LogPolicyProperties.CONFIG_SUFFIX, LogPolicyProperties.serializer())
        val policy = properties?.toLogPolicy() ?: LogPolicy.AllowAll
        if (literalInputs && revisions != null) {
            val result = CachedPolicy(config.level, revisions, policy)
            val endingRevisions = sources.policyRevisions(config.level, refresh = false)
            if (endingRevisions != null && result.matches(config.level, endingRevisions)) {
                globalPolicy.compareAndSet(cached, result)
            }
        }
        return policy
    }

    override fun resolve(scope: CommandConfigScope): LogPolicy {
        if (scope == CommandConfigScope.GLOBAL) return resolve()
        val binder = contextConfig.toCommandScopedBinder(scope)
        return binder.getConfig<LogPolicyProperties>(LogPolicyProperties.CONFIG_SUFFIX)?.toLogPolicy() ?: LogPolicy.AllowAll
    }

    private fun PropertySources.policyRevisions(level: ConfigLevel, refresh: Boolean): List<SourceRevision>? {
        val revisions = mutableListOf<SourceRevision>()
        for (source in this) {
            // The singleton's protection rules are fixed after loading. Its live values
            // are visible directly only at APP, and interpolated results are never stored.
            if (source === StaticProtectedEnvPropertySourceObject && level != ConfigLevel.APP) {
                revisions.add(SourceRevision(source, 0L))
                continue
            }
            val revisioned = source.revisionedPropertySource() ?: return null
            if (refresh) revisioned.refreshIfNeeded()
            revisions.add(SourceRevision(source, revisioned.contentRevision))
        }
        return revisions
    }

    private class SourceRevision(val source: PropertySource<*>, val revision: Long)

    private class CachedPolicy(
        val level: ConfigLevel,
        val revisions: List<SourceRevision>,
        val policy: LogPolicy,
    ) {
        fun matches(level: ConfigLevel, other: List<SourceRevision>): Boolean =
            this.level == level &&
                revisions.size == other.size &&
                revisions.indices.all { index ->
                    val current = revisions[index]
                    val candidate = other[index]
                    current.source === candidate.source && current.revision == candidate.revision
                }
    }
}
