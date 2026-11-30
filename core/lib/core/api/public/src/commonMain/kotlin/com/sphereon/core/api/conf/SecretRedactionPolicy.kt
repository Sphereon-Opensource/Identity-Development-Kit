/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.core.api.conf

import com.sphereon.core.compat.JsExportCompat
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName
import kotlin.time.Clock

/** Policy for redacting sensitive configuration values in logs and diagnostics. */
@JsExportCompat
@OptIn(ExperimentalObjCName::class)
@ObjCName("SecretRedactionPolicy", exact = true)
interface SecretRedactionPolicy {
    fun shouldRedact(
        key: String,
        metadata: ResolutionMetadata,
    ): Boolean

    fun redact(value: String): String
}

private val DEFAULT_SENSITIVE_KEY_FRAGMENTS = listOf("password", "secret", "token", "key", "credential", "auth")
private val DEFAULT_SENSITIVE_KEY_PATTERNS =
    DEFAULT_SENSITIVE_KEY_FRAGMENTS.map { fragment -> Regex(".*$fragment.*", RegexOption.IGNORE_CASE) }

/** Redacts explicit secrets and keys whose names have credential-like semantics. */
@JsExportCompat
@OptIn(ExperimentalObjCName::class)
@ObjCName("DefaultSecretRedactionPolicy", exact = true)
class DefaultSecretRedactionPolicy(
    private val redactedPlaceholder: String = "***REDACTED***",
    private val sensitiveKeyPatterns: List<Regex> = DEFAULT_SENSITIVE_KEY_PATTERNS,
) : SecretRedactionPolicy {
    override fun shouldRedact(
        key: String,
        metadata: ResolutionMetadata,
    ): Boolean =
        metadata.isSecret ||
            metadata.provenance.hasTaint(ResolutionTaint.SENSITIVE) ||
            matchesSensitiveKey(key)

    internal fun matchesSensitiveKey(key: String): Boolean {
        // Literal matching has the same semantics as the default regexes for lowercase printable
        // ASCII. Other keys and caller-supplied patterns retain their full regex semantics.
        if (sensitiveKeyPatterns === DEFAULT_SENSITIVE_KEY_PATTERNS && key.all { it in ' '..'~' && it !in 'A'..'Z' }) {
            return DEFAULT_SENSITIVE_KEY_FRAGMENTS.any { key.contains(it) }
        }
        return sensitiveKeyPatterns.any { it.matches(key) }
    }

    override fun redact(value: String): String = redactedPlaceholder
}

internal fun SecretRedactionPolicy.isSensitiveKey(
    key: String,
    scope: ConfigLevel,
): Boolean {
    // The default policy checks the key alone when there is no pre-existing secret taint.
    if (this is DefaultSecretRedactionPolicy) return matchesSensitiveKey(key)
    return shouldRedact(
        key,
        ResolutionMetadata(
            source = "provenance-classification",
            scope = scope,
            originalKey = key,
            normalizedKey = key,
            order = 0,
            isSecret = false,
            isInterpolated = false,
            resolvedAt = Clock.System.now(),
            ttl = null,
            provenance = ResolutionProvenance.known(scope),
        ),
    )
}
