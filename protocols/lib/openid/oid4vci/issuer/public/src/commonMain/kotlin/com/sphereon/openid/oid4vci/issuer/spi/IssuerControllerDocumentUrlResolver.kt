/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.openid.oid4vci.issuer.spi

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError

/** Resolves the server-owned HTTPS issuer URL that is the primary resource of its CID document. */
interface IssuerControllerDocumentUrlResolver {
    suspend fun resolve(): IdkResult<String, IdkError>
}

/** Validates an HTTPS issuer URL, applying the trailing-slash normalization used for issuer identifiers. */
fun canonicalHttpsControllerDocumentUrl(value: String): String? {
    if (!value.startsWith("https://") || value.any(Char::isWhitespace) ||
        value.contains('?') || value.contains('#') || value.contains('\\') || value.contains('%')
    ) return null

    val remainder = value.removePrefix("https://")
    val authority = remainder.substringBefore('/')
    if (authority.isBlank() || '@' in authority || authority.endsWith(':')) return null
    val host = authority.substringBefore(':')
    if (!host.matches(Regex("(?i)^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")) || ".." in host) return null
    val port = authority.substringAfter(':', "")
    val portNumber = port.toIntOrNull()
    if (':' in authority && (portNumber == null || portNumber !in 1..65535)) return null
    val path = remainder.substringAfter('/', "")
    if (path.split('/').any { it == "." || it == ".." }) return null
    return value.trimEnd('/')
}
