/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.openid.oid4vci.issuer.impl.config

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.di.session.SessionScope
import com.sphereon.openid.oid4vci.issuer.config.Oid4vciIssuerConfigProvider
import com.sphereon.openid.oid4vci.issuer.spi.IssuerControllerDocumentUrlResolver
import com.sphereon.openid.oid4vci.issuer.spi.canonicalHttpsControllerDocumentUrl
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding

/** Standalone IDK behavior: the canonical controller document identity is the configured issuer URL. */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<IssuerControllerDocumentUrlResolver>())
class DefaultIssuerControllerDocumentUrlResolver(
    private val issuerConfigProvider: Oid4vciIssuerConfigProvider,
) : IssuerControllerDocumentUrlResolver {
    override suspend fun resolve(): IdkResult<String, IdkError> {
        val url = runCatching { issuerConfigProvider.issuerIdentifier }.getOrNull()
            ?.let(::canonicalHttpsControllerDocumentUrl)
            ?: return Err(
                IdkError.fromString(
                    code = "issuer_controller_url_unavailable",
                    message = "The configured issuer does not have a canonical HTTPS controller URL",
                ),
            )
        return Ok(url)
    }
}
