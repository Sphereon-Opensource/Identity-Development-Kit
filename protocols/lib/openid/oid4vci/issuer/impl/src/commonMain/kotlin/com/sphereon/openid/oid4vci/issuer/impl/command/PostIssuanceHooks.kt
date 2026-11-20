/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.openid.oid4vci.issuer.impl.command

import com.sphereon.core.api.conf.PropertyResolver
import com.sphereon.core.api.service.ServiceCommandRegistry
import com.sphereon.core.api.service.SessionScopedCommandRegistry
import com.sphereon.openid.oid4vci.issuer.hook.PostIssuanceHookArgs
import com.sphereon.openid.oid4vci.issuer.impl.hook.PostIssuanceHookDispatcher

/**
 * Post-issuance hook fan-out, shared by the credential request and the deferred poll so a credential triggers the same
 * hooks whichever of them signed it.
 *
 * Resolves the configured set of hook commands through [discovery] and [sessionCommands] and invokes each one that
 * supports [args]. Per-hook failures are isolated, so one failing hook neither cascades to its siblings nor rolls back
 * the issued credential; retry semantics are the hook's own concern. A deployment that wired no registries gets a no-op.
 * [hookAllowList] narrows the hooks to those the session allows.
 */
internal suspend fun dispatchPostIssuanceHooks(
    args: PostIssuanceHookArgs,
    discovery: ServiceCommandRegistry?,
    sessionCommands: SessionScopedCommandRegistry?,
    propertyResolver: PropertyResolver?,
    hookAllowList: List<String>?,
) {
    if (discovery == null || sessionCommands == null) return
    PostIssuanceHookDispatcher(
        resolver = discovery,
        sessionCommands = sessionCommands,
        propertyResolver = propertyResolver,
    ).dispatch(
        args = args,
        sessionAllowList = hookAllowList,
    )
}

/** The collaborators that fire post-issuance hooks; all null in a deployment that wired none. */
internal data class PostIssuanceHookRegistries(
    val discovery: ServiceCommandRegistry?,
    val sessionCommands: SessionScopedCommandRegistry?,
    val propertyResolver: PropertyResolver?,
)
