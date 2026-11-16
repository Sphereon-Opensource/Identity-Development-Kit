/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.openid.oid4vp.verifier.hook

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.service.ServiceCommand

/**
 * Runs one post-presentation hook the verifier dispatches after a response was validated.
 *
 * The response endpoint runs in the session of the request that delivered the response, which is usually the wallet's
 * anonymous session. A hook that acts for the verifier (writing tenant data outward, for example) must not be authorized
 * as the wallet, so a deployment can replace the default binding with one that runs such a hook under its own principal,
 * bound to the request tenant. The default runs every hook in the caller's session.
 */
interface PostPresentationHookExecutor {
    suspend fun execute(
        hook: ServiceCommand<PostPresentationHookArgs, *, *>,
        args: PostPresentationHookArgs,
    ): IdkResult<*, *>
}

/** Runs each hook in the caller's own session, as the verifier did before this seam existed. */
open class CallerSessionPostPresentationHookExecutor : PostPresentationHookExecutor {
    override suspend fun execute(
        hook: ServiceCommand<PostPresentationHookArgs, *, *>,
        args: PostPresentationHookArgs,
    ): IdkResult<*, *> = hook.execute(args)
}
