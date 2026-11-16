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

import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding

/**
 * The verifier's default post-presentation hook execution: every hook runs in the caller's session. A deployment that
 * must run a hook under another principal replaces this binding. It lives in the seam's package, not an `impl` package,
 * so a replacing module names it without reaching into verifier internals.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<PostPresentationHookExecutor>())
class DefaultPostPresentationHookExecutor : CallerSessionPostPresentationHookExecutor()
