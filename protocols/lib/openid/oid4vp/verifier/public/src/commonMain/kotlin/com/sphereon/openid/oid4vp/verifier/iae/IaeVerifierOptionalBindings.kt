/*
 * © 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0.
 */
package com.sphereon.openid.oid4vp.verifier.iae

import com.sphereon.di.session.SessionScope
import com.sphereon.openid.oid4vp.verifier.Oid4vpVerifierService
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.OptionalBinding

/**
 * Optional graph keys for the verifier side of Interactive Authorization. An authorization server takes these
 * as `X? = null`; each implementation contributes both `binding<X>()` and `binding<X?>()`.
 */
@ContributesTo(SessionScope::class)
interface IaeVerifierOptionalBindings {
    @OptionalBinding
    val optionalOid4vpVerifierService: Oid4vpVerifierService? get() = null

    @OptionalBinding
    val optionalCreateIaeVerifierRequestCommand: CreateIaeVerifierRequestCommand? get() = null

    @OptionalBinding
    val optionalVerifyIaePresentationCommand: VerifyIaePresentationCommand? get() = null
}
