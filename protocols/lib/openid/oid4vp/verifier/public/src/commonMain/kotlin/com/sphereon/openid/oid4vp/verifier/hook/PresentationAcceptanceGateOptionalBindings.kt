/*
 * © 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0.
 */
package com.sphereon.openid.oid4vp.verifier.hook

import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.OptionalBinding

/**
 * Optional graph key for the [PresentationAcceptanceGate].
 *
 * The verifier takes the gate as `PresentationAcceptanceGate? = null`. Metro injects such a parameter only through
 * the nullable key, so an implementation contributes both `binding<PresentationAcceptanceGate>()` and
 * `binding<PresentationAcceptanceGate?>()`; without one, the key stays null and every verified presentation is
 * accepted.
 */
@ContributesTo(SessionScope::class)
interface PresentationAcceptanceGateOptionalBindings {
    @OptionalBinding
    val optionalPresentationAcceptanceGate: PresentationAcceptanceGate? get() = null
}
