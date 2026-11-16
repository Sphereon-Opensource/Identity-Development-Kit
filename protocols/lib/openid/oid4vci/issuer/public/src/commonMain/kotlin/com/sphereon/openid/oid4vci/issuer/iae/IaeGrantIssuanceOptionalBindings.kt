/* © 2026 Sphereon International B.V. */
package com.sphereon.openid.oid4vci.issuer.iae

import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.OptionalBinding

/**
 * Optional graph key for the [IaeGrantIssuanceOwner].
 *
 * The Credential Issuer takes the owner as `IaeGrantIssuanceOwner? = null`. Metro injects such a parameter only
 * through the nullable key, so an implementation contributes both `binding<IaeGrantIssuanceOwner>()` and
 * `binding<IaeGrantIssuanceOwner?>()`. Without one, the key stays null here and a configuration that requires
 * Interactive Authorization is never issued.
 */
@ContributesTo(SessionScope::class)
interface IaeGrantIssuanceOptionalBindings {
    @OptionalBinding
    val optionalIaeGrantIssuanceOwner: IaeGrantIssuanceOwner? get() = null
}
