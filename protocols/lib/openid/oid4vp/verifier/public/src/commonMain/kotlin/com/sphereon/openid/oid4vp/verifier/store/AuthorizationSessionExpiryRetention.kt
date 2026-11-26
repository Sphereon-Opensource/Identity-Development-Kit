package com.sphereon.openid.oid4vp.verifier.store

import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.OptionalBinding

/** Installed by a deployment that runs the tenant-scoped expiration worker. */
interface AuthorizationSessionExpiryRetention

@ContributesTo(SessionScope::class)
interface AuthorizationSessionExpiryRetentionOptionalBindings {
    @OptionalBinding
    val optionalAuthorizationSessionExpiryRetention: AuthorizationSessionExpiryRetention? get() = null
}
