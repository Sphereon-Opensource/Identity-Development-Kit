/*
 * © 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0.
 */
package com.sphereon.oauth2.server.authorization.storage

import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.server.authorization.command.IaeFollowUpAdmission
import com.sphereon.oauth2.server.authorization.command.IaeInitialChallengeVerifier
import com.sphereon.oauth2.server.authorization.command.IaeIntrospectionGrantAuthorizer
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.OptionalBinding

/**
 * Optional graph keys for the Interactive Authorization dependencies.
 *
 * The Interactive Authorization commands take these as `X? = null`. Metro injects such a parameter only through
 * the nullable key, so an implementation contributes both `binding<X>()` and `binding<X?>()`; without one, the
 * key stays null here and the commands refuse the flow.
 */
@ContributesTo(SessionScope::class)
interface IaeOptionalBindings {
    @OptionalBinding
    val optionalIaeInitialChallengeVerifier: IaeInitialChallengeVerifier? get() = null

    @OptionalBinding
    val optionalIaePendingChallengeStorage: IaePendingChallengeStorage? get() = null

    @OptionalBinding
    val optionalIaeAtomicAuthorizationCodeExchange: IaeAtomicAuthorizationCodeExchange? get() = null

    @OptionalBinding
    val optionalIaeIntrospectionGrantAuthorizer: IaeIntrospectionGrantAuthorizer? get() = null

    @OptionalBinding
    val optionalIaeFollowUpAdmission: IaeFollowUpAdmission? get() = null
}
