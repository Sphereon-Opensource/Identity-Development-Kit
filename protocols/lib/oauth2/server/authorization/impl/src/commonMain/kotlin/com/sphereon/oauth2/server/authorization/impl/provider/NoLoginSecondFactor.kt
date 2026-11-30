/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.oauth2.server.authorization.impl.provider

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.server.authorization.provider.AuthenticatedUser
import com.sphereon.oauth2.server.authorization.provider.AuthenticationContext
import com.sphereon.oauth2.server.authorization.provider.LoginSecondFactor
import com.sphereon.oauth2.server.authorization.provider.SecondFactorDecision
import com.sphereon.oauth2.server.authorization.provider.SecondFactorOutcome
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding

/**
 * [LoginSecondFactor] for an authorization server without second factors: every sign-in completes after
 * its first factor and no challenge exists. Deployments with an authenticator app contribute their own
 * implementation with `replaces = [NoLoginSecondFactor::class]`.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<LoginSecondFactor>())
class NoLoginSecondFactor : LoginSecondFactor {
    override suspend fun afterFirstFactor(
        user: AuthenticatedUser,
        context: AuthenticationContext,
    ): IdkResult<SecondFactorDecision, IdkError> = Ok(SecondFactorDecision.NotRequired)

    override suspend fun forStepUp(
        user: AuthenticatedUser,
        context: AuthenticationContext,
    ): IdkResult<SecondFactorDecision, IdkError> = Ok(SecondFactorDecision.NotRequired)

    override suspend fun verify(
        challengeId: String,
        sessionId: String,
        code: String,
    ): IdkResult<SecondFactorOutcome, IdkError> = Ok(SecondFactorOutcome.Failed("no second factor is configured"))
}
