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
import com.sphereon.oauth2.server.authorization.provider.LoginStepUpVerification
import com.sphereon.oauth2.server.authorization.provider.StepUpVerificationOutcome
import com.sphereon.oauth2.server.authorization.provider.StepUpVerificationStart
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding

/**
 * [LoginStepUpVerification] for an authorization server without step-up verification: every request ends
 * unmet, so a client asking for more than the sign-in has gets `unmet_authentication_requirements`.
 * Deployments with a verification contribute their own with `replaces = [NoLoginStepUpVerification::class]`.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<LoginStepUpVerification>())
class NoLoginStepUpVerification : LoginStepUpVerification {
    override suspend fun start(
        user: AuthenticatedUser,
        context: AuthenticationContext,
        returnUri: String,
    ): IdkResult<StepUpVerificationStart, IdkError> =
        Ok(StepUpVerificationStart.Unmet(description = "No verification is available to raise the sign-in", reachedAcr = user.acr))

    override suspend fun complete(
        user: AuthenticatedUser,
        context: AuthenticationContext,
        returnUri: String,
        result: String,
    ): IdkResult<StepUpVerificationOutcome, IdkError> = Ok(StepUpVerificationOutcome.Failed("no verification was started"))
}
