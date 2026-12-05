/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.oauth2.server.authorization.provider

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError

/**
 * A verification that raises an existing sign-in when [LoginSecondFactor.forStepUp] answers
 * [SecondFactorDecision.Verification], for example an identity verification that reaches the identity
 * assurance a client asked for. The person takes it on pages outside the sign-in: [start] answers where to
 * send the browser, and those pages send it back to the `returnUri` given at the start with a one-time
 * result handle in the query parameter [RESULT_PARAMETER]. [complete] redeems that handle server side; the
 * sign-in never trusts other parameters of the return.
 *
 * Every call names the pending authorization ([AuthenticationContext.sessionId]) and the signed-in person;
 * an implementation refuses a result of a verification it did not start for both. The default has no
 * verification to run.
 */
interface LoginStepUpVerification {
    /** Starts a verification for the request in [context]; the pages return to [returnUri]. */
    suspend fun start(
        user: AuthenticatedUser,
        context: AuthenticationContext,
        returnUri: String,
    ): IdkResult<StepUpVerificationStart, IdkError>

    /** Redeems the [result] handle the pages returned with to [returnUri]. */
    suspend fun complete(
        user: AuthenticatedUser,
        context: AuthenticationContext,
        returnUri: String,
        result: String,
    ): IdkResult<StepUpVerificationOutcome, IdkError>

    companion object {
        /** Query parameter of the return address that carries the one-time result handle. */
        const val RESULT_PARAMETER: String = "idv_result"
    }
}

/** How a step-up verification starts. */
sealed interface StepUpVerificationStart {
    /** Send the browser to [url]; [verificationId] names the run for the return. */
    data class Redirect(
        val verificationId: String,
        val url: String,
    ) : StepUpVerificationStart

    /** No verification can reach the request; the authorization ends with `unmet_authentication_requirements`. */
    data class Unmet(
        val description: String,
        val reachedAcr: String? = null,
        val reachedIdentityAssurance: String? = null,
    ) : StepUpVerificationStart
}

/** How a step-up verification ended. */
sealed interface StepUpVerificationOutcome {
    /** The verification meets the request; [user] carries the raised `acr` and `amr`. */
    data class Completed(
        val verificationId: String,
        val user: AuthenticatedUser,
    ) : StepUpVerificationOutcome

    /** The verification did not reach the request; the authorization ends with `unmet_authentication_requirements`. */
    data class Unmet(
        val description: String,
        val reachedAcr: String? = null,
        val reachedIdentityAssurance: String? = null,
    ) : StepUpVerificationOutcome

    /** The verification failed, was cancelled, or its result is not this sign-in's; [reason] is for the audit trail only. */
    data class Failed(
        val reason: String,
    ) : StepUpVerificationOutcome
}
