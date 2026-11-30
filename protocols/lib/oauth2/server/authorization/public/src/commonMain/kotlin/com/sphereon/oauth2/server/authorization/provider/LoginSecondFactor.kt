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
 * A second sign-in factor the hosted login asks for, such as a code from an authenticator app (TOTP,
 * RFC 6238). The login calls it after the first factor succeeded and, for a step-up, for a person who
 * already has a sign-in session. A [SecondFactorChallenge] stops the sign-in at a code page served by
 * the same [LoginPageRenderer]; the sign-in completes only when [verify] accepts a code.
 *
 * The implementation owns the challenge state and decides which sign-ins need a code. The default asks
 * for none.
 */
interface LoginSecondFactor {
    /** Decides what follows the first factor of [user], who signs in for the pending authorization in [context]. */
    suspend fun afterFirstFactor(
        user: AuthenticatedUser,
        context: AuthenticationContext,
    ): IdkResult<SecondFactorDecision, IdkError>

    /**
     * Decides whether a code can raise the existing sign-in of [user] to the strength the pending
     * authorization in [context] asks for ([AuthenticationContext.acrValues]). [SecondFactorDecision.NotRequired]
     * sends the person to the ordinary sign-in page.
     */
    suspend fun forStepUp(
        user: AuthenticatedUser,
        context: AuthenticationContext,
    ): IdkResult<SecondFactorDecision, IdkError>

    /**
     * Checks [code] for [challengeId]. The challenge belongs to the pending authorization [sessionId];
     * any other session is refused. An accepted challenge is used up.
     */
    suspend fun verify(
        challengeId: String,
        sessionId: String,
        code: String,
    ): IdkResult<SecondFactorOutcome, IdkError>
}

/** What the login does after a first factor or for a step-up. */
sealed interface SecondFactorDecision {
    /** The sign-in completes without a second factor. */
    data object NotRequired : SecondFactorDecision

    /** The person enters a code first. */
    data class Challenge(
        val challenge: SecondFactorChallenge,
    ) : SecondFactorDecision
}

/** The kind of code page. */
enum class SecondFactorKind {
    /** Enter a code from the authenticator set up earlier. */
    CODE,

    /** Set up an authenticator (QR code or secret), then enter its first code. */
    ENROLL,
}

/**
 * One pending second factor. [challengeId] is opaque and goes into the code form. [digits] is the code
 * length. [enrollment] is present for [SecondFactorKind.ENROLL]. [stepUp] is true when the challenge
 * raises an existing sign-in session.
 */
data class SecondFactorChallenge(
    val challengeId: String,
    val kind: SecondFactorKind,
    val digits: Int,
    val enrollment: SecondFactorEnrollment? = null,
    val stepUp: Boolean = false,
)

/**
 * The secret of an authenticator being set up: the `otpauth://` key URI, its QR code as an SVG document,
 * and the Base32 secret for manual entry. Renderers show it on the code page only.
 */
data class SecondFactorEnrollment(
    val otpauthUri: String,
    val qrCodeSvg: String,
    val secret: String,
    val issuer: String,
    val accountName: String,
)

/** Outcome of [LoginSecondFactor.verify]. */
sealed interface SecondFactorOutcome {
    /** The code was right. [user] carries the raised `acr` and `amr` and completes the sign-in. */
    data class Accepted(
        val user: AuthenticatedUser,
    ) : SecondFactorOutcome

    /** The code was wrong; the page asks again. [attemptsRemaining] wrong codes are left. */
    data class Rejected(
        val challenge: SecondFactorChallenge,
        val attemptsRemaining: Int,
    ) : SecondFactorOutcome

    /**
     * The challenge cannot continue: unknown, expired, used, or code entry is locked. The person starts
     * the sign-in again. [reason] is for the audit trail only.
     */
    data class Failed(
        val reason: String,
    ) : SecondFactorOutcome
}

/**
 * Inputs of [LoginPageRenderer.renderSecondFactor]: the ordinary login page context (session, return
 * URL, CSRF tuple, branding, locale) plus the challenge, and [errorMessage] after a wrong code.
 */
data class SecondFactorPageContext(
    val page: LoginPageContext,
    val challenge: SecondFactorChallenge,
    val errorMessage: String? = null,
    val attemptsRemaining: Int? = null,
)
