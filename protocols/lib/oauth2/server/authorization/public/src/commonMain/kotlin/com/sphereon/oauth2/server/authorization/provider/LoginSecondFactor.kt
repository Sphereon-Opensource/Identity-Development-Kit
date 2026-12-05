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
     * Resolves a step-up of the existing sign-in of [user] to what the pending authorization in
     * [context] asks for: an AAL in [AuthenticationContext.acrValues] and an identity assurance level in
     * the `verified_claims` of [AuthenticationContext.claims]. The answer is one of:
     * [SecondFactorDecision.SessionSufficient] (continue with the session), a
     * [SecondFactorDecision.Challenge] or [SecondFactorDecision.Passkey] for the missing factor,
     * [SecondFactorDecision.Unmet] (return an error to the client), or
     * [SecondFactorDecision.NotRequired] (show the ordinary sign-in page).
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

    /** Step-up only: the existing session already meets the request; the authorization continues. */
    data object SessionSufficient : SecondFactorDecision

    /**
     * Step-up only: the person signs in with a passkey of the account, which reaches the requested
     * strength on its own. The sign-in page shows only the passkey prompt, with [alternatives] under
     * "Use another way". [loginHint] pre-fills the account.
     */
    data class Passkey(
        val alternatives: List<StepUpAlternative> = emptyList(),
        val loginHint: String? = null,
    ) : SecondFactorDecision

    /**
     * Step-up only: the person picks one of [alternatives] (for example "set up an authenticator app" or
     * "add a passkey"); the sign-in page shows only them.
     */
    data class Choose(
        val alternatives: List<StepUpAlternative>,
    ) : SecondFactorDecision

    /**
     * Step-up only: the person completes a verification ([LoginStepUpVerification]) that reaches the
     * request, on the sign-in pages.
     */
    data object Verification : SecondFactorDecision

    /**
     * Step-up only: nothing the account has or can obtain here reaches the request. The authorization
     * ends with `unmet_authentication_requirements` to the client. [reachedAcr] and
     * [reachedIdentityAssurance] are the levels the session has.
     */
    data class Unmet(
        val description: String,
        val reachedAcr: String? = null,
        val reachedIdentityAssurance: String? = null,
    ) : SecondFactorDecision
}

/**
 * Another way to complete a step-up, offered as a link under "Use another way". [method] goes back to
 * the sign-in page as `step_up_method`; [label] is what the person reads. With [href] the link opens that
 * page in a new tab instead (for example the passkey registration page); the person comes back with the
 * [method] link.
 */
data class StepUpAlternative(
    val method: String,
    val label: String,
    val href: String? = null,
)

/** Step-up method ids of [StepUpAlternative.method]. */
object StepUpMethods {
    const val OTP: String = "otp"
    const val PASSKEY: String = "passkey"
    const val OTP_SETUP: String = "otp-setup"

    /** Register a new passkey ([StepUpAlternative.href]), then continue with [PASSKEY]. */
    const val PASSKEY_SETUP: String = "passkey-setup"

    /** Prove identity through the verification flow of the step-up. */
    const val VERIFICATION: String = "verification"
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
    /** Other ways to complete a step-up, offered under "Use another way". */
    val alternatives: List<StepUpAlternative> = emptyList(),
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
