/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.oauth2.server.authorization.command

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.OptionalBinding
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement

/** The grant step of an authorization a [AuthorizationGrantLifecycleHook] is consulted at. */
@Serializable
enum class AuthorizationGrantStep {
    /** The end user authenticated and consented; the authorization code is about to be issued. */
    AUTHORIZATION_CODE,

    /** An authorization code or pre-authorized code is about to be exchanged for an access token. */
    ACCESS_TOKEN,
}

/**
 * What the authorization server knows at one grant step. [issuerState] is the OID4VCI `issuer_state` the request
 * carried (for a pre-authorized code, the code's issuance session), naming the Credential Issuer's issuance session;
 * null when the request carried none. [authorizationDetails] is the request's `authorization_details` JSON as sent.
 * [userClaims] are the authenticated user's claims the code carries. [grantType] is the `grant_type` the token endpoint
 * processed at [AuthorizationGrantStep.ACCESS_TOKEN], set by the grant handler itself and never taken from the form of
 * the subject or the client; null at [AuthorizationGrantStep.AUTHORIZATION_CODE], where no token request exists yet.
 */
@Serializable
data class AuthorizationGrantEvent(
    val step: AuthorizationGrantStep,
    val clientId: String?,
    val subject: String,
    val scope: String? = null,
    val authorizationDetails: String? = null,
    val issuerState: String? = null,
    val credentialConfigurationIds: List<String> = emptyList(),
    val userClaims: Map<String, JsonElement> = emptyMap(),
    val acr: String? = null,
    val amr: List<String>? = null,
    val authTime: Long? = null,
    val grantType: String? = null,
)

/**
 * Consulted by the authorization server at each [AuthorizationGrantStep] of a grant, after its own checks and before
 * it issues the code or token. A refusal stops the grant: a [com.sphereon.core.api.error.ErrorCategory.FORBIDDEN]
 * error answers `access_denied` (at the code) or `invalid_grant` (at the token) with the refusal's message; any
 * other error answers `server_error`. Without a bound hook every grant proceeds. Implementations decide what an
 * event means for them; the authorization server attaches no meaning to the outcome beyond proceeding.
 */
interface AuthorizationGrantLifecycleHook {
    suspend fun onGrantStep(event: AuthorizationGrantEvent): IdkResult<Unit, IdkError> = Ok(Unit)
}

/**
 * Optional graph key for the [AuthorizationGrantLifecycleHook]. The authorization server takes it as `X? = null`,
 * which Metro injects only through the nullable key, so an implementation contributes both `binding<X>()` and
 * `binding<X?>()`.
 */
@ContributesTo(SessionScope::class)
interface AuthorizationGrantLifecycleHookOptionalProvider {
    @OptionalBinding
    val optionalAuthorizationGrantLifecycleHook: AuthorizationGrantLifecycleHook? get() = null
}
