/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.oauth2.server.authorization.impl.http.command.login

import com.sphereon.core.api.service.HttpsAcrAalVocabulary
import com.sphereon.core.api.service.AcrAalVocabulary
import com.sphereon.oauth2.common.config.signInValues
import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.core.api.http.GenericHttpResponse
import com.sphereon.oauth2.server.authorization.command.CreateAuthorizationErrorResponseArgs
import com.sphereon.oauth2.server.authorization.command.CreateAuthorizationErrorResponseCommand
import com.sphereon.oauth2.server.authorization.impl.http.ResponseCategory
import com.sphereon.oauth2.server.authorization.impl.http.cookieHeader
import com.sphereon.oauth2.server.authorization.impl.http.oauth2ErrorResponse
import com.sphereon.oauth2.server.authorization.impl.http.withSecurityHeaders
import com.sphereon.oauth2.server.authorization.storage.PendingAuthorizationSessionStore
import kotlinx.serialization.json.Json
import com.sphereon.oauth2.server.authorization.impl.http.loginSessionCookieValue
import com.sphereon.oauth2.server.authorization.model.AuthorizationSession
import com.sphereon.oauth2.server.authorization.model.SESSION_KEY_OIDC_CLAIMS_REQUEST
import com.sphereon.oauth2.server.authorization.provider.AuthenticatedUser
import com.sphereon.oauth2.server.authorization.provider.AuthenticationContext
import com.sphereon.oauth2.server.authorization.provider.VerifiedClaimsRequests
import com.sphereon.oauth2.server.authorization.storage.OidcLoginSessionStore
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlin.time.Clock

/** Shared parts of a step-up of an existing sign-in: the signed-in person, the request and the verification cookie. */
internal object StepUpSupport {
    /**
     * Name of the cookie that remembers a running step-up verification (`<pending session>.<verification>`),
     * so a redirect step that comes back to `/login` without the pending session can continue it.
     */
    const val VERIFICATION_COOKIE_NAME: String = "oidc_login_stepup"

    private const val VERIFICATION_COOKIE_MAX_AGE_SECONDS: Int = 1800

    /** The person of the live sign-in session the browser presents, or null. */
    suspend fun sessionUser(
        request: GenericHttpRequest,
        loginSessionStore: OidcLoginSessionStore,
        clock: Clock = Clock.System,
    ): AuthenticatedUser? {
        val loginSessionId = request.loginSessionCookieValue() ?: return null
        val session = loginSessionStore.findById(loginSessionId).getOrNull() ?: return null
        val now = clock.now()
        if (session.absoluteExpiresAt <= now || session.idleExpiresAt <= now) return null
        val roles =
            (session.claims["roles"] as? JsonArray)
                ?.mapNotNull { (it as? JsonPrimitive)?.takeIf(JsonPrimitive::isString)?.content }
                .orEmpty()
        return AuthenticatedUser(
            userId = session.sub,
            authenticatedAt = session.authTime,
            authenticationMethod = session.authMethod,
            acr = session.acr,
            amr = session.amr,
            roles = roles,
        )
    }

    /** The step-up context of the pending authorization [pending]. */
    fun context(
        pending: AuthorizationSession,
        sessionId: String,
        preferredMethod: String? = null,
        vocabulary: AcrAalVocabulary = HttpsAcrAalVocabulary(),
    ): AuthenticationContext =
        AuthenticationContext(
            sessionId = sessionId,
            applicationId = pending.applicationId,
            acrValues = vocabulary.signInValues(pending.acrValues.orEmpty()),
            claims = VerifiedClaimsRequests.parse(pending.additionalData[SESSION_KEY_OIDC_CLAIMS_REQUEST] as? String),
            preferredMethod = preferredMethod,
            requiredIdentityAssurance = pending.requiredIdentityAssurance,
            idvPurpose = pending.idvPurpose,
        )

    fun verificationCookieHeader(
        sessionId: String,
        verificationId: String,
        secure: Boolean,
        path: String,
    ): String {
        require(SAFE_VALUE.matches(sessionId) && SAFE_VALUE.matches(verificationId)) { "Step-up verification cookie value is not safe" }
        return buildList {
            add("$VERIFICATION_COOKIE_NAME=$sessionId.$verificationId")
            add("Path=$path")
            add("HttpOnly")
            add("SameSite=Lax")
            add("Max-Age=$VERIFICATION_COOKIE_MAX_AGE_SECONDS")
            if (secure) add("Secure")
        }.joinToString("; ")
    }

    fun clearVerificationCookieHeader(secure: Boolean, path: String): String =
        "$VERIFICATION_COOKIE_NAME=; Path=$path; HttpOnly; SameSite=Lax; Max-Age=0" + if (secure) "; Secure" else ""

    /** The pending session id and verification id of the cookie, or null. */
    fun verificationCookie(request: GenericHttpRequest): Pair<String, String>? {
        val header = request.cookieHeader() ?: return null
        val value =
            header.splitToSequence(';')
                .map(String::trim)
                .firstOrNull { it.startsWith("$VERIFICATION_COOKIE_NAME=") }
                ?.substringAfter('=')
                ?: return null
        val sessionId = value.substringBefore('.', missingDelimiterValue = "")
        val verificationId = value.substringAfter('.', missingDelimiterValue = "")
        if (!SAFE_VALUE.matches(sessionId) || !SAFE_VALUE.matches(verificationId)) return null
        return sessionId to verificationId
    }

    private val SAFE_VALUE = Regex("[A-Za-z0-9_-]{1,200}")

    private val json = Json { ignoreUnknownKeys = true }

    /**
     * Ends the authorization [pending] with `unmet_authentication_requirements` (OpenID Connect Core 1.0 errata
     * set 2, section 3.1.2.6) to the client, naming the levels the session reached.
     */
    suspend fun unmetResponse(
        errorResponses: CreateAuthorizationErrorResponseCommand,
        pendingStore: PendingAuthorizationSessionStore,
        pending: AuthorizationSession,
        sessionId: String,
        description: String,
        reachedAcr: String?,
        reachedIdentityAssurance: String?,
    ): GenericHttpResponse {
        val reached =
            listOfNotNull(
                reachedAcr?.let { "acr=$it" },
                reachedIdentityAssurance?.let { "identity_assurance=$it" },
            )
        val full = if (reached.isEmpty()) description else "$description (reached: ${reached.joinToString(", ")})"
        val errorResponse =
            errorResponses
                .execute(
                    CreateAuthorizationErrorResponseArgs(
                        error = UNMET_AUTHENTICATION_REQUIREMENTS,
                        errorDescription = full,
                        state = pending.state,
                        redirectUri = pending.redirectUri,
                        responseMode = pending.responseMode,
                        clientId = pending.clientId,
                    ),
                ).getOrElse { error ->
                    return oauth2ErrorResponse(500, "server_error", error.message.defaultMessage, json)
                }
        pendingStore.remove(sessionId)
        val formPostHtml = errorResponse.formPostHtml
        return if (formPostHtml != null) {
            GenericHttpResponse(
                statusCode = 200,
                headers = mapOf("Content-Type" to "text/html; charset=utf-8", "Cache-Control" to "no-store"),
                body = formPostHtml,
            ).withSecurityHeaders(ResponseCategory.HTML)
        } else {
            GenericHttpResponse(
                statusCode = 302,
                headers = mapOf("Location" to errorResponse.redirectUri, "Cache-Control" to "no-store"),
                body = "",
            ).withSecurityHeaders(ResponseCategory.REST)
        }
    }

    /** OpenID Connect Core 1.0 errata set 2, section 3.1.2.6. */
    const val UNMET_AUTHENTICATION_REQUIREMENTS: String = "unmet_authentication_requirements"
}
