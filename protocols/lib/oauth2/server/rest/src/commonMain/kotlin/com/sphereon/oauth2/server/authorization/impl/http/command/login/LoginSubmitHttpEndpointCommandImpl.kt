/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Role-neutral OAuth REST capability. Executable server startup remains in services-oauth2-as-rest.
package com.sphereon.oauth2.server.authorization.impl.http.command.login

import com.sphereon.oauth2.common.config.signInValues
import com.sphereon.oauth2.common.config.acrVocabulary
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.core.api.http.GenericHttpResponse
import com.sphereon.core.api.http.command.HttpEndpointCommandAdapter
import com.sphereon.core.api.http.command.HttpEndpointCommand
import com.sphereon.core.api.http.describe.MediaType
import com.sphereon.core.api.http.query.percentEncodeQueryComponent
import com.sphereon.core.api.random.SecureRandom
import com.sphereon.core.api.security.ConstantTime
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.common.config.OAuth2ServersConfigProvider
import com.sphereon.oauth2.server.authorization.audit.OAuth2AuditEmitter
import com.sphereon.oauth2.server.authorization.audit.OAuth2AuditEventType
import com.sphereon.oauth2.server.authorization.command.login.LoginSubmitHttpEndpointCommand
import com.sphereon.oauth2.server.authorization.impl.http.ResponseCategory
import com.sphereon.oauth2.server.authorization.impl.http.OAuth2ServerBaseUrlResolver
import com.sphereon.oauth2.server.authorization.impl.http.effectiveScheme
import com.sphereon.oauth2.server.authorization.impl.http.loginCsrfCookieValue
import com.sphereon.oauth2.server.authorization.impl.http.loginCsrfCookiePath
import com.sphereon.oauth2.server.authorization.impl.http.loginSessionCookieHeader
import com.sphereon.oauth2.server.authorization.impl.http.OIDC_DEVICE_ID_BYTES
import com.sphereon.oauth2.server.authorization.impl.http.deviceIdCookieHeader
import com.sphereon.oauth2.server.authorization.impl.http.deviceIdCookieValue
import com.sphereon.oauth2.server.authorization.storage.LoginSessionContext
import com.sphereon.oauth2.server.authorization.storage.LoginSessionListener
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.random.NextBytesArgs
import kotlin.coroutines.cancellation.CancellationException
import com.sphereon.oauth2.server.authorization.impl.http.oauth2ErrorResponse
import com.sphereon.oauth2.server.authorization.impl.http.parseFormBody
import com.sphereon.oauth2.server.authorization.impl.http.withSecurityHeaders
import com.sphereon.oauth2.server.authorization.model.AuthorizationSession
import com.sphereon.oauth2.server.authorization.model.SESSION_KEY_OIDC_CLAIMS_REQUEST
import com.sphereon.oauth2.server.authorization.provider.AuthenticationContext
import com.sphereon.oauth2.server.authorization.provider.LoginCsrfTokenizer
import com.sphereon.oauth2.server.authorization.provider.UserAuthenticationProvider
import com.sphereon.oauth2.server.authorization.provider.UserCredentials
import com.sphereon.oauth2.server.authorization.provider.AuthenticatedUser
import com.sphereon.oauth2.server.authorization.provider.LoginPageRenderer
import com.sphereon.oauth2.server.authorization.provider.LoginPageThemeProvider
import com.sphereon.oauth2.server.authorization.provider.LoginSecondFactor
import com.sphereon.oauth2.server.authorization.provider.PlainSecondFactorPage
import com.sphereon.oauth2.server.authorization.provider.SecondFactorDecision
import com.sphereon.oauth2.server.authorization.provider.SecondFactorOutcome
import com.sphereon.oauth2.server.authorization.provider.LoginStepUpVerification
import com.sphereon.oauth2.server.authorization.provider.StepUpVerificationOutcome
import com.sphereon.oauth2.server.authorization.command.CreateAuthorizationErrorResponseCommand
import com.sphereon.oauth2.server.authorization.impl.http.loginSessionCookieValue
import com.sphereon.oauth2.common.config.OAuth2ServerInstanceIdProvider
import dev.zacsweers.metro.Provider
import com.sphereon.oauth2.server.authorization.storage.OidcLoginSession
import com.sphereon.oauth2.server.authorization.storage.OidcLoginSessionStore
import com.sphereon.oauth2.server.authorization.storage.PendingAuthorizationSessionStore
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.ContributesIntoMap
import dev.zacsweers.metro.StringKey
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import com.sphereon.core.api.time.nowAtMicroseconds
import com.sphereon.oauth2.server.authorization.time.OAUTH2_ARTIFACT_CLOCK
import dev.zacsweers.metro.Named
import kotlin.time.Clock
import kotlin.time.Duration.Companion.seconds

/**
 * HTTP shell over the AS login form's `POST /login`. Parses password or WebAuthn assertion
 * credentials plus
 * `session_id` / `return_url` from an `application/x-www-form-urlencoded` body, calls
 * [UserAuthenticationProvider.authenticateUserWithCredentials], and on success mints an
 * [OidcLoginSession] keyed by a CSPRNG-generated id, persists it through [OidcLoginSessionStore],
 * reports it to the [LoginSessionListener] together with the browser's `oidc_device_id` (minted
 * and set as a cookie on the first sign-in from that browser), sets the `oidc_login_sid` cookie,
 * and 302-redirects to the supplied `return_url` (typically
 * `/authorize/callback?session_id=<original-pending-session>`). On invalid credentials it
 * 302-redirects back to `/login?session_id=...&return_url=...&error=invalid_credentials` so the
 * renderer can display the error without a stack frame leak.
 *
 * A [LoginSecondFactor] may stop a sign-in after its first factor: the response is then the second
 * factor page (drawn by the same [LoginPageRenderer]) with a fresh CSRF tuple, and the login session
 * is minted only when a later `POST /login` with `second_factor_challenge` and `otp_code` is accepted.
 * A wrong code shows the page again; an unknown, expired or locked challenge sends the person back to
 * the sign-in page.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoMap(SessionScope::class, binding = binding<HttpEndpointCommand>())
@StringKey(LoginSubmitHttpEndpointCommand.COMMAND_ID)
class LoginSubmitHttpEndpointCommandImpl(
    execution: SessionExecution,
    private val userAuthProvider: UserAuthenticationProvider,
    private val loginSessionStore: OidcLoginSessionStore,
    private val pendingAuthorizationSessionStore: PendingAuthorizationSessionStore,
    private val secureRandom: SecureRandom,
    private val configProvider: OAuth2ServersConfigProvider,
    /**
     * The clock the durable login-session store also reads. That store refuses a session minted or
     * authenticated in its future, and the wall clock can run ahead of this monotonic clock.
     */
    @param:Named(OAUTH2_ARTIFACT_CLOCK) private val clock: Clock,
    private val auditEmitter: OAuth2AuditEmitter,
    private val csrfTokenizer: LoginCsrfTokenizer,
    private val baseUrlResolver: OAuth2ServerBaseUrlResolver,
    private val loginSessionListener: LoginSessionListener,
    private val loginSecondFactor: LoginSecondFactor,
    private val loginStepUpVerification: LoginStepUpVerification,
    private val createAuthorizationErrorResponseCommand: CreateAuthorizationErrorResponseCommand,
    loginPageRenderer: LoginPageRenderer,
    asInstanceIdProvider: OAuth2ServerInstanceIdProvider,
    // Same optional theming as the sign-in page: without a provider the page renders neutral.
    themeProvider: Provider<LoginPageThemeProvider>? = null,
) : HttpEndpointCommandAdapter(
        id = LoginSubmitHttpEndpointCommand.COMMAND_ID,
        execution = execution,
        endpoint = LoginSubmitHttpEndpointCommand.ENDPOINT,
    ),
    LoginSubmitHttpEndpointCommand {
    private val json =
        Json {
            prettyPrint = false
            ignoreUnknownKeys = true
        }

    private val secondFactorPage =
        SecondFactorPageResponder(execution, loginPageRenderer, asInstanceIdProvider, configProvider, csrfTokenizer, themeProvider)

    override suspend fun doExecute(
        args: GenericHttpRequest,
        applyDuring: (GenericHttpRequest) -> GenericHttpRequest,
    ): IdkResult<GenericHttpResponse, IdkError> {
        val request = applyDuring(args)
        val contentType = MediaType.parse(request.contentType)
        if (contentType == null || !contentType.matches(MediaType.ApplicationFormUrlEncoded)) {
            return Ok(
                oauth2ErrorResponse(
                    400,
                    "invalid_request",
                    "POST /login requires Content-Type: application/x-www-form-urlencoded",
                    json,
                ),
            )
        }
        val form =
            parseFormBody(request.body)
                ?: return Ok(oauth2ErrorResponse(400, "invalid_request", "Missing or invalid request body", json))
        val username = form["username"]?.firstOrNull()
        val password = form["password"]?.firstOrNull()
        val sessionId =
            form["session_id"]?.firstOrNull()
                ?: return Ok(oauth2ErrorResponse(400, "invalid_request", "Missing session_id in form body", json))
        val returnUrl =
            form["return_url"]?.firstOrNull()
                ?: return Ok(oauth2ErrorResponse(400, "invalid_request", "Missing return_url in form body", json))

        // CSRF defense (capability-URL leak resistance). The form must carry both `tab_id`
        // and `session_code = HMAC(key, session_id || "|" || tab_id)`; we also require the
        // `oidc_login_csrf` cookie's tab_id to match the form's tab_id so an attacker who
        // crafts the POST with stolen URL params still cannot complete it without the
        // browser's own cookie. Wire-visible error is generic to avoid leaking which check
        // failed (forgery vs replay vs cookie-miss).
        val tabId =
            form["tab_id"]?.firstOrNull()
                ?: return Ok(oauth2ErrorResponse(400, "invalid_request", "Missing CSRF parameters", json))
        val sessionCode =
            form["session_code"]?.firstOrNull()
                ?: return Ok(oauth2ErrorResponse(400, "invalid_request", "Missing CSRF parameters", json))
        val cookieTabId =
            request.loginCsrfCookieValue()
                ?: return Ok(oauth2ErrorResponse(400, "invalid_request", "Missing CSRF parameters", json))
        if (!ConstantTime.equalsCT(tabId, cookieTabId) || !csrfTokenizer.verify(sessionId, tabId, sessionCode)) {
            auditEmitter.emit(
                type = OAuth2AuditEventType.LOGIN_ERROR,
                tenantId = execution.tenantId,
                metadata = mapOf("error_subcode" to "csrf_verification_failed"),
                errorCode = "invalid_request",
            )
            return Ok(oauth2ErrorResponse(400, "invalid_request", "CSRF verification failed", json))
        }

        val challengeId = form[PlainSecondFactorPage.FIELD_CHALLENGE]?.firstOrNull()?.takeIf(String::isNotBlank)
        if (challengeId != null) {
            return Ok(completeSecondFactor(request, form, sessionId, returnUrl, challengeId))
        }
        val stepUpResult = form[SecondFactorPageResponder.STEP_UP_RESULT_FIELD]?.firstOrNull()?.takeIf(String::isNotBlank)
        if (stepUpResult != null) {
            return Ok(completeVerification(request, sessionId, returnUrl, stepUpResult))
        }

        val credentials = credentialsFromForm(form, username, password, sessionId)
        if (credentials == null) {
            // Wire-visible message is unified to `invalid_credentials` per RFC 6749 §4.1.2.1
            // anti-enumeration; the emitted event preserves the missing-input subcode so a SIEM
            // analyst can distinguish "user typed nothing" from a provider-side credential reject.
            auditEmitter.emit(
                type = OAuth2AuditEventType.LOGIN_ERROR,
                tenantId = execution.tenantId,
                metadata = mapOf("error_subcode" to "missing_credentials"),
                errorCode = "invalid_credentials",
            )
            return Ok(redirectBackToLoginWithError(request, sessionId, returnUrl))
        }

        // Load the pending authorization session (read-only: findById does NOT consume; the
        // callback flow's single-use removal stays where it is) so the provider receives the
        // application id stamped at session mint. A missing/erroring pending session is an
        // invalid login attempt, not an application-agnostic credential check.
        val pendingSession =
            pendingAuthorizationSessionStore
                .findById(sessionId)
                .getOrElse { error ->
                    auditEmitter.emit(
                        type = OAuth2AuditEventType.LOGIN_ERROR,
                        tenantId = execution.tenantId,
                        metadata = mapOf("error_subcode" to "pending_session_lookup_failed"),
                        errorCode = "invalid_request",
                        errorMessage = error.message.defaultMessage,
                    )
                    return Ok(oauth2ErrorResponse(400, "invalid_request", "Unknown or expired login session", json))
                }
                ?: run {
                    auditEmitter.emit(
                        type = OAuth2AuditEventType.LOGIN_ERROR,
                        tenantId = execution.tenantId,
                        metadata = mapOf("error_subcode" to "pending_session_not_found"),
                        errorCode = "invalid_request",
                    )
                    return Ok(oauth2ErrorResponse(400, "invalid_request", "Unknown or expired login session", json))
                }
        // Application resolution is part of authorization-session creation. Consume the exact
        // value stamped there instead of resolving it again with different request inputs. A
        // null value is the intentional application-agnostic mode defined by AuthenticationContext.
        val applicationId = pendingSession.applicationId
        val authResult =
            userAuthProvider.authenticateUserWithCredentials(
                credentials.withOidcBinding(sessionId = sessionId, applicationId = applicationId),
                AuthenticationContext(
                    sessionId = sessionId,
                    applicationId = applicationId,
                    acrValues = configProvider.serverConfig.acrVocabulary.signInValues(pendingSession.acrValues.orEmpty()),
                ),
            )
        if (!authResult.isOk) {
            // Provider returned a failure result. Subject is intentionally NOT included in the
            // event because the username may not correspond to a real account (the unified-error
            // anti-enumeration posture extends to the audit trail: an attacker probing usernames
            // must not be able to enumerate via /events either).
            auditEmitter.emit(
                type = OAuth2AuditEventType.LOGIN_ERROR,
                tenantId = execution.tenantId,
                metadata = mapOf("error_subcode" to "auth_provider_rejected"),
                errorCode = "invalid_credentials",
                errorMessage = authResult.error.message.defaultMessage,
            )
            return Ok(redirectBackToLoginWithError(request, sessionId, returnUrl))
        }
        val authenticatedUser =
            authResult.value
                ?: run {
                    auditEmitter.emit(
                        type = OAuth2AuditEventType.LOGIN_ERROR,
                        tenantId = execution.tenantId,
                        metadata = mapOf("error_subcode" to "auth_provider_returned_null_subject"),
                        errorCode = "invalid_credentials",
                    )
                    return Ok(redirectBackToLoginWithError(request, sessionId, returnUrl))
                }
        val decision =
            loginSecondFactor
                .afterFirstFactor(
                    authenticatedUser,
                    AuthenticationContext(sessionId = sessionId, applicationId = applicationId, acrValues = configProvider.serverConfig.acrVocabulary.signInValues(pendingSession.acrValues.orEmpty())),
                ).getOrElse { error ->
                    auditEmitter.emit(
                        type = OAuth2AuditEventType.LOGIN_ERROR,
                        tenantId = execution.tenantId,
                        subject = authenticatedUser.userId,
                        metadata = mapOf("error_subcode" to "second_factor_unavailable"),
                        errorCode = "temporarily_unavailable",
                        errorMessage = error.message.defaultMessage,
                    )
                    return Ok(oauth2ErrorResponse(503, "temporarily_unavailable", "Sign-in could not be completed", json))
                }
        if (decision is SecondFactorDecision.Challenge) {
            val trustedBase = baseUrlResolver.resolveBaseUrl(request, configProvider).trimEnd('/')
            return Ok(secondFactorPage.respond(request, trustedBase, sessionId, returnUrl, decision.challenge))
        }
        return Ok(completeSignIn(request, afterSignIn(request, pendingSession, sessionId, returnUrl), authenticatedUser, applicationId))
    }

    /**
     * The return of a step-up verification ([SecondFactorPageResponder.respondVerificationReturn]): redeems the
     * result handle through the [LoginStepUpVerification] for the person of the live sign-in session and, when
     * the verification meets the request, mints the raised sign-in session in place of the old one. A
     * verification that did not reach the request ends the authorization with `unmet_authentication_requirements`.
     */
    private suspend fun completeVerification(
        request: GenericHttpRequest,
        sessionId: String,
        returnUrl: String,
        result: String,
    ): GenericHttpResponse {
        val pending =
            pendingAuthorizationSessionStore.findById(sessionId).getOrNull()
                ?: return oauth2ErrorResponse(400, "invalid_request", "Unknown or expired login session", json)
        val user =
            StepUpSupport.sessionUser(request, loginSessionStore)
                ?: return redirectBackToLoginWithError(request, sessionId, returnUrl)
        val trustedBase = baseUrlResolver.resolveBaseUrl(request, configProvider).trimEnd('/')
        val outcome =
            loginStepUpVerification
                .complete(user, StepUpSupport.context(pending, sessionId, vocabulary = configProvider.serverConfig.acrVocabulary), returnUri = "$trustedBase/login", result = result)
                .getOrElse { error ->
                    auditEmitter.emit(
                        type = OAuth2AuditEventType.LOGIN_ERROR,
                        tenantId = execution.tenantId,
                        subject = user.userId,
                        metadata = mapOf("error_subcode" to "step_up_verification_unavailable"),
                        errorCode = "temporarily_unavailable",
                        errorMessage = error.message.defaultMessage,
                    )
                    return oauth2ErrorResponse(503, "temporarily_unavailable", "Verification could not be completed", json)
                }
        val secure = request.effectiveScheme(configProvider) == "https"
        val clearCookie = StepUpSupport.clearVerificationCookieHeader(secure, loginCsrfCookiePath(trustedBase))
        val response =
            when (outcome) {
                is StepUpVerificationOutcome.Completed -> {
                    val previous = request.loginSessionCookieValue()
                    val minted = completeSignIn(request, afterSignIn(request, pending, sessionId, returnUrl), outcome.user, pending.applicationId)
                    // The verified sign-in replaces the weaker session of the same person.
                    if (previous != null && minted.statusCode == 302) endReplacedSession(previous, outcome.user.userId)
                    minted
                }
                is StepUpVerificationOutcome.Unmet ->
                    StepUpSupport.unmetResponse(
                        createAuthorizationErrorResponseCommand, pendingAuthorizationSessionStore, pending, sessionId,
                        outcome.description, outcome.reachedAcr, outcome.reachedIdentityAssurance,
                    )
                is StepUpVerificationOutcome.Failed -> {
                    auditEmitter.emit(
                        type = OAuth2AuditEventType.LOGIN_ERROR,
                        tenantId = execution.tenantId,
                        subject = user.userId,
                        metadata = mapOf("error_subcode" to "step_up_verification_failed"),
                        errorCode = "unmet_authentication_requirements",
                        errorMessage = outcome.reason,
                    )
                    StepUpSupport.unmetResponse(
                        createAuthorizationErrorResponseCommand, pendingAuthorizationSessionStore, pending, sessionId,
                        "The verification did not complete", user.acr, null,
                    )
                }
            }
        return response.withAddedCookie(clearCookie)
    }

    private fun GenericHttpResponse.withAddedCookie(cookie: String): GenericHttpResponse {
        val existing = multiValueHeaders.entries.firstOrNull { it.key.equals("Set-Cookie", ignoreCase = true) }?.value
            ?: headers.entries.firstOrNull { it.key.equals("Set-Cookie", ignoreCase = true) }?.value?.let(::listOf)
            ?: emptyList()
        return copy(
            headers = headers.filterKeys { !it.equals("Set-Cookie", ignoreCase = true) },
            multiValueHeaders = multiValueHeaders.filterKeys { !it.equals("Set-Cookie", ignoreCase = true) } + ("Set-Cookie" to existing + cookie),
        )
    }

    /**
     * Where a completed sign-in goes: [returnUrl], or back to the sign-in page when the authorization asks
     * for `verified_claims`, so the identity assurance of the account is resolved for the new session
     * before the code is issued.
     */
    private suspend fun afterSignIn(
        request: GenericHttpRequest,
        pendingSession: AuthorizationSession,
        sessionId: String,
        returnUrl: String,
    ): String {
        if (pendingSession.additionalData[SESSION_KEY_OIDC_CLAIMS_REQUEST] !is String) return returnUrl
        val trustedBase = baseUrlResolver.resolveBaseUrl(request, configProvider)
        return "${loginCsrfCookiePath(trustedBase)}?session_id=${percentEncodeQueryComponent(sessionId)}" +
            "&return_url=${percentEncodeQueryComponent(returnUrl)}"
    }

    /**
     * Mints the login session for [authenticatedUser], reports it, sets the session and device cookies
     * and redirects to [returnUrl].
     */
    private suspend fun completeSignIn(
        request: GenericHttpRequest,
        returnUrl: String,
        authenticatedUser: AuthenticatedUser,
        applicationId: String?,
    ): GenericHttpResponse {
        val sub = authenticatedUser.userId

        val now = clock.nowAtMicroseconds()
        val session = configProvider.serverConfig.session
        val loginSessionId = secureRandom.newToken()
        val absoluteTtl = OidcLoginSession.absoluteLimitSeconds(authenticatedUser.acr, session.absoluteTtlSeconds)
        val idleTtl = minOf(absoluteTtl, OidcLoginSession.idleLimitSeconds(authenticatedUser.acr, session.idleTtlSeconds))
        val record =
            OidcLoginSession(
                sessionId = loginSessionId,
                sub = sub,
                // The provider stamps authentication from its own wall clock. Authentication completed
                // before this session is minted, so a later stamp is only clock skew: cap it at now.
                authTime = minOf(authenticatedUser.authenticatedAt, now),
                authMethod = authenticatedUser.authenticationMethod,
                createdAt = now,
                absoluteExpiresAt = now + absoluteTtl.seconds,
                idleExpiresAt = now + idleTtl.seconds,
                acr = authenticatedUser.acr,
                amr = authenticatedUser.amr,
                claims =
                    if (authenticatedUser.roles.isEmpty()) {
                        emptyMap()
                    } else {
                        mapOf(
                            "roles" to
                                JsonArray(
                                    authenticatedUser.roles
                                        .distinct()
                                        .sorted()
                                        .map(::JsonPrimitive),
                                ),
                        )
                    },
            )
        val stored = loginSessionStore.create(record)
        if (!stored.isOk) {
            // Login was credential-valid but the AS could not persist the session — surfaces
            // as a server-side outage to the operator, not a credential failure to the user.
            auditEmitter.emit(
                type = OAuth2AuditEventType.LOGIN_ERROR,
                tenantId = execution.tenantId,
                subject = sub,
                metadata = mapOf("error_subcode" to "session_store_failure"),
                errorCode = "server_error",
                errorMessage = stored.error.message.defaultMessage,
            )
            return oauth2ErrorResponse(500, "server_error", stored.error.message.defaultMessage, json)
        }
        // Successful login: subject is known, login-session id is the cookie-bound identifier
        // used downstream for OIDC `sid` claim emission.
        auditEmitter.emit(
            type = OAuth2AuditEventType.LOGIN,
            tenantId = execution.tenantId,
            subject = sub,
            metadata =
                mapOf(
                    "amr" to authenticatedUser.amr.orEmpty().joinToString(" "),
                    "acr" to (authenticatedUser.acr ?: ""),
                    "auth_method" to authenticatedUser.authenticationMethod.name,
                    "login_session_id" to loginSessionId,
                ),
        )
        val presentedDeviceId = request.deviceIdCookieValue()
        val deviceId = presentedDeviceId ?: mintDeviceId()
        notifyLoginSessionCreated(
            session = stored.value,
            context =
                LoginSessionContext(
                    userAgent = request.headerValue("User-Agent"),
                    // The request model exposes no transport-verified client address, and
                    // forwarding headers are client-controlled without a trusted-proxy policy.
                    remoteAddress = null,
                    deviceId = deviceId,
                    newDevice = presentedDeviceId == null,
                    applicationId = applicationId,
                    credentialReference = authenticatedUser.credentialReference,
                ),
        )
        val secure = request.effectiveScheme(configProvider) == "https"
        // The `oidc_login_csrf` cookie is `Path=/login` and gets overwritten on the next
        // GET /login (which always sets a fresh tab_id), so it is not scrubbed here. Cookies
        // travel as separate Set-Cookie field lines through multiValueHeaders; a comma-folded
        // single header would change browser semantics.
        val cookies =
            buildList {
                add(loginSessionCookieHeader(loginSessionId, secure))
                if (presentedDeviceId == null) add(deviceIdCookieHeader(deviceId, secure))
            }
        return GenericHttpResponse(
            statusCode = 302,
            headers =
                mapOf(
                    "Location" to returnUrl,
                    "Cache-Control" to "no-store",
                ),
            body = "",
            multiValueHeaders = mapOf("Set-Cookie" to cookies),
        ).withSecurityHeaders(ResponseCategory.REST)
    }

    /**
     * Second half of a sign-in that a [LoginSecondFactor] stopped: checks the code of [challengeId] for
     * the pending authorization [sessionId]. Accepted completes the sign-in with the raised assurance;
     * a wrong code shows the page again; anything else returns to the sign-in page.
     */
    private suspend fun completeSecondFactor(
        request: GenericHttpRequest,
        form: Map<String, List<String>>,
        sessionId: String,
        returnUrl: String,
        challengeId: String,
    ): GenericHttpResponse {
        val pendingSession =
            pendingAuthorizationSessionStore.findById(sessionId).getOrNull()
                ?: return oauth2ErrorResponse(400, "invalid_request", "Unknown or expired login session", json)
        val code = form[PlainSecondFactorPage.FIELD_CODE]?.firstOrNull().orEmpty()
        val outcome =
            loginSecondFactor.verify(challengeId, sessionId, code).getOrElse { error ->
                auditEmitter.emit(
                    type = OAuth2AuditEventType.LOGIN_ERROR,
                    tenantId = execution.tenantId,
                    metadata = mapOf("error_subcode" to "second_factor_unavailable"),
                    errorCode = "temporarily_unavailable",
                    errorMessage = error.message.defaultMessage,
                )
                return oauth2ErrorResponse(503, "temporarily_unavailable", "Sign-in could not be completed", json)
            }
        return when (outcome) {
            is SecondFactorOutcome.Accepted -> {
                val previous = request.loginSessionCookieValue()
                val response =
                    completeSignIn(request, afterSignIn(request, pendingSession, sessionId, returnUrl), outcome.user, pendingSession.applicationId)
                // A step-up replaces the weaker session of the same person.
                if (previous != null && response.statusCode == 302) endReplacedSession(previous, outcome.user.userId)
                response
            }

            is SecondFactorOutcome.Rejected -> {
                auditEmitter.emit(
                    type = OAuth2AuditEventType.LOGIN_ERROR,
                    tenantId = execution.tenantId,
                    metadata = mapOf("error_subcode" to "second_factor_rejected"),
                    errorCode = "invalid_credentials",
                )
                val trustedBase = baseUrlResolver.resolveBaseUrl(request, configProvider).trimEnd('/')
                secondFactorPage.respond(
                    request,
                    trustedBase,
                    sessionId,
                    returnUrl,
                    outcome.challenge,
                    errorMessage = "invalid_code",
                    attemptsRemaining = outcome.attemptsRemaining,
                )
            }

            is SecondFactorOutcome.Failed -> {
                auditEmitter.emit(
                    type = OAuth2AuditEventType.LOGIN_ERROR,
                    tenantId = execution.tenantId,
                    metadata = mapOf("error_subcode" to "second_factor_failed"),
                    errorCode = "invalid_credentials",
                    errorMessage = outcome.reason,
                )
                redirectBackToLoginWithError(request, sessionId, returnUrl)
            }
        }
    }

    /** Ends the login session [sessionId] when it belongs to [sub]; a failure only logs. */
    private suspend fun endReplacedSession(
        sessionId: String,
        sub: String,
    ) {
        try {
            val existing = loginSessionStore.findById(sessionId).getOrNull() ?: return
            if (existing.sub != sub) return
            loginSessionStore.revoke(sessionId)
            loginSessionListener.onLoginSessionEnded(sessionId)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            execution.log.warn("Replaced login session could not be ended: ${failure::class.simpleName}")
        }
    }

    private suspend fun mintDeviceId(): String {
        val bytes = secureRandom.nextBytes(NextBytesArgs(length = OIDC_DEVICE_ID_BYTES))
        if (!bytes.isOk) {
            error("Device id generation failed: ${bytes.error.message.defaultMessage}")
        }
        return bytes.value.bytes.encodeToBase64Url()
    }

    /** A listener failure is logged and never fails the sign-in. */
    private suspend fun notifyLoginSessionCreated(
        session: OidcLoginSession,
        context: LoginSessionContext,
    ) {
        try {
            loginSessionListener.onLoginSessionCreated(session, context)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            execution.log.warn(
                "LoginSessionListener.onLoginSessionCreated failed for login session " +
                    "'${session.sessionId}': ${failure::class.simpleName}: ${failure.message}",
            )
        }
    }

    private fun GenericHttpRequest.headerValue(name: String): String? =
        headers.entries
            .firstOrNull { it.key.equals(name, ignoreCase = true) }
            ?.value
            ?.takeIf(String::isNotBlank)

    private fun credentialsFromForm(
        form: Map<String, List<String>>,
        username: String?,
        password: String?,
        sessionId: String,
    ): UserCredentials? {
        if (!username.isNullOrBlank() && !password.isNullOrBlank()) {
            return UserCredentials.UsernamePassword(username = username, password = password)
        }

        val credentialId = form[WEBAUTHN_CREDENTIAL_ID]?.firstOrNull()?.takeIf(String::isNotBlank) ?: return null
        val challengeId = form[WEBAUTHN_CHALLENGE_ID]?.firstOrNull()?.takeIf(String::isNotBlank) ?: return null
        val authenticatorData = form[WEBAUTHN_AUTHENTICATOR_DATA]?.firstOrNull()?.takeIf(String::isNotBlank) ?: return null
        val clientDataJson = form[WEBAUTHN_CLIENT_DATA_JSON]?.firstOrNull()?.takeIf(String::isNotBlank) ?: return null
        val signature = form[WEBAUTHN_SIGNATURE]?.firstOrNull()?.takeIf(String::isNotBlank) ?: return null
        return UserCredentials.WebAuthnAssertion(
            credentialId = credentialId,
            challengeId = challengeId,
            authenticatorData = authenticatorData,
            clientDataJson = clientDataJson,
            signature = signature,
            userHandle = form[WEBAUTHN_USER_HANDLE]?.firstOrNull()?.takeIf(String::isNotBlank),
            userIdHint = username?.takeIf(String::isNotBlank),
            origin = form[WEBAUTHN_ORIGIN]?.firstOrNull()?.takeIf(String::isNotBlank),
            rpId = form[WEBAUTHN_RP_ID]?.firstOrNull()?.takeIf(String::isNotBlank),
            userVerified = form[WEBAUTHN_USER_VERIFIED]?.firstOrNull()?.toBooleanStrictOrNull(),
            transport = form[WEBAUTHN_TRANSPORT]?.firstOrNull()?.takeIf(String::isNotBlank),
            backupEligible = form[WEBAUTHN_BACKUP_ELIGIBLE]?.firstOrNull()?.toBooleanStrictOrNull(),
            backupState = form[WEBAUTHN_BACKUP_STATE]?.firstOrNull()?.toBooleanStrictOrNull(),
            prfCapable = form[WEBAUTHN_PRF_CAPABLE]?.firstOrNull()?.toBooleanStrictOrNull() ?: false,
            assertionEvidenceRef = form[WEBAUTHN_ASSERTION_EVIDENCE_REF]?.firstOrNull()?.takeIf(String::isNotBlank),
            oidcSessionId = sessionId,
        )
    }

    private fun UserCredentials.withOidcBinding(
        sessionId: String,
        applicationId: String?,
    ): UserCredentials =
        when (this) {
            is UserCredentials.WebAuthnAssertion -> copy(oidcSessionId = sessionId, oidcApplicationId = applicationId)
            else -> this
        }

    private suspend fun redirectBackToLoginWithError(
        request: GenericHttpRequest,
        sessionId: String,
        returnUrl: String,
    ): GenericHttpResponse {
        val trustedBase = baseUrlResolver.resolveBaseUrl(request, configProvider)
        val encodedReturn = percentEncodeQueryComponent(returnUrl)
        val encodedSession = percentEncodeQueryComponent(sessionId)
        val location =
            "${loginCsrfCookiePath(trustedBase)}?session_id=$encodedSession&return_url=$encodedReturn&error=invalid_credentials"
        return GenericHttpResponse(
            statusCode = 302,
            headers = mapOf("Location" to location, "Cache-Control" to "no-store"),
            body = "",
        ).withSecurityHeaders(ResponseCategory.REST)
    }

    private companion object {
        const val WEBAUTHN_CREDENTIAL_ID = "webauthn_credential_id"
        const val WEBAUTHN_CHALLENGE_ID = "webauthn_challenge_id"
        const val WEBAUTHN_AUTHENTICATOR_DATA = "webauthn_authenticator_data"
        const val WEBAUTHN_CLIENT_DATA_JSON = "webauthn_client_data_json"
        const val WEBAUTHN_SIGNATURE = "webauthn_signature"
        const val WEBAUTHN_USER_HANDLE = "webauthn_user_handle"
        const val WEBAUTHN_ORIGIN = "webauthn_origin"
        const val WEBAUTHN_RP_ID = "webauthn_rp_id"
        const val WEBAUTHN_USER_VERIFIED = "webauthn_user_verified"
        const val WEBAUTHN_TRANSPORT = "webauthn_transport"
        const val WEBAUTHN_BACKUP_ELIGIBLE = "webauthn_backup_eligible"
        const val WEBAUTHN_BACKUP_STATE = "webauthn_backup_state"
        const val WEBAUTHN_PRF_CAPABLE = "webauthn_prf_capable"
        const val WEBAUTHN_ASSERTION_EVIDENCE_REF = "webauthn_assertion_evidence_ref"
    }
}
