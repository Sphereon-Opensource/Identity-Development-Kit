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

import com.sphereon.oauth2.common.config.acrVocabulary
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.core.api.http.GenericHttpResponse
import com.sphereon.core.api.http.command.HttpEndpointCommand
import com.sphereon.core.api.http.command.HttpEndpointCommandAdapter
import com.sphereon.di.context.IdentityConstants
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.common.config.OAuth2ServerInstanceIdProvider
import com.sphereon.oauth2.common.config.OAuth2ServersConfigProvider
import com.sphereon.core.api.service.AuthAssuranceLevel
import com.sphereon.oauth2.server.authorization.command.CreateAuthorizationErrorResponseCommand
import com.sphereon.oauth2.server.authorization.command.login.LoginPageHttpEndpointCommand
import com.sphereon.oauth2.server.authorization.provider.LoginCsrfToken
import com.sphereon.oauth2.server.authorization.provider.LoginStepUpVerification
import com.sphereon.oauth2.server.authorization.provider.StepUpAlternative
import com.sphereon.oauth2.server.authorization.provider.StepUpMethods
import com.sphereon.oauth2.server.authorization.provider.StepUpVerificationStart
import com.sphereon.oauth2.server.authorization.provider.VerifiedClaimsRequests
import com.sphereon.oauth2.server.authorization.impl.http.OAuth2ServerBaseUrlResolver
import com.sphereon.oauth2.server.authorization.impl.http.ResponseCategory
import com.sphereon.oauth2.server.authorization.impl.http.effectiveScheme
import com.sphereon.oauth2.server.authorization.impl.http.isSameOriginCallback
import com.sphereon.oauth2.server.authorization.impl.http.loginCsrfCookieHeader
import com.sphereon.oauth2.server.authorization.impl.http.loginCsrfCookiePath
import com.sphereon.oauth2.server.authorization.impl.http.oauth2ErrorResponse
import com.sphereon.oauth2.server.authorization.impl.http.withSecurityHeaders
import com.sphereon.oauth2.server.authorization.provider.AcceptLanguageNegotiation
import com.sphereon.oauth2.server.authorization.provider.AuthenticationMethod
import com.sphereon.oauth2.server.authorization.provider.FederationLoginOption
import com.sphereon.oauth2.server.authorization.provider.LoginCsrfTokenizer
import com.sphereon.oauth2.server.authorization.provider.LoginPageContext
import com.sphereon.oauth2.server.authorization.provider.LoginPageRenderer
import com.sphereon.oauth2.server.authorization.provider.LoginPageThemeProvider
import com.sphereon.oauth2.server.authorization.provider.LoginPageThemeSnapshot
import com.sphereon.oauth2.server.authorization.provider.UserAuthenticationProvider
import com.sphereon.oauth2.server.authorization.provider.WebAuthnAssertionChallengeProvider
import com.sphereon.oauth2.server.authorization.model.AuthorizationSession
import com.sphereon.oauth2.server.authorization.provider.AuthenticatedUser
import com.sphereon.oauth2.server.authorization.provider.AuthenticationContext
import com.sphereon.oauth2.server.authorization.provider.LoginSecondFactor
import com.sphereon.oauth2.server.authorization.provider.SecondFactorChallenge
import com.sphereon.oauth2.server.authorization.provider.SecondFactorDecision
import com.sphereon.oauth2.server.authorization.storage.OidcLoginSessionStore
import com.sphereon.oauth2.server.authorization.storage.PendingAuthorizationSessionStore
import dev.zacsweers.metro.ContributesIntoMap
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.Provider
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.StringKey
import dev.zacsweers.metro.binding
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.json.Json

/**
 * HTTP shell over [LoginPageRenderer] for `GET /login`. Reads `session_id`, optional `return_url`,
 * optional `error`, optional `login_hint` from query parameters; negotiates a locale from the
 * `Accept-Language` header per RFC 7231 §5.3.5 (q-value sorted, `q=0` rejections honoured,
 * language-tag prefix matching); calls the renderer; and wraps the result in a 200 response with
 * `Cache-Control: no-store` so the page is never cached in shared proxies (it carries a session id
 * and may carry a flash error).
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoMap(SessionScope::class, binding = binding<HttpEndpointCommand>())
@StringKey(LoginPageHttpEndpointCommand.COMMAND_ID)
class LoginPageHttpEndpointCommandImpl(
    execution: SessionExecution,
    private val loginPageRenderer: LoginPageRenderer,
    private val asInstanceIdProvider: OAuth2ServerInstanceIdProvider,
    private val configProvider: OAuth2ServersConfigProvider,
    private val baseUrlResolver: OAuth2ServerBaseUrlResolver,
    private val csrfTokenizer: LoginCsrfTokenizer,
    private val pendingAuthorizationSessionStore: PendingAuthorizationSessionStore,
    private val userAuthProvider: UserAuthenticationProvider,
    private val loginSessionStore: OidcLoginSessionStore,
    private val loginSecondFactor: LoginSecondFactor,
    private val createAuthorizationErrorResponseCommand: CreateAuthorizationErrorResponseCommand,
    private val loginStepUpVerification: LoginStepUpVerification,
    // Theming is strictly optional: assemblies without a [LoginPageThemeProvider] (platform
    // theme adapter) render the neutral default page.
    private val themeProvider: Provider<LoginPageThemeProvider>? = null,
    private val challengeProvider: Provider<WebAuthnAssertionChallengeProvider>? = null,
) : HttpEndpointCommandAdapter(
        id = LoginPageHttpEndpointCommand.COMMAND_ID,
        execution = execution,
        endpoint = LoginPageHttpEndpointCommand.ENDPOINT,
    ),
    LoginPageHttpEndpointCommand {
    private val json =
        Json {
            prettyPrint = false
            ignoreUnknownKeys = true
        }

    private val secondFactorPage =
        SecondFactorPageResponder(execution, loginPageRenderer, asInstanceIdProvider, configProvider, csrfTokenizer, themeProvider)

    /**
     * Whether the provider accepts a password at all. A deployment may turn passwords off (per tenant,
     * for example); the page then offers no password form. A provider that cannot answer keeps the form.
     */
    private suspend fun passwordSignInAvailable(): Boolean =
        try {
            userAuthProvider.isAuthenticationMethodAvailable(AuthenticationMethod.PASSWORD).getOrNull() ?: true
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            true
        }

    override suspend fun doExecute(
        args: GenericHttpRequest,
        applyDuring: (GenericHttpRequest) -> GenericHttpRequest,
    ): IdkResult<GenericHttpResponse, IdkError> {
        val request = applyDuring(args)

        @Suppress("UNCHECKED_CAST")
        val params = request.queryParameters.filterValues { it != null } as Map<String, String>
        val sessionId =
            params["session_id"]
                ?: return Ok(
                    verificationReturn(request, params)
                        ?: oauth2ErrorResponse(400, "invalid_request", "Missing session_id parameter", json),
                )
        val trustedBase = baseUrlResolver.resolveBaseUrl(request, configProvider).trimEnd('/')
        val defaultReturnUrl = "$trustedBase/authorize/callback?session_id=$sessionId"
        val requestedReturnUrl = params["return_url"]
        val returnUrl =
            when {
                requestedReturnUrl == null -> defaultReturnUrl
                isSameOriginCallback(requestedReturnUrl, trustedBase) -> requestedReturnUrl
                else -> defaultReturnUrl
            }
        val errorParam = params["error"]
        val errorMessage = if (errorParam == "invalid_credentials") errorParam else null
        val loginHint = params["login_hint"]
        val locale = negotiateLocale(request.headers["accept-language"] ?: request.headers["Accept-Language"])
        val loginConfig = configProvider.serverConfig.login
        val pending = pendingAuthorizationSessionStore.findById(sessionId)
        if (pending.isErr) {
            return Ok(oauth2ErrorResponse(503, "temporarily_unavailable", "Authorization transaction could not be checked", json))
        }
        if (pending.value == null) {
            return Ok(oauth2ErrorResponse(400, "invalid_request", "Unknown or expired authorization transaction", json))
        }
        val routeDecision = pending.value!!.authenticationRoute
            ?: return Ok(oauth2ErrorResponse(400, "invalid_request", "Authorization transaction has no authentication route", json))
        val csrf = try {
            csrfTokenizer.mint(sessionId)
        } catch (e: CancellationException) {
            throw e
        } catch (e: IllegalArgumentException) {
            return Ok(oauth2ErrorResponse(400, "invalid_request", "Unknown or expired authorization transaction", json))
        } catch (e: Exception) {
            return Ok(oauth2ErrorResponse(503, "temporarily_unavailable", "Login challenge could not be created", json))
        }
        val stepUp =
            resolveStepUp(
                request,
                pending.value!!,
                sessionId,
                forceReauth = params["force_reauth"].toBoolean(),
                preferredMethod = params[STEP_UP_METHOD_PARAM]?.takeIf(String::isNotBlank),
            )
        // A shared server configuration may enable WebAuthn on an assembly without login ceremonies.
        // Check the binding without issuing an assertion challenge while rendering the page.
        val webAuthnEnabled = configProvider.serverConfig.webAuthn.enabled && challengeProvider != null
        // Passkey ways need WebAuthn on this server; the step-up page leaves them out otherwise.
        fun usable(alternatives: List<StepUpAlternative>): List<StepUpAlternative> =
            if (webAuthnEnabled) alternatives else alternatives.filterNot { it.method == StepUpMethods.PASSKEY || it.method == StepUpMethods.PASSKEY_SETUP }
        var passkeyStepUp: SecondFactorDecision.Passkey? = null
        var choice: List<StepUpAlternative>? = null
        when (stepUp) {
            null -> Unit
            is StepUp.Code -> {
                val challenge = stepUp.challenge.copy(alternatives = usable(stepUp.challenge.alternatives))
                return Ok(secondFactorPage.respond(request, trustedBase, sessionId, returnUrl, challenge, csrf = csrf))
            }
            StepUp.Continue -> return Ok(redirect(returnUrl))
            is StepUp.Unmet -> return Ok(unmetResponse(pending.value!!, sessionId, stepUp.decision))
            is StepUp.Verify -> return Ok(startVerification(request, pending.value!!, trustedBase, sessionId, stepUp))
            is StepUp.Choose -> {
                choice = usable(stepUp.alternatives)
                if (choice.isEmpty()) {
                    return Ok(unmetResponse(pending.value!!, sessionId, SecondFactorDecision.Unmet("No way to raise the sign-in is available")))
                }
            }
            is StepUp.Passkey -> {
                if (webAuthnEnabled) {
                    passkeyStepUp = stepUp.decision
                } else {
                    choice = usable(stepUp.decision.alternatives)
                    if (choice.isEmpty()) {
                        return Ok(unmetResponse(pending.value!!, sessionId, SecondFactorDecision.Unmet("Passkey sign-in is unavailable")))
                    }
                }
            }
        }
        val stepUpPage = passkeyStepUp != null || choice != null
        val federationOptions =
            if (stepUpPage) {
                emptyList()
            } else {
                routeDecision.eligibleBindings.map { FederationLoginOption(id = it.bindingId, displayName = it.displayName) }
            }
        val tenantId =
            runCatching { execution.tenantId }
                .getOrNull()
                ?.takeIf { it.isNotBlank() && it != IdentityConstants.ANONYMOUS_TENANT_ID }
        val asInstanceId = asInstanceIdProvider.currentAsInstanceId() ?: DEFAULT_AS_INSTANCE_ID
        val theming =
            if (loginConfig.themeResolutionEnabled) {
                resolveThemingOrNeutral(tenantId, asInstanceId)
            } else {
                LoginPageThemeSnapshot()
            }
        val ctx =
            LoginPageContext(
                asInstanceId = asInstanceId,
                tenantId = tenantId,
                sessionId = sessionId,
                returnUrl = returnUrl,
                loginHint = passkeyStepUp?.loginHint ?: loginHint,
                errorMessage = errorMessage,
                locale = locale,
                tabId = csrf.tabId,
                sessionCode = csrf.sessionCode,
                notice = configProvider.serverConfig.loginNotice,
                federationOptions = federationOptions,
                formActionBase = trustedBase,
                showPasswordForm = !stepUpPage && routeDecision.localLoginAllowed && passwordSignInAvailable(),
                showWebAuthn = choice == null && webAuthnEnabled,
                conditionalPasskeyUi = !stepUpPage && webAuthnEnabled && routeDecision.localLoginAllowed && userAuthProvider.conditionalPasskeyUiEnabled(),
                showWallet = !stepUpPage && loginConfig.showWallet && !loginConfig.walletAuthorizationUrl.isNullOrBlank(),
                walletAuthorizationUrl = loginConfig.walletAuthorizationUrl,
                defaultMethod = loginConfig.defaultMethod,
                display = params["display"]?.takeIf { it in SUPPORTED_DISPLAY_VALUES } ?: "page",
                acrValues = params["acr_values"]?.split(' ')?.map(String::trim)?.filter(String::isNotEmpty).orEmpty(),
                forceReauth = params["force_reauth"].toBoolean(),
                cspNonce = csrf.sessionCode,
                lightBranding = theming.lightBranding,
                darkBranding = theming.darkBranding,
                stepUpAlternatives = passkeyStepUp?.alternatives ?: choice.orEmpty(),
            )
        val rendered = loginPageRenderer.render(ctx)
        if (!rendered.isOk) {
            return Ok(oauth2ErrorResponse(500, "server_error", rendered.error.message.defaultMessage, json))
        }
        val response = rendered.value
        val secure = request.effectiveScheme(configProvider) == "https"
        return Ok(
            GenericHttpResponse(
                statusCode = 200,
                headers =
                    mapOf(
                        "Content-Type" to response.contentType,
                        "Cache-Control" to "no-store",
                        "Pragma" to "no-cache",
                        "Set-Cookie" to loginCsrfCookieHeader(csrf.tabId, secure, loginCsrfCookiePath(trustedBase)),
                    ),
                body = response.html,
            ).withSecurityHeaders(
                ResponseCategory.HTML,
                response.cspNonce,
                imageOrigins =
                    crossOriginImageOrigins(theming.imageUris, trustedBase) +
                        response.imageOrigins.mapNotNull(::httpOriginOrNull),
            ),
        )
    }

    /** What the sign-in page does for a step-up of an existing session. */
    private sealed interface StepUp {
        data class Code(val challenge: SecondFactorChallenge) : StepUp

        data class Passkey(val decision: SecondFactorDecision.Passkey) : StepUp

        data class Choose(val alternatives: List<StepUpAlternative>) : StepUp

        data class Verify(val user: AuthenticatedUser, val context: AuthenticationContext) : StepUp

        data object Continue : StepUp

        data class Unmet(val decision: SecondFactorDecision.Unmet) : StepUp
    }

    /**
     * Step-up of an existing sign-in: when the authorization asks for `acr_values` or `verified_claims`
     * and the browser has a live sign-in session, the [LoginSecondFactor] decides: continue with the
     * session, ask for the missing factor (code page or passkey prompt), or end the authorization with
     * `unmet_authentication_requirements`. Null keeps the ordinary sign-in page, also when the person
     * asked to sign in again (`force_reauth`). [preferredMethod] is the way the person picked under
     * "Use another way".
     */
    private suspend fun resolveStepUp(
        request: GenericHttpRequest,
        pending: AuthorizationSession,
        sessionId: String,
        forceReauth: Boolean,
        preferredMethod: String?,
    ): StepUp? {
        if (forceReauth) return null
        val context = StepUpSupport.context(pending, sessionId, preferredMethod, configProvider.serverConfig.acrVocabulary)
            .copy(passkeyAvailable = configProvider.serverConfig.webAuthn.enabled && challengeProvider != null)
        if (context.acrValues.isEmpty() && context.requiredIdentityAssurance.isNullOrBlank() &&
            context.idvPurpose.isNullOrBlank() && !VerifiedClaimsRequests.requested(context.claims)
        ) return null
        return try {
            val user = StepUpSupport.sessionUser(request, loginSessionStore) ?: return null
            when (val decision = loginSecondFactor.forStepUp(user, context).getOrNull()) {
                is SecondFactorDecision.Challenge -> StepUp.Code(decision.challenge)
                is SecondFactorDecision.Passkey -> StepUp.Passkey(decision)
                is SecondFactorDecision.Choose -> StepUp.Choose(decision.alternatives)
                SecondFactorDecision.Verification -> StepUp.Verify(user, context)
                SecondFactorDecision.SessionSufficient -> StepUp.Continue
                is SecondFactorDecision.Unmet -> StepUp.Unmet(decision)
                // Without an answer the session stands when it meets the requested AAL; otherwise sign in again.
                SecondFactorDecision.NotRequired, null -> if (sessionMeetsRequestedAal(user.acr, context.acrValues)) StepUp.Continue else null
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            execution.log.warn("Step-up of the sign-in session is not available: ${e::class.simpleName}")
            null
        }
    }

    /**
     * Starts the step-up verification the [LoginSecondFactor] asked for and sends the browser to its pages. The
     * verification cookie remembers the pending authorization and the run, so the return to `/login` (which
     * carries only the result handle) finds them again.
     */
    private suspend fun startVerification(
        request: GenericHttpRequest,
        pending: AuthorizationSession,
        trustedBase: String,
        sessionId: String,
        stepUp: StepUp.Verify,
    ): GenericHttpResponse {
        val started =
            loginStepUpVerification
                .start(stepUp.user, stepUp.context, returnUri = "$trustedBase/login")
                .getOrElse { error ->
                    execution.log.warn("Step-up verification could not start: ${error.message.defaultMessage}")
                    return oauth2ErrorResponse(503, "temporarily_unavailable", "Verification could not be started", json)
                }
        return when (started) {
            is StepUpVerificationStart.Unmet ->
                unmetResponse(pending, sessionId, SecondFactorDecision.Unmet(started.description, started.reachedAcr, started.reachedIdentityAssurance))
            is StepUpVerificationStart.Redirect -> {
                val secure = request.effectiveScheme(configProvider) == "https"
                val cookie = StepUpSupport.verificationCookieHeader(sessionId, started.verificationId, secure, loginCsrfCookiePath(trustedBase))
                // Proofing pages require a top-level browsing context. Hand the existing
                // run to a framed sign-in's parent rather than starting a second run.
                if (request.headers.entries.any { it.key.equals("Sec-Fetch-Dest", true) && it.value == "iframe" }) {
                    val href = started.url.replace("&", "&amp;").replace("\"", "&quot;").replace("<", "&lt;").replace(">", "&gt;")
                    return GenericHttpResponse(
                        statusCode = 200,
                        headers = mapOf("Content-Type" to "text/html; charset=utf-8", "Cache-Control" to "no-store", "Set-Cookie" to cookie),
                        body = """<!doctype html><title>Verify your identity</title><a id="verification-continuation" href="$href" target="_blank" rel="noopener noreferrer">Continue verification</a>""",
                    ).withSecurityHeaders(ResponseCategory.HTML)
                }
                GenericHttpResponse(
                    statusCode = 302,
                    headers = mapOf("Location" to started.url, "Cache-Control" to "no-store", "Set-Cookie" to cookie),
                    body = "",
                ).withSecurityHeaders(ResponseCategory.REST)
            }
        }
    }

    /**
     * The verification pages returned to `/login` with a result handle and without the pending authorization:
     * the verification cookie names the authorization. The answer is a page that posts the handle with a fresh
     * CSRF tuple to `/login`, which redeems it and mints the raised sign-in. Null when there is no running
     * verification or no handle.
     */
    private suspend fun verificationReturn(
        request: GenericHttpRequest,
        params: Map<String, String>,
    ): GenericHttpResponse? {
        val result = params[LoginStepUpVerification.RESULT_PARAMETER]?.takeIf { it.isNotBlank() && it.length <= MAX_RESULT_LENGTH } ?: return null
        val (sessionId, _) = StepUpSupport.verificationCookie(request) ?: return null
        pendingAuthorizationSessionStore.findById(sessionId).getOrNull() ?: return null
        val trustedBase = baseUrlResolver.resolveBaseUrl(request, configProvider).trimEnd('/')
        val returnUrl = "$trustedBase/authorize/callback?session_id=$sessionId"
        return secondFactorPage.respondVerificationReturn(request, trustedBase, sessionId, returnUrl, result)
    }


    /**
     * Whether a session signed in at [sessionAcr] meets at least one of the NIST levels in [requested];
     * true when [requested] names none.
     */
    private fun sessionMeetsRequestedAal(
        sessionAcr: String?,
        requested: List<String>,
    ): Boolean {
        val levels = requested.mapNotNull { acr -> AuthAssuranceLevel.entries.firstOrNull { it.acr == acr } }
        if (levels.isEmpty()) return true
        val current = AuthAssuranceLevel.entries.firstOrNull { it.acr == sessionAcr } ?: AuthAssuranceLevel.AAL1
        return levels.any { current.ordinal >= it.ordinal }
    }

    private fun redirect(location: String): GenericHttpResponse =
        GenericHttpResponse(
            statusCode = 302,
            headers = mapOf("Location" to location, "Cache-Control" to "no-store"),
            body = "",
        ).withSecurityHeaders(ResponseCategory.REST)

    /**
     * Ends the authorization with `unmet_authentication_requirements` (OpenID Connect Core 1.0 errata
     * set 2, section 3.1.2.6) to the client, naming the levels the session reached.
     */
    private suspend fun unmetResponse(
        pending: AuthorizationSession,
        sessionId: String,
        decision: SecondFactorDecision.Unmet,
    ): GenericHttpResponse =
        StepUpSupport.unmetResponse(
            createAuthorizationErrorResponseCommand,
            pendingAuthorizationSessionStore,
            pending,
            sessionId,
            decision.description,
            decision.reachedAcr,
            decision.reachedIdentityAssurance,
        )

    @Suppress("TooGenericExceptionCaught")
    private suspend fun resolveThemingOrNeutral(
        tenantId: String?,
        asInstanceId: String,
    ): LoginPageThemeSnapshot {
        val provider = themeProvider ?: return LoginPageThemeSnapshot()
        return try {
            provider.invoke().resolve(tenantId, asInstanceId)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            execution.log.logManager
                .withTag("LoginPageHttpEndpointCommand")
                .warn("Theme resolution failed for tenant '$tenantId'; rendering the neutral login page: ${e.message}")
            LoginPageThemeSnapshot()
        }
    }

    private fun crossOriginImageOrigins(
        imageUris: List<String>,
        trustedBase: String,
    ): Set<String> {
        if (imageUris.isEmpty()) return emptySet()
        val baseOrigin = httpOriginOrNull(trustedBase)
        return imageUris
            .mapNotNull(::httpOriginOrNull)
            .filterTo(mutableSetOf()) { it != baseOrigin }
    }

    private fun httpOriginOrNull(url: String): String? {
        val schemeEnd = url.indexOf("://")
        if (schemeEnd <= 0) return null
        val scheme = url.substring(0, schemeEnd).lowercase()
        if (scheme != "http" && scheme != "https") return null
        val hostPort =
            url
                .substring(schemeEnd + 3)
                .takeWhile { it != '/' && it != '?' && it != '#' }
        if (hostPort.isEmpty() || !HOST_PORT_PATTERN.matches(hostPort)) return null
        return "$scheme://${hostPort.lowercase()}"
    }

    private fun negotiateLocale(acceptLanguage: String?): String =
        AcceptLanguageNegotiation.negotiate(
            header = acceptLanguage,
            supportedLocales = SUPPORTED_LOCALES,
            defaultLocale = DEFAULT_LOCALE,
        )

    companion object {
        /** Query parameter of the "Use another way" links: the step-up method the person picked. */
        const val STEP_UP_METHOD_PARAM: String = "step_up_method"

        /** OpenID Connect Core 1.0 errata set 2, section 3.1.2.6. */
        const val UNMET_AUTHENTICATION_REQUIREMENTS: String = "unmet_authentication_requirements"
        private const val MAX_RESULT_LENGTH: Int = 512
        private const val DEFAULT_LOCALE: String = "en"
        private const val DEFAULT_AS_INSTANCE_ID: String = "default"
        private val SUPPORTED_LOCALES: Set<String> = setOf("en", "nl")
        private val SUPPORTED_DISPLAY_VALUES: Set<String> = setOf("page", "popup", "touch", "wap")
        private val HOST_PORT_PATTERN = Regex("""(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::\d{1,5})?""")
    }
}
