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

import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.core.api.http.GenericHttpResponse
import com.sphereon.di.context.IdentityConstants
import com.sphereon.oauth2.common.config.OAuth2ServerInstanceIdProvider
import com.sphereon.oauth2.common.config.OAuth2ServersConfigProvider
import com.sphereon.oauth2.server.authorization.impl.http.ResponseCategory
import com.sphereon.oauth2.server.authorization.impl.http.effectiveScheme
import com.sphereon.oauth2.server.authorization.impl.http.loginCsrfCookieHeader
import com.sphereon.oauth2.server.authorization.impl.http.loginCsrfCookiePath
import com.sphereon.oauth2.server.authorization.impl.http.oauth2ErrorResponse
import com.sphereon.oauth2.server.authorization.impl.http.withSecurityHeaders
import com.sphereon.oauth2.server.authorization.provider.AcceptLanguageNegotiation
import com.sphereon.oauth2.server.authorization.provider.LoginCsrfToken
import com.sphereon.oauth2.server.authorization.provider.LoginCsrfTokenizer
import com.sphereon.oauth2.server.authorization.provider.LoginPageContext
import com.sphereon.oauth2.server.authorization.provider.LoginPageRenderer
import com.sphereon.oauth2.server.authorization.provider.LoginPageThemeProvider
import com.sphereon.oauth2.server.authorization.provider.LoginPageThemeSnapshot
import com.sphereon.oauth2.server.authorization.provider.SecondFactorChallenge
import com.sphereon.oauth2.server.authorization.provider.SecondFactorPageContext
import dev.zacsweers.metro.Provider
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.json.Json

/**
 * Serves the second sign-in factor page for the login commands: mints a fresh CSRF tuple (the tuple of
 * the form that led here was used up), builds the page context with the tenant's branding and the
 * negotiated locale, lets the [LoginPageRenderer] draw it, and answers 200 with the CSRF cookie and the
 * HTML security headers.
 */
internal class SecondFactorPageResponder(
    private val execution: SessionExecution,
    private val renderer: LoginPageRenderer?,
    private val asInstanceIdProvider: OAuth2ServerInstanceIdProvider?,
    private val configProvider: OAuth2ServersConfigProvider,
    private val csrfTokenizer: LoginCsrfTokenizer,
    private val themeProvider: Provider<LoginPageThemeProvider>?,
) {
    private val json = Json { ignoreUnknownKeys = true }

    suspend fun respond(
        request: GenericHttpRequest,
        trustedBase: String,
        sessionId: String,
        returnUrl: String,
        challenge: SecondFactorChallenge,
        errorMessage: String? = null,
        attemptsRemaining: Int? = null,
        csrf: LoginCsrfToken? = null,
    ): GenericHttpResponse {
        val pageRenderer = renderer
            ?: return oauth2ErrorResponse(503, "temporarily_unavailable", "Second factor page is not available", json)
        val token = csrf ?: try {
            csrfTokenizer.mint(sessionId)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            return oauth2ErrorResponse(503, "temporarily_unavailable", "Login challenge could not be created", json)
        }
        val tenantId =
            runCatching { execution.tenantId }
                .getOrNull()
                ?.takeIf { it.isNotBlank() && it != IdentityConstants.ANONYMOUS_TENANT_ID }
        val asInstanceId = asInstanceIdProvider?.currentAsInstanceId() ?: "default"
        val theming =
            if (configProvider.serverConfig.login.themeResolutionEnabled) theming(tenantId, asInstanceId) else LoginPageThemeSnapshot()
        val page =
            LoginPageContext(
                asInstanceId = asInstanceId,
                tenantId = tenantId,
                sessionId = sessionId,
                returnUrl = returnUrl,
                locale = locale(request),
                tabId = token.tabId,
                sessionCode = token.sessionCode,
                formActionBase = trustedBase,
                showPasswordForm = false,
                cspNonce = token.sessionCode,
                lightBranding = theming.lightBranding,
                darkBranding = theming.darkBranding,
            )
        val rendered = pageRenderer.renderSecondFactor(SecondFactorPageContext(page, challenge, errorMessage, attemptsRemaining))
        if (!rendered.isOk) {
            return oauth2ErrorResponse(500, "server_error", rendered.error.message.defaultMessage, json)
        }
        val response = rendered.value
        val secure = request.effectiveScheme(configProvider) == "https"
        return GenericHttpResponse(
            statusCode = 200,
            headers =
                mapOf(
                    "Content-Type" to response.contentType,
                    "Cache-Control" to "no-store",
                    "Pragma" to "no-cache",
                    "Set-Cookie" to loginCsrfCookieHeader(token.tabId, secure, loginCsrfCookiePath(trustedBase)),
                ),
            body = response.html,
        ).withSecurityHeaders(
            ResponseCategory.HTML,
            response.cspNonce,
            imageOrigins = (theming.imageUris + response.imageOrigins).mapNotNull(::httpOrigin).filterTo(mutableSetOf()) {
                it != httpOrigin(trustedBase)
            },
        )
    }

    @Suppress("TooGenericExceptionCaught")
    private suspend fun theming(tenantId: String?, asInstanceId: String): LoginPageThemeSnapshot {
        val provider = themeProvider ?: return LoginPageThemeSnapshot()
        return try {
            provider.invoke().resolve(tenantId, asInstanceId)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            LoginPageThemeSnapshot()
        }
    }

    private fun locale(request: GenericHttpRequest): String =
        AcceptLanguageNegotiation.negotiate(
            header = request.headers["accept-language"] ?: request.headers["Accept-Language"],
            supportedLocales = setOf("en", "nl"),
            defaultLocale = "en",
        )

    private fun httpOrigin(url: String): String? {
        val schemeEnd = url.indexOf("://")
        if (schemeEnd <= 0) return null
        val scheme = url.substring(0, schemeEnd).lowercase()
        if (scheme != "http" && scheme != "https") return null
        val hostPort = url.substring(schemeEnd + 3).takeWhile { it != '/' && it != '?' && it != '#' }
        if (hostPort.isEmpty() || !HOST_PORT.matches(hostPort)) return null
        return "$scheme://${hostPort.lowercase()}"
    }

    private companion object {
        val HOST_PORT = Regex("""(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::\d{1,5})?""")
    }
}
