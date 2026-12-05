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

/**
 * Markup of the second sign-in factor page shared by renderers: the copy in English or Dutch, the code
 * form with its hidden fields, and the enrolment block (QR code and secret). [render] wraps it in a plain
 * document without styles or scripts, which the default [LoginPageRenderer.renderSecondFactor] serves.
 */
object PlainSecondFactorPage {
    /** Field names the login submit endpoint reads. */
    const val FIELD_CHALLENGE: String = "second_factor_challenge"
    const val FIELD_CODE: String = "otp_code"

    data class Copy(
        val title: String,
        val enrollTitle: String,
        val codeIntro: String,
        val enrollIntro: String,
        val manualEntry: String,
        val codeLabel: String,
        val verify: String,
        val cancel: String,
        val wrongCode: String,
        val attemptsLeft: String,
        val useAnotherWay: String,
        val withCode: String,
        val withPasskey: String,
        val setUpApp: String,
        val addPasskey: String,
        val verifyIdentity: String,
    )

    private val EN = Copy(
        title = "Enter your code",
        enrollTitle = "Set up an authenticator app",
        codeIntro = "Open your authenticator app and enter the code it shows for this account.",
        enrollIntro = "Scan the QR code with your authenticator app, then enter the code it shows.",
        manualEntry = "Can't scan? Enter this key in the app:",
        codeLabel = "Code",
        verify = "Verify",
        cancel = "Cancel",
        wrongCode = "That code is not right. Try the code your app shows now.",
        attemptsLeft = "Attempts left: %d",
        useAnotherWay = "Use another way",
        withCode = "Enter a code from your authenticator app",
        withPasskey = "Use a passkey",
        setUpApp = "Set up an authenticator app",
        addPasskey = "Add a passkey (opens a new tab)",
        verifyIdentity = "Verify your identity",
    )

    private val NL = Copy(
        title = "Voer je code in",
        enrollTitle = "Stel een authenticator-app in",
        codeIntro = "Open je authenticator-app en voer de code in die de app voor dit account toont.",
        enrollIntro = "Scan de QR-code met je authenticator-app en voer daarna de code in die de app toont.",
        manualEntry = "Lukt scannen niet? Voer deze sleutel in de app in:",
        codeLabel = "Code",
        verify = "Controleren",
        cancel = "Annuleren",
        wrongCode = "Die code klopt niet. Probeer de code die je app nu toont.",
        attemptsLeft = "Pogingen over: %d",
        useAnotherWay = "Op een andere manier",
        withCode = "Voer een code uit je authenticator-app in",
        withPasskey = "Gebruik een passkey",
        setUpApp = "Stel een authenticator-app in",
        addPasskey = "Voeg een passkey toe (opent een nieuw tabblad)",
        verifyIdentity = "Bevestig je identiteit",
    )

    /**
     * Links to the other ways of a step-up under "Use another way", each back to the sign-in page with
     * `step_up_method`; an empty string when there are none.
     */
    fun alternativesBlock(page: LoginPageContext, alternatives: List<StepUpAlternative> = page.stepUpAlternatives): String {
        if (alternatives.isEmpty()) return ""
        val copy = copy(page.locale)
        val base = page.formActionBase.ifBlank { page.returnUrl.substringBefore("/authorize/callback") }
        val links = alternatives.joinToString("") { alternative ->
            val label = when (alternative.method) {
                StepUpMethods.OTP -> copy.withCode
                StepUpMethods.PASSKEY -> copy.withPasskey
                StepUpMethods.OTP_SETUP -> copy.setUpApp
                StepUpMethods.PASSKEY_SETUP -> copy.addPasskey
                StepUpMethods.VERIFICATION -> copy.verifyIdentity
                else -> alternative.label
            }
            val external = alternative.href
            val href = external ?: ("$base/login?session_id=${queryEncode(page.sessionId)}&return_url=${queryEncode(page.returnUrl)}" +
                "&step_up_method=${queryEncode(alternative.method)}")
            val target = if (external != null) " target=\"_blank\" rel=\"noopener\"" else ""
            "<li><a href=\"${escapeHtml(href)}\"$target data-step-up-method=\"${escapeHtml(alternative.method)}\">${escapeHtml(label)}</a></li>"
        }
        return "<nav class=\"step-up-alternatives\" aria-label=\"${escapeHtml(copy.useAnotherWay)}\">" +
            "<p>${escapeHtml(copy.useAnotherWay)}</p><ul>$links</ul></nav>"
    }

    internal fun queryEncode(value: String): String =
        buildString {
            for (byte in value.encodeToByteArray()) {
                val c = byte.toInt() and 0xff
                val unreserved = (c in 0x30..0x39) || (c in 0x41..0x5a) || (c in 0x61..0x7a) || c == 0x2d || c == 0x2e || c == 0x5f || c == 0x7e
                if (unreserved) append(c.toChar()) else append('%').append(HEX[c shr 4]).append(HEX[c and 0x0f])
            }
        }

    private val HEX = "0123456789ABCDEF".toCharArray()

    fun copy(locale: String): Copy = if (locale.lowercase().startsWith("nl")) NL else EN

    /** The page heading for [ctx]. */
    fun title(ctx: SecondFactorPageContext): String =
        copy(ctx.page.locale).let { if (ctx.challenge.kind == SecondFactorKind.ENROLL) it.enrollTitle else it.title }

    /** The enrolment block (QR code, then the key for manual entry), or an empty string. */
    fun enrollmentBlock(ctx: SecondFactorPageContext): String {
        val enrollment = ctx.challenge.enrollment ?: return ""
        val copy = copy(ctx.page.locale)
        return "<div class=\"totp-enroll\"><div class=\"totp-qr\">${enrollment.qrCodeSvg}</div>" +
            "<p class=\"totp-manual\">${escapeHtml(copy.manualEntry)}</p>" +
            "<code class=\"totp-secret\">${escapeHtml(groupSecret(enrollment.secret))}</code></div>"
    }

    /** The error line after a wrong code, or an empty string. */
    fun errorBlock(ctx: SecondFactorPageContext, cssClass: String = "error"): String {
        val message = ctx.errorMessage ?: return ""
        val copy = copy(ctx.page.locale)
        val attempts = ctx.attemptsRemaining?.let { " " + copy.attemptsLeft.replace("%d", it.toString()) }.orEmpty()
        return "<div class=\"${escapeHtml(cssClass)}\" role=\"alert\">${escapeHtml(copy.wrongCode + attempts)}</div>"
    }

    /** The code form posting to `/login`; [buttonClass] styles its submit button. */
    fun codeForm(ctx: SecondFactorPageContext, buttonClass: String = "primary"): String {
        val page = ctx.page
        val copy = copy(page.locale)
        val base = page.formActionBase.ifBlank { page.returnUrl.substringBefore("/authorize/callback") }
        val digits = ctx.challenge.digits
        return "<form method=\"post\" action=\"${escapeHtml("$base/login")}\" autocomplete=\"off\">" +
            hidden("session_id", page.sessionId) +
            hidden("return_url", page.returnUrl) +
            hidden("tab_id", page.tabId.orEmpty()) +
            hidden("session_code", page.sessionCode.orEmpty()) +
            hidden(FIELD_CHALLENGE, ctx.challenge.challengeId) +
            "<label for=\"otp_code\">${escapeHtml(copy.codeLabel)}" +
            "<input id=\"otp_code\" name=\"$FIELD_CODE\" type=\"text\" inputmode=\"numeric\" pattern=\"[0-9]{$digits}\" " +
            "maxlength=\"$digits\" autocomplete=\"one-time-code\" required autofocus></label>" +
            "<button type=\"submit\" class=\"${escapeHtml(buttonClass)}\">${escapeHtml(copy.verify)}</button></form>"
    }

    /** The cancel form posting to `/login/cancel`. */
    fun cancelForm(ctx: SecondFactorPageContext, buttonClass: String = "secondary"): String {
        val page = ctx.page
        val base = page.formActionBase.ifBlank { page.returnUrl.substringBefore("/authorize/callback") }
        return "<form class=\"cancel\" method=\"post\" action=\"${escapeHtml("$base/login/cancel")}\">" +
            hidden("session_id", page.sessionId) +
            hidden("tab_id", page.tabId.orEmpty()) +
            hidden("session_code", page.sessionCode.orEmpty()) +
            "<button type=\"submit\" class=\"${escapeHtml(buttonClass)}\">${escapeHtml(copy(page.locale).cancel)}</button></form>"
    }

    fun intro(ctx: SecondFactorPageContext): String =
        copy(ctx.page.locale).let { if (ctx.challenge.kind == SecondFactorKind.ENROLL) it.enrollIntro else it.codeIntro }

    fun render(ctx: SecondFactorPageContext): String =
        "<!DOCTYPE html><html lang=\"${escapeHtml(ctx.page.locale)}\"><head><meta charset=\"utf-8\">" +
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta name=\"robots\" content=\"noindex, nofollow\">" +
            "<title>${escapeHtml(title(ctx))}</title></head><body><main>" +
            "<h1>${escapeHtml(title(ctx))}</h1><p>${escapeHtml(intro(ctx))}</p>" +
            errorBlock(ctx) + enrollmentBlock(ctx) + codeForm(ctx) +
            alternativesBlock(ctx.page, ctx.challenge.alternatives) + cancelForm(ctx) +
            "</main></body></html>"

    /** The Base32 secret in groups of four, as authenticator apps show it. */
    fun groupSecret(secret: String): String = secret.chunked(4).joinToString(" ")

    internal fun hidden(name: String, value: String): String =
        "<input type=\"hidden\" name=\"${escapeHtml(name)}\" value=\"${escapeHtml(value)}\">"

    fun escapeHtml(value: String): String =
        buildString(value.length) {
            for (ch in value) {
                when (ch) {
                    '&' -> append("&amp;")
                    '<' -> append("&lt;")
                    '>' -> append("&gt;")
                    '"' -> append("&quot;")
                    '\'' -> append("&#39;")
                    else -> append(ch)
                }
            }
        }
}
