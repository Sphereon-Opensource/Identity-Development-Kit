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

import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AccountActionVerificationPageTest {
    private val script = AccountActionVerificationPage.SCRIPT

    @Test
    fun theVerificationStateStartsHidden() {
        val section = AccountActionVerificationPage.SECTION_HTML.lines().first { it.contains("id=\"state-verification\"") }
        assertTrue(section.contains(" hidden"))
        assertContains(AccountActionVerificationPage.SECTION_HTML, "id=\"verification-body\"")
    }

    @Test
    fun everyStepKindIsPresented() {
        for (kind in listOf("code_entry", "form", "email_link", "redirect", "wallet")) {
            assertContains(script, "\"$kind\"")
        }
        // Choices, skip and the authenticator enrolment QR code and secret.
        assertContains(script, "view.choices")
        assertContains(script, "skipNodeId")
        assertContains(script, "step.qrSvg")
        assertContains(script, "step.secret")
    }

    @Test
    fun everyDoorIsCalledWithAPostBody() {
        for (path in listOf("\"/choose\"", "\"/submit\"", "\"/callback\"", "\"/poll\"", "\"/link\"")) {
            assertContains(script, path)
        }
        assertContains(script, "/api/account-actions/v1/verification")
        assertContains(script, "method: \"POST\"")
        assertContains(script, "body.token = token")
    }

    @Test
    fun noServerOrUserStringIsParsedAsHtml() {
        assertFalse(script.contains("innerHTML"))
        assertFalse(script.contains("outerHTML"))
        assertFalse(script.contains("insertAdjacentHTML"))
        assertFalse(script.contains("document.write"))
        assertContains(script, "textContent")
        // The QR code is parsed as an SVG document and refused when it carries a script.
        assertContains(script, "image/svg+xml")
        assertContains(script, "getElementsByTagName(\"script\")")
    }

    @Test
    fun theTokenStaysOutOfUrls() {
        assertFalse(script.contains("?token="))
        assertFalse(script.contains("&token="))
        assertFalse(script.contains("location.hash ="))
        // Provider parameters and the mailed link token are removed from the address bar before posting.
        assertContains(script, "history.replaceState(null, \"\", location.pathname)")
        // Only a web address is followed for a redirect step.
        assertContains(script, "https?:")
    }
}
