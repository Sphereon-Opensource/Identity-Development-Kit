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
    fun theVerificationRunsOnTheHostedPagesAndItsResultIsRedeemed() {
        // Start: the server answers where to go; the page keeps the token in this tab and goes there.
        assertContains(script, "post(\"\", { token: token })")
        assertContains(script, "res.body.verificationUri")
        assertContains(script, "location.assign(uri)")
        assertContains(script, "sessionStorage.setItem(STORE")
        // Return: the one-time result is read once from the address and posted with the token.
        assertContains(script, "var PARAM = \"idv_result\"")
        assertContains(script, "post(\"/result\", { token: token, result: returning.result })")
        assertContains(script, "verification.satisfied === true")
        // No step is drawn on this page any more.
        assertFalse(script.contains("\"/submit\""))
        assertFalse(script.contains("\"/poll\""))
        assertFalse(script.contains("\"/link\""))
    }

    @Test
    fun noServerOrUserStringIsParsedAsHtml() {
        assertFalse(script.contains("innerHTML"))
        assertFalse(script.contains("outerHTML"))
        assertFalse(script.contains("insertAdjacentHTML"))
        assertFalse(script.contains("document.write"))
        assertContains(script, "textContent")
    }

    @Test
    fun theTokenStaysOutOfUrls() {
        assertFalse(script.contains("?token="))
        assertFalse(script.contains("&token="))
        assertFalse(script.contains("location.hash ="))
        // The result handle is removed from the address bar before it is posted.
        assertContains(script, "history.replaceState(null, \"\", location.pathname)")
        // Only a web address or a path on this host is followed.
        assertContains(script, "https?:")
    }
}
