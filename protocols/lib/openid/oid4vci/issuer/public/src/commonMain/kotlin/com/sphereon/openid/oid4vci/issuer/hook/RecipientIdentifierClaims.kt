/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */


package com.sphereon.openid.oid4vci.issuer.hook

import com.sphereon.core.compat.JsExportCompat

/**
 * One claim of the authorization server's user information that names the signed-in user, and the identifier type a
 * credential invitation's recipient identity holds that claim's value under.
 *
 * @property claim the claim name as the authorization server releases it, for example `email`
 * @property identifierType the identifier type the claim's value is matched against
 */
@JsExportCompat
data class RecipientIdentifierClaim(
    val claim: String,
    val identifierType: String,
)

/**
 * Which claims of the authorization server identify a signed-in user. The credential request principal carries the
 * value of each designated claim the authorization server proved, so a reservation can match the user to the
 * recipient identity of an invitation.
 */
interface RecipientIdentifierClaimsSource {
    /** The designated claims, in order of precedence; never contains the claim `sub`. */
    suspend fun designated(): List<RecipientIdentifierClaim>
}
