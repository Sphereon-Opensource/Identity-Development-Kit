/* © 2026 Sphereon International B.V. */
package com.sphereon.oauth2.server.authorization.command

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError

/**
 * Decides, after the presentation of an Interactive Authorization verified and before the authorization code is
 * issued, whether the presented credentials may complete this authorization.
 *
 * The authorization server consults it with the request tenant, its own instance, the pinned credential configuration,
 * the `issuer_state` of the offer the challenge was opened for (null when there was none) and the digest of the verified
 * credentials. A refusal whose category is [com.sphereon.core.api.error.ErrorCategory.FORBIDDEN] answers the wallet
 * `access_denied` with the refusal's message; any other error stops the follow-up without a code. Without a bound
 * admission every verified presentation is admitted.
 */
fun interface IaeFollowUpAdmission {
    suspend fun admit(
        tenantId: String,
        authorizationServerId: String,
        credentialConfigurationId: String,
        issuerState: String?,
        credentialDigest: String,
    ): IdkResult<Unit, IdkError>
}
