/* © 2026 Sphereon International B.V. */
package com.sphereon.openid.oid4vci.issuer.impl.command

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vci.common.model.Oid4vciErrors
import com.sphereon.openid.oid4vci.issuer.bridge.ValidatedTokenContext
import com.sphereon.openid.oid4vci.issuer.iae.IaeGrantIssuanceOwner
import com.sphereon.openid.oid4vci.issuer.iae.IaeGrantIssuanceRequest
import kotlinx.serialization.json.JsonElement

/**
 * The owner's claims for a configuration it governs. The token must come from a completed Interactive Authorization
 * for exactly this configuration: its grant and credential digest come only from the hosted authorization server's
 * introspection, so a pre-authorized or other token has neither and is refused. No other source may set a claim the
 * owner owns; an offer or contributor that tries is refused rather than overwritten silently.
 */
internal suspend fun iaeGrantClaims(
    owner: IaeGrantIssuanceOwner,
    tenantId: String,
    issuerInstanceId: String?,
    credentialConfigurationId: String,
    token: ValidatedTokenContext,
    mergedAttributes: Map<String, JsonElement>,
): IdkResult<Map<String, JsonElement>, IdkError> {
    val grantId = token.interactiveAuthorizationGrantId
    val digest = token.interactiveAuthorizationCredentialDigest
    if (issuerInstanceId.isNullOrBlank() || grantId == null || digest == null ||
        token.credentialConfigurationIds != listOf(credentialConfigurationId)
    ) {
        return Err(refused("This credential is issued only after an interactive authorization for it"))
    }
    val issuance =
        owner
            .resolveOrCreate(
                IaeGrantIssuanceRequest(
                    tenantId = tenantId,
                    issuerInstanceId = issuerInstanceId,
                    credentialConfigurationId = credentialConfigurationId,
                    grantId = grantId,
                    credentialDigest = digest,
                ),
            ).getOrElse { return Err(it) }
    if (issuance.claims.keys.any(mergedAttributes::containsKey)) {
        return Err(refused("Another source supplied a claim the issuer owns"))
    }
    return Ok(issuance.claims)
}

private fun refused(message: String): IdkError = IdkError.fromString(code = Oid4vciErrors.INVALID_CREDENTIAL_REQUEST, message = message)
