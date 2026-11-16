/* © 2026 Sphereon International B.V. */
package com.sphereon.oauth2.server.authorization.command

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError

/**
 * Decides whether an internal introspection caller may read the Interactive Authorization grant facts of a token: the
 * grant identifier and the digest of the credential the End-User presented. These facts let one Credential Issuer bind
 * exactly one credential to one completed Interactive Authorization, so no other internal client may read them.
 *
 * There is no default implementation: without one, every caller is refused and the facts never leave the
 * authorization server. An implementation must authenticate the caller from the runtime (the authenticated workload,
 * the tenant and the hosted authorization server), not from the selectors below, and admit only the Credential
 * Issuer the token was issued for.
 */
fun interface IaeIntrospectionGrantAuthorizer {
    /**
     * @param callerClientId the introspecting client as the introspection request named it; a selector, not proof.
     * @param tokenAudience the audience of the introspected token.
     * @param tokenIssuer the issuer of the introspected token.
     * @param tokenScope the scope of the introspected token.
     */
    suspend fun allows(
        callerClientId: String,
        tokenAudience: List<String>,
        tokenIssuer: String?,
        tokenScope: String?,
    ): IdkResult<Boolean, IdkError>
}

/** The grant identifier of a completed Interactive Authorization; stored token metadata, never an access-token claim. */
const val IAE_GRANT_ID: String = "oid4vci.internal.iae_grant_id"

/** The SHA-256 of the credential presented in the Interactive Authorization; stored token metadata only. */
const val IAE_VERIFIED_CREDENTIAL_DIGEST: String = "oid4vci.internal.iae_credential_digest"
